// spec: docs/development/testing.md §1, §3.1

use std::path::Path;

use crate::error::{EnvtestError, Result};

const PEM_LINE_LENGTH: usize = 64;
const CERTIFICATE_BEGIN_MARKER: &str = "-----BEGIN CERTIFICATE-----";
const CERTIFICATE_END_MARKER: &str = "-----END CERTIFICATE-----";

pub(crate) fn encode_pem_block(label: &str, der_bytes: &[u8]) -> String {
    let encoded_payload = encode_base64(der_bytes);
    let mut output = String::new();
    output.push_str("-----BEGIN ");
    output.push_str(label);
    output.push_str("-----\n");

    for line_bytes in encoded_payload.as_bytes().chunks(PEM_LINE_LENGTH) {
        if let Ok(line) = std::str::from_utf8(line_bytes) {
            output.push_str(line);
            output.push('\n');
        }
    }

    output.push_str("-----END ");
    output.push_str(label);
    output.push_str("-----\n");
    output
}

#[cfg(test)]
pub(crate) fn decode_first_certificate_der(
    pem_bytes: &[u8],
    certificate_path: &Path,
) -> Result<Vec<u8>> {
    let certificates = decode_all_certificate_ders(pem_bytes, certificate_path)?;
    certificates
        .into_iter()
        .next()
        .ok_or_else(|| EnvtestError::CertificateParseFailed {
            path: certificate_path.to_path_buf(),
            reason: "no PEM CERTIFICATE block found".to_owned(),
        })
}

pub(crate) fn decode_all_certificate_ders(
    pem_bytes: &[u8],
    certificate_path: &Path,
) -> Result<Vec<Vec<u8>>> {
    let pem_text =
        std::str::from_utf8(pem_bytes).map_err(|error| EnvtestError::CertificateParseFailed {
            path: certificate_path.to_path_buf(),
            reason: format!("PEM file is not valid UTF-8: {error}"),
        })?;

    let mut inside_certificate = false;
    let mut payload_bytes = Vec::new();
    let mut certificates = Vec::new();

    for raw_line in pem_text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if !inside_certificate {
            if line == CERTIFICATE_BEGIN_MARKER {
                inside_certificate = true;
                payload_bytes.clear();
            }
            continue;
        }

        if line == CERTIFICATE_END_MARKER {
            let decoded = decode_base64(&payload_bytes).map_err(|reason| {
                EnvtestError::CertificateParseFailed {
                    path: certificate_path.to_path_buf(),
                    reason,
                }
            })?;
            certificates.push(decoded);
            inside_certificate = false;
            payload_bytes.clear();
            continue;
        }

        if line.starts_with("-----BEGIN ") || line.starts_with("-----END ") {
            return Err(EnvtestError::CertificateParseFailed {
                path: certificate_path.to_path_buf(),
                reason: "encountered unexpected PEM boundary before certificate END marker"
                    .to_owned(),
            });
        }

        payload_bytes.extend_from_slice(line.as_bytes());
    }

    if inside_certificate {
        return Err(EnvtestError::CertificateParseFailed {
            path: certificate_path.to_path_buf(),
            reason: "missing PEM certificate END marker".to_owned(),
        });
    }
    if certificates.is_empty() {
        return Err(EnvtestError::CertificateParseFailed {
            path: certificate_path.to_path_buf(),
            reason: "no PEM CERTIFICATE block found".to_owned(),
        });
    }

    Ok(certificates)
}

fn encode_base64(input: &[u8]) -> String {
    let mut encoded = String::with_capacity(input.len().div_ceil(3).saturating_mul(4));

    for chunk in input.chunks(3) {
        match chunk {
            [first, second, third] => {
                encoded.push(base64_alphabet_character(first >> 2));
                encoded.push(base64_alphabet_character(
                    ((first & 0x03) << 4) | (second >> 4),
                ));
                encoded.push(base64_alphabet_character(
                    ((second & 0x0f) << 2) | (third >> 6),
                ));
                encoded.push(base64_alphabet_character(third & 0x3f));
            }
            [first, second] => {
                encoded.push(base64_alphabet_character(first >> 2));
                encoded.push(base64_alphabet_character(
                    ((first & 0x03) << 4) | (second >> 4),
                ));
                encoded.push(base64_alphabet_character((second & 0x0f) << 2));
                encoded.push('=');
            }
            [first] => {
                encoded.push(base64_alphabet_character(first >> 2));
                encoded.push(base64_alphabet_character((first & 0x03) << 4));
                encoded.push('=');
                encoded.push('=');
            }
            _ => {}
        }
    }

    encoded
}

fn base64_alphabet_character(value: u8) -> char {
    match value {
        0..=25 => char::from(b'A' + value),
        26..=51 => char::from(b'a' + (value - 26)),
        52..=61 => char::from(b'0' + (value - 52)),
        62 => '+',
        _ => '/',
    }
}

fn decode_base64(input: &[u8]) -> std::result::Result<Vec<u8>, String> {
    if input.is_empty() {
        return Err("certificate PEM payload is empty".to_owned());
    }
    if !input.len().is_multiple_of(4) {
        return Err(format!(
            "certificate PEM base64 length {} is not a multiple of 4",
            input.len()
        ));
    }

    let mut decoded = Vec::with_capacity((input.len() / 4).saturating_mul(3));
    let (chunk_array, _remainder) = input.as_chunks::<4>();
    let mut chunks = chunk_array.iter().peekable();

    while let Some(&[first, second, third, fourth]) = chunks.next() {
        let is_last_chunk = chunks.peek().is_none();

        let first_value = decode_base64_digit(first)?;
        let second_value = decode_base64_digit(second)?;

        match (third, fourth) {
            (b'=', b'=') => {
                if !is_last_chunk {
                    return Err("base64 padding appeared before the final quantum".to_owned());
                }
                if (second_value & 0x0f) != 0 {
                    return Err("non-zero unused bits in base64 padding".to_owned());
                }
                decoded.push((first_value << 2) | (second_value >> 4));
            }
            (b'=', _) => {
                return Err("invalid base64 padding sequence".to_owned());
            }
            (third_byte, b'=') => {
                if !is_last_chunk {
                    return Err("base64 padding appeared before the final quantum".to_owned());
                }
                let third_value = decode_base64_digit(third_byte)?;
                if (third_value & 0x03) != 0 {
                    return Err("non-zero unused bits in base64 padding".to_owned());
                }
                decoded.push((first_value << 2) | (second_value >> 4));
                decoded.push(((second_value & 0x0f) << 4) | (third_value >> 2));
            }
            (third_byte, fourth_byte) => {
                let third_value = decode_base64_digit(third_byte)?;
                let fourth_value = decode_base64_digit(fourth_byte)?;
                decoded.push((first_value << 2) | (second_value >> 4));
                decoded.push(((second_value & 0x0f) << 4) | (third_value >> 2));
                decoded.push(((third_value & 0x03) << 6) | fourth_value);
            }
        }
    }

    Ok(decoded)
}

fn decode_base64_digit(byte: u8) -> std::result::Result<u8, String> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        other => Err(format!(
            "invalid base64 character byte 0x{other:02x} in certificate PEM"
        )),
    }
}
