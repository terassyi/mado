// spec: docs/development/testing.md §1, §3.1
// spec: docs/spec/crds.md §4.3

use std::{
    ffi::{OsStr, OsString},
    num::NonZeroU16,
    os::unix::{ffi::OsStrExt, process::ExitStatusExt},
    path::{Path, PathBuf},
    process::ExitStatus,
};

use rstest::rstest;

use crate::{
    BearerToken, EnvtestBinaryKind, EnvtestError, EnvtestSpecification, LoopbackPorts,
    ProcessExitStatus, decode_first_certificate_der, encode_pem_block,
};

fn nonzero_port(port: u16) -> NonZeroU16 {
    NonZeroU16::new(port).expect("test port must be non-zero")
}

#[test]
fn loopback_ports_accepts_three_distinct_ports() {
    let etcd_client_port = nonzero_port(2379);
    let etcd_peer_port = nonzero_port(2380);
    let api_server_port = nonzero_port(6443);

    let ports = LoopbackPorts::from_ports(etcd_client_port, etcd_peer_port, api_server_port)
        .expect("distinct loopback ports should succeed");

    assert_eq!(ports.etcd_client_port(), etcd_client_port);
    assert_eq!(ports.etcd_peer_port(), etcd_peer_port);
    assert_eq!(ports.api_server_port(), api_server_port);
}

#[rstest]
#[case::etcd_client_matches_etcd_peer(2379, 2379, 6443)]
#[case::etcd_client_matches_api_server(2379, 2380, 2379)]
#[case::etcd_peer_matches_api_server(2379, 6443, 6443)]
#[case::all_ports_equal(6443, 6443, 6443)]
fn loopback_ports_rejects_duplicate_ports(
    #[case] etcd_client_port: u16,
    #[case] etcd_peer_port: u16,
    #[case] api_server_port: u16,
) {
    let error = LoopbackPorts::from_ports(
        nonzero_port(etcd_client_port),
        nonzero_port(etcd_peer_port),
        nonzero_port(api_server_port),
    )
    .expect_err("duplicate loopback ports must fail");

    assert!(!error.is_empty());
}

#[test]
fn bearer_token_accepts_valid_value_and_redacts_debug_output() {
    let raw_token = "0123456789abcdef0123456789abcdef";
    let token =
        BearerToken::try_from(raw_token.to_owned()).expect("valid bearer token should succeed");

    assert_eq!(token.as_ref(), raw_token);

    let debug_output = format!("{token:?}");
    assert!(
        debug_output.contains("<redacted>"),
        "expected redacted marker in debug output: {debug_output}"
    );
    assert!(
        !debug_output.contains(raw_token),
        "debug output must not leak raw bearer token"
    );
}

#[rstest]
#[case::empty("")]
#[case::contains_space("alpha beta")]
#[case::contains_tab("alpha\tbeta")]
#[case::contains_newline("alpha\nbeta")]
#[case::contains_carriage_return("alpha\rbeta")]
#[case::contains_nul("alpha\0beta")]
#[case::contains_comma("alpha,beta")]
#[case::leading_whitespace(" alpha")]
#[case::trailing_whitespace("alpha ")]
fn bearer_token_rejects_invalid_values(#[case] raw_token: &str) {
    let error =
        BearerToken::try_from(raw_token.to_owned()).expect_err("invalid bearer token must fail");

    assert!(!error.is_empty());
}

#[rstest]
#[case::short_payload_padding_one(vec![0x30, 0x82, 0x01, 0x0a])]
#[case::short_payload_padding_two(vec![0x30, 0x82, 0x01, 0x0a, 0x02])]
#[case::short_payload_no_padding(vec![0x30, 0x82, 0x01, 0x0a, 0x02, 0x03])]
#[case::multiline_payload_over_sixty_four_characters((0_u8..150_u8).collect())]
fn pem_round_trip_encodes_and_decodes_certificate_der(#[case] payload: Vec<u8>) {
    let encoded = encode_pem_block("CERTIFICATE", &payload);

    assert!(encoded.starts_with("-----BEGIN CERTIFICATE-----\n"));
    assert!(encoded.ends_with("-----END CERTIFICATE-----\n"));
    for line in encoded.lines() {
        if !line.starts_with("-----") {
            assert!(
                line.len() <= 64,
                "PEM base64 line exceeds 64 characters: {}",
                line.len()
            );
        }
    }

    let certificate_path = Path::new("/tmp/test-certificate.pem");
    let decoded = decode_first_certificate_der(encoded.as_bytes(), certificate_path)
        .expect("encoded certificate PEM should decode");
    assert_eq!(decoded, payload);
}

#[test]
fn decode_first_certificate_der_handles_crlf_line_endings() {
    let payload: Vec<u8> = (0_u8..96_u8).collect();
    let encoded_crlf = encode_pem_block("CERTIFICATE", &payload).replace('\n', "\r\n");
    let certificate_path = Path::new("/tmp/test-crlf-certificate.pem");

    let decoded = decode_first_certificate_der(encoded_crlf.as_bytes(), certificate_path)
        .expect("CRLF-encoded certificate PEM should decode");

    assert_eq!(decoded, payload);
}

#[test]
fn decode_first_certificate_der_selects_first_certificate_block() {
    let private_key_bytes = b"not-a-certificate";
    let first_certificate_bytes = b"first-certificate-der-bytes";
    let second_certificate_bytes = b"second-certificate-der-bytes";

    let bundle = format!(
        "{}{}{}",
        encode_pem_block("PRIVATE KEY", private_key_bytes),
        encode_pem_block("CERTIFICATE", first_certificate_bytes),
        encode_pem_block("CERTIFICATE", second_certificate_bytes),
    );
    let certificate_path = Path::new("/tmp/test-bundle.pem");

    let decoded = decode_first_certificate_der(bundle.as_bytes(), certificate_path)
        .expect("bundle containing certificate block should decode");

    assert_eq!(decoded, first_certificate_bytes);

    let all_decoded = crate::pem::decode_all_certificate_ders(bundle.as_bytes(), certificate_path)
        .expect("bundle containing multiple certificate blocks should decode all");
    assert_eq!(
        all_decoded,
        vec![
            first_certificate_bytes.to_vec(),
            second_certificate_bytes.to_vec(),
        ]
    );
}

#[rstest]
#[case::missing_begin_marker(b"YWJj\n-----END CERTIFICATE-----\n".as_slice())]
#[case::missing_end_marker(b"-----BEGIN CERTIFICATE-----\nYWJj\n".as_slice())]
#[case::empty_payload(b"-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n".as_slice())]
#[case::invalid_base64_character(
    b"-----BEGIN CERTIFICATE-----\nYW!j\n-----END CERTIFICATE-----\n".as_slice()
)]
#[case::invalid_padding_length(
    b"-----BEGIN CERTIFICATE-----\nYWJjZ\n-----END CERTIFICATE-----\n".as_slice()
)]
#[case::wrong_block_label(
    b"-----BEGIN PRIVATE KEY-----\nYWJj\n-----END PRIVATE KEY-----\n".as_slice()
)]
fn decode_first_certificate_der_rejects_malformed_pem(#[case] pem_bytes: &[u8]) {
    let certificate_path = Path::new("/tmp/malformed-certificate.pem");

    let error = decode_first_certificate_der(pem_bytes, certificate_path)
        .expect_err("malformed certificate PEM must fail");

    assert!(
        matches!(
            error,
            EnvtestError::CertificateParseFailed { ref path, .. }
                if path.as_path() == certificate_path
        ),
        "unexpected error: {error:?}"
    );
}

#[test]
fn format_token_csv_matches_kubernetes_static_token_format() {
    let raw_token = "static-token-value-1234";
    let token =
        BearerToken::try_from(raw_token.to_owned()).expect("valid bearer token should succeed");

    let csv = EnvtestSpecification::format_token_csv(&token);

    assert_eq!(
        csv,
        "static-token-value-1234,mado-admin,mado-admin,system:masters\n"
    );
}

fn sample_specification() -> EnvtestSpecification {
    let ports = LoopbackPorts::from_ports(
        nonzero_port(12379),
        nonzero_port(12380),
        nonzero_port(16443),
    )
    .expect("sample ports must be distinct");

    EnvtestSpecification::new(
        ports,
        PathBuf::from("/tmp/envtest/etcd-data"),
        PathBuf::from("/tmp/envtest/certificates"),
        PathBuf::from("/tmp/envtest/service-account.key"),
        PathBuf::from("/tmp/envtest/service-account.pub"),
        PathBuf::from("/tmp/envtest/tokens.csv"),
    )
}

#[test]
fn etcd_arguments_bind_only_to_loopback_with_expected_paths_and_ports() {
    let specification = sample_specification();
    let arguments = specification.etcd_arguments();

    for expected_argument in [
        "--data-dir=/tmp/envtest/etcd-data",
        "--listen-client-urls=http://127.0.0.1:12379",
        "--advertise-client-urls=http://127.0.0.1:12379",
        "--listen-peer-urls=http://127.0.0.1:12380",
    ] {
        let expected_os_argument = OsStr::new(expected_argument);
        assert!(
            arguments
                .iter()
                .any(|argument| argument.as_os_str() == expected_os_argument),
            "missing expected etcd argument `{expected_argument}` in {arguments:?}"
        );
    }
}

#[test]
fn kube_apiserver_arguments_enforce_loopback_rbac_and_no_runtime_config() {
    let specification = sample_specification();
    let arguments = specification.kube_apiserver_arguments();

    for expected_argument in [
        "--bind-address=127.0.0.1",
        "--advertise-address=127.0.0.1",
        "--secure-port=16443",
        "--etcd-servers=http://127.0.0.1:12379",
        "--service-cluster-ip-range=10.0.0.0/24",
        "--cert-dir=/tmp/envtest/certificates",
        "--service-account-issuer=https://kubernetes.default.svc",
        "--service-account-key-file=/tmp/envtest/service-account.pub",
        "--service-account-signing-key-file=/tmp/envtest/service-account.key",
        "--token-auth-file=/tmp/envtest/tokens.csv",
        "--authorization-mode=RBAC",
        "--anonymous-auth=false",
        "--endpoint-reconciler-type=none",
    ] {
        let expected_os_argument = OsStr::new(expected_argument);
        assert!(
            arguments
                .iter()
                .any(|argument| argument.as_os_str() == expected_os_argument),
            "missing expected kube-apiserver argument `{expected_argument}` in {arguments:?}"
        );
    }

    assert!(
        !arguments
            .iter()
            .any(|argument| argument.as_bytes().starts_with(b"--runtime-config")),
        "kube-apiserver must not pass --runtime-config when verifying GA APIs: {arguments:?}"
    );
}

#[test]
fn arguments_preserve_non_utf8_paths_unchanged() {
    let non_utf8_base = PathBuf::from(OsStr::from_bytes(b"/tmp/envtest-\xff-dir"));
    let ports = LoopbackPorts::from_ports(
        nonzero_port(12379),
        nonzero_port(12380),
        nonzero_port(16443),
    )
    .expect("sample ports must be distinct");
    let specification = EnvtestSpecification::new(
        ports,
        non_utf8_base.join("etcd-data"),
        non_utf8_base.join("certificates"),
        non_utf8_base.join("service-account.key"),
        non_utf8_base.join("service-account.pub"),
        non_utf8_base.join("tokens.csv"),
    );

    let expected_etcd_data = OsString::from(OsStr::from_bytes(
        b"--data-dir=/tmp/envtest-\xff-dir/etcd-data",
    ));
    assert!(specification.etcd_arguments().contains(&expected_etcd_data));

    let api_server_arguments = specification.kube_apiserver_arguments();
    for expected_bytes in [
        b"--cert-dir=/tmp/envtest-\xff-dir/certificates".as_slice(),
        b"--service-account-key-file=/tmp/envtest-\xff-dir/service-account.pub".as_slice(),
        b"--service-account-signing-key-file=/tmp/envtest-\xff-dir/service-account.key".as_slice(),
        b"--token-auth-file=/tmp/envtest-\xff-dir/tokens.csv".as_slice(),
    ] {
        let expected_flag = OsString::from(OsStr::from_bytes(expected_bytes));
        assert!(api_server_arguments.contains(&expected_flag));
    }
}

#[rstest]
#[case::exit_zero(0, ProcessExitStatus::ExitedWithCode(0), "0")]
#[case::exit_code_forty_two(42 << 8, ProcessExitStatus::ExitedWithCode(42), "42")]
#[case::terminated_by_sigkill(9, ProcessExitStatus::TerminatedBySignal(Some(9)), "9")]
fn process_exit_status_converts_and_formats_display(
    #[case] raw_wait_status: i32,
    #[case] expected_status: ProcessExitStatus,
    #[case] expected_display_fragment: &str,
) {
    let exit_status = ExitStatus::from_raw(raw_wait_status);
    let converted = ProcessExitStatus::from(exit_status);

    assert_eq!(converted, expected_status);
    let display_output = converted.to_string();
    assert!(
        display_output.contains(expected_display_fragment),
        "expected `{expected_display_fragment}` in display output `{display_output}`"
    );
}

#[test]
fn process_exit_status_formats_unknown_signal() {
    let display_output = ProcessExitStatus::TerminatedBySignal(None).to_string();
    assert!(!display_output.is_empty());
}

#[rstest]
#[case::etcd(EnvtestBinaryKind::Etcd, "etcd")]
#[case::kube_apiserver(EnvtestBinaryKind::KubeApiserver, "kube-apiserver")]
fn envtest_binary_kind_display_matches_binary_name(
    #[case] binary_kind: EnvtestBinaryKind,
    #[case] expected_name: &str,
) {
    assert_eq!(binary_kind.to_string(), expected_name);
}

#[test]
fn service_account_key_pair_emits_distinct_private_and_public_pem_blocks() {
    let (private_key_pem, public_key_pem) =
        crate::control_plane::generate_service_account_key_pair_pem()
            .expect("service account key pair generation should succeed");

    assert!(private_key_pem.starts_with("-----BEGIN PRIVATE KEY-----\n"));
    assert!(private_key_pem.ends_with("-----END PRIVATE KEY-----\n"));
    assert!(public_key_pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
    assert!(public_key_pem.ends_with("-----END PUBLIC KEY-----\n"));
    assert_ne!(private_key_pem, public_key_pem);
}
