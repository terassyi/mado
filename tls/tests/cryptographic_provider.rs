//! Integration tests for the `mado-tls` cryptographic provider and FIPS 140-3
//! policy enforcement boundary (`spec: architecture.md §1`, `spec: crds.md §1`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use mado_tls::cryptographic_provider;
use mado_tls::{
    CryptographicProviderError, CryptographicProviderProfile, Error, FipsPolicy,
    VerifiedCryptographicProvider, build_cryptographic_provider,
    compiled_cryptographic_provider_profile,
};
use rstest::rstest;
use rustls::crypto::CryptoProvider;

const COMPILED_PROFILE: CryptographicProviderProfile = compiled_cryptographic_provider_profile();

const fn read_profile_in_const_context(
    verified_provider: &VerifiedCryptographicProvider,
) -> CryptographicProviderProfile {
    verified_provider.profile()
}

const fn read_fips_enforced_in_const_context(
    verified_provider: &VerifiedCryptographicProvider,
) -> bool {
    verified_provider.is_fips_enforced()
}

fn assert_implements_std_error(error: &dyn std::error::Error) {
    assert!(!error.to_string().trim().is_empty());
}

fn propagate_provider_error(error: CryptographicProviderError) -> mado_tls::Result<()> {
    let provider_result: cryptographic_provider::Result<()> = Err(error);
    provider_result?;
    Ok(())
}

// spec: architecture.md §1
#[cfg(not(feature = "fips"))]
#[test]
fn compiled_profile_is_standard_aws_lc_without_fips_feature() {
    assert_eq!(
        COMPILED_PROFILE,
        CryptographicProviderProfile::StandardAwsLc
    );
    assert_eq!(
        compiled_cryptographic_provider_profile(),
        CryptographicProviderProfile::StandardAwsLc
    );
}

// spec: architecture.md §1, spec: crds.md §1
#[cfg(feature = "fips")]
#[test]
fn compiled_profile_is_fips_aws_lc_with_fips_feature() {
    assert_eq!(COMPILED_PROFILE, CryptographicProviderProfile::FipsAwsLc);
    assert_eq!(
        compiled_cryptographic_provider_profile(),
        CryptographicProviderProfile::FipsAwsLc
    );
}

// spec: architecture.md §1, spec: crds.md §1
#[cfg(not(feature = "fips"))]
#[rstest]
#[case::optional_policy_uses_standard_provider(
    FipsPolicy::Optional,
    Ok((CryptographicProviderProfile::StandardAwsLc, false))
)]
#[case::required_policy_fails_closed_when_fips_feature_disabled(
    FipsPolicy::Required,
    Err(CryptographicProviderError::FipsFeatureDisabled)
)]
fn standard_build_cryptographic_provider_policy_matrix(
    #[case] policy: FipsPolicy,
    #[case] expected: std::result::Result<
        (CryptographicProviderProfile, bool),
        CryptographicProviderError,
    >,
) {
    let build_result: cryptographic_provider::Result<VerifiedCryptographicProvider> =
        build_cryptographic_provider(policy);

    match (build_result, expected) {
        (Ok(verified_provider), Ok((expected_profile, expected_fips_enforced))) => {
            assert_eq!(
                read_profile_in_const_context(&verified_provider),
                expected_profile
            );
            assert_eq!(
                read_fips_enforced_in_const_context(&verified_provider),
                expected_fips_enforced
            );

            let rustls_provider: &CryptoProvider = verified_provider.as_ref();
            assert!(!rustls_provider.cipher_suites.is_empty());
            assert!(
                rustls_provider
                    .cipher_suites
                    .iter()
                    .all(|suite| suite.version().version == rustls::ProtocolVersion::TLSv1_3)
            );
        }
        (Err(actual_error), Err(expected_error)) => {
            assert_eq!(actual_error, expected_error);
        }
        (Ok(_), Err(expected_error)) => {
            panic!(
                "expected fail-closed error {expected_error:?}, but provider construction succeeded"
            );
        }
        (Err(actual_error), Ok(_)) => {
            panic!("expected provider construction to succeed, but got error {actual_error:?}");
        }
    }

    // Provider construction must remain pure and never mutate the process-global default.
    assert!(CryptoProvider::get_default().is_none());
}

// spec: architecture.md §1
#[cfg(not(feature = "fips"))]
#[test]
fn standard_build_optional_policy_supports_reuse_and_standard_conversions() {
    let verified_provider = build_cryptographic_provider(FipsPolicy::Optional)
        .expect("optional FIPS policy must succeed on standard aws-lc build");
    let cloned_provider = verified_provider.clone();
    assert_eq!(
        cloned_provider.profile(),
        CryptographicProviderProfile::StandardAwsLc
    );
    assert!(!cloned_provider.is_fips_enforced());

    let borrowed_via_as_ref: &CryptoProvider = verified_provider.as_ref();
    assert!(!borrowed_via_as_ref.cipher_suites.is_empty());

    let shared_via_ref_from: Arc<CryptoProvider> = Arc::from(&verified_provider);
    let shared_via_clone_from: Arc<CryptoProvider> = Arc::from(cloned_provider);
    let shared_via_owned_into: Arc<CryptoProvider> = verified_provider.into();

    assert!(Arc::ptr_eq(&shared_via_ref_from, &shared_via_clone_from));
    assert!(Arc::ptr_eq(&shared_via_ref_from, &shared_via_owned_into));
    assert!(CryptoProvider::get_default().is_none());
}

// spec: crds.md §1
#[cfg(not(feature = "fips"))]
#[test]
fn standard_build_required_policy_fails_closed_with_fips_feature_disabled() {
    let build_result = build_cryptographic_provider(FipsPolicy::Required);
    assert_eq!(
        build_result.err(),
        Some(CryptographicProviderError::FipsFeatureDisabled)
    );
    assert!(CryptoProvider::get_default().is_none());
}

// spec: architecture.md §1, spec: crds.md §1
#[cfg(feature = "fips")]
#[rstest]
#[case::optional_policy_uses_fips_provider_without_enforcing_fips_filter(
    FipsPolicy::Optional,
    CryptographicProviderProfile::FipsAwsLc,
    false
)]
#[case::required_policy_enforces_fips_mode(
    FipsPolicy::Required,
    CryptographicProviderProfile::FipsAwsLc,
    true
)]
fn fips_build_cryptographic_provider_policy_matrix(
    #[case] policy: FipsPolicy,
    #[case] expected_profile: CryptographicProviderProfile,
    #[case] expected_fips_enforced: bool,
) {
    let verified_provider = build_cryptographic_provider(policy)
        .expect("FIPS build must succeed for both optional and required policies");
    assert_eq!(
        read_profile_in_const_context(&verified_provider),
        expected_profile
    );
    assert_eq!(
        read_fips_enforced_in_const_context(&verified_provider),
        expected_fips_enforced
    );

    let rustls_provider: &CryptoProvider = verified_provider.as_ref();
    assert!(rustls_provider.fips());
    assert!(!rustls_provider.cipher_suites.is_empty());

    // Provider construction must remain pure and never mutate the process-global default.
    assert!(CryptoProvider::get_default().is_none());
}

// spec: architecture.md §1, spec: crds.md §1
#[cfg(feature = "fips")]
#[test]
fn fips_build_required_policy_enforces_strict_tls13_aes_gcm_cipher_suites() {
    use rustls::{CipherSuite, ProtocolVersion};

    let verified_provider = build_cryptographic_provider(FipsPolicy::Required)
        .expect("required FIPS policy must succeed when the fips feature is enabled");
    assert_eq!(
        verified_provider.profile(),
        CryptographicProviderProfile::FipsAwsLc
    );
    assert!(verified_provider.is_fips_enforced());

    let rustls_provider: &CryptoProvider = verified_provider.as_ref();
    assert!(rustls_provider.fips());
    assert!(!rustls_provider.cipher_suites.is_empty());

    for supported_suite in &rustls_provider.cipher_suites {
        assert_eq!(
            supported_suite.version().version,
            ProtocolVersion::TLSv1_3,
            "FIPS required mode must reject non-TLS 1.3 cipher suite {:?}",
            supported_suite.suite()
        );
        assert!(
            matches!(
                supported_suite.suite(),
                CipherSuite::TLS13_AES_256_GCM_SHA384 | CipherSuite::TLS13_AES_128_GCM_SHA256
            ),
            "FIPS required mode must permit only TLS 1.3 AES-GCM suites, found {:?}",
            supported_suite.suite()
        );
    }

    // Negative invariants: neither ChaCha20-Poly1305 nor TLS 1.2 suites may be present.
    assert!(
        !rustls_provider
            .cipher_suites
            .iter()
            .any(|supported_suite| supported_suite.suite()
                == CipherSuite::TLS13_CHACHA20_POLY1305_SHA256)
    );
    assert!(
        !rustls_provider
            .cipher_suites
            .iter()
            .any(|supported_suite| supported_suite.version().version == ProtocolVersion::TLSv1_2)
    );

    let cloned_provider = verified_provider.clone();
    let shared_via_ref_from: Arc<CryptoProvider> = Arc::from(&verified_provider);
    let shared_via_clone_from: Arc<CryptoProvider> = Arc::from(cloned_provider);
    let shared_via_owned_into: Arc<CryptoProvider> = verified_provider.into();

    assert!(shared_via_ref_from.fips());
    assert!(Arc::ptr_eq(&shared_via_ref_from, &shared_via_clone_from));
    assert!(Arc::ptr_eq(&shared_via_ref_from, &shared_via_owned_into));
    assert!(CryptoProvider::get_default().is_none());
}

// spec: architecture.md §1, spec: crds.md §1
#[rstest]
#[case::fips_feature_disabled(CryptographicProviderError::FipsFeatureDisabled)]
#[case::provider_not_fips_compliant(CryptographicProviderError::ProviderNotFipsCompliant)]
#[case::missing_tls13_aes_gcm_cipher_suites(
    CryptographicProviderError::MissingTls13AesGcmCipherSuites
)]
fn top_level_error_wraps_cryptographic_provider_error_transparently(
    #[case] provider_error: CryptographicProviderError,
) {
    let top_level_error = Error::from(provider_error);
    assert!(matches!(
        top_level_error,
        Error::CryptographicProvider(inner_error) if inner_error == provider_error
    ));

    let propagated_result = propagate_provider_error(provider_error);
    assert!(matches!(
        propagated_result,
        Err(Error::CryptographicProvider(inner_error)) if inner_error == provider_error
    ));

    let provider_message = provider_error.to_string();
    let top_level_message = top_level_error.to_string();
    assert!(!provider_message.trim().is_empty());
    assert_eq!(top_level_message, provider_message);

    assert_implements_std_error(&provider_error);
    assert_implements_std_error(&top_level_error);
}
