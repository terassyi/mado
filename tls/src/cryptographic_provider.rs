//! Cryptographic provider construction and FIPS 140-3 policy enforcement
//! (`spec: architecture.md §1`, `spec: crds.md §1`).
//!
//! All provider construction in this module is pure: it returns a
//! [`VerifiedCryptographicProvider`] without mutating the process-global
//! [`rustls::crypto::CryptoProvider`] default. Callers inject the resulting
//! provider explicitly into `rustls` client and server builders.

use std::sync::Arc;

use rustls::crypto::CryptoProvider;

/// Cryptographic backend profile compiled into the current binary
/// (`spec: architecture.md §1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CryptographicProviderProfile {
    /// Standard `aws-lc-rs` backend compiled without the `fips` Cargo feature.
    StandardAwsLc,
    /// FIPS 140-3 validated `aws-lc-fips-sys` backend compiled with the `fips`
    /// Cargo feature.
    FipsAwsLc,
}

/// Runtime FIPS 140-3 enforcement policy requested by configuration
/// (`spec: architecture.md §1`, `spec: crds.md §1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FipsPolicy {
    /// Allow whichever cryptographic provider profile was compiled into the
    /// binary while restricting negotiated cipher suites to TLS 1.3.
    Optional,
    /// Require a FIPS 140-3 validated cryptographic provider and restrict
    /// negotiated cipher suites strictly to TLS 1.3 AES-GCM suites.
    ///
    /// Fails closed when the binary was compiled without the `fips` feature or
    /// when runtime provider self-checks do not pass.
    Required,
}

/// Fail-closed errors returned when constructing or validating a cryptographic
/// provider (`spec: architecture.md §1`, `spec: crds.md §1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CryptographicProviderError {
    /// [`FipsPolicy::Required`] was requested, but `mado-tls` was compiled
    /// without the `fips` feature flag.
    #[error(
        "FIPS 140-3 mode is required by policy, but this binary was compiled without the `fips` feature"
    )]
    FipsFeatureDisabled,

    /// The constructed `rustls` cryptographic provider did not report FIPS
    /// 140-3 compliance through `CryptoProvider::fips()` or lacked required
    /// key exchange groups.
    #[error("constructed rustls cryptographic provider did not report FIPS 140-3 compliance")]
    ProviderNotFipsCompliant,

    /// After filtering to policy-approved TLS 1.3 cipher suites, no usable
    /// cipher suites remained in the provider.
    #[error("no policy-approved TLS 1.3 cipher suites remained after policy filtering")]
    MissingTls13AesGcmCipherSuites,
}

/// Convenience result alias for cryptographic provider construction.
pub type Result<T> = std::result::Result<T, CryptographicProviderError>;

/// Private 3-state representation making `(StandardAwsLc, fips_enforced = true)`
/// unrepresentable even internally.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VerifiedProviderMode {
    #[cfg(not(feature = "fips"))]
    StandardAwsLc,
    #[cfg(any(feature = "fips", test))]
    FipsAwsLcOptional,
    #[cfg(any(feature = "fips", test))]
    FipsAwsLcRequired,
}

/// Verified `rustls` cryptographic provider paired with its compile-time
/// profile and runtime FIPS enforcement state
/// (`spec: architecture.md §1`, `spec: crds.md §1`).
///
/// Instances can only be constructed through [`build_cryptographic_provider`],
/// guaranteeing that all compile-time and runtime policy invariants were
/// verified before the underlying [`CryptoProvider`] is accessed via
/// [`AsRef<CryptoProvider>`] or converted to [`Arc<CryptoProvider>`] via
/// [`From`].
#[derive(Debug, Clone)]
pub struct VerifiedCryptographicProvider {
    mode: VerifiedProviderMode,
    provider: Arc<CryptoProvider>,
}

impl VerifiedCryptographicProvider {
    /// Returns the compile-time cryptographic backend profile backing this
    /// provider.
    #[must_use]
    pub const fn profile(&self) -> CryptographicProviderProfile {
        match self.mode {
            #[cfg(not(feature = "fips"))]
            VerifiedProviderMode::StandardAwsLc => CryptographicProviderProfile::StandardAwsLc,
            #[cfg(any(feature = "fips", test))]
            VerifiedProviderMode::FipsAwsLcOptional | VerifiedProviderMode::FipsAwsLcRequired => {
                CryptographicProviderProfile::FipsAwsLc
            }
        }
    }

    /// Returns `true` when [`FipsPolicy::Required`] was enforced on this
    /// provider, including strict TLS 1.3 AES-GCM cipher suite filtering.
    #[must_use]
    pub const fn is_fips_enforced(&self) -> bool {
        #[cfg(any(feature = "fips", test))]
        {
            matches!(self.mode, VerifiedProviderMode::FipsAwsLcRequired)
        }

        #[cfg(not(any(feature = "fips", test)))]
        {
            false
        }
    }
}

impl AsRef<CryptoProvider> for VerifiedCryptographicProvider {
    fn as_ref(&self) -> &CryptoProvider {
        self.provider.as_ref()
    }
}

impl From<VerifiedCryptographicProvider> for Arc<CryptoProvider> {
    fn from(verified_provider: VerifiedCryptographicProvider) -> Self {
        verified_provider.provider
    }
}

impl From<&VerifiedCryptographicProvider> for Arc<CryptoProvider> {
    fn from(verified_provider: &VerifiedCryptographicProvider) -> Self {
        Arc::clone(&verified_provider.provider)
    }
}

/// Returns the cryptographic provider profile compiled into the current binary
/// (`spec: architecture.md §1`).
#[must_use]
pub const fn compiled_cryptographic_provider_profile() -> CryptographicProviderProfile {
    #[cfg(feature = "fips")]
    {
        CryptographicProviderProfile::FipsAwsLc
    }

    #[cfg(not(feature = "fips"))]
    {
        CryptographicProviderProfile::StandardAwsLc
    }
}

/// Builds and validates a `rustls` cryptographic provider according to the
/// requested [`FipsPolicy`] (`spec: architecture.md §1`, `spec: crds.md §1`).
///
/// This function is pure and never installs a process-global default provider
/// via `CryptoProvider::install_default`.
///
/// # Postconditions
///
/// - Standard build + [`FipsPolicy::Optional`]: returns `Ok` with
///   [`CryptographicProviderProfile::StandardAwsLc`], `is_fips_enforced() == false`,
///   and cipher suites restricted to TLS 1.3 (defending against workspace
///   `rustls/tls12` feature unification).
/// - FIPS build + [`FipsPolicy::Optional`]: verifies `provider.fips() == true`
///   and non-empty key exchange groups, retains TLS 1.3 suites, and returns `Ok`
///   with [`CryptographicProviderProfile::FipsAwsLc`] and `is_fips_enforced() == false`.
/// - FIPS build + [`FipsPolicy::Required`]: verifies `provider.fips() == true`
///   and non-empty key exchange groups, restricts cipher suites strictly to
///   TLS 1.3 AES-GCM (`TLS13_AES_256_GCM_SHA384` / `TLS13_AES_128_GCM_SHA256`),
///   and returns `Ok` with `is_fips_enforced() == true`.
///
/// # Errors
///
/// - [`CryptographicProviderError::FipsFeatureDisabled`] if `policy` is
///   [`FipsPolicy::Required`] and `mado-tls` was compiled without the `fips`
///   feature.
/// - [`CryptographicProviderError::ProviderNotFipsCompliant`] if the `fips`
///   feature is enabled but the underlying `rustls` provider reports
///   `fips() == false` or has empty key exchange groups.
/// - [`CryptographicProviderError::MissingTls13AesGcmCipherSuites`] if
///   filtering to policy-approved TLS 1.3 cipher suites leaves the provider
///   with an empty cipher suite list.
///
/// # Examples
///
/// ```
/// use mado_tls::{
///     CryptographicProviderError, CryptographicProviderProfile, FipsPolicy,
///     build_cryptographic_provider, compiled_cryptographic_provider_profile,
/// };
///
/// let optional_provider = build_cryptographic_provider(FipsPolicy::Optional)?;
/// assert_eq!(
///     optional_provider.profile(),
///     compiled_cryptographic_provider_profile()
/// );
/// assert!(!optional_provider.is_fips_enforced());
///
/// match build_cryptographic_provider(FipsPolicy::Required) {
///     Ok(fips_provider) => {
///         assert_eq!(
///             fips_provider.profile(),
///             CryptographicProviderProfile::FipsAwsLc
///         );
///         assert!(fips_provider.is_fips_enforced());
///     }
///     Err(CryptographicProviderError::FipsFeatureDisabled) => {
///         assert_eq!(
///             compiled_cryptographic_provider_profile(),
///             CryptographicProviderProfile::StandardAwsLc
///         );
///     }
///     Err(unexpected_error) => return Err(unexpected_error.into()),
/// }
/// # Ok::<(), mado_tls::Error>(())
/// ```
pub fn build_cryptographic_provider(policy: FipsPolicy) -> Result<VerifiedCryptographicProvider> {
    #[cfg(not(feature = "fips"))]
    {
        match policy {
            // spec: crds.md §1 — fail closed when FIPS is required on a non-FIPS build.
            FipsPolicy::Required => Err(CryptographicProviderError::FipsFeatureDisabled),
            FipsPolicy::Optional => {
                // spec: architecture.md §1, spec: datapath.md §1 — Mado is strictly TLS 1.3;
                // retain only TLS 1.3 suites even if another workspace crate unifies `rustls/tls12`.
                let mut provider = rustls::crypto::aws_lc_rs::default_provider();
                provider.cipher_suites.retain(|supported_suite| {
                    supported_suite.version().version == rustls::ProtocolVersion::TLSv1_3
                });
                if provider.cipher_suites.is_empty() {
                    return Err(CryptographicProviderError::MissingTls13AesGcmCipherSuites);
                }

                Ok(VerifiedCryptographicProvider {
                    mode: VerifiedProviderMode::StandardAwsLc,
                    provider: Arc::new(provider),
                })
            }
        }
    }

    #[cfg(feature = "fips")]
    {
        validate_fips_provider(rustls::crypto::aws_lc_rs::default_provider(), policy)
    }
}

/// Validates a FIPS-built `CryptoProvider` and applies TLS 1.3 (and strict
/// AES-GCM when [`FipsPolicy::Required`]) cipher suite filtering
/// (`spec: architecture.md §1`, `spec: crds.md §1`).
#[cfg(any(feature = "fips", test))]
fn validate_fips_provider(
    mut provider: CryptoProvider,
    policy: FipsPolicy,
) -> Result<VerifiedCryptographicProvider> {
    // spec: architecture.md §1, spec: crds.md §1 — verify runtime FIPS self-check
    // and non-empty key exchange groups (avoiding vacuous truth in `CryptoProvider::fips()`).
    if !provider.fips() || provider.kx_groups.is_empty() {
        return Err(CryptographicProviderError::ProviderNotFipsCompliant);
    }

    match policy {
        FipsPolicy::Optional => {
            // spec: architecture.md §1 — keep strictly TLS 1.3 suites even under feature unification.
            provider.cipher_suites.retain(|supported_suite| {
                supported_suite.version().version == rustls::ProtocolVersion::TLSv1_3
            });

            if provider.cipher_suites.is_empty() {
                return Err(CryptographicProviderError::MissingTls13AesGcmCipherSuites);
            }

            Ok(VerifiedCryptographicProvider {
                mode: VerifiedProviderMode::FipsAwsLcOptional,
                provider: Arc::new(provider),
            })
        }
        FipsPolicy::Required => {
            // spec: architecture.md §1, spec: crds.md §1 — restrict required FIPS mode
            // strictly to TLS 1.3 AES-GCM cipher suites (no ChaCha20-Poly1305, no TLS 1.2).
            provider.cipher_suites.retain(|supported_suite| {
                supported_suite.version().version == rustls::ProtocolVersion::TLSv1_3
                    && matches!(
                        supported_suite.suite(),
                        rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
                            | rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
                    )
            });

            if provider.cipher_suites.is_empty() {
                return Err(CryptographicProviderError::MissingTls13AesGcmCipherSuites);
            }

            Ok(VerifiedCryptographicProvider {
                mode: VerifiedProviderMode::FipsAwsLcRequired,
                provider: Arc::new(provider),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;
    #[cfg(feature = "fips")]
    use rustls::CipherSuite;
    use rustls::crypto::CryptoProvider;

    use super::{CryptographicProviderError, FipsPolicy, validate_fips_provider};

    #[cfg(feature = "fips")]
    fn synthetic_non_aes_gcm_fips_tls13_suite() -> rustls::SupportedCipherSuite {
        let base_suite = match rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256 {
            rustls::SupportedCipherSuite::Tls13(tls13_suite) => tls13_suite,
            #[allow(
                unreachable_patterns,
                reason = "rustls/tls12 may introduce SupportedCipherSuite::Tls12 under workspace feature unification"
            )]
            _ => panic!("TLS13_AES_128_GCM_SHA256 must always be a TLS 1.3 cipher suite"),
        };

        let synthetic_suite = Box::leak(Box::new(rustls::Tls13CipherSuite {
            common: rustls::crypto::CipherSuiteCommon {
                suite: CipherSuite::TLS13_AES_128_CCM_SHA256,
                ..base_suite.common
            },
            hkdf_provider: base_suite.hkdf_provider,
            aead_alg: base_suite.aead_alg,
            quic: base_suite.quic,
        }));

        rustls::SupportedCipherSuite::Tls13(synthetic_suite)
    }

    // spec: architecture.md §1, spec: crds.md §1
    #[cfg(not(feature = "fips"))]
    #[rstest]
    #[case::optional_policy(FipsPolicy::Optional)]
    #[case::required_policy(FipsPolicy::Required)]
    fn validate_fips_provider_rejects_standard_non_fips_provider(#[case] policy: FipsPolicy) {
        let standard_provider = rustls::crypto::aws_lc_rs::default_provider();
        assert!(!standard_provider.fips());

        let result = validate_fips_provider(standard_provider, policy);
        assert_eq!(
            result.err(),
            Some(CryptographicProviderError::ProviderNotFipsCompliant)
        );
        assert!(CryptoProvider::get_default().is_none());
    }

    // spec: architecture.md §1, spec: crds.md §1
    #[cfg(feature = "fips")]
    #[rstest]
    #[case::optional_policy(FipsPolicy::Optional)]
    #[case::required_policy(FipsPolicy::Required)]
    fn validate_fips_provider_rejects_provider_with_non_fips_cipher_suite(
        #[case] policy: FipsPolicy,
    ) {
        let mut tampered_provider = rustls::crypto::aws_lc_rs::default_provider();
        tampered_provider
            .cipher_suites
            .push(rustls::crypto::aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256);
        assert!(!tampered_provider.fips());

        let result = validate_fips_provider(tampered_provider, policy);
        assert_eq!(
            result.err(),
            Some(CryptographicProviderError::ProviderNotFipsCompliant)
        );
        assert!(CryptoProvider::get_default().is_none());
    }

    // spec: architecture.md §1, spec: crds.md §1
    #[cfg(feature = "fips")]
    #[rstest]
    #[case::optional_policy(FipsPolicy::Optional)]
    #[case::required_policy(FipsPolicy::Required)]
    fn validate_fips_provider_rejects_provider_with_non_fips_kx_group(#[case] policy: FipsPolicy) {
        let mut tampered_provider = rustls::crypto::aws_lc_rs::default_provider();
        tampered_provider
            .kx_groups
            .push(rustls::crypto::aws_lc_rs::kx_group::X25519);
        assert!(!tampered_provider.fips());

        let result = validate_fips_provider(tampered_provider, policy);
        assert_eq!(
            result.err(),
            Some(CryptographicProviderError::ProviderNotFipsCompliant)
        );
        assert!(CryptoProvider::get_default().is_none());
    }

    // spec: architecture.md §1, spec: crds.md §1
    #[cfg(feature = "fips")]
    #[rstest]
    #[case::optional_policy(FipsPolicy::Optional)]
    #[case::required_policy(FipsPolicy::Required)]
    fn validate_fips_provider_rejects_provider_with_empty_kx_groups(#[case] policy: FipsPolicy) {
        let mut empty_kx_provider = rustls::crypto::aws_lc_rs::default_provider();
        empty_kx_provider.kx_groups.clear();

        let result = validate_fips_provider(empty_kx_provider, policy);
        assert_eq!(
            result.err(),
            Some(CryptographicProviderError::ProviderNotFipsCompliant)
        );
        assert!(CryptoProvider::get_default().is_none());
    }

    // spec: architecture.md §1, spec: crds.md §1
    #[cfg(feature = "fips")]
    #[test]
    fn validate_fips_provider_strips_non_aes_gcm_fips_suite_under_required_policy() {
        let non_aes_gcm_suite = synthetic_non_aes_gcm_fips_tls13_suite();
        assert!(non_aes_gcm_suite.fips());

        let mut mixed_provider = rustls::crypto::aws_lc_rs::default_provider();
        let unfiltered_count = mixed_provider.cipher_suites.len();
        let is_allowed_required_suite = |supported_suite: &rustls::SupportedCipherSuite| {
            supported_suite.version().version == rustls::ProtocolVersion::TLSv1_3
                && matches!(
                    supported_suite.suite(),
                    CipherSuite::TLS13_AES_256_GCM_SHA384 | CipherSuite::TLS13_AES_128_GCM_SHA256
                )
        };
        let expected_allowed_count = mixed_provider
            .cipher_suites
            .iter()
            .filter(|supported_suite| is_allowed_required_suite(supported_suite))
            .count();
        mixed_provider.cipher_suites.push(non_aes_gcm_suite);
        assert!(mixed_provider.fips());
        assert_eq!(mixed_provider.cipher_suites.len(), unfiltered_count + 1);

        let verified = validate_fips_provider(mixed_provider, FipsPolicy::Required)
            .expect("mixed FIPS provider should succeed after stripping non-AES-GCM suite");
        let provider = verified.as_ref();
        assert_eq!(provider.cipher_suites.len(), expected_allowed_count);
        assert!(provider.cipher_suites.iter().all(is_allowed_required_suite));
        assert!(
            !provider
                .cipher_suites
                .iter()
                .any(|suite| suite.suite() == CipherSuite::TLS13_AES_128_CCM_SHA256)
        );
        assert!(CryptoProvider::get_default().is_none());
    }

    // spec: architecture.md §1, spec: crds.md §1
    #[cfg(feature = "fips")]
    #[test]
    fn validate_fips_provider_rejects_required_policy_when_non_empty_suites_all_filtered_out() {
        let non_aes_gcm_suite = synthetic_non_aes_gcm_fips_tls13_suite();
        assert!(non_aes_gcm_suite.fips());

        let mut provider_without_aes_gcm = rustls::crypto::aws_lc_rs::default_provider();
        provider_without_aes_gcm.cipher_suites = vec![non_aes_gcm_suite];
        assert!(provider_without_aes_gcm.fips());
        assert_eq!(provider_without_aes_gcm.cipher_suites.len(), 1);

        let result = validate_fips_provider(provider_without_aes_gcm, FipsPolicy::Required);
        assert_eq!(
            result.err(),
            Some(CryptographicProviderError::MissingTls13AesGcmCipherSuites)
        );
        assert!(CryptoProvider::get_default().is_none());
    }
}
