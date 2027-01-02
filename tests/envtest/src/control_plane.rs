// spec: docs/development/roadmap.md §4 (M0.3)
// spec: docs/development/testing.md §1, §3.1
// spec: docs/spec/crds.md §4.3

use std::{
    ffi::OsString,
    fmt::{self, Write as _},
    fs::{self, DirBuilder, File, OpenOptions},
    io::{ErrorKind, Read, Seek, SeekFrom, Write},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream},
    num::NonZeroU16,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

use aws_lc_rs::{
    encoding::{AsDer, PublicKeyX509Der},
    rand::{SecureRandom, SystemRandom},
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
};
use http::{HeaderValue, header::AUTHORIZATION};
use tokio::time::Instant;

use crate::{
    assets::EnvtestAssets,
    error::{EnvtestBinaryKind, EnvtestError, ProcessExitStatus, Result},
    pem::{decode_all_certificate_ders, encode_pem_block},
    specification::{BearerToken, EnvtestSpecification, LoopbackPorts},
};

const MAX_START_ATTEMPTS: usize = 3;
const TEMPORARY_DIRECTORY_MAX_ATTEMPTS: usize = 16;
const TEMPORARY_DIRECTORY_RANDOM_BYTES: usize = 16;
const DIRECTORY_MODE: u32 = 0o700;
const PRIVATE_FILE_MODE: u32 = 0o600;
const ETCD_READINESS_TIMEOUT: Duration = Duration::from_secs(30);
const API_SERVER_READINESS_TIMEOUT: Duration = Duration::from_secs(60);
const READINESS_POLL_INTERVAL: Duration = Duration::from_millis(100);
const HTTP_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const ETCD_HEALTH_BUFFER_BYTES: usize = 4096;
const LOG_EXCERPT_MAX_BYTES: u64 = 8 * 1024;

/// Running isolated `etcd` and `kube-apiserver` control plane bound to loopback only.
///
/// Always prefer calling [`Self::shutdown`] to surface cleanup errors cleanly.
/// If dropped without calling [`Self::shutdown`], child processes and the temporary
/// runtime directory are cleaned up on a best-effort basis in reverse startup order.
pub struct EnvtestControlPlane {
    api_server_endpoint: http::Uri,
    root_certificate_der: Vec<u8>,
    bearer_token: BearerToken,
    resources: ControlPlaneResources<ManagedProcess>,
}

impl fmt::Debug for EnvtestControlPlane {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EnvtestControlPlane")
            .field("api_server_endpoint", &self.api_server_endpoint)
            .field("bearer_token", &self.bearer_token)
            .finish_non_exhaustive()
    }
}

trait ManagedChild: Send + 'static {
    fn check_running(&mut self, log_path: &Path) -> Result<()>;
    fn terminate(&mut self) -> Result<()>;
}

trait ProcessSpawner {
    type Child: ManagedChild;

    fn spawn(
        &self,
        binary: EnvtestBinaryKind,
        binary_path: &Path,
        arguments: &[OsString],
        runtime_directory: &Path,
        log_path: &Path,
    ) -> Result<Self::Child>;

    async fn wait_for_etcd_ready(
        &self,
        resources: &mut ControlPlaneResources<Self::Child>,
        etcd_client_port: NonZeroU16,
        etcd_endpoint: &http::Uri,
        etcd_log_path: &Path,
    ) -> Result<()>;
}

struct SystemProcessSpawner;

impl ProcessSpawner for SystemProcessSpawner {
    type Child = ManagedProcess;

    fn spawn(
        &self,
        binary: EnvtestBinaryKind,
        binary_path: &Path,
        arguments: &[OsString],
        runtime_directory: &Path,
        log_path: &Path,
    ) -> Result<Self::Child> {
        spawn_process(binary, binary_path, arguments, runtime_directory, log_path)
    }

    async fn wait_for_etcd_ready(
        &self,
        resources: &mut ControlPlaneResources<Self::Child>,
        etcd_client_port: NonZeroU16,
        etcd_endpoint: &http::Uri,
        etcd_log_path: &Path,
    ) -> Result<()> {
        wait_for_etcd_ready(resources, etcd_client_port, etcd_endpoint, etcd_log_path).await
    }
}

struct ManagedProcess {
    binary: EnvtestBinaryKind,
    child: Child,
}

impl ManagedChild for ManagedProcess {
    fn check_running(&mut self, log_path: &Path) -> Result<()> {
        check_process_running(self, log_path)
    }

    fn terminate(&mut self) -> Result<()> {
        let mut status_check_error: Option<std::io::Error> = None;
        match self.child.try_wait() {
            Ok(Some(_)) => return Ok(()),
            Ok(None) => {}
            Err(source) => {
                status_check_error = Some(source);
            }
        }

        if let Err(kill_error) = self.child.kill() {
            if let Ok(Some(_)) = self.child.try_wait() {
                return Ok(());
            }
            if let Some(status_error) = status_check_error {
                return Err(EnvtestError::ProcessStatusCheckFailed {
                    binary: self.binary,
                    source: status_error,
                });
            }
            return Err(EnvtestError::ShutdownFailed {
                binary: self.binary,
                source: kill_error,
            });
        }

        self.child
            .wait()
            .map(|_| ())
            .map_err(|source| EnvtestError::ShutdownFailed {
                binary: self.binary,
                source,
            })
    }
}

// Field order guarantees teardown runs `kube-apiserver` -> `etcd` -> temporary directory.
struct ControlPlaneResources<C: ManagedChild> {
    kube_apiserver: Option<C>,
    etcd: Option<C>,
    temporary_directory: Option<PathBuf>,
}

impl<C: ManagedChild> ControlPlaneResources<C> {
    fn new(temporary_directory: PathBuf) -> Self {
        Self {
            kube_apiserver: None,
            etcd: None,
            temporary_directory: Some(temporary_directory),
        }
    }

    fn terminate_all(&mut self) -> Result<()> {
        let mut first_error: Option<EnvtestError> = None;

        if let Some(mut kube_apiserver) = self.kube_apiserver.take()
            && let Err(error) = kube_apiserver.terminate()
            && first_error.is_none()
        {
            first_error = Some(error);
        }

        if let Some(mut etcd) = self.etcd.take()
            && let Err(error) = etcd.terminate()
            && first_error.is_none()
        {
            first_error = Some(error);
        }

        if let Some(temporary_directory) = self.temporary_directory.take()
            && let Err(source) = fs::remove_dir_all(&temporary_directory)
            && source.kind() != ErrorKind::NotFound
            && first_error.is_none()
        {
            first_error = Some(EnvtestError::TemporaryDirectoryCleanupFailed {
                path: temporary_directory,
                source,
            });
        }

        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

impl<C: ManagedChild> Drop for ControlPlaneResources<C> {
    fn drop(&mut self) {
        let _ = self.terminate_all();
    }
}

impl EnvtestControlPlane {
    /// Starts an isolated loopback-only `etcd` and `kube-apiserver` pair.
    ///
    /// Attempts startup up to three times (up to two retries), retrying only if a
    /// spawned binary exits early with an address-already-in-use error in its log output.
    ///
    /// # Errors
    ///
    /// Returns an [`EnvtestError`] if temporary directory setup, key/token generation,
    /// loopback port allocation, process spawning, certificate loading, or readiness
    /// probing fails.
    pub async fn start(assets: &EnvtestAssets) -> Result<Self> {
        let mut attempt: usize = 1;
        loop {
            match start_once(assets).await {
                Ok(control_plane) => return Ok(control_plane),
                Err(error) if attempt < MAX_START_ATTEMPTS && is_address_already_in_use(&error) => {
                    attempt += 1;
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Returns the HTTPS loopback endpoint URI for the running `kube-apiserver`.
    #[must_use]
    pub fn api_server_endpoint(&self) -> &http::Uri {
        &self.api_server_endpoint
    }

    /// Returns a TLS-verifying [`kube::Config`] authenticated with the ephemeral admin token.
    ///
    /// Bearer authentication is placed in `config.headers` as a sensitive
    /// `Authorization` header (because `kube` 5.3 does not re-export `secrecy::SecretString`
    /// for `config.auth_info.token`). Its `Debug` representation prints `"Sensitive"`,
    /// though `http::HeaderValue` remains readable via `to_str()` and does not zeroize on drop.
    /// To authenticate as a different identity, call [`Self::kube_config_with_token`] or
    /// remove `AUTHORIZATION` from `config.headers` before setting `config.auth_info`;
    /// otherwise `kube` appends a duplicate `Authorization` header.
    #[must_use]
    pub fn kube_config(&self) -> kube::Config {
        build_kube_config(
            &self.api_server_endpoint,
            &self.root_certificate_der,
            Some(&self.bearer_token),
        )
    }

    /// Returns a TLS-verifying [`kube::Config`] authenticated with `bearer_token`.
    ///
    /// Bearer authentication is stored in `config.headers` as a sensitive
    /// `Authorization` header (marked with `HeaderValue::set_sensitive(true)` so
    /// `Debug` prints `"Sensitive"`). Do not additionally populate `config.auth_info`
    /// without removing `AUTHORIZATION` from `config.headers`.
    ///
    /// `bearer_token` is validated before constructing the header (must be non-empty,
    /// printable ASCII without whitespace, control characters, or commas). If invalid
    /// (including leading/trailing whitespace that HTTP/1.1 would strip), the
    /// `Authorization` header is omitted so the API server fails closed with HTTP 401
    /// (`--anonymous-auth=false`).
    #[must_use]
    pub fn kube_config_with_token(&self, bearer_token: &str) -> kube::Config {
        let validated_token = BearerToken::try_from(bearer_token.to_owned()).ok();
        build_kube_config(
            &self.api_server_endpoint,
            &self.root_certificate_der,
            validated_token.as_ref(),
        )
    }

    /// Builds a [`kube::Client`] authenticated with the ephemeral admin token.
    ///
    /// # Errors
    ///
    /// Returns [`EnvtestError::ClientConfigurationFailed`] if `kube` fails to build the client.
    pub fn client(&self) -> Result<kube::Client> {
        kube::Client::try_from(self.kube_config())
            .map_err(|source| EnvtestError::ClientConfigurationFailed { source })
    }

    /// Builds a [`kube::Client`] authenticated with the supplied `bearer_token`.
    ///
    /// # Errors
    ///
    /// Returns [`EnvtestError::ClientConfigurationFailed`] if `bearer_token` is invalid
    /// (empty, whitespace, control characters, commas, or non-ASCII) or if `kube` fails
    /// to build the client.
    pub fn client_with_token(&self, bearer_token: &str) -> Result<kube::Client> {
        let validated_token = BearerToken::try_from(bearer_token.to_owned()).map_err(|reason| {
            EnvtestError::ClientConfigurationFailed {
                source: kube::Error::Service(Box::new(std::io::Error::new(
                    ErrorKind::InvalidInput,
                    reason,
                ))),
            }
        })?;
        kube::Client::try_from(build_kube_config(
            &self.api_server_endpoint,
            &self.root_certificate_der,
            Some(&validated_token),
        ))
        .map_err(|source| EnvtestError::ClientConfigurationFailed { source })
    }

    /// Terminates `kube-apiserver`, then `etcd`, and removes the temporary directory.
    ///
    /// All cleanup steps are attempted even if an earlier step fails; the first
    /// encountered error is returned.
    ///
    /// # Errors
    ///
    /// Returns an [`EnvtestError`] if terminating either child process or deleting
    /// the temporary directory fails.
    pub async fn shutdown(self) -> Result<()> {
        let Self { mut resources, .. } = self;

        tokio::task::spawn_blocking(move || resources.terminate_all())
            .await
            .map_err(|join_error| EnvtestError::ShutdownFailed {
                binary: EnvtestBinaryKind::KubeApiserver,
                source: std::io::Error::other(join_error),
            })?
    }
}

struct StartedControlPlane<C: ManagedChild> {
    api_server_endpoint: http::Uri,
    root_certificate_der: Vec<u8>,
    bearer_token: BearerToken,
    resources: ControlPlaneResources<C>,
}

async fn start_once(assets: &EnvtestAssets) -> Result<EnvtestControlPlane> {
    let started = start_with_spawner(&SystemProcessSpawner, assets).await?;
    Ok(EnvtestControlPlane {
        api_server_endpoint: started.api_server_endpoint,
        root_certificate_der: started.root_certificate_der,
        bearer_token: started.bearer_token,
        resources: started.resources,
    })
}

async fn start_with_spawner<S: ProcessSpawner>(
    spawner: &S,
    assets: &EnvtestAssets,
) -> Result<StartedControlPlane<S::Child>> {
    let temporary_directory = create_private_temporary_directory()?;
    let mut resources = ControlPlaneResources::new(temporary_directory.clone());

    let result = start_inner(spawner, assets, &temporary_directory, &mut resources).await;
    match result {
        Ok((api_server_endpoint, root_certificate_der, bearer_token)) => Ok(StartedControlPlane {
            api_server_endpoint,
            root_certificate_der,
            bearer_token,
            resources,
        }),
        Err(error) => {
            let _ = tokio::task::spawn_blocking(move || resources.terminate_all()).await;
            Err(error)
        }
    }
}

async fn start_inner<S: ProcessSpawner>(
    spawner: &S,
    assets: &EnvtestAssets,
    temporary_directory: &Path,
    resources: &mut ControlPlaneResources<S::Child>,
) -> Result<(http::Uri, Vec<u8>, BearerToken)> {
    let etcd_data_directory = temporary_directory.join("etcd-data");
    let certificates_directory = temporary_directory.join("certificates");
    create_private_directory(&etcd_data_directory)?;
    create_private_directory(&certificates_directory)?;

    let service_account_key_path = temporary_directory.join("service-account.key");
    let service_account_public_key_path = temporary_directory.join("service-account.pub");
    let token_auth_file_path = temporary_directory.join("tokens.csv");
    let etcd_log_path = temporary_directory.join("etcd.log");
    let api_server_log_path = temporary_directory.join("kube-apiserver.log");

    let bearer_token = BearerToken::generate()?;
    let (signing_key_pem, public_key_pem) = generate_service_account_key_pair_pem()?;
    write_private_file(&service_account_key_path, signing_key_pem.as_bytes())?;
    write_private_file(&service_account_public_key_path, public_key_pem.as_bytes())?;
    let token_csv = EnvtestSpecification::format_token_csv(&bearer_token);
    write_private_file(&token_auth_file_path, token_csv.as_bytes())?;

    let (
        ports,
        [
            etcd_client_listener,
            etcd_peer_listener,
            api_server_listener,
        ],
    ) = LoopbackPorts::allocate()?;
    let specification = EnvtestSpecification::new(
        ports,
        etcd_data_directory,
        certificates_directory.clone(),
        service_account_key_path,
        service_account_public_key_path,
        token_auth_file_path,
    );

    let etcd_endpoint = parse_loopback_uri("http", ports.etcd_client_port())?;
    let api_server_endpoint = parse_loopback_uri("https", ports.api_server_port())?;

    drop(etcd_client_listener);
    drop(etcd_peer_listener);
    let etcd_process = spawner.spawn(
        EnvtestBinaryKind::Etcd,
        assets.etcd_binary_path(),
        &specification.etcd_arguments(),
        temporary_directory,
        &etcd_log_path,
    )?;
    resources.etcd = Some(etcd_process);

    spawner
        .wait_for_etcd_ready(
            resources,
            ports.etcd_client_port(),
            &etcd_endpoint,
            &etcd_log_path,
        )
        .await?;

    drop(api_server_listener);
    let api_server_process = spawner.spawn(
        EnvtestBinaryKind::KubeApiserver,
        assets.kube_apiserver_binary_path(),
        &specification.kube_apiserver_arguments(),
        temporary_directory,
        &api_server_log_path,
    )?;
    resources.kube_apiserver = Some(api_server_process);

    let deadline = Instant::now() + API_SERVER_READINESS_TIMEOUT;
    let certificate_path = certificates_directory.join("apiserver.crt");
    let root_certificate_der = wait_for_api_server_certificate(
        resources,
        &certificate_path,
        &api_server_endpoint,
        &etcd_log_path,
        &api_server_log_path,
        deadline,
    )
    .await?;

    wait_for_api_server_ready(
        resources,
        &api_server_endpoint,
        &root_certificate_der,
        &bearer_token,
        &etcd_log_path,
        &api_server_log_path,
        deadline,
    )
    .await?;

    Ok((api_server_endpoint, root_certificate_der, bearer_token))
}

fn create_private_temporary_directory() -> Result<PathBuf> {
    let random = SystemRandom::new();
    let base_directory = std::env::temp_dir();

    for _ in 0..TEMPORARY_DIRECTORY_MAX_ATTEMPTS {
        let mut random_bytes = [0_u8; TEMPORARY_DIRECTORY_RANDOM_BYTES];
        random.fill(&mut random_bytes).map_err(|_| {
            EnvtestError::TemporaryDirectoryCreationFailed {
                source: std::io::Error::other("failed to generate random directory suffix"),
            }
        })?;

        let mut directory_name =
            String::with_capacity("mado-envtest-".len() + TEMPORARY_DIRECTORY_RANDOM_BYTES * 2);
        directory_name.push_str("mado-envtest-");
        for byte in random_bytes {
            let _ = write!(&mut directory_name, "{byte:02x}");
        }

        let candidate_path = base_directory.join(directory_name);
        match DirBuilder::new()
            .mode(DIRECTORY_MODE)
            .create(&candidate_path)
        {
            Ok(()) => return Ok(candidate_path),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(source) => return Err(EnvtestError::TemporaryDirectoryCreationFailed { source }),
        }
    }

    Err(EnvtestError::TemporaryDirectoryCreationFailed {
        source: std::io::Error::new(
            ErrorKind::AlreadyExists,
            "exhausted attempts to create unique temporary envtest directory",
        ),
    })
}

fn create_private_directory(path: &Path) -> Result<()> {
    DirBuilder::new()
        .mode(DIRECTORY_MODE)
        .create(path)
        .map_err(|source| EnvtestError::TemporaryDirectoryCreationFailed { source })
}

fn write_private_file(path: &Path, contents: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(PRIVATE_FILE_MODE)
        .open(path)
        .map_err(|source| EnvtestError::AuthFileWriteFailed {
            path: path.to_path_buf(),
            source,
        })?;

    file.write_all(contents)
        .map_err(|source| EnvtestError::AuthFileWriteFailed {
            path: path.to_path_buf(),
            source,
        })
}

pub(crate) fn generate_service_account_key_pair_pem() -> Result<(String, String)> {
    let key_pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).map_err(|_| {
        EnvtestError::ServiceAccountKeyGenerationFailed {
            reason: "aws-lc-rs failed to generate ECDSA P-256 key pair",
        }
    })?;
    let pkcs8_document =
        key_pair
            .to_pkcs8v1()
            .map_err(|_| EnvtestError::ServiceAccountKeyGenerationFailed {
                reason: "aws-lc-rs failed to encode ECDSA P-256 PKCS#8 private key",
            })?;
    let public_key_der: PublicKeyX509Der<'static> =
        key_pair.public_key().as_der().map_err(|_| {
            EnvtestError::ServiceAccountKeyGenerationFailed {
                reason: "aws-lc-rs failed to encode ECDSA P-256 X.509 SPKI public key",
            }
        })?;

    Ok((
        encode_pem_block("PRIVATE KEY", pkcs8_document.as_ref()),
        encode_pem_block("PUBLIC KEY", public_key_der.as_ref()),
    ))
}

fn parse_loopback_uri(scheme: &str, port: NonZeroU16) -> Result<http::Uri> {
    format!("{scheme}://127.0.0.1:{port}")
        .parse::<http::Uri>()
        .map_err(|error| EnvtestError::ClientConfigurationFailed {
            source: kube::Error::HttpError(error.into()),
        })
}

fn spawn_process(
    binary: EnvtestBinaryKind,
    binary_path: &Path,
    arguments: &[OsString],
    runtime_directory: &Path,
    log_path: &Path,
) -> Result<ManagedProcess> {
    let stdout_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(PRIVATE_FILE_MODE)
        .open(log_path)
        .map_err(|source| EnvtestError::AuthFileWriteFailed {
            path: log_path.to_path_buf(),
            source,
        })?;
    let stderr_file =
        stdout_file
            .try_clone()
            .map_err(|source| EnvtestError::AuthFileWriteFailed {
                path: log_path.to_path_buf(),
                source,
            })?;

    let absolute_binary_path = std::path::absolute(binary_path)
        .map_err(|source| EnvtestError::ProcessSpawnFailed { binary, source })?;
    let mut command = prepare_command(&absolute_binary_path, arguments, runtime_directory);
    let child = command
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file))
        .spawn()
        .map_err(|source| EnvtestError::ProcessSpawnFailed { binary, source })?;

    Ok(ManagedProcess { binary, child })
}

// Clear the entire ambient environment rather than denylisting individual prefixes so
// ETCD_*, HTTP_PROXY/HTTPS_PROXY, SSL_CERT_*, KUBECONFIG, and similar overrides cannot
// redirect or alter either isolated control-plane binary.
fn prepare_command(
    binary_path: &Path,
    arguments: &[OsString],
    runtime_directory: &Path,
) -> Command {
    let mut command = Command::new(binary_path);
    command.args(arguments);
    command.current_dir(runtime_directory);
    command.env_clear();
    command.env("TMPDIR", runtime_directory);
    command
}

fn check_process_running(process: &mut ManagedProcess, log_path: &Path) -> Result<()> {
    match process.child.try_wait() {
        Ok(None) => Ok(()),
        Ok(Some(status)) => Err(EnvtestError::ProcessExitedEarly {
            binary: process.binary,
            status: ProcessExitStatus::from(status),
            log_excerpt: read_log_excerpt(log_path),
        }),
        Err(source) => Err(EnvtestError::ProcessStatusCheckFailed {
            binary: process.binary,
            source,
        }),
    }
}

fn check_all_running<C: ManagedChild>(
    resources: &mut ControlPlaneResources<C>,
    etcd_log_path: &Path,
    api_server_log_path: &Path,
) -> Result<()> {
    if let Some(etcd_process) = resources.etcd.as_mut() {
        etcd_process.check_running(etcd_log_path)?;
    }
    if let Some(api_server_process) = resources.kube_apiserver.as_mut() {
        api_server_process.check_running(api_server_log_path)?;
    }
    Ok(())
}

fn remaining_or_timeout(
    deadline: Instant,
    binary: EnvtestBinaryKind,
    endpoint: &http::Uri,
    timeout: Duration,
    last_error: &str,
    log_path: &Path,
) -> Result<Duration> {
    match deadline.checked_duration_since(Instant::now()) {
        Some(remaining) if !remaining.is_zero() => Ok(remaining),
        _ => {
            let log_excerpt = read_log_excerpt(log_path);
            Err(EnvtestError::ReadinessTimedOut {
                binary,
                endpoint: endpoint.clone(),
                timeout,
                last_error: format!("{last_error}; {binary} log: {log_excerpt}"),
            })
        }
    }
}

async fn wait_for_etcd_ready<C: ManagedChild>(
    resources: &mut ControlPlaneResources<C>,
    etcd_client_port: NonZeroU16,
    etcd_endpoint: &http::Uri,
    etcd_log_path: &Path,
) -> Result<()> {
    let deadline = Instant::now() + ETCD_READINESS_TIMEOUT;
    let mut last_error = "etcd health probe has not run yet".to_owned();

    loop {
        if let Some(etcd_process) = resources.etcd.as_mut() {
            etcd_process.check_running(etcd_log_path)?;
        }

        let remaining = remaining_or_timeout(
            deadline,
            EnvtestBinaryKind::Etcd,
            etcd_endpoint,
            ETCD_READINESS_TIMEOUT,
            &last_error,
            etcd_log_path,
        )?;
        let probe_timeout = remaining.min(HTTP_PROBE_TIMEOUT);
        last_error = match tokio::time::timeout(
            remaining,
            tokio::task::spawn_blocking(move || probe_etcd_health(etcd_client_port, probe_timeout)),
        )
        .await
        {
            Ok(Ok(Ok(()))) if Instant::now() < deadline => return Ok(()),
            Ok(Ok(Ok(()))) => "etcd health probe succeeded after readiness deadline".to_owned(),
            Ok(Ok(Err(error))) => error,
            Ok(Err(join_error)) => join_error.to_string(),
            Err(_) => "timed out waiting for etcd health probe".to_owned(),
        };

        if let Some(etcd_process) = resources.etcd.as_mut() {
            etcd_process.check_running(etcd_log_path)?;
        }

        let remaining_after_probe = remaining_or_timeout(
            deadline,
            EnvtestBinaryKind::Etcd,
            etcd_endpoint,
            ETCD_READINESS_TIMEOUT,
            &last_error,
            etcd_log_path,
        )?;
        tokio::time::sleep(READINESS_POLL_INTERVAL.min(remaining_after_probe)).await;
    }
}

fn probe_etcd_health(
    etcd_client_port: NonZeroU16,
    probe_timeout: Duration,
) -> std::result::Result<(), String> {
    let address = SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::LOCALHOST,
        etcd_client_port.get(),
    ));
    let mut stream = TcpStream::connect_timeout(&address, probe_timeout)
        .map_err(|error| format!("failed to connect to etcd health endpoint: {error}"))?;
    stream
        .set_read_timeout(Some(probe_timeout))
        .map_err(|error| format!("failed to set etcd read timeout: {error}"))?;
    stream
        .set_write_timeout(Some(probe_timeout))
        .map_err(|error| format!("failed to set etcd write timeout: {error}"))?;

    let request = format!(
        "GET /health HTTP/1.1\r\nHost: 127.0.0.1:{etcd_client_port}\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|error| format!("failed to write etcd health request: {error}"))?;

    let deadline = std::time::Instant::now() + probe_timeout;
    let mut buffer = [0_u8; ETCD_HEALTH_BUFFER_BYTES];
    let mut bytes_total: usize = 0;

    loop {
        let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now()) else {
            return Err("timed out reading etcd health status line".to_owned());
        };
        if remaining.is_zero() {
            return Err("timed out reading etcd health status line".to_owned());
        }
        stream
            .set_read_timeout(Some(remaining))
            .map_err(|error| format!("failed to update etcd read timeout: {error}"))?;

        let Some(read_destination) = buffer.get_mut(bytes_total..) else {
            break;
        };
        if read_destination.is_empty() {
            break;
        }

        match stream.read(read_destination) {
            Ok(0) => break,
            Ok(bytes_read) => {
                bytes_total = bytes_total.saturating_add(bytes_read);
                if let Some(received) = buffer.get(..bytes_total)
                    && received.windows(2).any(|window| window == b"\r\n")
                {
                    break;
                }
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(format!("failed to read etcd health response: {error}"));
            }
        }
    }

    let response_slice = buffer
        .get(..bytes_total)
        .ok_or_else(|| "invalid etcd health response byte count".to_owned())?;
    let status_line_end = response_slice
        .windows(2)
        .position(|window| window == b"\r\n")
        .unwrap_or(response_slice.len());
    let status_line_bytes = response_slice
        .get(..status_line_end)
        .ok_or_else(|| "etcd health response status line was truncated".to_owned())?;
    let status_line = std::str::from_utf8(status_line_bytes)
        .map_err(|error| format!("etcd health status line was not valid UTF-8: {error}"))?;

    if status_line.starts_with("HTTP/1.") && status_line.split_whitespace().nth(1) == Some("200") {
        Ok(())
    } else {
        Err(format!("etcd health check returned `{status_line}`"))
    }
}

async fn wait_for_api_server_certificate<C: ManagedChild>(
    resources: &mut ControlPlaneResources<C>,
    certificate_path: &Path,
    api_server_endpoint: &http::Uri,
    etcd_log_path: &Path,
    api_server_log_path: &Path,
    deadline: Instant,
) -> Result<Vec<u8>> {
    let deadline_reached_error = |last_error: String| EnvtestError::ReadinessTimedOut {
        binary: EnvtestBinaryKind::KubeApiserver,
        endpoint: api_server_endpoint.clone(),
        timeout: API_SERVER_READINESS_TIMEOUT,
        last_error,
    };

    loop {
        check_all_running(resources, etcd_log_path, api_server_log_path)?;

        let last_error = match fs::read(certificate_path) {
            // kube-apiserver writes a leaf-then-CA bundle (`[leaf, ca]`) to apiserver.crt;
            // trust the last certificate in the chain as the root anchor (still works when
            // only a single self-signed certificate is present).
            Ok(pem_bytes) => match decode_all_certificate_ders(&pem_bytes, certificate_path) {
                Ok(certificates) => match certificates.into_iter().last() {
                    Some(root_certificate_der) => return Ok(root_certificate_der),
                    None => "no PEM CERTIFICATE block found".to_owned(),
                },
                Err(error) => error.to_string(),
            },
            Err(error) if error.kind() == ErrorKind::NotFound => {
                format!("waiting for `{}` to be created", certificate_path.display())
            }
            Err(source) => {
                return Err(EnvtestError::CertificateReadFailed {
                    path: certificate_path.to_path_buf(),
                    source,
                });
            }
        };

        check_all_running(resources, etcd_log_path, api_server_log_path)?;

        if Instant::now() >= deadline {
            return Err(deadline_reached_error(last_error));
        }

        tokio::time::sleep(READINESS_POLL_INTERVAL).await;
    }
}

async fn wait_for_api_server_ready<C: ManagedChild>(
    resources: &mut ControlPlaneResources<C>,
    api_server_endpoint: &http::Uri,
    root_certificate_der: &[u8],
    bearer_token: &BearerToken,
    etcd_log_path: &Path,
    api_server_log_path: &Path,
    deadline: Instant,
) -> Result<()> {
    let mut probe_config = build_kube_config(
        api_server_endpoint,
        root_certificate_der,
        Some(bearer_token),
    );
    probe_config.default_retry = false;
    probe_config.connect_timeout = Some(HTTP_PROBE_TIMEOUT);
    probe_config.read_timeout = Some(HTTP_PROBE_TIMEOUT);
    probe_config.write_timeout = Some(HTTP_PROBE_TIMEOUT);

    let probe_client = kube::Client::try_from(probe_config)
        .map_err(|source| EnvtestError::ClientConfigurationFailed { source })?;
    let mut last_error = "API server `/readyz` probe has not run yet".to_owned();

    loop {
        check_all_running(resources, etcd_log_path, api_server_log_path)?;

        let remaining = remaining_or_timeout(
            deadline,
            EnvtestBinaryKind::KubeApiserver,
            api_server_endpoint,
            API_SERVER_READINESS_TIMEOUT,
            &last_error,
            api_server_log_path,
        )?;

        let request = http::Request::builder()
            .uri("/readyz")
            .body(kube::client::Body::empty())
            .map_err(|error| EnvtestError::ClientConfigurationFailed {
                source: kube::Error::HttpError(error),
            })?;

        last_error = match tokio::time::timeout(remaining, probe_client.send(request)).await {
            Ok(Ok(response))
                if response.status() == http::StatusCode::OK && Instant::now() < deadline =>
            {
                return Ok(());
            }
            Ok(Ok(response)) if response.status() == http::StatusCode::OK => {
                "API server `/readyz` returned HTTP 200 after readiness deadline".to_owned()
            }
            Ok(Ok(response)) => format!(
                "API server `/readyz` returned HTTP {}",
                response.status().as_u16()
            ),
            Ok(Err(error)) => format_error_chain(&error),
            Err(_) => "timed out waiting for API server `/readyz` probe".to_owned(),
        };

        check_all_running(resources, etcd_log_path, api_server_log_path)?;

        let remaining_after_probe = remaining_or_timeout(
            deadline,
            EnvtestBinaryKind::KubeApiserver,
            api_server_endpoint,
            API_SERVER_READINESS_TIMEOUT,
            &last_error,
            api_server_log_path,
        )?;
        tokio::time::sleep(READINESS_POLL_INTERVAL.min(remaining_after_probe)).await;
    }
}

fn build_kube_config(
    api_server_endpoint: &http::Uri,
    root_certificate_der: &[u8],
    bearer_token: Option<&BearerToken>,
) -> kube::Config {
    let mut config = kube::Config::new(api_server_endpoint.clone());
    config.accept_invalid_certs = false;
    config.root_cert = Some(vec![root_certificate_der.to_vec()]);

    if let Some(token) = bearer_token
        && let Ok(mut authorization_value) =
            HeaderValue::from_str(&format!("Bearer {}", token.as_ref()))
    {
        authorization_value.set_sensitive(true);
        config.headers.push((AUTHORIZATION, authorization_value));
    }

    config
}

fn format_error_chain(error: &dyn std::error::Error) -> String {
    let mut message = error.to_string();
    let mut current = error.source();
    while let Some(source) = current {
        let _ = write!(&mut message, ": {source}");
        current = source.source();
    }
    message
}

fn read_log_excerpt(log_path: &Path) -> String {
    let mut file = match File::open(log_path) {
        Ok(file) => file,
        Err(error) => return format!("<failed to open log `{}`: {error}>", log_path.display()),
    };

    let file_length = match file.metadata() {
        Ok(metadata) => metadata.len(),
        Err(error) => {
            return format!("<failed to inspect log `{}`: {error}>", log_path.display());
        }
    };

    let start_offset = file_length.saturating_sub(LOG_EXCERPT_MAX_BYTES);
    if let Err(error) = file.seek(SeekFrom::Start(start_offset)) {
        return format!("<failed to seek log `{}`: {error}>", log_path.display());
    }

    let mut buffer = Vec::new();
    if let Err(error) = file.take(LOG_EXCERPT_MAX_BYTES).read_to_end(&mut buffer) {
        return format!("<failed to read log `{}`: {error}>", log_path.display());
    }

    String::from_utf8_lossy(&buffer).trim().to_owned()
}

fn is_address_already_in_use(error: &EnvtestError) -> bool {
    matches!(
        error,
        EnvtestError::ProcessExitedEarly { log_excerpt, .. }
            if log_excerpt.to_ascii_lowercase().contains("address already in use")
    )
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    struct FakeChild {
        binary: EnvtestBinaryKind,
        terminated: Arc<Mutex<Vec<EnvtestBinaryKind>>>,
        fail_terminate: bool,
    }

    impl ManagedChild for FakeChild {
        fn check_running(&mut self, _log_path: &Path) -> Result<()> {
            Ok(())
        }

        fn terminate(&mut self) -> Result<()> {
            self.terminated.lock().unwrap().push(self.binary);
            if self.fail_terminate {
                return Err(EnvtestError::ShutdownFailed {
                    binary: self.binary,
                    source: std::io::Error::other("simulated terminate failure"),
                });
            }
            Ok(())
        }
    }

    struct FakeSpawner {
        terminated: Arc<Mutex<Vec<EnvtestBinaryKind>>>,
        observed_runtime_directory: Arc<Mutex<Option<PathBuf>>>,
        fail_api_server_spawn: bool,
    }

    impl ProcessSpawner for FakeSpawner {
        type Child = FakeChild;

        fn spawn(
            &self,
            binary: EnvtestBinaryKind,
            _binary_path: &Path,
            _arguments: &[OsString],
            runtime_directory: &Path,
            _log_path: &Path,
        ) -> Result<Self::Child> {
            *self.observed_runtime_directory.lock().unwrap() =
                Some(runtime_directory.to_path_buf());
            if binary == EnvtestBinaryKind::KubeApiserver && self.fail_api_server_spawn {
                return Err(EnvtestError::ProcessSpawnFailed {
                    binary,
                    source: std::io::Error::new(
                        ErrorKind::PermissionDenied,
                        "simulated kube-apiserver spawn failure",
                    ),
                });
            }
            Ok(FakeChild {
                binary,
                terminated: Arc::clone(&self.terminated),
                fail_terminate: false,
            })
        }

        async fn wait_for_etcd_ready(
            &self,
            _resources: &mut ControlPlaneResources<Self::Child>,
            _etcd_client_port: NonZeroU16,
            _etcd_endpoint: &http::Uri,
            _etcd_log_path: &Path,
        ) -> Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn api_server_spawn_failure_reaps_etcd_and_removes_temporary_directory() {
        let terminated = Arc::new(Mutex::new(Vec::new()));
        let observed_runtime_directory = Arc::new(Mutex::new(None));
        let spawner = FakeSpawner {
            terminated: Arc::clone(&terminated),
            observed_runtime_directory: Arc::clone(&observed_runtime_directory),
            fail_api_server_spawn: true,
        };
        let assets_directory = create_private_temporary_directory()
            .expect("assets temporary directory should be created");
        let etcd_path = assets_directory.join("etcd");
        let api_server_path = assets_directory.join("kube-apiserver");
        fs::write(&etcd_path, b"stub").expect("etcd stub should be created");
        fs::write(&api_server_path, b"stub").expect("kube-apiserver stub should be created");
        let assets =
            EnvtestAssets::from_directory(&assets_directory).expect("stub assets should validate");

        let result = start_with_spawner(&spawner, &assets).await;
        assert!(matches!(
            result,
            Err(EnvtestError::ProcessSpawnFailed {
                binary: EnvtestBinaryKind::KubeApiserver,
                ..
            })
        ));

        let runtime_directory = observed_runtime_directory
            .lock()
            .unwrap()
            .clone()
            .expect("spawner must observe runtime directory");
        assert_eq!(*terminated.lock().unwrap(), vec![EnvtestBinaryKind::Etcd]);
        assert!(!runtime_directory.exists());

        let _ = fs::remove_dir_all(&assets_directory);
    }

    #[test]
    fn prepare_command_exposes_only_runtime_tmpdir_and_cwd() {
        let runtime_directory =
            create_private_temporary_directory().expect("temporary directory should be created");
        let output = prepare_command(Path::new("/usr/bin/env"), &[], &runtime_directory)
            .output()
            .expect("/usr/bin/env should execute under cleared environment");
        assert!(output.status.success());

        let stdout = String::from_utf8(output.stdout).expect("TMPDIR output should be UTF-8");
        assert_eq!(stdout, format!("TMPDIR={}\n", runtime_directory.display()));

        let pwd_output = prepare_command(Path::new("/bin/pwd"), &[], &runtime_directory)
            .output()
            .expect("/bin/pwd should execute in runtime directory");
        assert!(pwd_output.status.success());
        assert_eq!(
            String::from_utf8(pwd_output.stdout)
                .expect("pwd output should be UTF-8")
                .trim_end(),
            runtime_directory.to_str().expect("runtime dir UTF-8")
        );

        let _ = fs::remove_dir_all(&runtime_directory);
    }

    #[test]
    fn build_kube_config_omits_header_when_none_and_marks_header_sensitive() {
        let endpoint: http::Uri = "https://127.0.0.1:6443".parse().expect("valid URI");
        let root_cert = b"der";

        let unauthenticated = build_kube_config(&endpoint, root_cert, None);
        assert!(unauthenticated.headers.is_empty());

        let validated_token =
            BearerToken::try_from("valid-token-123".to_owned()).expect("valid token");
        let config = build_kube_config(&endpoint, root_cert, Some(&validated_token));
        let (_, header_value) = config
            .headers
            .iter()
            .find(|(name, _)| *name == AUTHORIZATION)
            .expect("valid token must set Authorization header");
        assert!(header_value.is_sensitive());
        assert_eq!(
            header_value.to_str().expect("ASCII header"),
            "Bearer valid-token-123"
        );
    }

    #[test]
    fn terminate_all_cleans_up_in_reverse_order_even_on_error() {
        let terminated = Arc::new(Mutex::new(Vec::new()));
        let temporary_directory =
            create_private_temporary_directory().expect("temporary directory should be created");
        let mut resources = ControlPlaneResources::new(temporary_directory.clone());
        resources.etcd = Some(FakeChild {
            binary: EnvtestBinaryKind::Etcd,
            terminated: Arc::clone(&terminated),
            fail_terminate: false,
        });
        resources.kube_apiserver = Some(FakeChild {
            binary: EnvtestBinaryKind::KubeApiserver,
            terminated: Arc::clone(&terminated),
            fail_terminate: true,
        });

        let result = resources.terminate_all();
        assert!(matches!(
            result,
            Err(EnvtestError::ShutdownFailed {
                binary: EnvtestBinaryKind::KubeApiserver,
                ..
            })
        ));
        assert_eq!(
            *terminated.lock().unwrap(),
            vec![EnvtestBinaryKind::KubeApiserver, EnvtestBinaryKind::Etcd]
        );
        assert!(!temporary_directory.exists());
    }
}
