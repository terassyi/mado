// spec: docs/development/testing.md §1, §3.1
// spec: docs/spec/crds.md §4.3

use std::{
    ffi::OsString,
    fmt::{self, Write as _},
    net::{Ipv4Addr, TcpListener},
    num::NonZeroU16,
    path::{Path, PathBuf},
};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};

use crate::error::{EnvtestError, Result};

const BEARER_TOKEN_RANDOM_BYTES: usize = 32;
const STATIC_ADMIN_USER_NAME: &str = "mado-admin";
const STATIC_ADMIN_GROUP: &str = "system:masters";
const SERVICE_CLUSTER_IP_RANGE: &str = "10.0.0.0/24";
const SERVICE_ACCOUNT_ISSUER: &str = "https://kubernetes.default.svc";

/// Three distinct non-zero loopback TCP ports reserved for a single envtest instance.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct LoopbackPorts {
    etcd_client_port: NonZeroU16,
    etcd_peer_port: NonZeroU16,
    api_server_port: NonZeroU16,
}

impl LoopbackPorts {
    pub(crate) fn from_ports(
        etcd_client_port: NonZeroU16,
        etcd_peer_port: NonZeroU16,
        api_server_port: NonZeroU16,
    ) -> std::result::Result<Self, &'static str> {
        if etcd_client_port == etcd_peer_port
            || etcd_client_port == api_server_port
            || etcd_peer_port == api_server_port
        {
            return Err(
                "loopback ports for etcd client, etcd peer, and API server must be distinct",
            );
        }

        Ok(Self {
            etcd_client_port,
            etcd_peer_port,
            api_server_port,
        })
    }

    pub(crate) fn allocate() -> Result<(Self, [TcpListener; 3])> {
        let etcd_client_listener = bind_ephemeral_loopback()?;
        let etcd_peer_listener = bind_ephemeral_loopback()?;
        let api_server_listener = bind_ephemeral_loopback()?;

        let etcd_client_port = listener_nonzero_port(&etcd_client_listener)?;
        let etcd_peer_port = listener_nonzero_port(&etcd_peer_listener)?;
        let api_server_port = listener_nonzero_port(&api_server_listener)?;

        let ports = Self::from_ports(etcd_client_port, etcd_peer_port, api_server_port).map_err(
            |message| EnvtestError::PortAllocationFailed {
                source: std::io::Error::new(std::io::ErrorKind::AddrInUse, message),
            },
        )?;

        Ok((
            ports,
            [
                etcd_client_listener,
                etcd_peer_listener,
                api_server_listener,
            ],
        ))
    }

    pub(crate) fn etcd_client_port(self) -> NonZeroU16 {
        self.etcd_client_port
    }

    pub(crate) fn etcd_peer_port(self) -> NonZeroU16 {
        self.etcd_peer_port
    }

    pub(crate) fn api_server_port(self) -> NonZeroU16 {
        self.api_server_port
    }
}

fn bind_ephemeral_loopback() -> Result<TcpListener> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|source| EnvtestError::PortAllocationFailed { source })
}

fn listener_nonzero_port(listener: &TcpListener) -> Result<NonZeroU16> {
    let port = listener
        .local_addr()
        .map_err(|source| EnvtestError::PortAllocationFailed { source })?
        .port();
    NonZeroU16::new(port).ok_or_else(|| EnvtestError::PortAllocationFailed {
        source: std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "operating system assigned TCP port 0",
        ),
    })
}

/// Ephemeral static bearer token whose `Debug` implementation always redacts its value.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct BearerToken {
    value: String,
}

impl BearerToken {
    pub(crate) fn generate() -> Result<Self> {
        let random = SystemRandom::new();
        let mut raw_bytes = [0_u8; BEARER_TOKEN_RANDOM_BYTES];
        random.fill(&mut raw_bytes).map_err(|_| {
            EnvtestError::ServiceAccountKeyGenerationFailed {
                reason: "failed to generate random bytes for ephemeral bearer token",
            }
        })?;

        let mut hex_token = String::with_capacity(BEARER_TOKEN_RANDOM_BYTES * 2);
        for byte in raw_bytes {
            let _ = write!(&mut hex_token, "{byte:02x}");
        }

        Self::try_from(hex_token)
            .map_err(|reason| EnvtestError::ServiceAccountKeyGenerationFailed { reason })
    }
}

impl TryFrom<String> for BearerToken {
    type Error = &'static str;

    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        if value.is_empty() {
            return Err("bearer token must not be empty");
        }
        if !value
            .chars()
            .all(|character| character.is_ascii_graphic() && character != ',')
        {
            return Err(
                "bearer token must contain only printable ASCII characters excluding whitespace and commas",
            );
        }
        Ok(Self { value })
    }
}

impl AsRef<str> for BearerToken {
    fn as_ref(&self) -> &str {
        &self.value
    }
}

impl fmt::Debug for BearerToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("BearerToken")
            .field(&"<redacted>")
            .finish()
    }
}

/// Pure command-line and auth-file specification for an isolated envtest control plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EnvtestSpecification {
    ports: LoopbackPorts,
    etcd_data_directory: PathBuf,
    certificates_directory: PathBuf,
    service_account_key_path: PathBuf,
    service_account_public_key_path: PathBuf,
    token_auth_file_path: PathBuf,
}

impl EnvtestSpecification {
    pub(crate) fn new(
        ports: LoopbackPorts,
        etcd_data_directory: PathBuf,
        certificates_directory: PathBuf,
        service_account_key_path: PathBuf,
        service_account_public_key_path: PathBuf,
        token_auth_file_path: PathBuf,
    ) -> Self {
        Self {
            ports,
            etcd_data_directory,
            certificates_directory,
            service_account_key_path,
            service_account_public_key_path,
            token_auth_file_path,
        }
    }

    pub(crate) fn etcd_arguments(&self) -> Vec<OsString> {
        let etcd_client_port = self.ports.etcd_client_port();
        let etcd_peer_port = self.ports.etcd_peer_port();
        let client_url = format!("http://127.0.0.1:{etcd_client_port}");
        let peer_url = format!("http://127.0.0.1:{etcd_peer_port}");

        vec![
            OsString::from("--name=default"),
            path_flag("--data-dir=", &self.etcd_data_directory),
            OsString::from(format!("--listen-client-urls={client_url}")),
            OsString::from(format!("--advertise-client-urls={client_url}")),
            OsString::from(format!("--listen-peer-urls={peer_url}")),
            OsString::from(format!("--initial-advertise-peer-urls={peer_url}")),
            OsString::from(format!("--initial-cluster=default={peer_url}")),
        ]
    }

    pub(crate) fn kube_apiserver_arguments(&self) -> Vec<OsString> {
        let etcd_client_port = self.ports.etcd_client_port();
        let api_server_port = self.ports.api_server_port();

        vec![
            OsString::from("--bind-address=127.0.0.1"),
            OsString::from("--advertise-address=127.0.0.1"),
            OsString::from(format!("--secure-port={api_server_port}")),
            OsString::from(format!(
                "--etcd-servers=http://127.0.0.1:{etcd_client_port}"
            )),
            OsString::from(format!(
                "--service-cluster-ip-range={SERVICE_CLUSTER_IP_RANGE}"
            )),
            path_flag("--cert-dir=", &self.certificates_directory),
            OsString::from(format!("--service-account-issuer={SERVICE_ACCOUNT_ISSUER}")),
            path_flag(
                "--service-account-key-file=",
                &self.service_account_public_key_path,
            ),
            path_flag(
                "--service-account-signing-key-file=",
                &self.service_account_key_path,
            ),
            path_flag("--token-auth-file=", &self.token_auth_file_path),
            OsString::from("--authorization-mode=RBAC"),
            OsString::from("--anonymous-auth=false"),
            // Kubernetes 1.37+ rejects loopback --advertise-address=127.0.0.1 with the
            // default endpoint reconciler; envtest has no in-cluster pods consuming `kubernetes`.
            OsString::from("--endpoint-reconciler-type=none"),
        ]
    }

    pub(crate) fn format_token_csv(token: &BearerToken) -> String {
        format!(
            "{},{STATIC_ADMIN_USER_NAME},{STATIC_ADMIN_USER_NAME},{STATIC_ADMIN_GROUP}\n",
            token.as_ref()
        )
    }
}

fn path_flag(prefix: &str, path: &Path) -> OsString {
    let mut flag = OsString::from(prefix);
    flag.push(path.as_os_str());
    flag
}
