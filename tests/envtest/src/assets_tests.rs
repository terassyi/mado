// spec: docs/development/roadmap.md §4 (M0.3)
// spec: docs/development/testing.md §1, §3.1

use std::{
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use rstest::rstest;

use crate::{
    EnvtestAssets, EnvtestBinaryKind, EnvtestControlPlane, EnvtestError,
    KUBEBUILDER_ASSETS_ENVIRONMENT_VARIABLE,
};

static TEMPORARY_DIRECTORY_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TemporaryDirectoryGuard {
    path: PathBuf,
}

impl TemporaryDirectoryGuard {
    fn create(prefix: &str) -> Self {
        let process_identifier = std::process::id();
        let timestamp_nanoseconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock should be after unix epoch")
            .as_nanos();
        let sequence = TEMPORARY_DIRECTORY_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "{prefix}-{process_identifier}-{timestamp_nanoseconds}-{sequence}"
        ));
        fs::create_dir(&path).expect("temporary test directory creation should succeed");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TemporaryDirectoryGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn create_regular_file(path: &Path) {
    fs::write(path, b"stub").expect("stub file creation should succeed");
}

#[test]
fn kubebuilder_assets_environment_variable_name_matches_standard() {
    assert_eq!(
        KUBEBUILDER_ASSETS_ENVIRONMENT_VARIABLE,
        "KUBEBUILDER_ASSETS"
    );
}

#[test]
fn from_directory_accepts_directory_containing_both_binaries() {
    let directory = TemporaryDirectoryGuard::create("mado-envtest-valid-assets");
    let expected_etcd_path = directory.path().join("etcd");
    let expected_api_server_path = directory.path().join("kube-apiserver");
    create_regular_file(&expected_etcd_path);
    create_regular_file(&expected_api_server_path);

    let assets = EnvtestAssets::from_directory(directory.path())
        .expect("valid assets directory should succeed");

    assert_eq!(assets.etcd_binary_path(), expected_etcd_path.as_path());
    assert_eq!(
        assets.kube_apiserver_binary_path(),
        expected_api_server_path.as_path()
    );
}

#[test]
fn from_directory_normalizes_empty_path_to_current_directory() {
    let result = EnvtestAssets::from_directory(Path::new(""));
    match result {
        Ok(assets) => {
            assert_eq!(assets.etcd_binary_path(), Path::new("./etcd"));
            assert_eq!(
                assets.kube_apiserver_binary_path(),
                Path::new("./kube-apiserver")
            );
        }
        Err(EnvtestError::MissingBinary { binary, ref path }) => {
            let expected_path = match binary {
                EnvtestBinaryKind::Etcd => Path::new("./etcd"),
                EnvtestBinaryKind::KubeApiserver => Path::new("./kube-apiserver"),
            };
            assert_eq!(path.as_path(), expected_path);
        }
        Err(other_error) => panic!("unexpected error for empty directory: {other_error:?}"),
    }
}

#[rstest]
#[case::missing_etcd(false, true, EnvtestBinaryKind::Etcd, "etcd")]
#[case::missing_kube_apiserver(true, false, EnvtestBinaryKind::KubeApiserver, "kube-apiserver")]
fn from_directory_rejects_missing_binary(
    #[case] create_etcd: bool,
    #[case] create_api_server: bool,
    #[case] expected_binary: EnvtestBinaryKind,
    #[case] expected_file_name: &str,
) {
    let directory = TemporaryDirectoryGuard::create("mado-envtest-missing-binary");
    if create_etcd {
        create_regular_file(&directory.path().join("etcd"));
    }
    if create_api_server {
        create_regular_file(&directory.path().join("kube-apiserver"));
    }

    let error =
        EnvtestAssets::from_directory(directory.path()).expect_err("missing binary must fail");

    let expected_path = directory.path().join(expected_file_name);
    assert!(
        matches!(
            error,
            EnvtestError::MissingBinary { binary, ref path }
                if binary == expected_binary && path == &expected_path
        ),
        "unexpected error: {error:?}"
    );
}

#[rstest]
#[case::etcd_is_directory(EnvtestBinaryKind::Etcd, "etcd", "kube-apiserver")]
#[case::kube_apiserver_is_directory(EnvtestBinaryKind::KubeApiserver, "kube-apiserver", "etcd")]
fn from_directory_rejects_directory_in_place_of_binary(
    #[case] expected_binary: EnvtestBinaryKind,
    #[case] directory_entry_name: &str,
    #[case] regular_file_name: &str,
) {
    let directory = TemporaryDirectoryGuard::create("mado-envtest-directory-binary");
    let unexpected_directory_path = directory.path().join(directory_entry_name);
    fs::create_dir(&unexpected_directory_path).expect("nested directory creation should succeed");
    create_regular_file(&directory.path().join(regular_file_name));

    let error = EnvtestAssets::from_directory(directory.path())
        .expect_err("directory in place of binary must fail");

    assert!(
        matches!(
            error,
            EnvtestError::MissingBinary { binary, ref path }
                if binary == expected_binary && path == &unexpected_directory_path
        ),
        "unexpected error: {error:?}"
    );
}

#[test]
fn from_environment_value_rejects_missing_variable() {
    let error = EnvtestAssets::from_environment_value(None)
        .expect_err("missing environment variable must fail");

    assert!(
        matches!(error, EnvtestError::MissingAssetsEnvironmentVariable),
        "unexpected error: {error:?}"
    );
}

#[test]
fn from_environment_value_rejects_empty_variable() {
    let error = EnvtestAssets::from_environment_value(Some(OsStr::new("")))
        .expect_err("empty environment variable must fail");

    assert!(
        matches!(error, EnvtestError::EmptyAssetsEnvironmentVariable),
        "unexpected error: {error:?}"
    );
}

#[test]
fn from_environment_value_accepts_valid_directory() {
    let directory = TemporaryDirectoryGuard::create("mado-envtest-environment-assets");
    let expected_etcd_path = directory.path().join("etcd");
    let expected_api_server_path = directory.path().join("kube-apiserver");
    create_regular_file(&expected_etcd_path);
    create_regular_file(&expected_api_server_path);

    let assets = EnvtestAssets::from_environment_value(Some(directory.path().as_os_str()))
        .expect("valid environment variable value should succeed");

    assert_eq!(assets.etcd_binary_path(), expected_etcd_path.as_path());
    assert_eq!(
        assets.kube_apiserver_binary_path(),
        expected_api_server_path.as_path()
    );
}

#[test]
fn public_types_implement_send_and_sync() {
    fn assert_send_and_sync<T: Send + Sync>() {}

    assert_send_and_sync::<EnvtestAssets>();
    assert_send_and_sync::<EnvtestControlPlane>();
    assert_send_and_sync::<EnvtestError>();
}
