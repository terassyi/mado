//! L2B smoke test for the Kubernetes envtest control plane.
//!
//! spec: docs/development/roadmap.md §4 (M0.3)
//! spec: docs/spec/crds.md §4.3
//! spec: docs/development/testing.md §1, §3.1

use std::collections::BTreeMap;

use k8s_openapi::api::core::v1::{ConfigMap, Namespace};
use kube::api::{Api, DeleteParams, ListParams, ObjectMeta, PostParams};
use mado_envtest::{EnvtestAssets, EnvtestControlPlane};

const SMOKE_NAMESPACE_NAME: &str = "mado-envtest-smoke";
const SMOKE_CONFIG_MAP_NAME: &str = "mado-envtest-smoke-config";
const ENVTEST_CHECKSUM_FILE: &str = include_str!("../envtest.sha512");

fn expected_kubernetes_major_minor() -> Result<(&'static str, &'static str), String> {
    let checksum_line = ENVTEST_CHECKSUM_FILE
        .strip_suffix('\n')
        .ok_or_else(|| "envtest.sha512 must end with a single newline".to_owned())?;
    if checksum_line.contains('\n') || checksum_line.contains('\r') {
        return Err("envtest.sha512 must contain exactly one line".to_owned());
    }
    let (digest, archive_name) = checksum_line
        .split_once("  ")
        .ok_or_else(|| format!("unexpected format in envtest.sha512: `{checksum_line}`"))?;
    if digest.len() != 128
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(
            "envtest.sha512 must begin with a 128-character lowercase SHA-512 hex digest"
                .to_owned(),
        );
    }
    let version_part = archive_name
        .strip_prefix("envtest-v")
        .and_then(|rest| rest.strip_suffix("-linux-amd64.tar.gz"))
        .ok_or_else(|| format!("unexpected envtest archive name: `{archive_name}`"))?;
    let mut segments = version_part.split('.');
    let major = segments
        .next()
        .ok_or_else(|| format!("missing major version in `{version_part}`"))?;
    let minor = segments
        .next()
        .ok_or_else(|| format!("missing minor version in `{version_part}`"))?;
    let patch = segments
        .next()
        .ok_or_else(|| format!("missing patch version in `{version_part}`"))?;
    if segments.next().is_some()
        || !major.bytes().all(|byte| byte.is_ascii_digit())
        || !minor.bytes().all(|byte| byte.is_ascii_digit())
        || !patch.bytes().all(|byte| byte.is_ascii_digit())
        || major.is_empty()
        || minor.is_empty()
        || patch.is_empty()
    {
        return Err(format!(
            "invalid semantic version in envtest archive name: `{archive_name}`"
        ));
    }
    Ok((major, minor))
}

async fn verify_control_plane_smoke(control_plane: &EnvtestControlPlane) -> Result<(), String> {
    let (expected_major, expected_minor) = expected_kubernetes_major_minor()?;
    let config = control_plane.kube_config();
    if config.accept_invalid_certs {
        return Err("kube_config must not accept invalid TLS certificates".to_owned());
    }
    if config.root_cert.is_none() {
        return Err("kube_config must pin the API server root certificate".to_owned());
    }
    if control_plane.api_server_endpoint().scheme_str() != Some("https") {
        return Err(format!(
            "API server endpoint must use https scheme, got {}",
            control_plane.api_server_endpoint()
        ));
    }

    let admin_token = config
        .headers
        .iter()
        .find(|(name, _)| *name == http::header::AUTHORIZATION)
        .and_then(|(_, value)| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or_else(|| "kube_config must contain a Bearer Authorization header".to_owned())?;
    let debug_output = format!("{control_plane:?}");
    if !debug_output.contains("<redacted>") {
        return Err("EnvtestControlPlane Debug output must contain `<redacted>`".to_owned());
    }
    if admin_token.is_empty() || debug_output.contains(admin_token) {
        return Err("EnvtestControlPlane Debug output must not expose the bearer token".to_owned());
    }

    let client = control_plane
        .client()
        .map_err(|error| format!("failed to build authenticated kube client: {error}"))?;

    let version_info = client
        .apiserver_version()
        .await
        .map_err(|error| format!("failed to query API server version: {error}"))?;
    let expected_minor_prefix = format!("{expected_minor}+");
    let minor_matches = version_info.minor == expected_minor
        || version_info.minor.starts_with(&expected_minor_prefix);
    if version_info.major != expected_major || !minor_matches {
        return Err(format!(
            "expected Kubernetes v{expected_major}.{expected_minor}, got {}.{}",
            version_info.major, version_info.minor
        ));
    }

    verify_namespace_and_config_map_round_trip(&client).await?;
    verify_required_ga_api_discovery(&client).await?;
    verify_invalid_token_is_rejected(control_plane).await?;

    Ok(())
}

async fn verify_namespace_and_config_map_round_trip(client: &kube::Client) -> Result<(), String> {
    let namespaces: Api<Namespace> = Api::all(client.clone());
    let namespace = Namespace {
        metadata: ObjectMeta {
            name: Some(SMOKE_NAMESPACE_NAME.to_owned()),
            ..ObjectMeta::default()
        },
        ..Namespace::default()
    };
    namespaces
        .create(&PostParams::default(), &namespace)
        .await
        .map_err(|error| format!("failed to create smoke namespace: {error}"))?;

    let config_maps: Api<ConfigMap> = Api::namespaced(client.clone(), SMOKE_NAMESPACE_NAME);
    let expected_data = BTreeMap::from([("mode".to_owned(), "smoke".to_owned())]);
    let config_map = ConfigMap {
        metadata: ObjectMeta {
            name: Some(SMOKE_CONFIG_MAP_NAME.to_owned()),
            ..ObjectMeta::default()
        },
        data: Some(expected_data.clone()),
        ..ConfigMap::default()
    };
    config_maps
        .create(&PostParams::default(), &config_map)
        .await
        .map_err(|error| format!("failed to create smoke ConfigMap: {error}"))?;

    let fetched_config_map = config_maps
        .get(SMOKE_CONFIG_MAP_NAME)
        .await
        .map_err(|error| format!("failed to get smoke ConfigMap: {error}"))?;
    if fetched_config_map.data.as_ref() != Some(&expected_data) {
        return Err(format!(
            "unexpected ConfigMap data: expected {expected_data:?}, got {:?}",
            fetched_config_map.data
        ));
    }

    config_maps
        .delete(SMOKE_CONFIG_MAP_NAME, &DeleteParams::default())
        .await
        .map_err(|error| format!("failed to delete smoke ConfigMap: {error}"))?;
    namespaces
        .delete(SMOKE_NAMESPACE_NAME, &DeleteParams::default())
        .await
        .map_err(|error| format!("failed to delete smoke Namespace: {error}"))?;

    Ok(())
}

async fn verify_required_ga_api_discovery(client: &kube::Client) -> Result<(), String> {
    let api_groups = client
        .list_api_groups()
        .await
        .map_err(|error| format!("failed to list API groups: {error}"))?;

    let required_apis = [
        (
            "certificates.k8s.io",
            "certificates.k8s.io/v1",
            &["PodCertificateRequest", "ClusterTrustBundle"][..],
        ),
        (
            "admissionregistration.k8s.io",
            "admissionregistration.k8s.io/v1",
            &["ValidatingAdmissionPolicy", "MutatingAdmissionPolicy"][..],
        ),
    ];

    for (group_name, expected_group_version, expected_kinds) in required_apis {
        let group = api_groups
            .groups
            .iter()
            .find(|group| group.name == group_name)
            .ok_or_else(|| format!("missing API group {group_name}"))?;

        let preferred_group_version = group
            .preferred_version
            .as_ref()
            .map(|version| version.group_version.as_str());
        if preferred_group_version != Some(expected_group_version) {
            return Err(format!(
                "expected preferred version {expected_group_version} for group {group_name}, got {preferred_group_version:?}"
            ));
        }

        let resource_list = client
            .list_api_group_resources(expected_group_version)
            .await
            .map_err(|error| {
                format!("failed to list resources for {expected_group_version}: {error}")
            })?;

        for expected_kind in expected_kinds {
            let found = resource_list
                .resources
                .iter()
                .any(|resource| resource.kind == *expected_kind);
            if !found {
                return Err(format!(
                    "missing GA kind {expected_kind} in {expected_group_version}"
                ));
            }
        }
    }

    Ok(())
}

async fn verify_invalid_token_is_rejected(
    control_plane: &EnvtestControlPlane,
) -> Result<(), String> {
    let unauthorized_client = control_plane
        .client_with_token("invalid-mado-envtest-token")
        .map_err(|error| format!("failed to build unauthorized kube client: {error}"))?;
    let namespaces: Api<Namespace> = Api::all(unauthorized_client);
    let response = namespaces.list(&ListParams::default()).await;

    match response {
        Err(kube::Error::Api(status)) if status.code == http::StatusCode::UNAUTHORIZED.as_u16() => {
            Ok(())
        }
        Err(other_error) => Err(format!(
            "expected HTTP 401 Unauthorized for invalid bearer token, got {other_error:?}"
        )),
        Ok(_) => Err("request with invalid bearer token unexpectedly succeeded".to_owned()),
    }
}

#[tokio::test]
#[ignore = "requires KUBEBUILDER_ASSETS pointing to pinned envtest etcd and kube-apiserver"]
async fn envtest_apiserver_smoke_test() {
    let assets = EnvtestAssets::from_environment()
        .expect("KUBEBUILDER_ASSETS must point to envtest binaries");
    let control_plane = EnvtestControlPlane::start(&assets)
        .await
        .expect("envtest control plane should start");

    let assertion_result = verify_control_plane_smoke(&control_plane).await;
    let shutdown_result = control_plane.shutdown().await;

    if let Err(error) = assertion_result {
        panic!("envtest smoke assertions failed: {error}");
    }
    if let Err(error) = shutdown_result {
        panic!("envtest shutdown failed: {error}");
    }
}
