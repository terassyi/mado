//! Kubernetes controller (`mado-controller`, `--mode=workload|gateway`):
//! CRD reconciliation, `ClusterProfile` discovery, `PodCertificateRequest`
//! signing, and `ClusterTrustBundle` synchronization (`spec: architecture.md §2`).

#![forbid(unsafe_code)]
