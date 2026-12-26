# ADR 0009: Kubernetes v1.37 GA `PodCertificateRequest` & `ClusterTrustBundle` 採用による鍵管理・CA 配布の標準化

- **Status**: Accepted
- **Date**: 2026-12-26
- **Deciders**: Mado maintainers
- **Updates**: [ADR 0003](0003-k8s-native-config-distribution.md) の `mado-router` CSR 権限および `mado-gateway` CA `ConfigMap` 権限をさらに標準化・最小化

## Context

Mado は最新安定版 Kubernetes を単一ターゲットとしている。Kubernetes v1.37（2026年8月 GA）において、ワークロード証明書発行とトラストアンカー配布のための 2 つのネイティブ API が GA（`certificates.k8s.io/v1`）に到達した：

1. **`PodCertificateRequest`（KEP-4317）＋ `podCertificate` Projected Volume**:
   - 従来、Mado は `mado-router` に `CertificateSigningRequest` (`create, get`) RBAC を付与し、プロセス内でエフェメラル鍵生成・CSR 申請・40–60% ジッター更新・完了 CSR GC を自前実装し、`mado-controller` で `extra["pod-uid"]` → Pod Informer の `nodeName` 突合 Approver を実装する設計だった。
2. **`ClusterTrustBundle`（KEP-3257）**:
   - 従来、Mado は CA 証明書束を汎用 `ConfigMap`（`data["ca.crt"]`）に格納し、`mado-gateway` へ汎用 `ConfigMap` 読取 RBAC を付与していた。

## Decision

1. **Workload 側クライアント証明書に `PodCertificateRequest`（`certificates.k8s.io/v1` GA）を既定採用する**:
   - `mado-router` DaemonSet Pod は標準の **`podCertificate` Projected Volume**（`signerName: mado.terassyi.net/node-client`）をマウントする。
   - **kubelet 本体がノード上で秘密鍵を生成（ノード外不出）・自動ローテーション** するため、`mado-router` から自前の鍵生成・CSR 申請・ジッター更新・CSR GC コードと **`CertificateSigningRequest` RBAC を完全廃止** する。
   - これにより `mado-router` の K8s RBAC は **`EgressRouterConfig` の `get, list, watch` のみ（書込権限完全ゼロ）** となる。
   - `mado-router` の証明書ロードは、ファイル監視によるホットリロード 1 本に統一する（`PodCertificateRequest` と `CertManagerCSI` の双方で同一実装を共用）。
   - `mado-controller (workload)` は `signerName: mado.terassyi.net/node-client` の軽量 `PodCertificateRequest` Signer を提供する（`kube-apiserver` / `NodeRestriction` が保証済みの `spec.nodeName` / `podName` / `podUID` / `serviceAccountName` を直接検証し、`<nodeName>.<dnsSANDomain>` 単一 DNS SAN・`CA:FALSE`・`EKU: clientAuth` の証明書を発行）。運用者が `cert-manager` や SPIRE の外部 `PodCertificateRequest` Signer へ委譲することも可能とする。
2. **CA トラストアンカー配布に `ClusterTrustBundle`（`certificates.k8s.io/v1` GA）を採用する**:
   - Gateway 側のクライアント CA 束は汎用 `ConfigMap` ではなく **`ClusterTrustBundle`** で管理する。
   - **クラスタ別独立 `RootCertStore` ピニングの厳格維持**: 複数クラスタの CA を単一の `ClusterTrustBundle` や単一マウントファイルへフラット結合することを **厳禁** とし、**クラスタごとに 1 つの `ClusterTrustBundle` オブジェクト**（例: `mado.terassyi.net:workload-a`）を定義して、`mado-gateway` が個別に Watch（またはクラスタ別個別ファイルマウント）し独立 `RootCertStore` へ読み込む。
   - これにより `mado-gateway` の K8s RBAC は **`EgressGateway` と `ClusterTrustBundle` の `get, list, watch` のみ** となり、汎用 `ConfigMap`・`Secret`・`ClusterProfile`・書込権限がすべてゼロになる。
   - 双方向 CA 同期（任意）では、`mado-controller` が `ClusterProfile` 経由で相手クラスタの `ClusterTrustBundle` を最小読取 RBAC で取得し、非空・有効 PEM 検証（`CaBundle<Unverified> -> CaBundle<Verified>`）通過時のみローカル `ClusterTrustBundle`（または Workload 側 `EgressRouterConfig.caBundlePEM`）へ反映する。

## Alternatives Considered

- **従来の `CertificateSigningRequest` 自前管理＋汎用 `ConfigMap` 維持**:
  - K8s 1.34 以前との互換性はあるが、最新安定版単一ターゲットのクリーンルーム前提では不要な自前コード・過剰 RBAC（CSR 書込・汎用 ConfigMap 読取）を残すことになるため不採用。
- **複数クラスタの CA を単一 `clusterTrustBundle` Projected Volume ファイルへ結合マウント**:
  - フラット `RootCertStore` となり「クラスタ A の CA でクラスタ B の証明書を偽造できる」クロス・クラスタ権限昇格を招くため厳禁。

## Consequences

- **Positive**:
  - `mado-router`（`EgressRouterConfig` RO のみ）および `mado-gateway`（`EgressGateway` + `ClusterTrustBundle` RO のみ）の **双方が書込権限・`Secret`・`ConfigMap`・`ClusterProfile` すべて完全ゼロ** の最小 RBAC へ到達する。
  - `mado-router` から自前の鍵生成・CSR 申請・更新ジッター・GC ロジックが丸ごと消滅し、`CertManagerCSI` ともファイル監視 1 実装に統一される。
  - `mado-controller` の Signer 実装も `NodeRestriction` 保証済みフィールドを直接利用できるため簡素かつ安全になる。
- **Negative / Trade-offs**:
  - Kubernetes **v1.37+（GA）** を前提とする（v1.35/v1.36 環境では Beta Feature Gate 有効化が必要、v1.34 以前は対象外）。
