# 0002: クラスタ間ディスカバリを ClusterProfile 直接 K8s API 取得へ移行

- **Status**: Accepted
- **Date**: 2026-12-25
- **Related Spec**: `docs/spec/architecture.md §1–2`, `docs/spec/crds.md §1, §3`, `docs/spec/operations.md §2`
- **Related Milestone**: `M2.3`, `M5.3`, `M6.1`, `M6.4`

## Context（背景・課題）

仕様 v2.5 ではクラスタ間の Gateway 発見に MCS（`ServiceExport` / `ServiceImport` / `ClusterSetIP:4433`）を必須としていた。しかし以下の課題があった。

1. MCS は Kubernetes コア同梱ではなく、Cilium ClusterMesh / Submariner 等の外部 MCS 実装の運用が必須になる。
2. MCS 実装ごとの SocketLB / `ClusterSetIP` 挙動差により、`N=1` 自動縮退や MCS 伝播待ち（15–30s）が必要だった。
3. ADR 0001 により `Node` 同期も JWKS 同期も不要になり、クラスタ間で取得すべき情報は **Gateway エンドポイント（`EndpointSlice` / LoadBalancer VIP）** と **CA Trust Bundle（`ConfigMap`）** の少数リソースのみになった。

## Decision（決定事項）

1. **v0.1.0 の標準ディスカバリを SIG-Multicluster `ClusterProfile` API（`multicluster.x-k8s.io/v1alpha1`）による直接 K8s API 取得へ切り替える**（MCS 必須を廃止）。
2. **取得対象と最小 RBAC**:
   - リモートクラスタの `mado-system` Namespace 限定で、シャード別 `EndpointSlice` / `Service`（および双方向構成時の CA `ConfigMap`）の `get, list, watch` のみに限定する（`Node`・`Pod`・`Secret` は一切読まない）。
   - リモート apiserver 断時は直近の有効キャッシュを維持し、空更新による一斉削除を禁止する。
3. **接続方向は片方向・双方向どちらもサポート**:
   - Workload → Gateway: `ClusterProfile` で Gateway `EndpointSlice` / `Service`（および任意で Gateway CA `ConfigMap`）を取得。
   - Gateway → Workload（CA）: ローカル `caConfigMapRef`（GitOps / `trust-manager` 配布・片方向）と、`ClusterProfile` 経由のリモート CA `ConfigMap` 自動同期（双方向）の双方を選択可能にする。
4. **Gateway 到達先は Pod IP（`EndpointSlice`）と LoadBalancer VIP（`Service.status.loadBalancer.ingress`）の双方をサポート**:
   - Pod IP 直接（または Pod 専有 1:1 VIP）では Opt-Out RSS `N=8` を使用。
   - 単一 LoadBalancer VIP が複数 Gateway Pod へ分散される構成では自動で `N=1` に縮退するガードを維持する。
5. **拡張境界**: 内部に `GatewayEndpointResolver` / `TrustBundleSource` Trait を切り、将来 MCS `ServiceImport` 実装を差し替え追加できる構造を保つ。

## Alternatives Considered（検討した代替案）

- **MCS 必須の維持**: 制御プレーン完全疎結合だが、外部 MCS 実装の強制依存と実装差・伝播遅延が残るため見送り。

## Consequences（影響・リスク）

- **良い点**: 真の CNI / MCS 独立を実現。`EndpointSlice` の `terminating=true` を 1 ホップ・サブ秒で検知でき、ドレイン伝播遅延が縮む。Watch 数は Controller 2–3 台 × クラスタ数のみで apiserver 負荷は実質ゼロ。
- **注意点・制約**: Controller からリモート `kube-apiserver` への HTTPS 疎通と最小 RBAC 設定が必要。`kube-rs` 向けに `ClusterProfile` CRD 型と `kube::Config` 構築（`accessProviders` / Secret / OIDC）を実装する。
