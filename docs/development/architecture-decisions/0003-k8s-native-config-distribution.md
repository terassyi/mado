# 0003: K8s ネイティブ設定配信（`EgressRouterConfig` + `EgressGateway`/CA `ConfigMap` Watch）への統一

- **Status**: Accepted
- **Date**: 2026-12-25
- **Related Spec**: `docs/spec/architecture.md §2`, `docs/spec/crds.md §1, §4`, `docs/spec/security-auth.md §3`
- **Related Milestone**: `M2.4`, `M5.2`, `M5.3`

## Context（背景・課題）

仕様 v2.5 では、Gateway 側に自前の「署名付き HTTPS ローカルスナップショット配信（Ed25519/ES256 署名＋etcd Lease 単調 `version`＋アンチロールバック）」を置き、Workload 側には `EgressPolicySnapshot` CRD と Proof 発行 HTTPS API を置いていた。

ADR 0001 で Proof 発行 API が廃止されたことで、自前 HTTPS 配信・単調 `version` 採番・HA レプリカ間の状態同期・再接続制御を自前で実装・保守するコストが突出する一方、Kubernetes API Server の Watch + etcd は分散システムとしての強い一貫性・再接続・権限分離（最小 RBAC）を標準提供する。

また、`EgressPolicySnapshot` は実態としてポリシー・実行モード・解決済み Gateway エンドポイント一覧・CA バンドルを含む `mado-router` 向けのコンパイル済み設定である。

## Decision（決定事項）

1. **自前の署名付き HTTPS 配信プロトコルを廃止し、Workload / Gateway 双方を K8s ネイティブ Watch に統一する**。
   - `mado-controller`（`--mode=workload|gateway`）は自前 HTTPS 配信サーバを持たず、純粋な K8s Reconciler + Admission Webhook + CSR Approver となる。
2. **Workload 側（`mado-router`）**:
   - 5 つ目の内部 CRD を **`EgressRouterConfig`** に改名する（`EgressBackend` ごとに 1 オブジェクト、`mado-system` Namespace）。
   - `mado-controller (workload)` がコンパイル済みポリシー・解決済み Gateway エンドポイント・解決済み Gateway CA（`caBundlePEM`）を `EgressRouterConfig` へ出力する。
   - `mado-router` の K8s RBAC は **`EgressRouterConfig` の `get, list, watch` と自ノード `CertificateSigningRequest` の `create, get` のみ** に限定する（`Pod`・`Node`・`Secret`・`ClusterProfile` への権限ゼロ）。
3. **Gateway 側（`mado-gateway`）**:
   - 新しい Snapshot CRD は追加せず、**`EgressGateway` CRD と CA 証明書専用 `ConfigMap`（`data["ca.crt"]`）の読み取り専用 Watch（`get, list, watch`）のみ** に限定する。
   - 自身のサーバ証明書は `Secret` の読み取り専用ボリュームマウントで受け取り、`Secret`・`ClusterProfile`・書込権限は完全ゼロを維持する。
4. **オフライン耐性**:
   - `mado-router` および `mado-gateway` は取得した最新有効設定をローカルキャッシュ（`mado-router` は `/var/lib/mado-router-cache` または `emptyDir(Memory)`、`mado-gateway` はメモリ/`emptyDir`）に保持し、`mado-controller` 停止中も既存・新規通信を 100% 継続する。

## Alternatives Considered（検討した代替案）

- **Gateway のみ署名付き HTTPS 配信（K8s RBAC 完全ゼロ）を維持**: SA トークン完全不在の隔離強度は高いが、自前配信プロトコル・単調 `version`・HA 同期の実装・テスト・保守コストが大きく、実装容易性とのバランスで不採用。
- **Snapshot CRD を廃止して `ConfigMap` 文字列へ格納**: CRD は 4 種に減るが、OpenAPI 型安全性と `kube-rs` 構造化スキーマが弱まるため `EgressRouterConfig` CRD を採用。

## Consequences（影響・リスク）

- **良い点**: プロジェクト全体から自前配信プロトコルがゼロになり、実装容易性・HA 一貫性・`kubectl` 可観測性が大幅に向上。`mado-router` は `EgressRouterConfig` 1 種類のみの Watch で完結する。
- **注意点・制約**: `mado-gateway` も `kube-rs` / `mado-crd` に依存するようになるため、権限境界は「`Secret` / `ClusterProfile` / 書込 RBAC ゼロ（読み取り専用最小 RBAC）」および「特権配線 (`rtnetlink`) 禁止」として強制する。
