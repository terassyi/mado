# Mado（窓）— CRD・認証（`mado-tls`）・`mado-controller` デザイン

> 全体デザイン: [overview.md](overview.md) ｜ データ受け渡し: [data-handoff.md](data-handoff.md) ｜ 仕様正本: [../spec/crds.md](../spec/crds.md), [../spec/security-auth.md](../spec/security-auth.md) ｜ 対象ステップ: `M2.4`, `M5.1`, `M5.2`, `M5.3`

本ドキュメントは、`#![forbid(unsafe_code)]` で実装する制御・認証 3 クレート（`mado-crd`, `mado-tls`, `mado-controller`）の型設計・Typestate・Trait 境界・エラー設計を定義する。

---

## 1. `mado-crd`（5 CRD + `ClusterProfile` 型 + 純粋バリデータ）

### 1.1 管理リソース一覧

| リソース | API Group / Version | Scope | 作成者 / 読取者 |
|---|---|---|---|
| `EgressGateway` | `mado.terassyi.net/v1alpha1` | Namespaced | 運用者 → `mado-controller (gateway)` & `mado-gateway` (RO Watch) |
| `EgressNodeConfig` | `mado.terassyi.net/v1alpha1` | Cluster (シングルトン) | 運用者 → `mado-controller (workload)` & `mado-router` |
| `EgressBackend` | `mado.terassyi.net/v1alpha1` | Cluster | 運用者 → `mado-controller (workload)` |
| `EgressRoute` | `mado.terassyi.net/v1alpha1` | Namespaced | アプリ開発者 → `mado-controller (workload)` |
| `EgressRouterConfig` | `mado.terassyi.net/v1alpha1` | Namespaced (`mado-system`) | `mado-controller (workload)` → `mado-router` (RO Watch) |
| `ClusterProfile`（外部 Alpha 参照） | `multicluster.x-k8s.io/v1alpha1` | Namespaced | Cluster Manager / 運用者 → `mado-controller`（`ClusterClientFactory` Trait でスキーマ変動を隔離） |

### 1.2 Typestate バリデーション境界（CRD CEL / Admission Policy + Reconciler 二重防御）

```rust
pub struct Unvalidated;
pub struct Validated;

/// Wrapper guaranteeing that CRD specs have passed all Admission invariants.
pub struct CheckedSpec<Spec, State> {
    spec: Spec,
    _state: core::marker::PhantomData<State>,
}

impl<Spec: ValidateSpec> CheckedSpec<Spec, Unvalidated> {
    pub fn validate(self) -> Result<CheckedSpec<Spec, Validated>, ValidationError> { /* ... */ }
}
```

- **Admission 層（Webhook サーバゼロ・ADR 0004）**: CRD の `x-kubernetes-validations`（CEL）、`ValidatingAdmissionPolicy`（K8s 1.30+ GA）、および Opt-In `MutatingAdmissionPolicy`（K8s 1.36 GA）により `kube-apiserver` インプロセスで強制する。
- **Reconciler 層（多段防御）**: `mado-crd` の純粋検証関数で `CheckedSpec<Spec, Validated>` を生成し、検証済み型のみを後段のコンパイラ・Reconciler へ渡す。
- 必須ルール（7 項目、`spec: crds.md §4.3`）は CEL と `ValidationError` 1:1 variant の双方で定義する：
  1. `ForbiddenSystemTarget`（`hostNetwork: true`, `kube-system`, CNI NS, `mado-system`）— `ValidatingAdmissionPolicy` + `mado-node-agent` 実行時二重防御
  2. `IncompatibleAuditFailClosed`（`CtNetlinkDestroy` + `FailClosed`）— CRD CEL
  3. `DuplicateAuthMethod` / `EmptyAllowedClusterCidrs` / `DefaultRouteCidrForbidden` — CRD CEL（`cidr()` 標準関数）
  4. `ReturnFlowTableSmallerThanConntrack`（`returnFlowTable.tcpMaxEntries < nat.conntrack.maxEntries`）— CRD CEL
  5. `UnsafeEndpointUrl`（非 `https://`・リンクローカル/メタデータ SSRF・TLS 信頼ピン欠落）— CRD CEL（`url()` / `ip()` / `cidr()`）＋ 実行時解決 IP 検証
  6. `SingletonViolation`（`EgressNodeConfig` の `metadata.name == 'default'` 強制） / `InvalidStaticPartnerUpdateStrategy` — `ValidatingAdmissionPolicy` / CRD CEL
  7. Opt-In `MutatingAdmissionPolicy`（直接抜去環境向け `initContainer` 注入、`kube-system` / `mado-system` 除外、`failurePolicy: Fail`；既存 `initContainers` を持つ Pod への `ApplyConfiguration` マージ順序を `M7.2` `setup-envtest` で検証）

---

## 2. `mado-tls`（独立 `RootCertStore` ピニング & `KubernetesPKI`）

### 2.1 フラット `RootCertStore` 統合を型レベルで禁止する Verifier 設計

```rust
/// Per-cluster isolated trust root. Never merged into a flat `RootCertStore`.
pub struct ClusterTrustEntry {
    cluster_id: ClusterId,
    cluster_name: ClusterName,
    allowed_cidrs: ClusterCidrSet<Verified>,
    allow_plaintext_opt_out: bool,
    auth_methods: Vec<IsolatedAuthMethod>, // each carries its own `Arc<RootCertStore>`
}

/// Result produced strictly by `ClusterPinnedClientCertVerifier` and bound 1:1 to a QUIC connection.
pub struct AuthenticatedCluster {
    cluster_id: ClusterId,
    cluster_name: ClusterName,
    peer_identity: PeerIdentity,
    certificate_not_after_unix_seconds: u64,
}
```

- **`ClusterPinnedClientCertVerifier`**（Gateway 側 `rustls::server::danger::ClientCertVerifier`）:
  - `root_hint_subjects()` は常に **`&[]`** を返す（QUIC 3 倍増幅防止、`spec: security-auth.md §1.2`）。
  - ピア証明書の SAN を厳格検査（**CN フォールバック明示禁止**）：
    - `KubernetesPKI`: **DNS SAN 厳密 1 本のみ**（他 SAN 禁止）、RFC 6125 単一ラベルワイルドカード（`^[^.]+\.`）のみ許可、ASCII 小文字＋末尾ドット除去へ正規化。
    - `Spiffe`（v0.2+ 互換境界）: URI SAN 厳密 1 本、`CA:FALSE`、`KeyUsage` 検査、ノード名単一セグメント。
  - 一致した単一の `IsolatedAuthMethod` が持つ **専用 `RootCertStore` のみ** でチェーン検証する（クラスタ A の CA で署名したクラスタ B の証明書を 100% 拒否）。
  - **新規ハンドシェイクでの期限切れ厳格拒否**: `not_after + clock_skew_leeway_seconds` のみ許容し、`expiredCertGraceSeconds` は **新規接続へ絶対適用しない**。
- **`PinnedServerCertVerifier`**（Router 側 `rustls::client::danger::ServerCertVerifier`）:
  - `acceptedServerVerifiers[]`（無停止移行時は最大 2 件）をフラット統合せず、SAN 種別ごとに独立 `RootCertStore` で検証する。

### 2.2 `KubernetesPKI` プロバイダ（v0.1.0 本実装）

- **エフェメラル鍵の非永続化**: `EphemeralKeyPair` はメモリ（`ZeroizeOnDrop`）または `tmpfs` のみで扱い、ファイルパスへの永続書き出しメソッドを持たない。
- **Typestate ライフサイクル**:
  - `CertificateLifecycle<Initializing>` → `request_certificate()` → `CertificateLifecycle<Active>` → `renew_with_jitter()`（TTL の 40–60% 広域一様ジッター）→ `CertificateLifecycle<Active>`（Fetch-Before-Activate、失敗時は旧証明書を維持）。
- **2 モード対応**:
  - `KubernetesCSR`: `mado-router` が `CertificateSigningRequest` を作成 → `mado-controller` の承認待ち → 完了後 CSR 回収（GC）。
  - `CertManagerCSI`: CSI ボリュームのファイル更新を監視してホットリロード。
- **FIPS 対応**: `fipsMode: true` 時は `aws-lc-fips` プロバイダ＋TLS 1.3 AES-GCM 暗号スイートを強制する。

---

## 3. `mado-controller`（`--mode=workload|gateway` 共用・純粋 K8s Reconciler）

自前 HTTPS 配信サーバおよび Proof 発行 API は一切持たない（ADR 0001 / 0003）。

### 3.1 境界 Trait（`setup-envtest` & 手書き Fake で差し替え可能）

```rust
/// Builds a minimal read-only `kube::Client` targeting a remote cluster from `ClusterProfile`.
pub trait ClusterClientFactory {
    type Client;
    type Error: core::error::Error + Send + Sync + 'static;
    fn build_client(&self, profile: &ClusterProfile) -> Result<Self::Client, Self::Error>;
}

/// Resolves Gateway shard endpoints (`EndpointSlice` Pod IP or `Service` LoadBalancer VIP).
pub trait RemoteGatewayWatcher {
    type Error: core::error::Error + Send + Sync + 'static;
    fn snapshot_shards(&self, target: &DiscoveryTarget) -> Result<Vec<ResolvedShard>, Self::Error>;
}

/// Fetches remote CA `ConfigMap` (`data["ca.crt"]`) with fail-safe cache retention.
pub trait RemoteCaConfigMapSource {
    type Error: core::error::Error + Send + Sync + 'static;
    fn fetch_ca_pem(&self, reference: &RemoteConfigMapReference) -> Result<CaBundle<Unverified>, Self::Error>;
}
```

### 3.2 Workload モード（`--mode=workload`）の 3 サブコントローラ（Webhook サーバゼロ）

1. **`ClusterProfile` Discovery & CA Sync**:
   - リモート Gateway クラスタの `mado-system` にあるシャード別 `EndpointSlice`（`PodIP` + `ready`/`terminating`）または `Service`（`LoadBalancerVIP`）を Watch。
   - リモート apiserver 断や空リスト応答時は **直近の有効スナップショットをキャッシュ維持** し（一斉削除禁止）、`mado_controller_remote_sync_errors_total` を計上する。
2. **`EgressRouterConfig` Reconciler（1s デバウンス）**:
   - `EgressBackend` + `EgressRoute` + `Namespace` + 解決済み Gateway 宛先 + 解決済み Gateway CA（`caBundlePEM`）を合成して `EgressRouterConfig` CRD を更新。
   - **重要不変条件**: `policyGeneration` は **ポリシー（許可/拒否 CIDR・ポート・プロトコル・クォータ）の実質変更時のみ単調増加** させる（Gateway Pod 増減や `terminating` 変化のみでは上げず、`rt_flow_table` 全失効を防ぐ）。
   - `EgressBackend` 上限違反の `EgressRoute` は Status に `Accepted=False (PolicyViolation)` を記録し、データパス側へ `BLACKHOLE_POOL_ID` を出力する。
3. **CSR 自動承認コントローラ（`KubernetesCSR`）**:
   - 承認不変条件（すべて AND、1 つでも不一致なら拒否＋監査ログ）：
     1. `csr.spec.signerName == "mado.terassyi.net/node-client"`
     2. `csr.spec.username == "system:serviceaccount:mado-system:mado-router"`
     3. `csr.spec.extra["authentication.kubernetes.io/pod-uid"]` → ローカル Pod Informer キャッシュで実在・非削除（`deletionTimestamp == None`）の `Pod.spec.nodeName` を確定
     4. CSR 内の X.509 要求が **`CA:FALSE`、`EKU: clientAuth`、DNS SAN 厳密 1 本 `<nodeName>.<dnsSANDomain>`、IP/URI/Email SAN ゼロ**

### 3.3 Gateway モード（`--mode=gateway`）の 2 サブコントローラ

1. **`EgressGateway` Reconciler**:
   - `sharding.count` 個のシャード別 `Deployment` / `Service`（`ClusterIP` or `LoadBalancer`）/ `PodDisruptionBudget` を生成・維持。
   - `StaticPartner` プロファイルでは `maxSurge: 0, maxUnavailable: 1`（またはプールに `N+1` 予備 `/32`）を強制し、同一 `/32` の二重 BGP 広報を禁止する。
2. **双方向 CA `ConfigMap` 同期（任意）**:
   - `clientTrustBundles[].clusterProfileRef` が指定されている場合、リモート Workload クラスタの `mado-system` CA `ConfigMap` を最小読み取り RBAC で Watch し、**非空・有効 PEM 検証（`CaBundle<Unverified> -> CaBundle<Verified>`）** に通過した場合のみローカル CA `ConfigMap` を更新する。
   - 空データ・不正 PEM・リモート断時は直近ローカル `ConfigMap` を維持し Critical アラートを発火する。

### 3.4 構造化並行性 & HA 運用

- 2–3 レプリカ Deployment ＋ K8s `Lease` リーダー選定（Reconciler / CSR 承認はリーダーのみ実行；Admission は `kube-apiserver` インプロセスの CEL Policy へ完全委譲）。
- トップレベル単一 `CancellationToken` で全タスクを停止・明示的 `join` 後に終了する（detached task 禁止）。

---

## 4. 検証計画（L0 / L1 / L2B）

| 対象 | 検証手法 | 必須テスト項目 |
|---|---|---|
| `mado-crd` 純粋検証 + CEL / AdmissionPolicy | `rstest` + `setup-envtest` | CRD + `Validating`/`MutatingAdmissionPolicy` を実 `kube-apiserver` へ適用し必須 7 ルール全件（正常通過＋不正拒否の対） |
| `mado-tls` Verifier | **Kani** + `rstest` | クラスタ A の CA で署名したクラスタ B の証明書を 100% 拒否、CN フォールバック拒否、単一ラベル外ワイルドカード拒否、新規接続での期限超過拒否、`root_hint_subjects().is_empty()` |
| `mado-controller` CSR 承認 | `setup-envtest` + `rstest` | 他ノード名申請 CSR 拒否、削除済み Pod UID 拒否、複数 SAN / `CA:TRUE` 拒否 |
| `mado-controller` Reconciler | `setup-envtest` + Fake `ClusterClientFactory` | `ClusterProfile` Pod IP / LB VIP 解決、リモート断時の直近キャッシュ維持、空 CA 拒否、エンドポイント変化のみでの `policyGeneration` 非増加 |
