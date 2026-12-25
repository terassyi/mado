# Mado（窓）— `mado-node-agent` & gRPC over UDS 同期バリア デザイン

> 全体デザイン: [overview.md](overview.md) ｜ データパス: [datapath-and-ebpf.md](datapath-and-ebpf.md) ｜ 仕様正本: [../spec/architecture.md](../spec/architecture.md), [../spec/operations.md](../spec/operations.md) ｜ ADR: [0005](../development/architecture-decisions/0005-grpc-over-uds-for-agent-router.md), [0006](../development/architecture-decisions/0006-no-implicit-transport-fallback-and-remove-underlay-guard.md) ｜ 対象ステップ: `M3.1`, `M3.2`, `M3.3`, `M3.4`

本ドキュメントは、ホスト特権層（`mado-node-agent`）の `netkit L3` 配線、Typestate による同期バリア強制、gRPC over UDS サーバ（`mado.agent.v1.PodBindingService`）、2-Slot Router 更新制御、および封じ込め境界を定義する。

---

## 1. 権限分離 & OS 封じ込め境界

- **Cargo 禁止依存（コンパイル時強制）**: `mado-tls`, `mado-tunnel`, `quinn`, `h3`, `rustls`（ネットワーク非露出・mTLS 秘密鍵ゼロ・生パケット処理ゼロ）。
- **限定 `unsafe` 境界**: `unsafe` は `setns(CLONE_NEWNET)` / `SO_PEERCRED` / `rtnetlink` 境界の薄いアダプタ層のみに閉じ込め、すべての `unsafe` ブロックに `// SAFETY:` を必須とする。
- **Linux 6.7 単一 `seccompProfile` & 封じ込め**:
  - 権限は `CAP_SYS_ADMIN` + `CAP_NET_ADMIN` + `CAP_BPF` のみ。
  - `readOnlyRootFilesystem: true`、`hostPID: false`（`/var/run/netns` のみマウント）、メトリクスは `127.0.0.1` / UDS 限定。
  - `seccompProfile` で `setns(CLONE_NEWNET)` / `bpf` / `netlink` / `socket(AF_UNIX)` 等のみ許可し、`mount` / `ptrace` / `init_module` / `kexec_load` 等を全拒否する（`M3.4` で `SIGSYS == 0` テスト）。
- **システム保護の実行時ハードコード（二重防御）**: `hostNetwork: true`、`kube-system`、CNI Namespace、`mado-system` への配線要求は `ValidatingAdmissionPolicy` に加えて実行時にも必ず拒否する。

---

## 2. Typestate による Pod 配線 5 不変条件の強制

Pod 配線手順（① UDS 同期バリア → ② Host uRPF 登録 → ③ Pod 内 `mado0` ルート設定）の逆順実行を、**Typestate（`self` move 消費）でコンパイル時に不可能にする**（`spec: operations.md §1`）。

```rust
pub struct Discovered;
pub struct RouterSynced;
pub struct UrpfLocked;
pub struct Wired;

/// Typestate transaction enforcing strict Pod wiring order:
/// UDS Router ACK -> Host uRPF lock -> Pod `mado0` route + attach audit event.
pub struct PodWiringTransaction<State> {
    pod_identity: TargetPodIdentity,
    interface_index: InterfaceIndex,
    pod_epoch: PodEpoch,
    _state: core::marker::PhantomData<State>,
}

impl PodWiringTransaction<Discovered> {
    /// Step 1: Synchronously confirm `mado-router` has updated `POD_POLICY_MAP`.
    pub async fn sync_router_barrier<U: RouterUdsBarrierPort>(
        self,
        uds_barrier: &U,
    ) -> Result<PodWiringTransaction<RouterSynced>, WiringError> { /* ... */ }
}

impl PodWiringTransaction<RouterSynced> {
    /// Step 2: Register Source IP Lock in host `client_urpf_map[interface_index]`.
    pub fn lock_host_urpf<B: HostBpfMapPort>(
        self,
        bpf_maps: &B,
    ) -> Result<PodWiringTransaction<UrpfLocked>, WiringError> { /* ... */ }
}

impl PodWiringTransaction<UrpfLocked> {
    /// Step 3: Configure `mado0` route inside Pod netns and emit synchronous `attach` lease audit.
    pub fn activate_pod_route<N: NetlinkWiringPort, A: PodLeaseAuditSink>(
        self,
        netlink: &N,
        audit_sink: &A,
    ) -> Result<PodWiringTransaction<Wired>, WiringError> { /* ... */ }
}
```

- UDS 同期バリアが失敗した場合、`PodWiringTransaction<RouterSynced>` を得られないため **型レベルで `mado0` を設定できない**（1st-Packet リーク防止）。
- **IP 再利用 ABA 防止（`ifindex` CAS + `pod_epoch++`）**:
  - `RTM_DELLINK`・Pod Informer 削除イベント・30 秒スイーパーの 3 経路すべてが、**`expected_interface_index == current_interface_index` の CAS 検証** に通過した場合のみ `client_urpf_map` 削除 → UDS 経由で `pod_epoch++` 通知 → 同期 `detach` リース監査イベント出力を行う。

---

## 3. gRPC over UDS サーバプロトコル（`/run/mado/agent.sock`・ADR 0005 / 0006）

- **プロトコル**: **gRPC over UDS（`tonic` `default-features = false` TLS 無効 + `prost`）**。
- **Listen 方向**: 必ず `mado-node-agent` 側が listen する（2-Slot 更新時に新旧 2 台の `mado-router` が同時接続してもソケット衝突しない）。
- **アクセス制御**: ディレクトリ `0750`＋専用 UID/GID＋`tonic::transport::server::Connected` での接続時 **`SO_PEERCRED`** 検証（異 UID/GID は即切断）。
- **特権 Agent 防御（必須ガードレール）**:
  - `tonic` の TLS feature 厳禁（`cargo tree` で `rustls` 非依存を強制）。
  - `max_decoding_message_size(64 * 1024)`、`concurrency_limit_per_connection`、per-RPC タイムアウト（2s）を必須設定。
  - Router からの自己申告ロール（`RouterSlotRole`）・ファイルパス・`ifindex` 指示フィールドを一切持たせない（2-Slot の `ACTIVE` / `DRAINING` 判定は Agent 側が K8s Pod メタデータと接続順で決定する）。

### 確定 `.proto` 定義（`proto/agent/v1/pod_binding.proto` — Server-Streaming + Unary、Bidi Stream なし）

- **Bidi Stream を使わない**: `WatchPodBindings`（Server-Streaming: 初期スナップショット＋増分イベントで取りこぼしゼロ）と `AcknowledgePodBinding`（Unary: 同期バリア ACK）に責務を分離する。
- **Protobuf 型安全化（`bytes` 廃止）**: `Ipv4Address { fixed32 }`・`Ipv6Address { fixed64 high, fixed64 low }`・`PodIpAddresses`（`ipv4_only` / `ipv6_only` / `dual_stack` の `oneof`）により、長さ不正や空 IP を型レベルで排除する。生成型 → ドメイン型の `TryFrom` 境界で未設定 `oneof` (`None`) と `UNSPECIFIED` を必ず 1:1 エラーで拒否する。

```protobuf
syntax = "proto3";

package mado.agent.v1;

// Hosted by mado-node-agent on UDS (/run/mado/agent.sock, 0750, SO_PEERCRED).
service PodBindingService {
  // Server-streaming: emits an initial PodBindingSnapshot (sequence 0),
  // followed by ordered PodAttached / PodDetached events with zero gap.
  rpc WatchPodBindings(WatchPodBindingsRequest)
      returns (stream PodBindingEvent);

  // Unary sync barrier: Router confirms BPF POD_POLICY_MAP update for a sequence
  // before Agent locks uRPF and activates mado0 in the Pod netns.
  rpc AcknowledgePodBinding(AcknowledgePodBindingRequest)
      returns (AcknowledgePodBindingResponse);
}

// --- Type-safe IP primitives (fixed width; invalid byte length unrepresentable) ---

message Ipv4Address {
  // IPv4 address encoded as big-endian u32 integer (`Ipv4Addr::to_bits()` / `u32::from_be_bytes`).
  // Note: Protobuf `fixed32` wire serialization itself is little-endian; conversion happens at domain boundary.
  fixed32 octets = 1;
}

message Ipv6Address {
  // Upper 64 bits of big-endian u128 IPv6 integer (`(u128::from(addr) >> 64) as u64`).
  fixed64 high = 1;
  // Lower 64 bits of big-endian u128 IPv6 integer (`u128::from(addr) as u64`).
  fixed64 low = 2;
}

message DualStackIpAddresses {
  Ipv4Address ipv4 = 1;
  Ipv6Address ipv6 = 2;
}

message PodIpAddresses {
  oneof family {
    Ipv4Address ipv4_only = 1;
    Ipv6Address ipv6_only = 2;
    DualStackIpAddresses dual_stack = 3;
  }
}

// --- WatchPodBindings (Agent -> Router, Server-Streaming) ---

message WatchPodBindingsRequest {
  string router_instance_id = 1;
}

message PodBindingEvent {
  uint64 event_sequence = 1; // 0 = initial snapshot, strictly monotonic thereafter
  oneof event {
    PodBindingSnapshot snapshot = 2;
    PodAttached attached = 3;
    PodDetached detached = 4;
  }
}

message PodBindingSnapshot {
  repeated PodBinding bindings = 1;
}

message PodAttached {
  PodBinding binding = 1;
}

message PodDetached {
  PodIpAddresses ip_addresses = 1;
  uint32 next_pod_epoch = 2;
}

message PodBinding {
  PodIpAddresses ip_addresses = 1;
  string namespace = 2;
  map<string, string> labels = 3;
  uint32 pod_epoch = 4;
}

// --- AcknowledgePodBinding (Router -> Agent, Unary) ---

message AcknowledgePodBindingRequest {
  string router_instance_id = 1;
  uint64 event_sequence = 2;
  oneof apply_result {
    PodBindingApplied applied = 3;
    PodBindingRejected rejected = 4;
  }
}

message PodBindingApplied {}

message PodBindingRejected {
  PodBindingRejectionReason reason = 1;
}

enum PodBindingRejectionReason {
  POD_BINDING_REJECTION_REASON_UNSPECIFIED = 0;
  POD_BINDING_REJECTION_REASON_INVALID_ADDRESS = 1;
  POD_BINDING_REJECTION_REASON_BPF_MAP_UPDATE_FAILED = 2;
}

message AcknowledgePodBindingResponse {}
```

---

## 4. Host `netkit L3` 配線 & 2-Slot Router 無停止更新

1. **Pod 配線（`M3.1`）**:
   - `rtnetlink` で `netkit L3` ペア生成（primary をホスト netns に永続配置、peer を `setns(CLONE_NEWNET)` で Pod netns へ移動し `mado0` へリネーム）→ 単一共有 `BPF_NETKIT_PEER` プログラム（bpffs `/sys/fs/bpf/mado/agent/` ピン留め）をアタッチ。
   - 再実行しても既存インタフェースと整合する冪等設計とする。
2. **2-Slot Router 更新（`spec: operations.md §3.2`）**:
   - 定常時（`router_state_map[1] == 0`）: `client_router_pin_map` は **未確保（RAM 0 B）**。
   - 更新窓開始: 新 Router の `WatchPodBindings` 接続＋`PodBindingSnapshot` の `AcknowledgePodBinding` 完了を検知 → `client_router_pin_map`（16,384〜32,768）を動的作成 → `upgrade_epoch++` → `router_state_map[1] = old_router (DRAINING_NO_NEW_FLOWS)`、`router_state_map[0] = new_router (ACTIVE)` を原子更新。
   - 更新窓終了: 旧 Router 終了後、`router_state_map[1] = 0` → `client_router_pin_map` を即解放。

---

## 5. `kube-rs` Watch & Pod-IP リース監査

- **軽量 Pod Watch（`M3.4`）**: `field_selector("spec.nodeName=<self>")` ＋ `PartialObjectMetadata`（または最小 Pod ビュー）で自ノード Pod のみを低メモリ Watch する。
- **Pod-IP リース監査イベント（`spec: security-auth.md §4.2`）**: アタッチ／デタッチ（CAS）時に同期で `{ timestamp, event: "attach"|"detach", node_name, pod_ip, interface_index, pod_epoch, namespace, pod_name, pod_uid, service_account }` を OTLP / Syslog バッチへ出力し、短命 Pod を SIEM で 100% 決定的相関する。

---

## 6. Mockable 境界 Trait（`node-agent/src/ports.rs`・静的ディスパッチ既定）

```rust
pub trait NetlinkWiringPort {
    type Error: core::error::Error + Send + Sync + 'static;
    fn ensure_pod_netkit(&self, pod: &TargetPodIdentity) -> Result<InterfaceIndex, Self::Error>;
    fn configure_mado0_routes(&self, pod: &TargetPodIdentity) -> Result<(), Self::Error>;
    fn remove_pod_netkit(&self, interface_index: InterfaceIndex) -> Result<(), Self::Error>;
}

pub trait HostBpfMapPort {
    type Error: core::error::Error + Send + Sync + 'static;
    fn upsert_urpf(&self, interface_index: InterfaceIndex, identity: PodEndpointIdentity) -> Result<(), Self::Error>;
    fn delete_urpf_cas(&self, expected_interface_index: InterfaceIndex) -> Result<bool, Self::Error>;
    fn update_router_slots(&self, active: RouterSlotState, draining: RouterSlotState) -> Result<(), Self::Error>;
}

pub trait RouterUdsBarrierPort {
    type Error: core::error::Error + Send + Sync + 'static;
    async fn sync_pod_attach(&self, event: PodAttachSync) -> Result<(), Self::Error>;
    async fn sync_pod_detach(&self, event: PodDetachBumpEpoch) -> Result<(), Self::Error>;
}

pub trait PodLeaseAuditSink {
    fn emit_lease_event(&self, event: &PodLeaseAuditEvent);
}
```
