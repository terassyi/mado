# Mado（窓）— Router & Gateway データ構造・BPF マップ詳細設計

> 全体デザイン: [overview.md](overview.md) ｜ Layer 0 型システム: [abi-and-proto.md](abi-and-proto.md) ｜ パイプライン設計: [datapath-and-ebpf.md](datapath-and-ebpf.md) ｜ 仕様正本: [../spec/datapath.md](../spec/datapath.md), [../spec/operations.md](../spec/operations.md)

本ドキュメントは、`mado-router` と `mado-gateway` が定義する **すべての共有データ構造（`#[repr(C)]`・暗黙パディング 0・フルスペル）**、**全 BPF マップ定義（型・フラグ・最大件数・所有権・ライフサイクル・メモリ試算）**、および **ユーザー空間側の同期データ構造** を網羅する。

---

## 0. 共通データ構造（Router / Gateway 共用）

両コンポーネントで同じ 5-tuple・LPM 先頭レイアウト・Per-CPU メトリクスを共有する。

```rust
/// Generic Linux `BPF_MAP_TYPE_LPM_TRIE` key wrapper.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LpmKey<Data> {
    pub prefix_length: u32,
    pub data: Data,
}

/// Canonicalized IPv4 5-tuple key (always Client -> External in both directions).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowTupleIpv4 {
    pub client_ip: [u8; 4],         // 0..4
    pub external_ip: [u8; 4],       // 4..8
    pub client_port: u16,           // 8..10 (network byte order)
    pub external_port: u16,         // 10..12 (network byte order)
    pub protocol: u8,               // 12..13
    pub flags: u8,                  // 13..14
    pub padding: [u8; 2],           // 14..16
} // size = 16 B, align = 2

/// Canonicalized IPv6 5-tuple key (always Client -> External in both directions).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowTupleIpv6 {
    pub client_ip: [u8; 16],        // 0..16
    pub external_ip: [u8; 16],      // 16..32
    pub client_port: u16,           // 32..34 (network byte order)
    pub external_port: u16,         // 34..36 (network byte order)
    pub protocol: u8,               // 36..37
    pub flags: u8,                  // 37..38
    pub padding: [u8; 2],           // 38..40
} // size = 40 B, align = 2

/// Per-CPU unified metrics key (Cilium `metrics_key` pattern).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetricsKey {
    pub reason: u8,                 // 0 = Forwarded, >0 = DropReason as u8
    pub direction: u8,              // TrafficDirection as u8
    pub padding: [u8; 2],           // 2..4
} // size = 4 B, align = 1

/// Per-CPU unified metrics value (lock-free per-core counters).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetricsValue {
    pub packets: u64,               // 0..8
    pub bytes: u64,                 // 8..16
} // size = 16 B, align = 8
```

---

## 1. `mado-router` データ構造 & BPF マップ（Workload 側・Pod 閉域 netns）

### 1.1 Router 共有データ構造（すべて `mado-ebpf-common` で定義）

```rust
/// Single-element runtime configuration (`router_runtime_config[0]`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterRuntimeConfig {
    /// Incremented only on substantive `EgressRouterConfig.spec.policyGeneration` change -> 0 ms revoke.
    pub policy_generation: u32,             // 0..4
    /// Non-zero activates `DRAINING_NO_NEW_FLOWS` during 2-Slot router upgrade.
    pub draining_flag: u32,                 // 4..8
    /// Default per-pod flow creation quota (`newFlowsPerSecPerPod`, default 200).
    pub default_rate_limit_per_second: u32, // 8..12
    /// Runtime feature bitmask (e.g., opt-out enabled, underlay guard status).
    pub flags: u32,                         // 12..16
} // size = 16 B, align = 4

/// Local pod metadata synced from `mado-node-agent` via UDS (`pod_policy_map_v4/v6`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PodEndpointInfo {
    pub policy_group_id: u32,               // 0..4
    /// Monotonically incremented on attach/detach/RTM_DELLINK to prevent IP reuse ABA.
    pub pod_epoch: u32,                     // 4..8
} // size = 8 B, align = 4

/// Single-lookup LPM key data: fixed 32-bit `policy_group_id` + destination prefix.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutePolicyDataIpv4 {
    pub policy_group_id: u32,               // fixed 32 bits
    pub destination_ip: [u8; 4],            // 0..=32 bits (MAX_PREFIX_BITS = 64)
} // LpmKey size = 12 B

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutePolicyDataIpv6 {
    pub policy_group_id: u32,               // fixed 32 bits
    pub destination_ip: [u8; 16],           // 0..=128 bits (MAX_PREFIX_BITS = 160)
} // LpmKey size = 24 B

/// Value returned by `route_policy_lpm_v4/v6`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutePolicyEntry {
    /// Target backend pool (`0 = BLACKHOLE_POOL_ID` -> immediate drop).
    pub backend_pool_id: u32,               // 0..4
    /// Bitmask of allowed L4 protocols (TCP/UDP/ICMP/ICMPv6).
    pub allowed_protocols: u8,              // 4..5
    /// Bitmask (`DENY`, `PORT_FILTER_REQUIRED`).
    pub flags: u8,                          // 5..6
    pub padding: [u8; 2],                   // 6..8
} // size = 8 B, align = 4

/// Flow-First cache & return verification entry (`rt_flow_table_v4/v6`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterFlowEntry {
    pub slot_index: u16,                    // 0..2
    pub slot_generation: u16,               // 2..4
    pub policy_generation: u32,             // 4..8
    pub pod_epoch: u32,                     // 8..12
    pub flags: u32,                         // 12..16 (Encrypted vs OptOut, TCP state)
} // size = 16 B, align = 4

/// Lock-free 1-second epoch rate limiter bucket (`pod_rate_quota_map`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateQuotaBucket {
    /// Coarse second bucket (`bpf_ktime_get_coarse_ns() >> 30`).
    pub epoch_second: u64,                  // 0..8
    pub flow_count: u32,                    // 8..12
    /// Non-zero when 5-second occupancy monitor throttles noisy-neighbor pod.
    pub throttled_flag: u32,                // 12..16
} // size = 16 B, align = 8

/// Gateway target entry indexed by `slot_index` (`gateway_slots_map`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatewaySlotTarget {
    pub data_session_id: u64,               // 0..8
    pub gateway_ip: [u8; 16],               // 8..24 (IPv4 zero-padded in bytes 4..16)
    pub base_port: u16,                     // 24..26 (`49152 + slot_index * N`)
    pub port_mask: u16,                     // 26..28 (`N - 1`; 0 when N=1 VIP fallback)
    pub slot_generation: u16,               // 28..30
    pub outer_address_family: u8,           // 30..31 (`AF_INET = 2`, `AF_INET6 = 10`)
    pub transport_mode: u8,                 // 31..32 (`1 = PlaintextOptOut`, `2 = Encrypted`)
    pub egress_interface_index: u32,        // 32..36 (`eth0` ifindex)
    pub flags: u32,                         // 36..40 (`ALIVE`, `REKEY_DUAL_ACCEPT`)
    pub padding: [u8; 8],                   // 40..48
} // size = 48 B, align = 8

/// Drop event emitted to `router_drop_events` RingBuf for `madoctl trace`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DropNotification {
    pub timestamp_nanoseconds: u64,         // 0..8
    pub source_ip: [u8; 16],                // 8..24
    pub destination_ip: [u8; 16],           // 24..40
    pub source_port: u16,                   // 40..42
    pub destination_port: u16,              // 42..44
    pub protocol: u8,                       // 44..45
    pub address_family: u8,                 // 45..46
    pub direction: u8,                      // 46..47
    pub reason: u8,                         // 47..48 (`DropReason as u8`)
} // size = 48 B, align = 8
```

### 1.2 Router BPF マップ定義（`aya-ebpf` マップ仕様）

| マップ名 | `aya-ebpf` 型 | Key → Value | Max Entries | Flags | 書込 / 読取 / 削除ライフサイクル | メモリ目安 |
|---|---|---|---|---|---|---|
| `ROUTER_RUNTIME_CONFIG` | `Array<RouterRuntimeConfig>` | `u32 (0)` → `RouterRuntimeConfig` (16B) | `1` | `BPF_F_RDONLY_PROG` | ユーザー空間が `EgressRouterConfig` 変更・`SIGTERM` 時に更新 / eBPF 読取専用 | < 4 KiB |
| `POD_POLICY_MAP_V4` | `HashMap<[u8; 4], PodEndpointInfo>` | `[u8; 4]` → `PodEndpointInfo` (8B) | `4,096` | `BPF_F_NO_PREALLOC \| BPF_F_RDONLY_PROG` | UDS 同期バリアで登録・`pod_epoch++` / eBPF 読取専用（L1d 常駐） | ~320 KiB |
| `POD_POLICY_MAP_V6` | `HashMap<[u8; 16], PodEndpointInfo>` | `[u8; 16]` → `PodEndpointInfo` (8B) | `4,096` | `BPF_F_NO_PREALLOC \| BPF_F_RDONLY_PROG` | 同上（IPv6 Pod 用） | ~380 KiB |
| `ROUTE_POLICY_LPM_V4` | `LpmTrie<RoutePolicyDataIpv4, RoutePolicyEntry>` | `LpmKey<RoutePolicyDataIpv4>` (12B) → `RoutePolicyEntry` (8B) | `16,384` | `BPF_F_NO_PREALLOC \| BPF_F_RDONLY_PROG` | `EgressRouterConfig` 反映時に更新 / eBPF 新規フロー時のみ読取 | ~1.5 MiB |
| `ROUTE_POLICY_LPM_V6` | `LpmTrie<RoutePolicyDataIpv6, RoutePolicyEntry>` | `LpmKey<RoutePolicyDataIpv6>` (24B) → `RoutePolicyEntry` (8B) | `16,384` | `BPF_F_NO_PREALLOC \| BPF_F_RDONLY_PROG` | 同上（IPv6 宛先用） | ~2.0 MiB |
| `RT_FLOW_TABLE_V4` | `LruHashMap<FlowTupleIpv4, RouterFlowEntry>` | `FlowTupleIpv4` (16B) → `RouterFlowEntry` (16B) | `32,768`（最大 `131,072`） | — | eBPF 往路登録・復路検証 / ユーザー空間 5s 占有率監視 | ~3.5 MiB（最大 ~14 MiB） |
| `RT_FLOW_TABLE_V6` | `LruHashMap<FlowTupleIpv6, RouterFlowEntry>` | `FlowTupleIpv6` (40B) → `RouterFlowEntry` (16B) | `32,768`（最大 `131,072`） | — | 同上（IPv6 用） | ~4.5 MiB（最大 ~18 MiB） |
| `POD_RATE_QUOTA_MAP` | `HashMap<u32, RateQuotaBucket>` | `u32 (pod_key)` → `RateQuotaBucket` (16B) | `4,096` | `BPF_F_NO_PREALLOC` | eBPF 新規フロー時に 1 秒エポック更新 / ユーザー空間が 5s 監視で `throttled_flag` 制御 | ~350 KiB |
| `GATEWAY_SLOTS_MAP` | `Array<GatewaySlotTarget>` | `u32 (slot_index)` → `GatewaySlotTarget` (48B) | `256` | `BPF_F_RDONLY_PROG` | QUIC 確立・`REKEY_DATA_SID_ACK`・死活検知時に更新 / eBPF 読取専用 | ~16 KiB |
| `ROUTER_METRICS` | `PerCpuHashMap<MetricsKey, MetricsValue>` | `MetricsKey` (4B) → `MetricsValue` (16B) | `256` | — | eBPF 出口 1 箇所で加算 / ユーザー空間で全コア合算して Prometheus 出力 | ~64 KiB（16 コア） |
| `ROUTER_DROP_EVENTS` | `RingBuf` | `DropNotification` (48B) | `256 KiB` | — | eBPF ドロップ時書込 / ユーザー空間・`madoctl trace` 消費 | 256 KiB |

- **Router BPF マップ合計（既定）**: 約 **12〜15 MiB / ノード**（予算 70–90 MiB / ノードに十分収まる）。

### 1.3 Router ユーザー空間インメモリ構造（BPF マップと 1 対 1 同期）

- `SlotAllocator`: `0..256` の空き `SlotIndex` と `SlotGeneration` を管理（セッション終了時に必ず `release` して `u16` オーバーフロー防止）。
- `PodEpochRegistry`: `mado-node-agent` から UDS フル同期・増分通知で受けた `PodIp -> (PolicyGroupId, PodEpoch)` の正本。
- `FlowTableOccupancyMonitor`: 5 秒周期で `RT_FLOW_TABLE_V4/V6` を走査し、単一 Pod が 25% 超を占有していたら `POD_RATE_QUOTA_MAP.throttled_flag = 1` を設定。

---

## 2. `mado-gateway` データ構造 & BPF マップ（Gateway 側・Pod 閉域 netns）

### 2.1 Gateway 共有データ構造（すべて `mado-ebpf-common` で定義）

```rust
/// Opt-Out ingress session lookup (`pt_sessions[data_session_id]`) — strictly 32 bytes.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlaintextSessionEntry {
    /// Authenticated peer `mado-router` IP (IPv4 zero-padded in bytes 4..16).
    pub peer_ip: [u8; 16],                  // 0..16
    /// Stable router session ID referenced by 5-tuple return table (invariant across rekey).
    pub router_session_id: u32,             // 16..20
    /// Cluster identifier bound 1:1 from TLS mTLS `allowedClients[i]`.
    pub cluster_id: u32,                    // 20..24
    /// `base_port >> port_shift` for single-shift aligned port range check.
    pub base_port_shifted: u16,             // 24..26
    /// Outer address family (`AF_INET = 2`, `AF_INET6 = 10`).
    pub outer_address_family: u8,           // 26..27
    /// `log2(N)` where `N in {1, 2, 4, 8, 16}` (`0..=4`).
    pub port_shift: u8,                     // 27..28
    /// Session flags bitmask.
    pub flags: u32,                         // 28..32
} // size = 32 B, align = 4

/// Return-path indirection entry (`router_sessions[router_session_id]`) — strictly 32 bytes.
/// Updated atomically on `REKEY_DATA_SID_ACK` without rewriting 5-tuple return tables.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterSessionEntry {
    pub active_data_session_id: u64,        // 0..8
    pub peer_ip: [u8; 16],                  // 8..24
    pub base_port: u16,                     // 24..26
    pub port_mask: u16,                     // 26..28 (`N - 1`)
    pub outer_address_family: u8,           // 28..29
    pub transport_mode: u8,                 // 29..30 (`1 = PlaintextOptOut`, `2 = Encrypted`)
    pub padding: [u8; 2],                   // 30..32
} // size = 32 B, align = 8

/// Cluster CIDR verification LPM key data (`cluster_cidrs_lpm_v4/v6`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClusterCidrDataIpv4 {
    pub source_ip: [u8; 4],                 // MAX_PREFIX_BITS = 32
} // LpmKey size = 8 B

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClusterCidrDataIpv6 {
    pub source_ip: [u8; 16],                // MAX_PREFIX_BITS = 128
} // LpmKey size = 20 B

/// 5-tuple return table entry (`gw_return_flows_{tcp,udp}_{v4,v6}`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatewayReturnFlowEntry {
    /// Immutable owner session ID; `BPF_NOEXIST` prevents cross-node hijack overwrite.
    pub router_session_id: u32,             // 0..4
    pub cluster_id: u32,                    // 4..8
    pub last_seen_seconds: u32,             // 8..12 (`bpf_ktime_get_coarse_ns() >> 30`)
    pub flags: u32,                         // 12..16 (TCP FIN/RST observation flags)
} // size = 16 B, align = 4

/// Regulatory audit event (`gateway_audit_ringbuf`, `EgressRingBuf` mode) — strictly 64 bytes (1 cache line).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditFlowEvent {
    pub timestamp_nanoseconds: u64,         // 0..8
    pub client_ip: [u8; 16],                // 8..24
    pub external_ip: [u8; 16],              // 24..40
    pub cluster_id: u32,                    // 40..44
    pub router_session_id: u32,             // 44..48
    pub client_port: u16,                   // 48..50
    pub external_port: u16,                 // 50..52
    pub protocol: u8,                       // 52..53
    pub address_family: u8,                 // 53..54
    pub event_kind: u8,                     // 54..55 (`1 = FlowNew`, `2 = FlowDestroy`)
    pub padding: [u8; 9],                   // 55..64
} // size = 64 B, align = 8
```

### 2.2 Gateway BPF マップ定義（`aya-ebpf` マップ仕様）

| マップ名 | `aya-ebpf` 型 | Key → Value | Max Entries | Flags | 書込 / 読取 / 削除ライフサイクル | メモリ目安 |
|---|---|---|---|---|---|---|
| `PT_SESSIONS` | `HashMap<u64, PlaintextSessionEntry>` | `u64 (data_session_id)` → `PlaintextSessionEntry` (32B) | `65,536` | `BPF_F_NO_PREALLOC \| BPF_F_RDONLY_PROG` | QUIC 確立・`REKEY_OFFER` で挿入（満杯時 `503` Fail-Close）、グレース後削除 / `eth0` ingress 読取専用 | ~2–6 MiB（実接続数比例） |
| `ROUTER_SESSIONS` | `HashMap<u32, RouterSessionEntry>` | `u32 (router_session_id)` → `RouterSessionEntry` (32B) | `65,536` | `BPF_F_NO_PREALLOC \| BPF_F_RDONLY_PROG` | 接続確立時に登録、`REKEY_ACK` 受信後に `active_data_session_id` 原子更新 / `gw-kern` egress 読取専用 | ~2–6 MiB（実接続数比例） |
| `CLUSTER_CIDRS_LPM_V4` | `LpmTrie<ClusterCidrDataIpv4, u32>` | `LpmKey<ClusterCidrDataIpv4>` (8B) → `u32 (cluster_id)` | `1,024` | `BPF_F_NO_PREALLOC \| BPF_F_RDONLY_PROG` | `EgressGateway` 読込時に `ClusterCidrSet<Verified>` のみ反映 / `eth0` ingress 読取専用 | < 100 KiB |
| `CLUSTER_CIDRS_LPM_V6` | `LpmTrie<ClusterCidrDataIpv6, u32>` | `LpmKey<ClusterCidrDataIpv6>` (20B) → `u32 (cluster_id)` | `1,024` | `BPF_F_NO_PREALLOC \| BPF_F_RDONLY_PROG` | 同上（IPv6 用） | < 128 KiB |
| `GW_RETURN_FLOWS_TCP_V4` | `LruHashMap<FlowTupleIpv4, GatewayReturnFlowEntry>` | `FlowTupleIpv4` (16B) → `GatewayReturnFlowEntry` (16B) | `2,097,152`（既定・`conntrack` の 2 倍） | 任意 `BPF_F_NO_COMMON_LRU` | 往路ヒット時書込 0、新規のみ **`BPF_NOEXIST`** 挿入、TCP FIN/RST 時能動削除 / 復路読取 | ~210–240 MiB |
| `GW_RETURN_FLOWS_TCP_V6` | `LruHashMap<FlowTupleIpv6, GatewayReturnFlowEntry>` | `FlowTupleIpv6` (40B) → `GatewayReturnFlowEntry` (16B) | 設定可（既定 `524,288`） | 任意 `BPF_F_NO_COMMON_LRU` | 同上（IPv6 TCP 用） | ~68–76 MiB |
| `GW_RETURN_FLOWS_UDP_V4` | `LruHashMap<FlowTupleIpv4, GatewayReturnFlowEntry>` | `FlowTupleIpv4` (16B) → `GatewayReturnFlowEntry` (16B) | `524,288`（`conntrack` の 1.5–2 倍） | 任意 `BPF_F_NO_COMMON_LRU` | 往路ヒット時書込 0、新規のみ **`BPF_NOEXIST`** 挿入 / 復路読取 | ~52–60 MiB |
| `GW_RETURN_FLOWS_UDP_V6` | `LruHashMap<FlowTupleIpv6, GatewayReturnFlowEntry>` | `FlowTupleIpv6` (40B) → `GatewayReturnFlowEntry` (16B) | 設定可（既定 `131,072`） | 任意 `BPF_F_NO_COMMON_LRU` | 同上（IPv6 UDP/ICMP 用） | ~17–19 MiB |
| `GATEWAY_METRICS` | `PerCpuHashMap<MetricsKey, MetricsValue>` | `MetricsKey` (4B) → `MetricsValue` (16B) | `256` | — | eBPF 出口 1 箇所で加算 / ユーザー空間で全コア合算して Prometheus 出力 | ~64 KiB |
| `GATEWAY_AUDIT_RINGBUF` | `RingBuf` | `AuditFlowEvent` (64B) | `4–16 MiB`（`EgressRingBuf` 有効時のみ） | — | eBPF `NEW`/`DESTROY` 書込（満杯時 `FailClosed` 可）/ ユーザー空間 OTLP・Syslog バッチ送出 | 0 B（無効時）〜 16 MiB |

- **Gateway BPF マップ合計（Dual-Stack 既定）**: 約 **350–400 MiB / Gateway Pod**（IPv4 Single-Stack 時は IPv6 マップ最小化で約 **260–300 MiB / Pod**；別枠のカーネル `nf_conntrack` 1M ~335 MiB と合わせてもベアメタル GW Pod 1〜2 GiB 予算内に収まる）。

### 2.3 Gateway ユーザー空間インメモリ構造（BPF マップと 1 対 1 同期）

- `ClusterTrustRegistry`: `EgressGateway` CRD ＋ CA `ConfigMap`（`data["ca.crt"]`）から構築する、クラスタ別独立 `RootCertStore` と `ClusterCidrSet<Verified>` の正本。
- `ActiveSessionTable`: `RouterSessionId` をキーに QUIC 接続・`RekeyTransaction<State>`・期限（`session_hard_deadline`）を管理し、`PT_SESSIONS` / `ROUTER_SESSIONS` へ同期する。
- `DrainCoordinator`: `DrainLifecycle<State>`（`Serving` → `Draining` → `Withdrawn` → `Released`）を駆動し、`active_flows == 0` 確認後にのみ BGP `/32` Withdraw を許可する。

---

## 3. 設計不変条件チェックリスト（Kani / L2A で検証）

1. **厳密サイズ & ゼロ暗黙パディング**: 上記全 `#[repr(C)]` 構造体に対し `const _: () = assert!(size_of::<T>() == ...)` と Kani 証明を置く。
2. **書込権限分離**: ユーザー空間のみが更新する 10 マップ（`ROUTER_RUNTIME_CONFIG`, `POD_POLICY_MAP_*`, `ROUTE_POLICY_LPM_*`, `GATEWAY_SLOTS_MAP`, `PT_SESSIONS`, `ROUTER_SESSIONS`, `CLUSTER_CIDRS_LPM_*`）すべてに `BPF_F_RDONLY_PROG` を付与する。
3. **所有者上書き防止**: `GW_RETURN_FLOWS_*` の新規挿入は必ず `BPF_NOEXIST` を用い、他セッションによる上書き試行は `DropReason::ReturnFlowHijack` で即ドロップする。
4. **確立済み書込ゼロ**: `GW_RETURN_FLOWS_*` の往路で既存エントリの `router_session_id` が一致した場合は `update_elem` を呼ばない。
5. **`REKEY` 非破壊**: `REKEY_DATA_SID_ACK` 時は `PT_SESSIONS` への新エントリ追加と `ROUTER_SESSIONS[router_session_id].active_data_session_id` の 1 箇所更新のみ行い、`GW_RETURN_FLOWS_*` は一切触らない。
