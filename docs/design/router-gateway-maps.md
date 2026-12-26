# Mado（窓）— Router BPF マップ & Gateway Rust テーブル詳細設計（v0.1.0）

> 全体デザイン: [overview.md](overview.md) ｜ Layer 0 型システム: [abi-and-proto.md](abi-and-proto.md) ｜ パイプライン設計: [datapath-and-ebpf.md](datapath-and-ebpf.md) ｜ 仕様正本: [../spec/datapath.md](../spec/datapath.md), [../spec/operations.md](../spec/operations.md) ｜ ADR: [0008](../development/architecture-decisions/0008-encrypted-only-rfc9484-and-remove-plaintext-optout.md)

v0.1.0 ではデータプレーンを 100% 純粋な RFC 9484 `CONNECT-IP` QUIC へ一本化し、Geneve Opt-Out 高速パス（ADR 0007）は v0.2+ 拡張へ切り出す（ADR 0008）。
そのため v0.1.0 では **Router 側にパケット無改変 BPF マップ基盤** を置き、**Gateway 側は eBPF / `CAP_BPF` ゼロの純粋 Rust ユーザー空間データ構造**（v0.2+ でカーネル高速パスへ差し替え可能な Trait 境界付き）として定義する。

---

## 0. 共通データ構造（`mado-ebpf-common`）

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

v0.1.0 の `mado-router` eBPF（`mado-in` TCX ingress）はパケット無改変の高速ポリシーガードとして動作し、同時に v0.2+ の Geneve ENCAP 追加に向けた BPF 基盤を確立する。

### 1.1 Router BPF 共有構造体

```rust
/// Single-element runtime configuration (`router_runtime_config[0]`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterRuntimeConfig {
    pub policy_generation: u32,             // 0..4 (incremented only on policy change -> 0 ms revoke)
    pub draining_flag: u32,                 // 4..8 (non-zero => DRAINING_NO_NEW_FLOWS)
    pub default_rate_limit_per_second: u32, // 8..12 (default 200)
    pub flags: u32,                         // 12..16
} // size = 16 B, align = 4

/// Local pod metadata synced from `mado-node-agent` via UDS (`pod_policy_map_v4/v6`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PodEndpointInfo {
    pub policy_group_id: u32,               // 0..4
    pub pod_epoch: u32,                     // 4..8 (monotonic bump on attach/detach/RTM_DELLINK)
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
    pub backend_pool_id: u32,               // 0..4 (`0 = BLACKHOLE_POOL_ID` -> immediate TCX_DROP)
    pub allowed_protocols: u8,              // 4..5 (bitmask: TCP/UDP/ICMP/ICMPv6)
    pub flags: u8,                          // 5..6 (DENY, PORT_FILTER_REQUIRED)
    pub padding: [u8; 2],                   // 6..8
} // size = 8 B, align = 4

/// Flow-First cache & return verification entry (`rt_flow_table_v4/v6`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterFlowEntry {
    pub backend_pool_id: u32,               // 0..4
    pub policy_generation: u32,             // 4..8
    pub pod_epoch: u32,                     // 8..12
    pub flags: u32,                         // 12..16
} // size = 16 B, align = 4

/// Lock-free 1-second epoch rate quota bucket (`pod_rate_quota_map`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateQuotaBucket {
    pub epoch_second: u64,                  // 0..8 (`bpf_ktime_get_coarse_ns() >> 30`)
    pub flow_count: u32,                    // 8..12
    pub padding: u32,                       // 12..16
} // size = 16 B, align = 8
```

### 1.2 Router BPF マップ一覧（メモリ試算）

| マップ名 | BPF Type | Key → Value | Max Entries | Flags | 更新者 / 読取者 | 概算 RAM |
|---|---|---|---|---|---|---:|
| `ROUTER_RUNTIME_CONFIG` | `Array` | `u32 (0)` → `RouterRuntimeConfig` (16B) | `1` | `BPF_F_RDONLY_PROG` | 制御面書 / eBPF 読 | < 1 KiB |
| `POD_POLICY_MAP_V4` / `_V6` | `HashMap` | `[u8; 4]`/`[u8; 16]` → `PodEndpointInfo` (8B) | `4,096` | `NO_PREALLOC \| RDONLY_PROG` | UDS 同期書 / eBPF・ユーザー空間読 | ~200 KiB |
| `ROUTE_POLICY_LPM_V4` / `_V6` | `LpmTrie` | `LpmKey<RoutePolicyData*>` → `RoutePolicyEntry` (8B) | `16,384` | `NO_PREALLOC \| RDONLY_PROG` | Reconcile 書 / eBPF 読 | ~2 MiB |
| `RT_FLOW_TABLE_V4` / `_V6` | `LruHashMap` | `FlowTupleIpv4/Ipv6` → `RouterFlowEntry` (16B) | `32,768`（最大 `131,072`） | — | eBPF 読書 / ユーザー空間戻り検証・5s 監視 | ~5–20 MiB |
| `POD_RATE_QUOTA_MAP` | `HashMap` | `u32` → `RateQuotaBucket` (16B) | `4,096` | `NO_PREALLOC` | eBPF 読書 | ~256 KiB |
| `ROUTER_METRICS` | `PerCpuHashMap` | `MetricsKey` (4B) → `MetricsValue` (16B) | `256` | — | eBPF 書 / Prometheus 集計 | ~64 KiB |
| `ROUTER_DROP_EVENTS` | `RingBuf` | `DropNotification` | `256 KiB` | — | eBPF 書 / `madoctl trace` 読 | 256 KiB |

- **Router ユーザー空間側**: HRW シャード内 GW への `quinn::Connection` プール、フロー単位 GW 割当マップ、MSS Clamping、RFC 9293 TCP RST 合成、戻りパケットの `RT_FLOW_TABLE` + `POD_POLICY_MAP` 照合を保持。

---

## 2. `mado-gateway` データ構造（v0.1.0: eBPF ゼロ・メモリ安全な Rust ユーザー空間）

v0.1.0 の `mado-gateway` は `aya` / `aya-ebpf` / `CAP_BPF` を持たず、全テーブルをメモリ安全な Rust ユーザー空間で管理する（v0.2+ で Geneve 高速パスを追加できるよう Trait 境界で隔離）。

### 2.1 Gateway ユーザー空間テーブル & Trait 境界

```rust
/// Return flow entry bound strictly to a single authenticated QUIC `router_session_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatewayReturnFlowEntry {
    pub router_session_id: RouterSessionId,
    pub cluster_id: ClusterId,
    pub last_seen_monotonic_seconds: u64,
    pub tcp_fin_or_rst_observed: bool,
}

/// Mockable & v0.2-extensible return flow table boundary (`spec: datapath.md §2.2`).
pub trait ReturnFlowTablePort<F: IpFamily> {
    /// Registers a new flow strictly with `insert_if_absent` semantics.
    /// Returns `Err(ReturnFlowError::HijackAttempt)` if already owned by a different `router_session_id`.
    fn insert_if_absent(
        &self,
        tuple: &F::FlowTuple,
        entry: GatewayReturnFlowEntry,
    ) -> Result<(), ReturnFlowError>;

    /// Looks up the owning session for a return packet (including ICMP/ICMPv6 Error embedded tuple).
    fn lookup(&self, tuple: &F::FlowTuple) -> Option<GatewayReturnFlowEntry>;

    /// Actively removes a flow upon observing TCP FIN/RST or strict TTL expiration.
    fn remove(&self, tuple: &F::FlowTuple);
}
```

### 2.2 Gateway テーブル一覧（メモリ試算）

| テーブル名 | 実装型（v0.1.0） | Key → Value | Max Entries | 不変条件 | 概算 RAM |
|---|---|---|---|---|---:|
| `gw_return_flows_tcp_v4` / `_v6` | シャード化 Rust HashMap | `FlowTupleIpv4/Ipv6` → `GatewayReturnFlowEntry` | `2,097,152`（`conntrack` の 2 倍） | `insert_if_absent`（上書きハイジャック拒否）、TCP FIN/RST 能動削除、追い出し時 `evictions_total++` | ~220 MiB |
| `gw_return_flows_udp_v4` / `_v6` | シャード化 Rust HashMap | `FlowTupleIpv4/Ipv6` → `GatewayReturnFlowEntry` | `524,288`（`conntrack` の 1.5〜2 倍） | 同上 + 厳密 TTL 回収 | ~60 MiB |
| `active_quic_sessions` | シャード化 Rust HashMap | `RouterSessionId` → `AuthenticatedQuicSession` | `65,536` | TLS 1.3 認証済み `ClusterCidrSet<Verified>` へ 1:1 拘束。2-Slot 旧/新 Router を自然に別セッション収容 | ~20–50 MiB |
| `userspace_flow_audit_queue` | 有界チャネル（`UserspaceFlowEvents` 有効時） | `AuditFlowEvent` (`FlowNew` / `FlowDestroy`) | 設定可能 | 満杯時 `DropAndAlert` または `FailClosed`（規制環境で `NEW`+`DESTROY` 保全） | 数 MiB |

---

## 3. 不変条件サマリ（v0.1.0 設計 & v0.2+ 拡張性）

1. **所有権ハイジャック禁止**: `GatewayReturnFlowTable::insert_if_absent` により、別 `router_session_id` による既存 5-tuple 上書きを構造的に拒否し `mado_gateway_return_flow_hijack_drops_total` を計上する。
2. **2-Slot 無停止 Router 更新の自然収容**: 旧 Router と新 Router が別 `RouterSessionId` の QUIC 接続として同時アクティブになるだけで、5-tuple 戻り表が既存フローを旧 Router、新規フローを新 Router へ確実に返送する。
3. **v0.2+ Geneve 高速パスへの拡張境界**: Router 側 BPF マップ（`RT_FLOW_TABLE` / `ROUTE_POLICY_LPM` / `POD_POLICY_MAP`）は v0.1.0 で確立済み、Gateway 側は `ReturnFlowTablePort` Trait 越しに分離されているため、v0.2+ で ADR 0007 の Geneve 高速パスを段階追加できる。
