# Mado（窓）— Layer 0 デザイン（`mado-ebpf-common` ABI & `mado-proto` 純粋コア）

> 全体デザイン: [overview.md](overview.md) ｜ データパス設計: [datapath-and-ebpf.md](datapath-and-ebpf.md) ｜ 仕様正本: [../spec/datapath.md](../spec/datapath.md), [../spec/security-auth.md](../spec/security-auth.md), [../spec/operations.md](../spec/operations.md) ｜ ADR: [0008](../development/architecture-decisions/0008-encrypted-only-rfc9484-and-remove-plaintext-optout.md) ｜ 対象ステップ: `M0.4`, `M2.1`, `M2.2`, `M2.3`

Layer 0 は **I/O・非同期・システムコール依存ゼロ** の最下層であり、Kani・`rstest`・`proptest` で最速かつ網羅的に検証する。
Rust 識別子は [../development/code-style.md](../development/code-style.md) §7 に従い、独自省略のない **フルスペル** で統一する。
`PlaintextOptOut` の廃止（ADR 0008）により、`mado-ebpf-common` は **Host（`mado-node-agent`）と Router（`mado-router`）のパケット無改変 eBPF 2 本** が共有する最小 ABI に集約される（`mado-gateway` は eBPF 不使用）。

---

## 1. Cilium の抽象化メカニズムを Rust 型システムへ昇華する

C 言語（Cilium）がマクロ・`#ifdef`・生ポインタ・`int ret` で実現しているデータパス抽象化を、**ゼロコストな Rust 型システム（静的ディスパッチ＋単相化＋所有権）** へ置き換える。

| # | 抽象化対象 | Rust 型システムでの表現 | コンパイル時ガードレール |
|---|---|---|---|
| 1 | IPv4 / IPv6 共通化 | `trait IpFamily`（ZST `Ipv4` / `Ipv6` + 関連型） | ポリシー判定・フロー照合を `<F: IpFamily>` で 1 回だけ記述し単相化。IPv4/IPv6 間の実装乖離を構造的に防ぐ。 |
| 2 | LPM トライのキー先頭レイアウト | `#[repr(C)] pub struct LpmKey<Data>` + `trait LpmPrefix` | `MAX_PREFIX_BITS` 関連定数で範囲外プレフィックス長を禁止。 |
| 3 | 正常通過 vs ドロップ結果 | `Result<ForwardAction, DropReason>` | 正常アクションとドロップ理由の混同を型で禁止。出口 1 箇所で Per-CPU メトリクス加算＋通知を強制。 |
| 4 | 経路・状態の静的切替 | ZST マーカー Trait（`RouterSlotMode`） | `Draining` 状態で新規フロー作成を呼べない構造を型で保証。不要分岐は LLVM が定数畳み込み消滅。 |
| 5 | BPF マップ操作の型安全性 | `FlowTable<F>`, `PolicyLookup<F>`, `MetricsRecorder` Trait | eBPF 本番は `aya-ebpf` マップでゼロコスト実装、L1/Kani テスト時はインメモリ Fake に差し替え可能。 |

> **eBPF 制約**: `mado-ebpf` では動的ディスパッチ（`dyn Trait`）を禁止し、静的ディスパッチ＋`#[inline(always)]` のみ使用する。512 B スタック上限を守るため構造体は参照渡しを徹底する。またパケット改変（`bpf_skb_adjust_room` 等）を一切行わない。

---

## 2. `mado-ebpf-common`（`#![no_std]`・外部依存ゼロ・ABI 契約）

全共有型は `#[repr(C)]`・`Copy`・`Clone`・暗黙パディングゼロ（明示 `padding` 必須）とし、コンパイル時サイズ／アライメントアサートと Kani 証明を付与する。

### 2.1 プロトコル定数

```rust
/// Standard QUIC / HTTP/3 / RFC 9484 CONNECT-IP UDP port (`spec: crds.md §1`).
pub const QUIC_TUNNEL_UDP_PORT: u16 = 4433;
/// Policy blackhole sentinel pool identifier (`spec: datapath.md §1`).
pub const BLACKHOLE_POOL_ID: u32 = 0;
```

### 2.2 `IpFamily` 抽象とジェネリック `LpmKey<Data>`

```rust
/// Generic Linux `BPF_MAP_TYPE_LPM_TRIE` key layout (`prefix_length` followed by key bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LpmKey<Data> {
    pub prefix_length: u32,
    pub data: Data,
}

/// Compile-time prefix bound for LPM keys.
pub trait LpmPrefix: Copy {
    const MAX_PREFIX_BITS: u32;
}

/// Zero-sized marker for IPv4 datapath specialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4;

/// Zero-sized marker for IPv6 datapath specialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6;

/// Zero-cost abstraction unifying IPv4 and IPv6 datapath logic via monomorphization.
pub trait IpFamily: Copy + 'static {
    const ADDRESS_FAMILY: u8;
    type Address: Copy + Eq;
    type FlowTuple: Copy + Eq;
    type RoutePolicyKeyData: LpmPrefix;
}
```

### 2.3 共通 5-tuple & LPM キー構造体

```rust
/// Canonicalized IPv4 5-tuple key (always ordered Client -> External for both directions).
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

/// Canonicalized IPv6 5-tuple key (always ordered Client -> External for both directions).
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

/// Router single-lookup LPM data: fixed `policy_group_id` (32 bits) + destination IP prefix.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutePolicyDataIpv4 {
    pub policy_group_id: u32,       // fixed 32 bits
    pub destination_ip: [u8; 4],    // variable 0..=32 bits -> MAX_PREFIX_BITS = 64
} // LpmKey size = 12 B

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutePolicyDataIpv6 {
    pub policy_group_id: u32,       // fixed 32 bits
    pub destination_ip: [u8; 16],   // variable 0..=128 bits -> MAX_PREFIX_BITS = 160
} // LpmKey size = 24 B
```

### 2.4 Host / Router エンドポイント・ポリシー・フロー・メトリクス構造体

```rust
/// Host netkit uRPF entry keyed by `interface_index` (`spec: operations.md §1`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PodEndpointIdentity {
    pub ipv4_address: [u8; 4],      // 0..4
    pub ipv6_address: [u8; 16],     // 4..20
    pub flags: u32,                 // 20..24 (HAS_IPV4 = 1 << 0, HAS_IPV6 = 1 << 1)
} // size = 24 B, align = 4

/// Host `router_state_map[0..1]` entry for 2-Slot zero-drop upgrade (`spec: operations.md §3.2`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterSlotState {
    pub interface_index: u32,       // 0..4
    pub upgrade_epoch: u32,         // 4..8
    pub flags: u32,                 // 8..12 (ACTIVE, DRAINING_NO_NEW_FLOWS)
} // size = 12 B, align = 4

/// Router runtime config (`router_runtime_config[0]`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterRuntimeConfig {
    pub policy_generation: u32,             // 0..4
    pub draining_flag: u32,                 // 4..8
    pub default_rate_limit_per_second: u32, // 8..12
    pub flags: u32,                         // 12..16
} // size = 16 B, align = 4

/// Router local pod policy metadata keyed by client Pod IP (`spec: datapath.md §2.1`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PodEndpointInfo {
    pub policy_group_id: u32,       // 0..4
    pub pod_epoch: u32,             // 4..8
} // size = 8 B, align = 4

/// Router LPM route policy value (`spec: datapath.md §1`, `crds.md §4.1`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutePolicyEntry {
    pub backend_pool_id: u32,       // 0..4 (0 = BLACKHOLE_POOL_ID)
    pub allowed_protocols: u8,      // 4..5 (bitmask: TCP/UDP/ICMP/ICMPv6)
    pub flags: u8,                  // 5..6 (DENY, PORT_FILTER_REQUIRED)
    pub padding: [u8; 2],           // 6..8
} // size = 8 B, align = 4

/// Router `rt_flow_table` entry (`spec: datapath.md §1`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterFlowEntry {
    pub backend_pool_id: u32,       // 0..4
    pub policy_generation: u32,     // 4..8
    pub pod_epoch: u32,             // 8..12
    pub flags: u32,                 // 12..16
} // size = 16 B, align = 4

/// Lock-free 1-second epoch rate quota bucket (`spec: datapath.md §1`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateQuotaBucket {
    pub epoch_second: u64,          // 0..8 (`bpf_ktime_get_coarse_ns() >> 30`)
    pub flow_count: u32,            // 8..12
    pub padding: u32,               // 12..16
} // size = 16 B, align = 8

/// Per-CPU unified metrics key (Cilium `metrics_key` style; `spec: operations.md §5`).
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

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficDirection {
    PodToRouter = 1,
    RouterToGateway = 2,
    GatewayToRouter = 3,
    RouterToPod = 4,
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    MalformedPacket = 1,
    UrpfMismatch = 2,
    PolicyBlackhole = 3,
    RateQuotaExceeded = 4,
    DrainingNoNewFlows = 5,
    ReturnFlowMismatch = 6,
    PodEpochMismatch = 7,
    PolicyGenerationMismatch = 8,
    ClusterCidrSpoof = 9,
    ReturnFlowHijack = 10,
    ReturnTableFull = 11,
}
```

---

## 3. `mado-proto`（`#![forbid(unsafe_code)]`・純粋ロジック・ガードレール層）

### 3.1 Newtype・Two-Trait マーカ・Typestate

- **Newtype（私的コンストラクタ・フルスペル）**: `PodEpoch`, `PolicyGeneration`, `RouterSessionId`, `ClusterId`, `InterfaceIndex`, `BackendPoolId`, `ClusterName`, `NodeName`。
- **Two-Trait マーカ（tsumiki パターン）**: `Decoder<Source, Destination: DecodableFrom<Source>>` / `Encoder<Source, Encoded: EncodableTo<Source>>` により、許可された型ペアのみ変換可能にする（例: Protobuf 生成型 → ドメイン型、L3 IPv4/IPv6 パケットヘッダパース → `CanonicalFlowTuple`）。
- **Typestate 状態機械（すべて `self` move 消費・`PhantomData<State>` ZST）**:
  - `ClusterCidrSet<Unverified>` → `verify()` → `ClusterCidrSet<Verified>`（空配列・`/0` をコンパイル時／境界で遮断）
  - `ConnectIpSession<Idle>` → `open_stream()` → `ConnectIpSession<Open>` → `close()` → `ConnectIpSession<Closed>`（2 本目は `409 Conflict`）
  - `DrainLifecycle<Serving>` → `on_sigterm()` → `Draining` → `on_flows_zero()` → `Withdrawn` → `on_cooldown_elapsed()` → `Released`

### 3.2 純粋アルゴリズム & 拡張境界 Trait

- **L3 パケット正規化 & ICMP Error 抽出**: IPv4/IPv6 パケットおよび ICMP/ICMPv6 Error 埋め込みパケットから `CanonicalFlowTuple`（Client → External 固定順序）を無パニック抽出、TCP SYN MSS Clamping、RFC 9293 TCP RST 合成。
- **HRW シャーディング**: `rank_shards(node_key, shard_count)`（FNV-1a + SplitMix64、`S=4→5` 移動率 ~20%）。
- **ポリシーコンパイラ**: `EgressBackend` 上限 vs `EgressRoute` 合成（逸脱は `PolicyViolation` ＋ `BLACKHOLE_POOL_ID`）。
- **Mockable 境界 Trait（静的ディスパッチ既定）**: `Clock`, `RandomGenerator`, `IdentityProvider`, `GatewayEndpointResolver`, `TrustBundleSource`, `BgpSpeakerPort`。
- **エラー設計**: 各モジュールごとに発生源 1:1 の細かい `thiserror` enum ＋ コンテキスト enum ＋ `pub type Result<T> = std::result::Result<T, Error>;`。

---

## 4. 検証計画（L0 / L1）

| 対象 | 検証手法 | 必須不変条件（`spec:`） |
|---|---|---|
| `mado-ebpf-common` 全構造体 | `const assert` + **Kani** | `FlowTupleIpv4 == 16B`, `FlowTupleIpv6 == 40B`, `RouterFlowEntry == 16B`, `PodEndpointIdentity == 24B`, `MetricsValue == 16B`, 暗黙パディング 0 |
| L3 パーサ・ICMP Error・MSS/RST | `rstest` + `proptest` + **Kani** | 任意バイト入力での無パニック、往路/復路 5-tuple 正規化一致、ICMP Error 埋め込み 5-tuple 正確抽出 |
| クラスタ CIDR・ポリシーコンパイラ | `rstest` + **Kani** | 空配列・`/0`・上限超過が絶対に `Ok` にならない、Multi-Pool 複数 CIDR 通過（`spec: datapath.md §3.1`, `crds.md §4.1`） |
| HRW・Typestate・UDS 境界検証 | `rstest` | `S=4→5` 移動率 ~20%、2 本目 `CONNECT-IP` `409`、UDS gRPC 非信頼入力バリデーション拒否（`spec: datapath.md §3.2`, `operations.md §1–3`） |
