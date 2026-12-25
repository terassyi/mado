# Mado（窓）— Layer 0 デザイン（`mado-ebpf-common` ABI & `mado-proto` 純粋コア）

> 全体デザイン: [overview.md](overview.md) ｜ データパス設計: [datapath-and-ebpf.md](datapath-and-ebpf.md) ｜ 仕様正本: [../spec/datapath.md](../spec/datapath.md), [../spec/security-auth.md](../spec/security-auth.md), [../spec/operations.md](../spec/operations.md) ｜ 対象ステップ: `M0.4`, `M2.1`, `M2.2`, `M2.3`

Layer 0 は **I/O・非同期・システムコール依存ゼロ** の最下層であり、Kani・`rstest`・`proptest` で最速かつ網羅的に検証する。
Rust 識別子は [../development/code-style.md](../development/code-style.md) §7 に従い、独自省略のない **フルスペル** で統一する。

---

## 1. Cilium の抽象化メカニズムを Rust 型システムへ昇華する

C 言語（Cilium）がマクロ・`#ifdef`・生ポインタ・`int ret` で実現しているデータパス抽象化を、**ゼロコストな Rust 型システム（静的ディスパッチ＋単相化＋所有権）** へ置き換える。

| # | 抽象化対象 | Rust 型システムでの表現 | コンパイル時ガードレール |
|---|---|---|---|
| 1 | IPv4 / IPv6 共通化 | `trait IpFamily`（ZST `Ipv4` / `Ipv6` + 関連型） | 往路・復路・ポリシー判定を `<F: IpFamily>` で 1 回だけ記述し単相化。IPv4/IPv6 間の実装乖離を構造的に防ぐ。 |
| 2 | LPM トライのキー先頭レイアウト | `#[repr(C)] pub struct LpmKey<Data>` + `trait LpmPrefix` | `MAX_PREFIX_BITS` 関連定数で範囲外プレフィックス長を禁止。 |
| 3 | 正常転送 vs ドロップ結果 | `Result<ForwardAction, DropReason>` | 正常アクションとドロップ理由の混同を型で禁止。出口 1 箇所で Per-CPU メトリクス加算＋通知を強制。 |
| 4 | パケット書き換え後の再検証 | 所有権消費パーサ `PacketView<'a, F, Stage>` | `adjust_room` 等が `self` を move 消費し、書き換え前の古いポインタ参照をコンパイルエラー化。 |
| 5 | 経路・状態の静的切替 | ZST マーカー Trait（`TransportPath`, `RouterSlotMode`） | `Draining` 状態で新規フロー作成を呼べない構造を型で保証。不要分岐は LLVM が定数畳み込み消滅。 |
| 6 | BPF マップ操作の型安全性 | `FlowTable<F>`, `PolicyTable<F>`, `MetricsRecorder` Trait | eBPF 本番は `aya-ebpf` マップでゼロコスト実装、L1/Kani テスト時はインメモリ Fake に差し替え可能。 |

> **eBPF 制約**: `mado-ebpf` では動的ディスパッチ（`dyn Trait`）を禁止し、静的ディスパッチ＋`#[inline(always)]` のみ使用する。512 B スタック上限を守るため構造体は参照渡しを徹底する。

---

## 2. `mado-ebpf-common`（`#![no_std]`・外部依存ゼロ・ABI 契約）

全共有型は `#[repr(C)]`・`Copy`・`Clone`・暗黙パディングゼロ（明示 `padding` 必須）とし、コンパイル時サイズ／アライメントアサートと Kani 証明を付与する。

### 2.1 プロトコル定数

```rust
/// Standard Geneve (RFC 8926) header length with 12-byte DataSessionId option TLV (`ADR 0007`).
pub const GENEVE_HEADER_LENGTH: usize = 20;
/// Standard Geneve (RFC 8926) base header flags: Version = 0, Option Length = 3 (12 bytes).
pub const GENEVE_VERSION_AND_OPTION_LENGTH: u8 = 0x03;
/// IEEE EtherType for IPv4 inside Geneve (`RFC 8926 §3.4`).
pub const ETHERTYPE_IPV4: u16 = 0x0800;
/// IEEE EtherType for IPv6 inside Geneve (`RFC 8926 §3.4`).
pub const ETHERTYPE_IPV6: u16 = 0x86DD;
/// Geneve Option Class (`RFC 8926 §3.5` experimental range `0xFF00..=0xFFFF`; IANA FCFS registrable).
pub const GENEVE_OPTION_CLASS_MADO: u16 = 0xFF00;
/// Geneve Option Type for 64-bit `data_session_id` (Length = 2 -> 8 bytes).
pub const GENEVE_OPTION_TYPE_DATA_SESSION_ID: u8 = 0x01;
/// Standard QUIC / HTTP/3 / RFC 9484 tunnel UDP port (`spec: crds.md §1`).
pub const QUIC_TUNNEL_UDP_PORT: u16 = 4433;
/// Default Opt-Out Geneve (RFC 8926) UDP port (`spec: crds.md §1`, `ADR 0007`).
pub const DEFAULT_GENEVE_UDP_PORT: u16 = 6081;
/// Opt-Out reserved ephemeral source port base (`spec: datapath.md §3.1`, `RFC 8926 §3.3`).
pub const OPTOUT_SOURCE_PORT_BASE: u16 = 49_152;
/// Maximum power-of-two RSS entropy port count (`spec: datapath.md §3.1`).
pub const MAX_RSS_ENTROPY_PORTS: u16 = 16;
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
    type ClusterCidrKeyData: LpmPrefix;
}
```

### 2.3 共通 5-tuple & LPM キー構造体（Router / Gateway 共用）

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
} // size = 16 B

/// Canonicalized IPv6 5-tuple key (always ordered Client -> External for both directions).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowTupleIpv6 {
    pub client_ip: [u8; 16],        // 0..16
    pub external_ip: [u8; 16],      // 16..32
    pub client_port: u16,           // 32..34
    pub external_port: u16,         // 34..36
    pub protocol: u8,               // 36..37
    pub flags: u8,                  // 37..38
    pub padding: [u8; 2],           // 38..40
} // size = 40 B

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

/// Gateway cluster CIDR verification LPM data (`spec: datapath.md §4.1`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClusterCidrDataIpv4 {
    pub source_ip: [u8; 4],         // MAX_PREFIX_BITS = 32
} // LpmKey size = 8 B

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClusterCidrDataIpv6 {
    pub source_ip: [u8; 16],        // MAX_PREFIX_BITS = 128
} // LpmKey size = 20 B
```

### 2.4 エンドポイント・ポリシー・フロー・メトリクス構造体

```rust
/// Host netkit uRPF entry keyed by `interface_index` (`spec: operations.md §1`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PodEndpointIdentity {
    pub ipv4_address: [u8; 4],      // 0..4
    pub ipv6_address: [u8; 16],     // 4..20
    pub flags: u32,                 // 20..24 (HAS_IPV4 = 1 << 0, HAS_IPV6 = 1 << 1)
} // size = 24 B

/// Router local pod policy metadata keyed by client Pod IP (`spec: datapath.md §2.1`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PodEndpointInfo {
    pub policy_group_id: u32,       // 0..4
    pub pod_epoch: u32,             // 4..8
} // size = 8 B

/// Router LPM route policy value (`spec: datapath.md §1`, `crds.md §4.1`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutePolicyEntry {
    pub backend_pool_id: u32,       // 0..4 (0 = BLACKHOLE_POOL_ID)
    pub allowed_protocols: u8,      // 4..5 (bitmask: TCP/UDP/ICMP/ICMPv6)
    pub flags: u8,                  // 5..6 (DENY, PORT_FILTER_REQUIRED)
    pub padding: [u8; 2],           // 6..8
} // size = 8 B

/// Router `rt_flow_table` entry (`spec: datapath.md §1`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterFlowEntry {
    pub slot_index: u16,            // 0..2
    pub slot_generation: u16,       // 2..4
    pub policy_generation: u32,     // 4..8
    pub pod_epoch: u32,             // 8..12
    pub flags: u32,                 // 12..16
} // size = 16 B

/// Gateway 5-tuple return table entry (`BPF_NOEXIST` on insert; `spec: datapath.md §2.2`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatewayReturnFlowEntry {
    pub router_session_id: u32,     // 0..4
    pub cluster_id: u32,            // 4..8
    pub last_seen_seconds: u32,     // 8..12 (`bpf_ktime_get_coarse_ns() >> 30`)
    pub flags: u32,                 // 12..16 (TCP FIN/RST observation flags)
} // size = 16 B

/// Per-CPU unified metrics key (Cilium `metrics_key` style; `spec: operations.md §5`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetricsKey {
    pub reason: u8,                 // 0 = Forwarded, >0 = DropReason as u8
    pub direction: u8,              // TrafficDirection as u8
    pub padding: [u8; 2],
} // size = 4 B

/// Per-CPU unified metrics value (lock-free per-core counters).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetricsValue {
    pub packets: u64,               // 0..8
    pub bytes: u64,                 // 8..16
} // size = 16 B

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficDirection {
    PodToRouter = 1,
    RouterToGateway = 2,
    GatewayToExternal = 3,
    ExternalToGateway = 4,
    GatewayToRouter = 5,
    RouterToPod = 6,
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
    PlaintextSessionUnknown = 9,
    PlaintextPeerOrPortMismatch = 10,
    ClusterCidrSpoof = 11,
    ReturnFlowHijack = 12,
    ReturnTableFull = 13,
}
```

### 2.5 Plaintext Opt-Out 専用 & 2-Slot 更新専用構造体（コアから分離）

```rust
/// Gateway `pt_sessions[data_session_id]` entry — strictly 32 bytes (`spec: datapath.md §4.1`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlaintextSessionEntry {
    pub peer_ip: [u8; 16],          // 0..16 (IPv4 zero-padded in bytes 4..16)
    pub router_session_id: u32,     // 16..20 (invariant across 3-step HTTP/3 rekey)
    pub cluster_id: u32,            // 20..24
    pub base_port_shifted: u16,     // 24..26 (`base_port >> port_shift`)
    pub outer_address_family: u8,   // 26..27 (`AF_INET = 2`, `AF_INET6 = 10`)
    pub port_shift: u8,             // 27..28 (`0..=4`)
    pub flags: u32,                 // 28..32
} // size = 32 B, align = 4

/// Gateway `router_sessions[router_session_id]` indirection entry — strictly 32 bytes (`spec: operations.md §3.3`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterSessionEntry {
    pub active_data_session_id: u64, // 0..8
    pub peer_ip: [u8; 16],           // 8..24
    pub base_port: u16,              // 24..26
    pub port_mask: u16,              // 26..28 (`N - 1`)
    pub outer_address_family: u8,    // 28..29
    pub transport_mode: u8,          // 29..30 (1 = PlaintextOptOut, 2 = Encrypted)
    pub padding: [u8; 2],            // 30..32
} // size = 32 B

/// Host `router_state_map[0..1]` entry for 2-Slot zero-drop upgrade (`spec: operations.md §3.2`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterSlotState {
    pub interface_index: u32,       // 0..4
    pub upgrade_epoch: u32,         // 4..8
    pub flags: u32,                 // 8..12 (ACTIVE, DRAINING_NO_NEW_FLOWS)
} // size = 12 B
```

---

## 3. `mado-proto`（`#![forbid(unsafe_code)]`・純粋ロジック・ガードレール層）

### 3.1 Newtype・Two-Trait マーカ・Typestate

- **Newtype（私的コンストラクタ・フルスペル）**: `PodEpoch`, `PolicyGeneration`, `SlotIndex`, `SlotGeneration`, `DataSessionId`, `RouterSessionId`, `ClusterId`, `InterfaceIndex`, `RssEntropyPorts`（`{1, 2, 4, 8, 16}` 保証）, `OptOutBasePort`（`49152 + slot_index * N` アライメント＆`u16` 非溢れ保証）。
- **Two-Trait マーカ（tsumiki パターン）**: `Decoder<Source, Destination: DecodableFrom<Source>>` / `Encoder<Source, Encoded: EncodableTo<Source>>` により、許可された型ペアのみ変換可能にする（例: `VerifiedPlaintextSession -> PlaintextSessionEntry`、`[u8; 20] <-> GeneveSessionHeader`）。
- **Typestate 状態機械（すべて `self` move 消費・`PhantomData<State>` ZST）**:
  - `ClusterCidrSet<Unverified>` → `verify()` → `ClusterCidrSet<Verified>`（空配列・`/0` をコンパイル時／境界で遮断）
  - `ConnectIpSession<Idle>` → `open_stream()` → `ConnectIpSession<Open>` → `close()` → `ConnectIpSession<Closed>`（2 本目は `409 Conflict`）
  - `RekeyTransaction<Idle>` → `offer_new_session_id()` → `OfferSent` → `accept_acknowledgment()` → `Switched` → `expire_grace_period()` → `Completed`
  - `DrainLifecycle<Serving>` → `on_sigterm()` → `Draining` → `on_flows_zero()` → `Withdrawn` → `on_cooldown_elapsed()` → `Released`

### 3.2 純粋アルゴリズム & 拡張境界 Trait

- **対称 5-tuple ハッシュ**: `symmetric_flow_hash(&CanonicalFlowTuple) -> u32`（`proptest` + Kani で往路・復路一致を証明）。
- **`SlotAllocator`**: `allocate()` / `release(SlotIndex)` によるスロット再利用、複数 GW 分散 `LoadBalancerVip` 時の `N = 1` 自動縮退。
- **HRW シャーディング**: `rank_shards(node_key, shard_count)`（FNV-1a + SplitMix64、`S=4→5` 移動率 ~20%）。
- **ポリシーコンパイラ**: `EgressBackend` 上限 vs `EgressRoute` 合成（逸脱は `PolicyViolation` ＋ `BLACKHOLE_POOL_ID`）。
- **Mockable 境界 Trait（静的ディスパッチ既定）**: `Clock`, `RandomGenerator`, `IdentityProvider`, `GatewayEndpointResolver`, `TrustBundleSource`。
- **エラー設計**: 各モジュールごとに発生源 1:1 の細かい `thiserror` enum ＋ コンテキスト enum ＋ `pub type Result<T> = std::result::Result<T, Error>;`。

---

## 4. 検証計画（L0 / L1）

| 対象 | 検証手法 | 必須不変条件（`spec:`） |
|---|---|---|
| `mado-ebpf-common` 全構造体 | `const assert` + **Kani** | `PlaintextSessionEntry == 32B`, `RouterSessionEntry == 32B`, `FlowTupleIpv4 == 16B`, `FlowTupleIpv6 == 40B`, `GatewayReturnFlowEntry == 16B`, `MetricsValue == 16B`, 暗黙パディング 0（`spec: datapath.md §4.1`） |
| ワイヤ・対称ハッシュ・予約帯ポート | `rstest` + `proptest` + **Kani** | 往復対称性、`u16` 非溢れ、`(base_port & (N-1)) == 0`、任意入力デコード無パニック（`spec: datapath.md §3.1`） |
| クラスタ CIDR・ポリシーコンパイラ | `rstest` + **Kani** | 空配列・`/0`・上限超過が絶対に `Ok` にならない、Multi-Pool 複数 CIDR 通過（`spec: datapath.md §4.1`, `crds.md §4.1`） |
| HRW・Typestate・UDS 境界検証 | `rstest` | `S=4→5` 移動率 ~20%、2 本目 `CONNECT-IP` `409`、UDS gRPC 非信頼入力バリデーション拒否（`spec: datapath.md §4.3`, `operations.md §1–3`） |
