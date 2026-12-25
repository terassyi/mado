# Mado（窓）— データパス & eBPF デザイン（BPF マップ設計 & Rust 型パイプライン）

> 全体デザイン: [overview.md](overview.md) ｜ Layer 0 ABI: [abi-and-proto.md](abi-and-proto.md) ｜ Router/GW マップ・構造体詳細: [router-gateway-maps.md](router-gateway-maps.md) ｜ 仕様正本: [../spec/datapath.md](../spec/datapath.md), [../spec/operations.md](../spec/operations.md) ｜ 対象ステップ: `M0.2`, `M3.2`, `M4.1`–`M4.5`

本ドキュメントは、Linux &ge; 6.7（`netkit L3` + `BPF_NETKIT_PEER` + `TCX`）上の全 BPF マップ定義と、Cilium の抽象化思想を Rust の型システム（`IpFamily`, `PacketView`, `Result<ForwardAction, DropReason>`, 型付きマップ Trait）へ落とし込んだ eBPF パイプライン設計を定義する。

---

## 0. ビルド & ロード方式（AOT 専用・実行時動的コンパイル禁止）

- **100% 事前 AOT コンパイル**: `mado-ebpf` はビルド時（`cargo xtask build-ebpf`）に BPF ELF へ事前コンパイルし、静的 Rust バイナリへ組み込む。コンテナへの `clang` / `llvm` / カーネルヘッダ同梱および実行時動的コンパイルは **禁止** とする（`readOnlyRootFilesystem: true` の最小イメージを維持）。
- **設定の注入は 2 手段のみ**:
  1. **起動時固定値**（例: `eth0` / `gw-kern` の `ifindex`、IPv4/IPv6 有効フラグ）: `aya` の `EbpfLoader::set_global()`（`.rodata` グローバル定数パッチ）でロード直前に注入し、BPF ベリファイアの定数伝播・デッドコード除去を活用する。
  2. **実行時変更値**（例: `policy_generation`, `draining_flag`, レート制限）: `ROUTER_RUNTIME_CONFIG`（1 要素の `ARRAY`、`BPF_F_RDONLY_PROG`）をユーザー空間から更新する。

---

## 1. 全 BPF マップ設計一覧（型・フラグ・所有権・ピン留め）

Cilium の BPF マップ設計ベストプラクティスを取り入れ、以下 4 原則を全マップに適用する：
1. **読み取り専用保護（`BPF_F_RDONLY_PROG`）**: ユーザー空間のみが更新し eBPF は読むだけのマップに必ず付与し、カーネルレベルで eBPF からの誤書込を防ぐ。
2. **遅延割当（`BPF_F_NO_PREALLOC`）**: `LPM_TRIE`（カーネル必須）およびスパースな設定・エンドポイントマップに付与して無駄な初期メモリ確保を防ぐ。
3. **Per-CPU ロックレス集計（`BPF_MAP_TYPE_PERCPU_HASH`）**: すべての転送・ドロップ統計を 1 枚の Per-CPU マップ（`MetricsKey` → `MetricsValue`）へ集約し、マルチコアのアトミック競合をゼロにする。
4. **O(1) 固定配列（`BPF_MAP_TYPE_ARRAY`）**: ランタイム設定・2-Slot 状態など 1〜2 要素のテーブルはハッシュ不要の配列にする。

### 1.1 Host 側マップ（所有者: `mado-node-agent`、bpffs ピン留め `/sys/fs/bpf/mado/agent/`）

| マップ名 | BPF Map Type | Key → Value | Max Entries | Flags | 書込者 / 読取者 | 役割 |
|---|---|---|---|---|---|---|
| `client_urpf_map` | `HASH` | `u32 (InterfaceIndex)` → `PodEndpointIdentity` (24B) | `4,096` | `NO_PREALLOC \| RDONLY_PROG` | Agent 書 / `netkit_peer` 読 | Pod 静的 uRPF（Source IP Lock、`ifindex` CAS 削除） |
| `router_state_map` | `ARRAY` | `u32 (0=active, 1=draining)` → `RouterSlotState` (12B) | `2` | `RDONLY_PROG` | Agent 書 / `netkit_peer` 読 | 2-Slot 無停止 Router 更新（定常時 `draining == 0` は追加参照 0） |
| `client_router_pin_map` | `LRU_HASH` | `FlowTupleIpv4/Ipv6` → `u32 (upgrade_epoch)` | `16,384`（動的） | 動的作成・解放 | `netkit_peer` 読書 | Router 更新窓中のみ確保（**定常 RAM 0 B**） |
| `agent_metrics` | `PERCPU_HASH` | `MetricsKey` (4B) → `MetricsValue` (16B) | `256` | — | `netkit_peer` 書 / Agent 集計 | Host 側 uRPF ドロップ・転送統計 |

### 1.2 Router 側マップ（所有者: `mado-router`、Pod 閉域 netns）

| マップ名 | BPF Map Type | Key → Value | Max Entries | Flags | 書込者 / 読取者 | 役割 |
|---|---|---|---|---|---|---|
| `router_runtime_config` | `ARRAY` | `u32 (0)` → `RouterRuntimeConfig` (`policy_gen`, `draining_flag`) | `1` | `RDONLY_PROG` | Router 書 / TCX 読 | 緊急遮断 `policy_generation++`・`DRAINING_NO_NEW_FLOWS` 判定 |
| `pod_policy_map_v4` / `_v6` | `HASH` | `[u8; 4]` / `[u8; 16]` → `PodEndpointInfo` (8B) | `4,096` | `NO_PREALLOC \| RDONLY_PROG` | Router 書（UDS 同期）/ TCX 読 | L1d 常駐の `(policy_group_id, pod_epoch)` 解決 |
| `route_policy_lpm_v4` / `_v6` | `LPM_TRIE` | `LpmKey<RoutePolicyDataIpv4/Ipv6>` → `RoutePolicyEntry` (8B) | `16,384` | `NO_PREALLOC \| RDONLY_PROG` | Router 書 / TCX 読 | `(policy_group_id, dst_cidr)` を 1 回引きで解決 |
| `rt_flow_table_v4` / `_v6` | `LRU_HASH` | `FlowTupleIpv4` (16B) / `FlowTupleIpv6` (40B) → `RouterFlowEntry` (16B) | `32,768`（最大 `131,072`） | — | TCX 読書 / Router 5s 占有監視 | Flow-First キャッシュ & 戻り厳格検証（`policy_gen` + `pod_epoch`） |
| `pod_rate_quota_map` | `HASH` | `u32 (pod_key)` → `RateQuotaBucket` (`epoch_sec`, `count`) | `4,096` | `NO_PREALLOC` | TCX 読書 | ロックフリー 1 秒エポック `newFlowsPerSecPerPod` |
| `gateway_slots_map` | `ARRAY` | `u32 (slot_index)` → `GatewaySlotTarget` | `256` | `RDONLY_PROG` | Router 書 / TCX 読 | HRW シャード内 GW 宛先・`data_session_id`・`base_port` |
| `router_metrics` | `PERCPU_HASH` | `MetricsKey` (4B) → `MetricsValue` (16B) | `256` | — | TCX 書 / Router 集計 | Router 転送・ドロップ統計 |
| `router_drop_events` | `RINGBUF` | `DropNotification` | `256 KiB` | — | TCX 書 / Router・`madoctl trace` 読 | ドロップイベント即時通知 |

### 1.3 Gateway 側マップ（所有者: `mado-gateway`、Pod 閉域 netns）

| マップ名 | BPF Map Type | Key → Value | Max Entries | Flags | 書込者 / 読取者 | 役割 |
|---|---|---|---|---|---|---|
| `pt_sessions` | `HASH` | `u64 (data_session_id)` → `PlaintextSessionEntry` (32B) | `65,536` | `NO_PREALLOC \| RDONLY_PROG` | GW 書 / `eth0` ingress 読 | Opt-Out 送信元 IP・ポート帯・`cluster_id` 検証（満杯時 Fail-Close `503`） |
| `router_sessions` | `HASH` | `u32 (router_session_id)` → `RouterSessionEntry` (32B) | `65,536` | `NO_PREALLOC \| RDONLY_PROG` | GW 書 / `gw-kern` egress 読 | 3 ステップ HTTP/3 `REKEY` 用の 1 段間接参照（5-tuple 表書き換え 0） |
| `cluster_cidrs_lpm_v4` / `_v6` | `LPM_TRIE` | `LpmKey<ClusterCidrDataIpv4/Ipv6>` → `u32 (cluster_id)` | `1,024` | `NO_PREALLOC \| RDONLY_PROG` | GW 書 / `eth0` ingress 読 | クラスタ単位 `allowedClusterCIDRs` 検証（Multi-Pool 複数 CIDR 対応） |
| `gw_return_flows_tcp_v4` / `_v6` | `LRU_HASH` | `FlowTupleIpv4/Ipv6` → `GatewayReturnFlowEntry` (16B) | `2,097,152`（`conntrack` の 2 倍） | 任意 `NO_COMMON_LRU` | TCX 読書（新規 **`BPF_NOEXIST`** + FIN/RST 削除） | TCP 5-tuple 戻り表（既存ヒット時書込 0） |
| `gw_return_flows_udp_v4` / `_v6` | `LRU_HASH` | `FlowTupleIpv4/Ipv6` → `GatewayReturnFlowEntry` (16B) | `524,288`（`conntrack` の 1.5–2 倍） | 任意 `NO_COMMON_LRU` | TCX 読書（新規 **`BPF_NOEXIST`**） | UDP / ICMP 5-tuple 戻り表 |
| `gateway_metrics` | `PERCPU_HASH` | `MetricsKey` (4B) → `MetricsValue` (16B) | `256` | — | TCX 書 / GW 集計 | Gateway 転送・ドロップ・追い出し統計 |
| `gateway_audit_ringbuf` | `RINGBUF` | `AuditFlowEvent` (`NEW` / `DESTROY`) | 設定可能（例: `4–16 MiB`） | — | TCX 書 / GW OTLP・Syslog バッチ送出 | 規制クラスタ向け `EgressRingBuf`（満杯時 `FailClosed` 可） |

---

## 2. Rust 型システムによる eBPF パイプライン設計

### 2.1 型付きデータパス境界 Trait（テスト容易性＋ゼロコスト単相化）

eBPF プログラム本体（`aya-ebpf`）のロジックは、具体的な BPF マップグローバル変数を直接叩かず、以下の静的ディスパッチ Trait を通して記述する。

```rust
/// Result of packet classification and forwarding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardAction {
    Pass,
    Redirect { interface_index: u32 },
    RedirectNeighbor { interface_index: u32 },
}

/// Zero-cost map access boundary (monomorphized to aya-ebpf maps in kernel, Fake maps in L1/Kani).
pub trait FlowTable<F: IpFamily> {
    type Entry: Copy;
    fn lookup(&self, tuple: &F::FlowTuple) -> Option<Self::Entry>;
    fn insert_if_absent(&mut self, tuple: &F::FlowTuple, entry: Self::Entry) -> Result<(), DropReason>;
    fn delete(&mut self, tuple: &F::FlowTuple);
}

pub trait PolicyLookup<F: IpFamily> {
    fn lookup_route(&self, policy_group_id: u32, destination: F::Address) -> Option<RoutePolicyEntry>;
    fn lookup_cluster_owner(&self, source: F::Address) -> Option<u32>;
}

pub trait MetricsRecorder {
    fn record_forward(&mut self, direction: TrafficDirection, packet_bytes: u64);
    fn record_drop(&mut self, direction: TrafficDirection, reason: DropReason, packet_bytes: u64);
}
```

### 2.2 所有権消費パーサ `PacketView<'a, F, Stage>`（Cilium `revalidate_data` の型安全版）

```rust
/// Stage markers (ZST) preventing stale packet pointer reuse after `bpf_skb_adjust_room`.
pub struct Parsed;
pub struct Encapsulated;
pub struct Decapsulated;

/// Borrows `TcContext` exclusively; mutating packet room consumes `self` and returns a new view.
pub struct PacketView<'ctx, F: IpFamily, Stage> {
    context: &'ctx mut TcContext,
    _marker: core::marker::PhantomData<(F, Stage)>,
}
```

- `encapsulate_plaintext(self, ...) -> Result<PacketView<'ctx, F, Encapsulated>, DropReason>`: 呼び出し時に `self` を消費するため、ヘッダ挿入前の古いオフセットや参照をコンパイル時に二度と使えない。
- `decapsulate_plaintext(self) -> Result<PacketView<'ctx, F, Decapsulated>, DropReason>`: 同様にデカプセル化後の再パースを型で強制する。

### 2.3 単一ドロップ出口パターン（Cilium `send_drop_notify` の Rust 化）

全 TCX / `BPF_NETKIT_PEER` エントリポイントは以下の統一形にする：

```rust
#[inline(always)]
fn finalize_verdict<M: MetricsRecorder>(
    metrics: &mut M,
    direction: TrafficDirection,
    packet_bytes: u64,
    verdict: Result<ForwardAction, DropReason>,
) -> i32 {
    match verdict {
        Ok(action) => {
            metrics.record_forward(direction, packet_bytes);
            action.to_tcx_code()
        }
        Err(reason) => {
            metrics.record_drop(direction, reason, packet_bytes);
            TCX_DROP
        }
    }
}
```

---

## 3. 5 つの eBPF プログラム処理パイプライン

```mermaid
flowchart LR
  subgraph Host["1. netkit_peer (mado-node-agent)"]
    U["uRPF check<br/>client_urpf_map"] --> S["2-Slot route<br/>router_state_map"]
  end

  subgraph Router["2-3. mado-router TCX"]
    RI["mado-in ingress<br/>Flow-First rt_flow_table<br/>-> policy LPM -> ENCAP / QUIC"]
    RE["eth0 ingress (return)<br/>PT verify -> reverse 5-tuple<br/>pod_epoch + policy_gen"]
  end

  subgraph Gateway["4-5. mado-gateway TCX"]
    GI["eth0 ingress<br/>pt_sessions 32B -> cluster_cidrs LPM<br/>-> gw_return_flows (BPF_NOEXIST) -> mado_nat"]
    GE["gw-kern egress (return)<br/>gw_return_flows -> router_sessions 32B<br/>-> ENCAP / QUIC -> eth0"]
  end

  S --> RI
  RI -->|"UDP/4433 (QUIC) / UDP/6081 (Geneve)"| GI
  GI -->|"nftables mado_nat"| Ext["External Network"]
  Ext -->|"nftables reverse NAT"| GE
  GE -->|"UDP/4433 (QUIC) / UDP/6081 (Geneve)"| RE
  RE -->|"bpf_redirect(mado-in)"| Pod["Client Pod"]
```

1. **`netkit_peer`（Host・`mado-node-agent`）**: `client_urpf_map[ifindex]` で Source IP Lock → `router_state_map[1]` が 0（定常）なら即 `active` Router へ転送、非 0（更新窓中）のみ `client_router_pin_map` で新旧振り分け。
2. **`router_mado_in_ingress<F: IpFamily>`**: 最先頭で `rt_flow_table` を引き `policy_generation` + `pod_epoch` 一致なら即転送。ミス時は `DRAINING_NO_NEW_FLOWS` なら即 `Err(DropReason::DrainingNoNewFlows)`、定常時はレートクォータ → `pod_policy_map` → `route_policy_lpm` → `PERCPU` RR → MSS Clamping → Geneve（RFC 8926, 20B）`BPF_F_ADJ_ROOM_ENCAP_*`（または Encrypted 時は `Ok(ForwardAction::Pass)` で QUIC へ）。※ `netkit L3` 上での `BPF_F_ADJ_ROOM_ENCAP_L2(20)` と `validate_xmit_skb()` の相互作用は `M0.2`/`M4.3` で実 Linux ≥ 6.7 カーネル検証し、必要時は `BPF_F_ADJ_ROOM_ENCAP_L4_UDP`＋オフセット調整等へ切替。
3. **`router_eth0_ingress<F: IpFamily>`**: Opt-Out（Geneve UDP/6081）時は Geneve 20B ヘッダ（`Protocol Type` + `data_session_id` Option TLV）＋ポート帯検証 → デカプセル化 → 逆 5-tuple（ICMP Error は埋め込み元 5-tuple）で `rt_flow_table` 照合 ＋ `pod_epoch` ＋ `policy_generation` 検証 → `mado-in` へリダイレクト。
4. **`gateway_eth0_ingress<F: IpFamily>`**: `UDP/4433`（純粋 QUIC）または `gso_size > 0` は `Ok(ForwardAction::Pass)` でユーザー空間（Quinn）へ（ポート分離により RFC 9287 QUIC Fixed Bit Greasing と非衝突）。`UDP/6081`（Geneve）は Geneve Option TLV から `data_session_id` を抽出 → `pt_sessions`（32B）検証 → `cluster_cidrs_lpm` でクラスタ所属確認 → `gw_return_flows` 照合（一致時書込 0、新規のみ `BPF_NOEXIST`、他セッション上書き試行は `Err(DropReason::ReturnFlowHijack)`、TCP FIN/RST 観測時は能動削除）→ デカプセル化して `table inet mado_nat` へ。
5. **`gateway_gw_kern_egress<F: IpFamily>`**: `mado_nat` で逆 NAT された戻りパケットを逆 5-tuple で `gw_return_flows` 照合（TCP FIN/RST 観測時は能動削除）→ `router_sessions[router_session_id]`（32B）から最新 `active_data_session_id` と宛先を取得 → Opt-Out ならカーネルネイティブ Geneve ENCAP して `bpf_redirect_neigh(eth0)`、Encrypted なら `gw-user`（Quinn）へ。
