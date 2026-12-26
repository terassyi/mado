# Mado（窓）— データパス & eBPF デザイン（パケット無改変 eBPF 2 本 & 純粋 RFC 9484 QUIC）

> 全体デザイン: [overview.md](overview.md) ｜ Layer 0 ABI: [abi-and-proto.md](abi-and-proto.md) ｜ マップ・テーブル詳細: [router-gateway-maps.md](router-gateway-maps.md) ｜ 仕様正本: [../spec/datapath.md](../spec/datapath.md), [../spec/operations.md](../spec/operations.md) ｜ ADR: [0008](../development/architecture-decisions/0008-encrypted-only-rfc9484-and-remove-plaintext-optout.md) ｜ 対象ステップ: `M0.2`, `M3.2`, `M4.1`–`M4.5`

本ドキュメントは、Linux &ge; 6.7（`netkit L3` + `BPF_NETKIT_PEER` + `TCX`）上の **パケット無改変 eBPF 2 本（Host・Router）** と、**純粋 RFC 9484 `CONNECT-IP` QUIC（UDP/4433）** および **メモリ安全な Rust ユーザー空間 Gateway（eBPF / `CAP_BPF` ゼロ）** のデータパス設計を定義する。

---

## 0. ビルド & ロード方式（AOT 専用・実行時動的コンパイル禁止）

- **100% 事前 AOT コンパイル**: `mado-ebpf` はビルド時（`cargo xtask build-ebpf`）に BPF ELF へ事前コンパイルし、`mado-node-agent` / `mado-router` 静的バイナリへ組み込む（`mado-gateway` には組み込まない）。コンテナへの `clang` / `llvm` / カーネルヘッダ同梱および実行時動的コンパイルは **禁止**。
- **設定の注入は 2 手段のみ**:
  1. **起動時固定値**: `aya` の `EbpfLoader::set_global()`（`.rodata` グローバル定数パッチ）でロード直前に注入し、BPF ベリファイアの定数伝播を活用する。
  2. **実行時変更値**（例: `policy_generation`, `draining_flag`, レート制限）: `ROUTER_RUNTIME_CONFIG`（1 要素の `ARRAY`、`BPF_F_RDONLY_PROG`）をユーザー空間から更新する。

---

## 1. 全 BPF マップ設計一覧（Host + Router のみ・Gateway は eBPF ゼロ）

Cilium の BPF マップ設計ベストプラクティスを取り入れ、以下 4 原則を全マップに適用する：
1. **読み取り専用保護（`BPF_F_RDONLY_PROG`）**: ユーザー空間のみが更新し eBPF は読むだけのマップに必ず付与する。
2. **遅延割当（`BPF_F_NO_PREALLOC`）**: `LPM_TRIE` およびスパースなエンドポイントマップに付与する。
3. **Per-CPU ロックレス集計（`BPF_MAP_TYPE_PERCPU_HASH`）**: 転送・ドロップ統計を 1 枚の Per-CPU マップ（`MetricsKey` → `MetricsValue`）へ集約する。
4. **O(1) 固定配列（`BPF_MAP_TYPE_ARRAY`）**: ランタイム設定・2-Slot 状態など 1〜2 要素のテーブルは配列にする。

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
| `pod_policy_map_v4` / `_v6` | `HASH` | `[u8; 4]` / `[u8; 16]` → `PodEndpointInfo` (8B) | `4,096` | `NO_PREALLOC \| RDONLY_PROG` | Router 書（UDS 同期）/ TCX・ユーザー空間読 | L1d 常駐の `(policy_group_id, pod_epoch)` 解決 |
| `route_policy_lpm_v4` / `_v6` | `LPM_TRIE` | `LpmKey<RoutePolicyDataIpv4/Ipv6>` → `RoutePolicyEntry` (8B) | `16,384` | `NO_PREALLOC \| RDONLY_PROG` | Router 書 / TCX 読 | `(policy_group_id, dst_cidr)` を 1 回引きで解決 |
| `rt_flow_table_v4` / `_v6` | `LRU_HASH` | `FlowTupleIpv4` (16B) / `FlowTupleIpv6` (40B) → `RouterFlowEntry` (16B) | `32,768`（最大 `131,072`） | — | TCX 読書 / Router 戻り検証・5s 占有監視 | Flow-First キャッシュ & 戻り厳格検証（`policy_gen` + `pod_epoch`） |
| `pod_rate_quota_map` | `HASH` | `u32 (pod_key)` → `RateQuotaBucket` (`epoch_sec`, `count`) | `4,096` | `NO_PREALLOC` | TCX 読書 | ロックフリー 1 秒エポック `newFlowsPerSecPerPod` |
| `router_metrics` | `PERCPU_HASH` | `MetricsKey` (4B) → `MetricsValue` (16B) | `256` | — | TCX 書 / Router 集計 | Router 転送・ドロップ統計 |
| `router_drop_events` | `RINGBUF` | `DropNotification` | `256 KiB` | — | TCX 書 / Router・`madoctl trace` 読 | ドロップイベント即時通知 |

### 1.3 Gateway 側テーブル（eBPF ゼロ・すべてメモリ安全な Rust ユーザー空間）

`mado-gateway` は `aya` / `aya-ebpf` / `CAP_BPF` を一切持たず、以下をユーザー空間 Rust で管理する（詳細は [router-gateway-maps.md](router-gateway-maps.md)）：
- **`GatewayReturnFlowTable<Ipv4 / Ipv6>`（TCP 2M + UDP 512k、シャード化ハッシュ表）**: `insert_if_absent`（上書きハイジャック拒否）、TCP FIN/RST 能動削除、厳密 TTL 期限回収、`evictions` 計上。
- **`AuthenticatedCluster`（QUIC 接続 1:1 拘束）**: 検証済み `ClusterCidrSet<Verified>`（`allowedClusterCIDRs`）と `maxConntrackPerCluster`。
- **`UserspaceFlowEvents`（有界チャネル・規制監査向け）**: `NEW` + `DESTROY` 両イベント記録、`onBufferFull: FailClosed` 対応。

---

## 2. Rust 型システムによる eBPF パイプライン設計

### 2.1 型付きデータパス境界 Trait（テスト容易性＋ゼロコスト単相化）

```rust
/// Result of read-only packet classification (`mado-ebpf` never mutates packets).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardAction {
    Pass,
    RedirectPeer { interface_index: u32 },
}

/// Zero-cost map access boundary (monomorphized to aya-ebpf maps in kernel, Fake maps in L1/Kani).
pub trait FlowTable<F: IpFamily> {
    type Entry: Copy;
    fn lookup(&self, tuple: &F::FlowTuple) -> Option<Self::Entry>;
    fn upsert(&mut self, tuple: &F::FlowTuple, entry: Self::Entry) -> Result<(), DropReason>;
}

pub trait PolicyLookup<F: IpFamily> {
    fn lookup_route(&self, policy_group_id: u32, destination: F::Address) -> Option<RoutePolicyEntry>;
}

pub trait MetricsRecorder {
    fn record_forward(&mut self, direction: TrafficDirection, packet_bytes: u64);
    fn record_drop(&mut self, direction: TrafficDirection, reason: DropReason, packet_bytes: u64);
}
```

### 2.2 単一ドロップ出口パターン（Cilium `send_drop_notify` の Rust 化）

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

## 3. End-to-End パイプライン（eBPF 2 本 ＋ 純粋 RFC 9484 QUIC）

```mermaid
flowchart LR
  subgraph Host["1. netkit_peer eBPF (mado-node-agent)"]
    U["uRPF check<br/>client_urpf_map"] --> S["2-Slot route<br/>router_state_map"]
  end

  subgraph Router["2. mado-router"]
    RI["mado-in TCX eBPF (read-only)<br/>Flow-First rt_flow_table -> policy LPM -> TCX_PASS/DROP"]
    RQ["Rust userspace (AF_PACKET <-> Quinn)<br/>HRW RR, MSS clamp, return verify, TCP RST"]
    RI --> RQ
  end

  subgraph Gateway["3. mado-gateway (Zero eBPF / Pure Rust)"]
    GQ["Rust userspace (Quinn <-> gw-user AF_PACKET)<br/>allowedClusterCIDRs + 5-tuple return table (insert_if_absent)"]
    GN["nftables table inet mado_nat<br/>policy drop + fully-random SNAT"]
    GQ <--> GN
  end

  S --> RI
  RQ <-->|"UDP/4433 Pure TLS 1.3 QUIC / RFC 9484 CONNECT-IP"| GQ
  GN <-->|"net1 + FRR/BIRD BGP/BFD"| Ext["External Network"]
```

1. **`netkit_peer`（Host eBPF・`mado-node-agent`）**: `client_urpf_map[ifindex]` で Source IP Lock → `router_state_map[1]` が 0（定常）なら即 `active` Router へ転送、非 0（更新窓中）のみ `client_router_pin_map` で新旧振り分け。
2. **`router_mado_in_ingress<F: IpFamily>`（Router TCX eBPF・パケット無改変）**: 最先頭で `rt_flow_table` を引き `policy_generation` + `pod_epoch` 一致なら即 `TCX_PASS`。ミス時は `DRAINING_NO_NEW_FLOWS` なら即 `TCX_DROP`、定常時はレートクォータ → `pod_policy_map` → `route_policy_lpm` → `BLACKHOLE_POOL_ID` はカーネル内で即 `TCX_DROP`、許可フローのみ `rt_flow_table` 登録して `TCX_PASS`（`AF_PACKET` へ）。
3. **`mado-router` ユーザー空間（`AF_PACKET` ↔ `Quinn`）**: 往路は HRW シャード内 GW へラウンドロビン＋TCP SYN MSS Clamping＋死亡 GW 非 SYN への RFC 9293 TCP RST 合成を行い、純粋 RFC 9484 QUIC Datagram（`Context ID = 0`）を UDP/4433 へ送出。復路は復号後に逆 5-tuple（ICMP Error 埋め込み含む）で `rt_flow_table` ＋ `pod_epoch` ＋ `policy_generation` を厳格検証して `mado-in` へ書き戻す。
4. **`mado-gateway` ユーザー空間（eBPF ゼロ・`Quinn` ↔ `gw-user AF_PACKET`）**: 往路は復号後に `inner_src_ip ∈ session.allowed_cluster_cidrs` を必須検証 → Rust シャード 5-tuple 戻り表へ `insert_if_absent` 登録（他セッション上書きは `ReturnFlowHijack` 破棄、TCP FIN/RST 能動削除）→ `gw-user (AF_PACKET)` → `gw-kern` → `table inet mado_nat` → `net1`。復路は `mado_nat` 逆 NAT 後に `gw-kern` → `gw-user (AF_PACKET)` で受信し、逆 5-tuple 照合して元の QUIC セッションへ RFC 9484 Datagram 返送。
