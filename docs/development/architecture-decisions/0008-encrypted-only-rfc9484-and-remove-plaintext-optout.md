# ADR 0008: v0.1.0 の純粋 RFC 9484 QUIC 一本化（Geneve Opt-Out の v0.2+ 延期）・Gateway eBPF 延期・BGP/BFD の FRR/BIRD 委譲

- **Status**: Accepted
- **Date**: 2026-12-26
- **Deciders**: Mado maintainers
- **Related**: [ADR 0007](0007-standardize-optout-geneve-and-http3-rekey.md)（標準 Geneve RFC 8926 & HTTP/3 `REKEY` — v0.2+ 実装正本として維持）

## Context

`PlaintextOptOut`（ADR 0007 の標準 Geneve RFC 8926 + 3 ステップ HTTP/3 `REKEY`）は、自社オンプレ 25GbE/100GbE 閉域環境での CPU 効率（暗号化比 5〜10 倍）という長期的な価値を持つ一方、v0.1.0 の段階から同時実装すると eBPF 実装・カーネル検証（`netkit L3` × Geneve/checksum/TSO）・TLA+ モデル検査・二重検証パスのコストが約 2〜3 倍に膨らむ。

したがって「v0.1.0 の初期スコープ」と「長期的なオンプレ高速化アーキテクチャ」を切り分け、段階的に実装する方針を採る。また、BGP-4（RFC 4271）/ BFD（RFC 5880）については標準デーモン（FRR / BIRD）への外部委譲を v0.1.0 から確定する。

## Decision

1. **v0.1.0 は 100% 純粋な `Encrypted`（TLS 1.3 mTLS + QUIC + HTTP/3 + RFC 9484 `CONNECT-IP` / UDP 4433）に集中し、Geneve Opt-Out（ADR 0007）は v0.2+ スコープへ延期する**:
   - v0.1.0 のワイヤ上は **UDP/4433 の 100% 純粋な RFC 9484 `CONNECT-IP`**（Extended CONNECT: `:method = CONNECT`, `:protocol = connect-ip`, `SETTINGS_ENABLE_CONNECT_PROTOCOL=1`, `SETTINGS_H3_DATAGRAM=1`, Context ID = 0；1 接続 1 ストリーム・2 本目 `409 Conflict`）のみとし、v0.1.0 における独自ワイヤプロトコルを **完全ゼロ** にする。
   - ADR 0007（Geneve RFC 8926 / UDP 6081 + 3 ステップ HTTP/3 `REKEY`、および Linux カーネル標準 `geneve` `external` デバイス優先検証）は廃止せず **v0.2+ の高速パス仕様** として維持する（`SpiffeWorkloadAPI` と同様の v0.2+ 拡張位置づけ）。
2. **v0.1.0 の `mado-gateway` は eBPF / `CAP_BPF` を持たず、メモリ安全な Rust ユーザー空間 1 箇所で完結させる**:
   - 全パケットが `Quinn` ↔ `gw-user (AF_PACKET)` を通るため、5-tuple 戻り表（`insert_if_absent` による所有者上書き防止・TCP FIN/RST 能動削除・ICMP Error 埋め込み 5-tuple 照合）、`allowedClusterCIDRs` 検証、および規制監査（`UserspaceFlowEvents` での `NEW`+`DESTROY` + `FailClosed`）を通常 Rust ユーザー空間へ統一する。
   - v0.1.0 では `mado-gateway` の Cargo 禁止依存へ `aya`, `aya-ebpf`, `mado-bpf-loader` を追加し、コンパイル時強制する。v0.2+ で Geneve 高速パスを追加できるよう、戻り表と CIDR 検証は `ReturnFlowTablePort` / `ClusterCidrVerifier` Trait 境界越しに設計する。
3. **v0.1.0 の eBPF は「パケット無改変」の 2 本のみとする**:
   - `mado-node-agent`: Host `netkit_peer`（`BPF_NETKIT_PEER`）— uRPF Source IP Lock ＋ 2-Slot Router 無停止更新（`router_state_map` ＋ 更新窓中のみ動的確保する `client_router_pin_map`）。
   - `mado-router`: `mado-in` TCX ingress — Flow-First `rt_flow_table` ＋ `pod_policy_map` ＋ `route_policy_lpm` ＋ `pod_rate_quota_map` によるカーネル内高速遮断（`TCX_PASS` / `TCX_DROP` のみ、パケットリサイズ・チェックサム書き換えゼロ）。これにより、v0.2 で Geneve ENCAP を追加する際の Router BPF 基盤を手戻りなく v0.1.0 で確立する。
   - `mado-router` の戻り検証・TCP SYN MSS Clamping・死亡 GW 時 RFC 9293 TCP RST 合成はメモリ安全な Rust ユーザー空間で単一実装する。
4. **BGP-4（RFC 4271）/ BFD（RFC 5880）は標準 FRR（`bgpd` + `bfdd`）または BIRD への外部委譲を確定する**:
   - Rust での BGP/BFD プロトコル自前実装を禁止し、`BgpSpeakerPort` Trait の本番実装はサイドカーまたは外部ルータの FRR（`vtysh` / gRPC / 制御ソケット）または BIRD（`birdc`）と連携する。

## Alternatives Considered

- **v0.1.0 から Geneve Opt-Out を同時実装**:
  - 最初から 25GbE/100GbE ラインレートを狙えるが、v0.1.0 の実装・検証・カーネルデバッグ負荷が約 2〜3 倍に増大し初期リリースが遅延するため、段階的導入を選んだ。
- **`PlaintextOptOut` を永久に廃止**:
  - オンプレ 25GbE/100GbE 環境で 200+ Gbps を低 CPU で捌く将来の選択肢を閉じることになるため、v0.2+ 拡張として ADR 0007 を維持する判断とした。

## Consequences

- **Positive**:
  - v0.1.0 は独自ワイヤプロトコルゼロ・Gateway eBPF ゼロ・パケット改変 eBPF ゼロで最短・高品質に構築できる。
  - v0.1.0 で `mado-router` の BPF ポリシー基盤（`rt_flow_table` / `route_policy_lpm`）と Gateway の Trait 境界を確立するため、v0.2+ での Geneve 高速パス追加が段階的に行える。
  - v0.1.0 の形式検証（TLA+）は 3 本（Pod 配線 ABA・Router 2-Slot・Gateway ドレイン BGP）へ集中できる（TLA+③ `REKEY` は v0.2+ へ延期）。
- **Negative / Trade-offs**:
  - v0.1.0 単体では 1 Gateway Pod（4–8 vCPU）あたり ~11–16 Gbps 上限（水平スケールおよび `encryptedConnsPerGateway: 1..4` で運用）。
  - v0.2+ で Geneve 高速パスを実装する際、Gateway 側にカーネル高速パス（Linux 標準 `geneve` デバイスまたは eBPF 5-tuple マップ）を追加する作業が発生する。
