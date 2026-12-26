# ADR 0007: Opt-Out データプレーンの Geneve（RFC 8926）標準化 & `REKEY` の標準 HTTP/3 `POST` API 化

- **Status**: Accepted (Target: v0.2+ per [ADR 0008](0008-encrypted-only-rfc9484-and-remove-plaintext-optout.md))
- **Date**: 2026-12-26
- **Deciders**: Mado maintainers
- **Supersedes / Updates**: 仕様 v3.0 の独自 16B Plaintext ヘッダ（`0x1E47` on UDP/4433）および独自 HTTP Capsule（`REKEY_DATA_SID_OFFER` / `REKEY_DATA_SID_ACK`）を標準プロトコルへ置換

## Context

技術標準監査において、Mado 全体の中で独自ワイヤ仕様が残っていたのは次の 2 箇所のみであった。

1. **Opt-Out Plaintext 独自 16B ヘッダ（`0x1E47`）と UDP/4433 上での QUIC 多重化**:
   - `quinn` は RFC 9287（Greasing the QUIC Bit）の `grease_quic_bit` がデフォルト `true` であり、QUIC パケットの Fixed Bit（`0x40`）がランダム化され得るため、同一ポート多重化には `grease_quic_bit(false)` 強制という回避策が必要になっていた。
   - `0x1E47` 独自ヘッダは `tcpdump` / Wireshark 等の標準ツールで自動デコードできず、障害解析時の可視性を損なう。
2. **RFC 9484 `CONNECT-IP` ストリーム内の独自 HTTP Capsule（`REKEY_DATA_SID_OFFER` / `REKEY_DATA_SID_ACK`）**:
   - RFC 9297（HTTP Capsule Protocol）の IANA レジスタには Private Use 範囲が存在せず（`0x00..0x3F` は Standards Action、`> 0x3F` は Specification Required、`0x29 * N + 0x17` はグリース予約）、独自 Capsule ID を混ぜると RFC 9484 / 9297 の純粋な標準準拠を損なう。

「独自仕様はできる限り少なく」という設計方針のもと、これら 2 箇所を既存 IETF 標準へ置き換えることを決定した。

## Decision

1. **Opt-Out Plaintext データプレーンを標準 Geneve（RFC 8926）over UDP/6081（既定・変更可）へ置換する**:
   - ポート分離により UDP/4433 上の QUIC / Plaintext 多重化を完全に廃止する：
     - **UDP/4433**: 100% 純粋な QUIC / HTTP/3 / RFC 9484 `CONNECT-IP`（`quinn` の `grease_quic_bit` 変更不要）。
     - **UDP/6081**（`EgressGateway.spec.service.plaintextGenevePort` で変更可）: 100% IETF 標準 **Geneve（RFC 8926）**。
   - Geneve ヘッダは固定 **20 バイト** とする：
     - **8B 標準 Geneve ベースヘッダ**: `Ver = 0`, `OptLen = 3`（12 バイト）, `O = 0, C = 0`, `Protocol Type = 0x0800`（IPv4）または `0x86DD`（IPv6）, `VNI = 0`。
     - **12B 標準 Geneve Option TLV**: `Option Class`（開発・実験期は RFC 8926 §3.5 実験枠 `0xFF00`、将来公開時は IANA FCFS 枠 `0x0100–0xFEFF` へ登録可能）, `Type = 0x01`（`MadoDataSessionId`）, `Length = 2`（8 バイト）, `data_session_id: u64`（big-endian）。
   - 外側 UDP 送信元ポートによる RSS エントロピー分散（`49152 + slot_index * N`）は **RFC 8926 §3.3 の標準推奨** にそのまま準拠する。
   - 外側カプセル化オーバーヘッドは IPv4 で **+48B**（20B IP + 8B UDP + 20B Geneve）、IPv6 で **+68B**（40B IP + 8B UDP + 20B Geneve）。
   - Gateway `nftables` の `raw notrack` は `UDP/4433` および Opt-Out 有効時の Geneve ポート（既定 `UDP/6081`）を対象とする。
2. **`data_session_id` の 3 ステップ無欠損ローテーションを標準 HTTP/3 `POST` API へ置換する**:
   - RFC 9484 `CONNECT-IP` ストリーム（Extended CONNECT: `:method = CONNECT`, `:protocol = connect-ip`, `SETTINGS_ENABLE_CONNECT_PROTOCOL=1`, `SETTINGS_H3_DATAGRAM=1`, Context ID = 0）へ独自 Capsule を一切混ぜない。
   - 同一 mTLS QUIC / HTTP/3 接続上の通常 HTTP/3 リクエスト（RFC 9110 / 9114、`/.well-known/` は RFC 8615 登録要件を避け不使用）で 3 ステップ切替を実行する：
     1. Router → Gateway: `POST /mado/v1/plaintext-sessions/rekey` → Gateway が `pt_sessions[data_session_id_new]` のみ登録（`router_sessions` は旧維持）し `200 OK` で返却。
     2. Router が自側 eBPF（新旧受信許容＋往路切替）を反映。
     3. Router → Gateway: `POST /mado/v1/plaintext-sessions/rekey/commit` → Gateway が `router_sessions[router_session_id].active_data_session_id` を原子切替し `200 OK`（10–30s グレース後に旧 `pt_sessions` 削除）。
   - Gateway 側からの早期ドレイン／ローテーション要求は標準 HTTP/3 `GOAWAY`（RFC 9114 §5.2）のみを用いる。

## Alternatives Considered

- **独自 16B ヘッダ（`0x1E47`）＋ UDP/4433 単一ポート多重化を維持**:
  - FW ポートを UDP/4433 の 1 本に抑えられる利点はあるが、独自ワイヤ仕様・`grease_quic_bit(false)` 必須制約・`tcpdump`/Wireshark 非対応が残る。
- **GRE-in-UDP（RFC 8086）または VXLAN-GPE**:
  - GRE Key は 32-bit のみで 64-bit CSPRNG `data_session_id` を収容できず、VXLAN-GPE は RFC 未成立かつ 24-bit VNI のみ。
- **RFC 9297 独自 Capsule ID の継続利用**:
  - Private Use 範囲が存在せず、標準 `h3` クレートとの親和性も HTTP/3 `POST` より劣る。

## Consequences

- **Positive**:
  - Mado から完全独自ワイヤフォーマットと独自 HTTP Capsule が消滅し、標準 `tcpdump` / Wireshark・標準 `quinn` / `h3`・RFC 8926 / RFC 9484 / RFC 9114 に素直に準拠できる。
  - QUIC Fixed Bit Greasing（RFC 9287）との衝突が構造的に消滅する。
  - Router 主導の HTTP/3 `POST` により、Gateway 側のクライアント別プッシュタイマーも不要になる。
- **Negative / Trade-offs**:
  - `PlaintextOptOut` 利用時のみ Workload ↔ Gateway 間の UDP ポートが 2 本（`4433` + `6081`）になる（`Encrypted` のみなら `4433` の 1 本）。
  - Opt-Out パケットオーバーヘッドが +4B（16B → 20B）増える（MTU 1500 で 0.27%、9000 で 0.04%）。
  - ホスト CNI が Cilium Geneve（ホスト netns `UDP/6081`）を使っていても Mado は `hostNetwork: false` の Pod netns のためポート衝突は起きないが、FW ポリシーで CNI とポートを分けたい環境向けに `plaintextGenevePort` で変更可能とする。
