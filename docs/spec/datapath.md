# Mado（窓）— データパス & eBPF 詳細仕様

> 全体インデックス: [README.md](README.md) ｜ 関連: [architecture.md](architecture.md), [operations.md](operations.md) ｜ ADR: [0001](../development/architecture-decisions/0001-cluster-scoped-podcidr-and-5tuple-return-table.md), [0008](../development/architecture-decisions/0008-encrypted-only-rfc9484-and-remove-plaintext-optout.md)

v0.1.0 のデータプレーンは **100% 純粋な TLS 1.3 mTLS QUIC Datagrams（RFC 9484 `CONNECT-IP` / UDP 4433）** のみで構成し、独自ワイヤ仕様を持たない（閉域 25GbE/100GbE 向け Geneve RFC 8926 `PlaintextOptOut`［ADR 0007］は v0.2+ 拡張へ延期、ADR 0008）。v0.1.0 の eBPF は **パケット無改変の 2 本のみ**（Host `netkit_peer`・Router `mado-in` TCX ingress）とし、`mado-gateway` は eBPF / `CAP_BPF` を使用しない。

---

## 1. Flow-First ポリシーキャッシュ & ロックフリーレートクォータ（Router `mado-in` TCX）

1. **`rt_flow_table` を最先頭で参照**（既定 `32,768` エントリ、高ファンアウト Proxy/Crawler ノードでは `131,072` へ設定拡張可能）し、エントリ内に `{ policy_gen, pod_epoch, backend_pool_id }` を保持する。
2. `pin.policy_gen == cfg.policy_gen && pin.pod_epoch == pod_policy_map[src_ip].pod_epoch` なら **LPM・ポートビットマップ・クォータを全スキップし即 `TCX_PASS`**（定常 99%+ パケットは O(1) ハッシュ 1 回のみ）。
3. 管理者が緊急遮断ポリシーを投入すると **`EgressRouterConfig.spec.policyGeneration` が更新された実質変更時のみ** `cfg.policy_gen` をインクリメント（通常の Pod 増減や Gateway エンドポイント増減では全失効させない）→ **既存長寿命フローも直後の 1 パケット目で即再評価され 0 ms で `POOL_BLACKHOLE`（`TCX_DROP`）遮断**される。
4. `BPF_MAP_TYPE_LRU_HASH` に削除フックが無いことによるカウンタ永久リークを避けるため `maxActiveFlowsPerPod` は廃止し、**ロックフリー 1 秒エポック（`bpf_ktime_get_coarse_ns() >> 30`）による `newFlowsPerSecPerPod`**（保守的既定 **`200 flows/s/Pod`**）に一本化する。
5. 共有 `rt_flow_table` の LRU 追い出し Noisy Neighbor DoS を防ぐため、Router ユーザー空間が 5 秒周期で `rt_flow_table` の `src_ip` 別占有率を集計し、上限超過（例: 25% 超）Pod の新規フロー生成を一時抑制する（BPF 削除フック不要）。
6. **パケット無改変原則**: `mado-in` TCX eBPF は `TCX_PASS` / `TCX_DROP` の判定のみを行い、パケットリサイズやチェックサム書き換えを一切行わない。TCP SYN MSS Clamping はユーザー空間（`Quinn` 送出前）でメモリ安全な Rust コードとして実行する。

---

## 2. 戻り経路の厳格検証 & Gateway 5-tuple 戻り表（メモリ安全な Rust ユーザー空間）

### 2.1 Router 側戻り検証（ユーザー空間 Rust・O(1)）
- `Quinn` が RFC 9484 QUIC Datagram を復号した後、`mado-in`（`AF_PACKET`）へ書き込む前に必ず逆 5-tuple（ICMP/ICMPv6 Error の場合は埋め込み元 5-tuple）により `rt_flow_table` を照合し、かつ **`pin.pod_epoch == pod_policy_map[client_pod_ip].pod_epoch && pin.policy_gen == cfg.policy_gen`** を必須検証する。
- `pod_policy_map` はノードあたり 50–250 Pod の軽量テーブルで、Pod アタッチ／デタッチ／`RTM_DELLINK` ごとに `pod_epoch` を単調増加させる。
- 不一致は即 **破棄 + `mado_router_return_verification_drops_total` 計上**とし、**侵害 GW からの未要求インバウンド注入**・**Pod IP 再利用時のクロステナント返信漏洩**・**緊急遮断（`policy_gen++`）後の片方向サーバプッシュ継続**を構造的に 100% 遮断する。
- 死亡 GW ヒットの TCP 非 SYN パケットはユーザー空間 Rust で RFC 9293 TCP RST を即合成して `mado-in` 経由でクライアントへ返却する。

### 2.2 Gateway 5-tuple 戻り表（IPAM 完全独立・eBPF ゼロ・統一 Rust 経路）
Cilium Multi-Pool IPAM や動的／エフェメラル PodCIDR に無改造対応するため、Gateway 戻り経路は **メモリ安全な Rust ユーザー空間のシャード化 Split 5-tuple 戻り表**（IPv4/IPv6 分離・TCP + UDP/Other）に一本化する（`mado-gateway` に eBPF / `CAP_BPF` は不要、ADR 0008）。

- **サイジング不変条件**: `nf_conntrack.maxEntries`（既定 1M）の **1.5〜2 倍**（既定 **TCP `2,097,152` + UDP `524,288`**）。
- **所有者上書きハイジャック禁止（`insert_if_absent`）**: 新規フロー登録は必ず **`insert_if_absent`**（旧 `BPF_NOEXIST` と同一セマンティクス）を用い、既存アクティブフローの `router_session_id` を別ノードが上書きすることを構造的に禁止する（不一致の既存フローへの他セッションからの上書き試行は破棄＋`mado_gateway_return_flow_hijack_drops_total` 計上）。
- **TCP FIN / RST 能動回収 & 追い出し監視**: 往路・復路で TCP `FIN` または `RST` を観測した際（または厳密な TTL 満了時）に即回収し、容量超過による意図せぬ追い出しは **`mado_gateway_return_map_evictions_total > 0` 必須アラート**で即時検知する。
- **2-Slot Router 更新との自然な整合**: 5-tuple ごとに `old_router` / `new_router` の QUIC セッション ID が直接紐づくため、更新窓中も既存アイドル／サーバプッシュ TCP は確実に `old_router` へ、新規フローは `new_router` へ返送される。

---

## 3. 全経路でのクラスタ単位 PodCIDR 検証 & 純粋 MASQUE `CONNECT-IP` 不変条件

### 3.1 クラスタ単位 `allowedClusterCIDRs` 検証（単一検証パス）
- Gateway は `Quinn` で QUIC Datagram を復号し `gw-user (AF_PACKET)` へ投入する直前に、**必ず `inner_src_ip ∈ session.allowed_cluster_cidrs`（IPv4/IPv6、空配列・`/0` 禁止）を検証**する。
- 未登録・不一致の `inner_src_ip` は即破棄＋`mado_gateway_spoofed_src_ip_drops_total` 計上とする。
- eBPF 側とユーザー空間側の二重検証パスが存在しないため、検証ロジックの乖離バグが構造的に起きない。

### 3.2 純粋 MASQUE `CONNECT-IP`（RFC 9484）ストリーム不変条件
- **100% 標準準拠**: RFC 9484 / RFC 9220 Extended CONNECT（`:method = CONNECT`, `:protocol = connect-ip`, `:scheme = https`, `:authority`, `:path`、`SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`、`SETTINGS_H3_DATAGRAM = 1`、QUIC Datagram `Context ID = 0`）を厳格に使用し、独自 Capsule や独自 L7 ヘッダを一切持たない。
- **UDP/4433 専用**: ポート多重化を行わないため、`quinn` の RFC 9287 `grease_quic_bit` 既定値のまま安全に動作する。
- **1 QUIC 接続 = 1 `CONNECT-IP` ストリーム**（Mado プロファイル制約：2 本目の `CONNECT-IP` 要求は `409 Conflict` で拒否）。
- クラスタ単位認証は TLS 1.3 mTLS ハンドシェイクで確定した `allowedClients[i]`（`cluster_id`）へ 1:1 拘束される。

---

## 4. 3 層タイムアウト & Encrypted サイジング不変条件

$$\text{Router } \texttt{rt\_flow\_table} \;>\; \text{Gateway 5-tuple 戻り表} \;\ge\; \text{Gateway } \texttt{nf\_conntrack}$$

| プロトコル | Router `rt_flow_table` | Gateway `nf_conntrack` | Gateway 5-tuple 戻り表 |
|---|---:|---:|---|
| TCP Established | 1,860 s | 1,800 s | TCP 2M (`conntrack` の 2 倍推奨) + FIN/RST 能動削除 |
| TCP `TIME_WAIT` / FIN | 35 s | **30 s** | 同上 |
| UDP Stream | 60 s | **30 s** (unreplied **15 s**) | UDP 512k (`conntrack` の 1.5〜2 倍) |
| ICMP / ICMPv6 | 45 s | 30 s | 同上 |

- **Gateway Pod QoS**: 1 秒 QUIC Keepalive / 4 秒死活判定が CFS スロットリングで誤発火しないよう、本番 Gateway Pod は **QoS クラス `Guaranteed`（CPU `requests == limits`、推奨 CPU Pinning）** を標準とする。
- **Encrypted サイジング**: 単一 QUIC 接続あたり実効上限（1 コア ~2–4 Gbps、単一フロー ~0.5 Gbps、1 GW Pod 4–8 vCPU あたり ~11–16 Gbps）を前提に、高帯域ノードは **`encryptedConnsPerGateway: 1..4`（既定 `1`）** を選択可能とし、Gateway 台数は $\lceil \text{Peak\_Egress\_Gbps} / 12 \rceil$ 台以上のベースラインを標準確保する（UDP GSO/GRO は `quinn-udp` の標準機能を活用）。
- **5,000 ノード証明書ローテーション負荷**: `S=4` シャード・3 GW/シャード（1,250 接続/GW）で 30 分周期ローテーション時でも定常 **`0.69 hs/s/GW`（1 vCPU の 0.3% 未満）**。同期バースト対策として定期ローテーション広域ジッター（Make-Before-Break）と障害フェイルオーバー用 `reconnectJitterSeconds` を分離し、Gateway 側に QUIC ハンドシェイク受理レート制限（または QUIC `Retry` トークン）および ECDSA P-256 / Ed25519 鍵推奨を規定する。
