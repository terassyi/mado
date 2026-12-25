# Mado（窓）— データパス & eBPF 詳細仕様

> 全体インデックス: [README.md](README.md) ｜ 関連: [architecture.md](architecture.md), [operations.md](operations.md) ｜ ADR: [0001](../development/architecture-decisions/0001-cluster-scoped-podcidr-and-5tuple-return-table.md), [0007](../development/architecture-decisions/0007-standardize-optout-geneve-and-http3-rekey.md)

---

## 1. Flow-First ポリシーキャッシュ & ロックフリーレートクォータ

1. **`rt_flow_table` を最先頭で参照**（既定 `32,768` エントリ、高ファンアウト Proxy/Crawler ノードでは `131,072` へ設定拡張可能）し、エントリ内に `{ slot_idx, slot_gen, policy_gen, pod_epoch }` を保持する。
2. `pin.policy_gen == cfg.policy_gen && pin.pod_epoch == pod_policy_map[src_ip].pod_epoch` なら **LPM・ポートビットマップ・クォータを全スキップ**（定常 99%+ パケットは O(1) ハッシュ 1 回のみ）。
3. 管理者が緊急遮断ポリシーを投入すると **`EgressRouterConfig.spec.policyGeneration` が更新された実質変更時のみ** `cfg.policy_gen` をインクリメント（通常の Pod 増減や Gateway エンドポイント増減では全失効させない）→ **既存長寿命フローも直後の 1 パケット目で即再評価され 0 ms で `POOL_BLACKHOLE` 遮断**される。
4. `BPF_MAP_TYPE_LRU_HASH` に削除フックが無いことによるカウンタ永久リークを避けるため `maxActiveFlowsPerPod` は廃止し、**ロックフリー 1 秒エポック（`bpf_ktime_get_coarse_ns() >> 30`）による `newFlowsPerSecPerPod`**（保守的既定 **`200 flows/s/Pod`**）に一本化する。
5. 共有 `rt_flow_table` の LRU 追い出し Noisy Neighbor DoS を防ぐため、Router ユーザー空間が 5 秒周期で `rt_flow_table` の `src_ip` 別占有率を集計し、上限超過（例: 25% 超）Pod の新規フロー生成を一時抑制する（BPF 削除フック不要）。

---

## 2. 戻り経路の厳格検証 & Gateway 5-tuple 戻り表

### 2.1 Router 側戻り検証（Opt-Out / Encrypted 双方共通・O(1)）
- Opt-Out（`eth0 tcx/ingress`）および Encrypted（QUIC デカプセル化後の転送経路）の **双方** で、逆 5-tuple（ICMP/ICMPv6 Error の場合は埋め込み元 5-tuple）により `rt_flow_table` を照合し、かつ **`pin.pod_epoch == pod_policy_map[client_pod_ip].pod_epoch && pin.policy_gen == cfg.policy_gen`** を必須検証する。
- `pod_policy_map` はノードあたり 50–250 Pod の L1d 常駐ハッシュ（~15 ns）で、Pod アタッチ／デタッチ／`RTM_DELLINK` ごとに `pod_epoch` を単調増加させる。
- 不一致は即 **`TCX_DROP` + `mado_router_return_verification_drops_total` 計上**とし、**侵害 GW からの未要求インバウンド注入**・**Pod IP 再利用時のクロステナント返信漏洩**・**緊急遮断（`policy_gen++`）後の片方向サーバプッシュ継続**を構造的に 100% 遮断する。
- 死亡 GW ヒットの TCP 非 SYN パケットは RFC 9293 TCP RST を即合成してクライアントへ返却する。

### 2.2 Gateway 5-tuple 戻り表（IPAM 完全独立・統一経路）
Cilium Multi-Pool IPAM や動的／エフェメラル PodCIDR に無改造対応するため、Gateway 戻り経路は **IPv4 / IPv6 分離の Split 5-tuple 戻り表**（TCP + UDP/Other）に一本化する（3 段フォールバック・`dual_router_flag` は廃止）。

- **サイジング不変条件**: `nf_conntrack.maxEntries`（既定 1M）の **1.5〜2 倍**（既定 **TCP `2,097,152` + UDP `524,288`**、IPv4/IPv6 マップ分離により 1 エントリ ~100–136 B、GW Pod あたり約 260–320 MiB）。
- **確立済み書込ゼロ**: 往路で既存 5-tuple がヒットし `entry.session_id == current_session_id` 一致なら `bpf_map_update_elem` を一切呼ばない（Read のみ）。
- **所有者上書きハイジャック禁止（`BPF_NOEXIST`）**: 新規フロー登録は必ず **`BPF_NOEXIST`** を用い、既存アクティブフローの `session_id` を別ノードが上書きすることを構造的に禁止する（不一致の既存フローへの他セッションからの上書き試行はドロップ＋`mado_gateway_return_flow_hijack_drops_total` 計上）。
- **TCP FIN / RST 能動回収**: 往路・復路で TCP `FIN` または `RST` を観測した際（または短命タイマ経過後）に `bpf_map_delete_elem` で能動回収し、短命フローによる LRU 圧迫を抑える。
- **高 CPS ロック競合 & 追い出し監視**: 高 CPS 時は `BPF_F_NO_COMMON_LRU` 適用可（per-CPU 分割と RSS 均等性を考慮）。意図せぬ追い出しは **`mado_gateway_return_map_evictions_total > 0` 必須アラート**で即時検知する。
- **2-Slot Router 更新との自然な整合**: 5-tuple ごとに `old_router` / `new_router` のセッション ID が直接紐づくため、更新窓中も既存アイドル／サーバプッシュ TCP は確実に `old_router` へ、新規フローは `new_router` へ返送される。
- **同一 Router 定期ローテーション（3 ステップ HTTP/3 `REKEY`）**: 戻り表の値は不変の **`router_session_id`** を指し、復路で `router_sessions[router_session_id]` から現在のアクティブ `data_sid` を解決する 1 段間接参照により、再鍵時に全 5-tuple エントリを書き換えることなく 0 ロス切替を実現する。

---

## 3. Opt-Out 標準 Geneve（RFC 8926）& マルチポート RSS & ゼロ `bpf_loop` ENCAP

### 3.1 標準 Geneve（RFC 8926）カプセル化 & 衝突ゼロ・アライメント保証 RSS（ADR 0007）
- Opt-Out データプレーンは独自ヘッダ・QUIC 同一ポート多重化を排し、**IETF 標準 Geneve（RFC 8926）over UDP/6081**（`EgressGateway.spec.service.plaintextGenevePort` で変更可）を用いる（制御・Encrypted の `UDP/4433` とポート完全分離）。
- **固定 20 バイト Geneve ヘッダ**:
  - 8B 標準 Geneve ベースヘッダ（`Ver = 0`, `OptLen = 3` [12B], `Protocol Type = 0x0800` [IPv4] / `0x86DD` [IPv6], `VNI = 0`）
  - 12B 標準 Geneve Option TLV（`Option Class = 0xFF00` [RFC 8926 §3.5 実験枠・将来 IANA FCFS 登録可], `Type = 0x01`, `Length = 2` [8B], 8B `data_session_id`）
  - 外側オーバーヘッドは IPv4 で **+48B**、IPv6 で **+68B**。`tcpdump` / Wireshark で内側 IPv4/IPv6 まで標準デコード可能。
- Router Pod netns 内で `sysctl net.ipv4.ip_local_port_range="32768 49151"`（K8s &ge; 1.27 安全 sysctl 前提）を設定し、通常ソケット帯と完全分離した **`49152 + slot_idx * N`**（`N` は 2 の冪乗、既定 **`8`**, 最大 **`16`** — CNI ホスト CT 枯渇防止）を RFC 8926 §3.3 準拠の Opt-Out 外側 UDP 送信元ポート帯として割り当てる。
- **スロット再利用**: セッション終了時は必ず `slot_idx` を回収・再利用し、長期運用での `uint16` オーバーフローを防止する。
- これにより `(base_port & (N - 1)) == 0` の 2 の冪乗アライメント、ポート衝突ゼロ、未バインドポートへの戻り誤爆ゼロを保証する（戻り不一致は `eth0 tcx/ingress` で `TCX_DROP` するため ICMP Port Unreachable も漏れない）。
- **LoadBalancer VIP 分散時の自動縮退**: Gateway 到達先が複数 GW Pod へ分散される `LoadBalancerVIP`（または非 SocketLB 経路）の場合は **自動で `N = 1` へ縮退**し、中間 LB による別 GW 誤分散を防ぐ。Pod IP 直接到達（または 1:1 専有 VIP）時は `N = 8` をフル活用する。
- **正規化対称 5-tuple ハッシュ**: Router/Gateway 共通で `h = jhash(client_ip, ext_ip, client_port, ext_port, proto)`（常に Client 側→外部側の固定順序）により `port_offset = h & (N - 1)` を算出する。
- **IPv6 外側チェックサム & `data_sid` ローテーション**: IPv6 外側 UDP は既定で標準チェックサム付与（Linux `skb` は `CHECKSUM_PARTIAL` スロットが 1 つのみであるため、IPv6 非 GSO では内側チェックサム完結後に外側 `CHECKSUM_PARTIAL` を設定するか、オンプレ統制 IPv6 網での明示 opt-in による RFC 6935 ゼロチェックサムを選択）。`data_sid` は CSPRNG 生成＋`max_connection_age`（既定 1h±15m）で定期ローテーション。

### 3.2 ゼロ `bpf_loop` カーネルネイティブチェックサム & GSO/GRO ガード
- ソフトウェア `bpf_loop` チェックサム計算を排し、**非 GSO パケットにも `BPF_F_ADJ_ROOM_ENCAP_L3_IPV4/6 | BPF_F_ADJ_ROOM_ENCAP_L4_UDP | BPF_F_ADJ_ROOM_ENCAP_L2(GENEVE_HEADER_LENGTH)`（20B）を付与**する。
  - ※ `netkit L3`（内側 L2 ヘッダを持たない純粋 L3 `skb`）に対する `BPF_F_ADJ_ROOM_ENCAP_L2(20)` と `validate_xmit_skb()` の `CHECKSUM_PARTIAL` 相互作用は、`M0.2` / `M4.3` の実 Linux &ge; 6.7 カーネル検証で最優先確認し、挙動差があれば `BPF_F_ADJ_ROOM_ENCAP_L4_UDP`＋オフセット調整または `bpf_skb_change_head` へフォールバックする。
- カーネルの `validate_xmit_skb()` が `skb->ip_summed` を正確に判定し、NIC 受信済み確定パケットは 0 コスト通過、`netkit` 発の `CHECKSUM_PARTIAL` はネイティブ C の `skb_checksum_help()` で完結する（**9000B Jumbo MTU 自動対応**）。TCP SYN MSS 変更は `bpf_l4_csum_replace()` を使用。
- 物理 NIC 運用時は Geneve オプション付きヘッダとの HW TSO 干渉防止のため `tx-udp_tnl-segmentation off` / `tx-udp_tnl-csum-segmentation off` を Preflight 検証し、ホスト側 `rx-udp-gro-forwarding` による意図せぬユーザー空間落ちを **`mado_datapath_rx_gso_passthrough_total > 0` 必須アラート**で即時検知する。

---

## 4. 全経路でのクラスタ単位 PodCIDR 検証 & MASQUE 不変条件

### 4.1 Opt-Out 高速パス（`pt_sessions[data_sid]` 厳密 32B ＋ `cluster_cidrs` LPM Trie）
- Gateway の `pt_sessions[data_sid]`（max `65,536`, 失敗時 Fail-Close `503`）構造体 `PtSessionVal` を **厳密 32 バイト（65,536 件で値部 2 MiB）** に固定する：
  - `peer_ip[16B]` + `router_session_id[4B]` + `cluster_id[4B]` + `outer_af / port_shift / base_port_shifted / flags[8B]` = **32 B**。
- `eth0 tcx/ingress` で ① `pt_sessions[data_sid]` により `peer_ip` と `(sport >> port_shift == base_port_shifted)` を検証し、② IPv4/IPv6 別 **`cluster_cidrs` LPM Trie**（数十〜1,024 エントリ、< 100 KiB）を引いて **`owner_cluster_id == session.cluster_id`** を必須検証する。
- 未登録・不一致の `inner_src_ip` は即 `TCX_DROP` ＋ `mado_gateway_spoofed_src_ip_drops_total` 計上とする。空の `allowedClusterCIDRs`・`/0` CIDR は CRD CEL（`x-kubernetes-validations`）とロード時の二重で拒否する。

### 4.2 Encrypted (QUIC) & GSO パススルー経路でのクラスタ PodCIDR 検証
- `UDP/4433`（純粋 QUIC Datagrams → `Quinn`）および `gso_size > 0` パススルー経路は `pt_sessions` eBPF を経由しないため、**Gateway ユーザー空間が `gw-user (AF_PACKET)` へ投入する直前に必ず `inner_src_ip ∈ session.allowed_cluster_cidrs`（v4/v6・空配列時は即拒否）を検証**し、不一致時は破棄＋`mado_gateway_spoofed_src_ip_drops_total` を計上する。

### 4.3 MASQUE `CONNECT-IP` (RFC 9484) ストリーム不変条件
- **純粋 RFC 9484 / RFC 9220 Extended CONNECT**: `:method = CONNECT`, `:protocol = connect-ip`, `:scheme = https`, `:authority`, `:path`（`SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`・`SETTINGS_H3_DATAGRAM = 1`・QUIC Datagram `Context ID = 0`）を厳格に使用し、`CONNECT-IP` ストリーム内に独自 RFC 9297 Capsule を一切混ぜない（ADR 0007）。
- **1 QUIC 接続 = 1 `CONNECT-IP` ストリーム**（Mado プロファイル制約：2 本目の `CONNECT-IP` 要求は `409 Conflict` で拒否）。
- クラスタ単位認証は TLS 1.3 mTLS ハンドシェイクで確定した `allowedClients[i]`（`cluster_id`）へ 1:1 拘束されるため、追加の L7 Proof ヘッダは不要。

---

## 5. 3 層タイムアウト & Encrypted サイジング不変条件

$$\text{Router } \texttt{rt\_flow\_table} \;>\; \text{Gateway 5-tuple 戻り表} \;\ge\; \text{Gateway } \texttt{nf\_conntrack}$$

| プロトコル | Router `rt_flow_table` | Gateway `nf_conntrack` | Gateway 5-tuple 戻り表 |
|---|---:|---:|---|
| TCP Established | 1,860 s | 1,800 s | TCP 2M (`conntrack` の 2 倍推奨) + FIN/RST 能動削除 |
| TCP `TIME_WAIT` / FIN | 35 s | **30 s** | 同上 |
| UDP Stream | 60 s | **30 s** (unreplied **15 s**) | UDP 512k (`conntrack` の 1.5〜2 倍) |
| ICMP / ICMPv6 | 45 s | 30 s | 同上 |

- **Gateway Pod QoS**: 1 秒 QUIC Keepalive / 4 秒死活判定が CFS スロットリングで誤発火しないよう、本番 Gateway Pod は **QoS クラス `Guaranteed`（CPU `requests == limits`、推奨 CPU Pinning）** を標準とする。
- **Encrypted モード / 縮退時サイジング**: 単一 QUIC 接続あたり実効上限（1 コア ~2–4 Gbps、単一フロー ~0.5 Gbps、1 GW Pod 4–8 vCPU あたり 11–16 Gbps）を前提に、高帯域 Encrypted ノードは **`encryptedConnsPerGateway: 1..4`（`Encrypted` モード専用・既定 `1`；`PlaintextOptOut` は常に 1 接続/GW＋`rssEntropyPorts` で並列化）** を選択可能とし、Standby DC には $\lceil \text{Peak\_Encrypted\_Gbps} / 12 \rceil$ 台以上の Gateway ベースラインを事前確保する。
- **5,000 ノード 1h ローテーション負荷**: `S=4` シャード・3 GW/シャード（1,250 接続/GW）で 30 分周期ローテーション時でも定常 **`0.69 hs/s/GW`（1 vCPU の 0.3% 未満）**。同期バースト対策として定期ローテーション広域ジッター（TTL 40–60% 分散）と障害フェイルオーバー用 `reconnectJitterSeconds` を分離し、Gateway 側に QUIC ハンドシェイク受理レート制限（または QUIC `Retry` トークン）および ECDSA P-256 / Ed25519 鍵推奨を規定する。
