# Mado（窓）— データパス & eBPF 詳細仕様

> 全体インデックス: [README.md](README.md) ｜ 関連: [architecture.md](architecture.md), [operations.md](operations.md)

---

## 1. Flow-First ポリシーキャッシュ & ロックフリーレートクォータ

1. **`rt_flow_table` を最先頭で参照**（既定 `32,768` エントリ、高ファンアウト Proxy/Crawler ノードでは `131,072` へ設定拡張可能）し、エントリ内に `{ slot_idx, slot_gen, policy_gen, pod_epoch }` を保持する。
2. `pin.policy_gen == cfg.policy_gen && pin.pod_epoch == pod_policy_map[src_ip].pod_epoch` なら **LPM・ポートビットマップ・クォータを全スキップ**（定常 99%+ パケットは O(1) ハッシュ 1 回のみ）。
3. 管理者が緊急遮断ポリシーを投入すると **`EgressBackend` / `EgressRoute` の実質変更時のみ** `cfg.policy_gen` をインクリメント（通常の Pod 増減では全失効させない）→ **既存長寿命フローも直後の 1 パケット目で即再評価され 0 ms で `POOL_BLACKHOLE` 遮断**される。
4. `BPF_MAP_TYPE_LRU_HASH` に削除フックが無いことによるカウンタ永久リークを避けるため `maxActiveFlowsPerPod` は廃止し、**ロックフリー 1 秒エポック（`bpf_ktime_get_coarse_ns() >> 30`）による `newFlowsPerSecPerPod`**（保守的既定 **`200 flows/s/Pod`**）に一本化する。
5. 共有 `rt_flow_table` の LRU 追い出し Noisy Neighbor DoS を防ぐため、Router ユーザー空間が 5 秒周期で `rt_flow_table` の `src_ip` 別占有率を集計し、上限超過（例: 25% 超）Pod の新規フロー生成を一時抑制する（BPF 削除フック不要）。

---

## 2. 戻り経路の厳格検証 & Gateway 3 段戻り表

### 2.1 Router 側戻り検証（Opt-Out / Encrypted 双方共通・O(1)）
- Opt-Out（`eth0 tcx/ingress`）および Encrypted（QUIC デカプセル化後の転送経路）の **双方** で、逆 5-tuple（ICMP/ICMPv6 Error の場合は埋め込み元 5-tuple）により `rt_flow_table` を照合し、かつ **`pin.pod_epoch == pod_policy_map[client_pod_ip].pod_epoch && pin.policy_gen == cfg.policy_gen`** を必須検証する。
- `pod_policy_map` はノードあたり 50–250 Pod の L1d 常駐ハッシュ（~15 ns）で、Pod アタッチ／デタッチ／`RTM_DELLINK` ごとに `pod_epoch` を単調増加させる。
- 不一致は即 **`TCX_DROP` + `mado_router_return_verification_drops_total` 計上**とし、**侵害 GW からの未要求インバウンド注入**・**Pod IP 再利用時のクロステナント返信漏洩**・**緊急遮断（`policy_gen++`）後の片方向サーバプッシュ継続**を構造的に 100% 遮断する。
- 死亡 GW ヒットの TCP 非 SYN パケットは RFC 9293 TCP RST を即合成してクライアントへ返却する。

### 2.2 Gateway 戻りテーブル階層 & 自動降格
1. **高速既定（オンプレ均一 `/24`・IPv6 `/64`）**: **O(1) `BPF_MAP_TYPE_HASH`**（`inner_dst_ip & mask -> session`, ~15 ns, 書込 0・追い出し 0）。
2. **可変長 / 混在プレフィックス長**: 複数クラスタ収容時に異なるプレフィックス長（例: `/24` と `/25`）を観測した時点で自動的に **`BPF_MAP_TYPE_LPM_TRIE`**（~1 MiB）へ降格。
3. **Router 更新窓 / 非連続 IPAM**: **Split 5-tuple LRU**（TCP 1M + UDP 256k）。更新窓中は戻り既定表を `old_router` に維持し `new_router` 発の往路のみ Split LRU へ記録する（詳細は [operations.md §3](operations.md)）。

---

## 3. Opt-Out マルチポート RSS & ゼロ `bpf_loop` カーネルネイティブ ENCAP

### 3.1 衝突ゼロ・アライメント保証の Opt-Out マルチポート RSS
- Router Pod netns 内で `sysctl net.ipv4.ip_local_port_range="32768 49151"`（K8s &ge; 1.27 安全 sysctl 前提）を設定し、通常ソケット帯と完全分離した **`49152 + slot_idx * N`**（`N` は 2 の冪乗、既定 **`8`**, 最大 **`16`** — CNI ホスト CT 枯渇防止）を Opt-Out 専用送信ポート帯として割り当てる。
- **スロット再利用**: セッション終了時は必ず `slot_idx` を回収・再利用し、長期運用での `uint16` オーバーフローを防止する。
- これにより `(base_port & (N - 1)) == 0` の 2 の冪乗アライメント、ポート衝突ゼロ、未バインドポートへの戻り誤爆ゼロを保証する（戻り不一致は `eth0 tcx/ingress` で `TCX_DROP` するため ICMP Port Unreachable も漏れない）。
- **非 SocketLB（kube-proxy 等）自動縮退**: 学習した `wire_dst_ip == ClusterSetIP` の場合は **自動で `N = 1`（QUIC ソケットと同一固定ポート）へ縮退**し、ホスト側 LB による別 GW 誤分散を防ぐ。
- **正規化対称 5-tuple ハッシュ**: Router/Gateway 共通で `h = jhash(client_ip, ext_ip, client_port, ext_port, proto)`（常に Client 側→外部側の固定順序）により `port_offset = h & (N - 1)` を算出。往路記録なしの O(1) Hash/LPM 戻りでも往路と同一ポートへ決定的に返送する。
- **IPv6 外側チェックサム & `data_sid` ローテーション**: IPv6 外側 UDP は既定で標準チェックサム付与（Linux `skb` は `CHECKSUM_PARTIAL` スロットが 1 つのみであるため、IPv6 非 GSO では内側チェックサム完結後に外側 `CHECKSUM_PARTIAL` を設定するか、オンプレ統制 IPv6 網での明示 opt-in による RFC 6935 ゼロチェックサムを選択）。`data_sid` は CSPRNG 生成＋`max_connection_age`（既定 1h±15m）で定期ローテーション。

### 3.2 ゼロ `bpf_loop` カーネルネイティブチェックサム & GSO/GRO ガード
- ソフトウェア `bpf_loop` チェックサム計算を排し、**非 GSO パケットにも `BPF_F_ADJ_ROOM_ENCAP_L3_IPV4/6 | BPF_F_ADJ_ROOM_ENCAP_L4_UDP | BPF_F_ADJ_ROOM_ENCAP_L2(PT_HDR_LEN)` を付与**する。
- カーネルの `validate_xmit_skb()` が `skb->ip_summed` を正確に判定し、NIC 受信済み確定パケットは 0 コスト通過、`netkit` 発の `CHECKSUM_PARTIAL` はネイティブ C の `skb_checksum_help()` で完結する（**9000B Jumbo MTU 自動対応**）。TCP SYN MSS 変更は `bpf_l4_csum_replace()` を使用。
- 物理 NIC 運用時は 16B `PT` ヘッダとの HW TSO 干渉防止のため `tx-udp_tnl-segmentation off` / `tx-udp_tnl-csum-segmentation off` を Preflight 検証し、ホスト側 `rx-udp-gro-forwarding` による意図せぬユーザー空間落ちを **`mado_datapath_rx_gso_passthrough_total > 0` 必須アラート**で即時検知する。

---

## 4. 全経路での PodCIDR 検証（64B キャッシュライン & MASQUE 不変条件）

### 4.1 Opt-Out 高速パス（`pt_sessions[data_sid]` — 厳密 64B / 1 キャッシュライン）
- Gateway の `pt_sessions[data_sid]`（max `65,536`, 失敗時 Fail-Close `503`）構造体 `PtSessionVal` を **厳密 64 バイト（1 キャッシュライン、65,536 件で値部 4 MiB）** に固定する：
  - `peer_ip[16B]` + `outer_af / port_shift / base_port_shifted / flags(has_v4, has_v6)[8B]` + `v4_net / v4_mask[8B]` + `v6_net / v6_mask[32B]` = **64 B**。
- Kubernetes 標準 `Node.spec.podCIDRs`（最大 IPv4 1 本 + IPv6 1 本）に整合させ、空配列・`/0` マスク・1 ファミリ複数 CIDR 超過はセッション確立時に `400` Fail-Close 拒否する。
- eBPF `eth0 tcx/ingress` では必ず **`has_v4` / `has_v6` フラグを確認したうえで `(inner_src_ip & mask) == net`** を検証し、Single-Stack 環境での `mask=0` 素通り脆弱性を 100% 排除する（追加マップ参照 **0 回**・認証プロバイダ間のデータパス性能差 **0 ns**）。

### 4.2 Encrypted (QUIC) & GSO パススルー経路での PodCIDR 検証
- `0x40`（QUIC Datagrams → `Quinn`）および `gso_size > 0` パススルー経路は `pt_sessions` eBPF を経由しないため、**Gateway ユーザー空間が `gw-user (AF_PACKET)` へ投入する直前に必ず `inner_src_ip ∈ session.verified_node_pod_cidrs`（v4/v6・空配列時は即拒否）を検証**し、不一致時は破棄＋`mado_gateway_spoofed_src_ip_drops_total` を計上する。

### 4.3 MASQUE `CONNECT-IP` (RFC 9484) ストリーム不変条件
- **1 QUIC 接続 = 1 `CONNECT-IP` ストリーム**（2 本目の `CONNECT-IP` 要求は `409 Conflict` で拒否）。
- Proof ヘッダは HTTP/3 小文字名 **`x-mado-node-cidr-proof`**（QPACK `never-indexed`）で送信する。

---

## 5. 3 層タイムアウト & Encrypted サイジング不変条件

$$\text{Router } \texttt{rt\_flow\_table} \;>\; \text{Gateway 戻り表 (Hash / LPM / Split LRU)} \;\ge\; \text{Gateway } \texttt{nf\_conntrack}$$

| プロトコル | Router `rt_flow_table` | Gateway `nf_conntrack` | Gateway 戻り表 |
|---|---:|---:|---|
| TCP Established | 1,860 s | 1,800 s | O(1) Hash / LPM（追い出し 0）または Split TCP LRU (1M+) |
| TCP `TIME_WAIT` / FIN | 35 s | **30 s** | 同上 |
| UDP Stream | 60 s | **30 s** (unreplied **15 s**) | O(1) Hash / LPM または Split UDP LRU (256k) |
| ICMP / ICMPv6 | 45 s | 30 s | 同上 |

- **Gateway Pod QoS**: 1 秒 QUIC Keepalive / 4 秒死活判定が CFS スロットリングで誤発火しないよう、本番 Gateway Pod は **QoS クラス `Guaranteed`（CPU `requests == limits`、推奨 CPU Pinning）** を標準とする。
- **Encrypted モード / 縮退時サイジング**: 単一 QUIC 接続あたり実効上限（1 コア ~2–4 Gbps、単一フロー ~0.5 Gbps、1 GW Pod 4–8 vCPU あたり 11–16 Gbps）を前提に、高帯域 Encrypted ノードは **`encryptedConnsPerGateway: 1..4`（`Encrypted` モード専用・既定 `1`；`PlaintextOptOut` は常に 1 接続/GW＋`rssEntropyPorts` で並列化）** を選択可能とし、Standby DC には $\lceil \text{Peak\_Encrypted\_Gbps} / 12 \rceil$ 台以上の Gateway ベースラインを事前確保する。
- **5,000 ノード 1h ローテーション負荷**: `S=4` シャード・3 GW/シャード（1,250 接続/GW）で 30 分周期ローテーション時でも定常 **`0.69 hs/s/GW`（1 vCPU の 0.3% 未満）**。同期バースト対策として定期ローテーション広域ジッター（TTL 40–60% 分散）と障害フェイルオーバー用 `reconnectJitterSeconds` を分離し、Gateway 側に QUIC ハンドシェイク受理レート制限（または QUIC `Retry` トークン）および ECDSA P-256 / Ed25519 鍵推奨を規定する。
