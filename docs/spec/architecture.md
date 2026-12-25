# Mado（窓）— 全体アーキテクチャ & 権限分離仕様

> 全体インデックス: [README.md](README.md)

---

## 1. 対象プラットフォーム前提と不変条件

| 項目 | 確定仕様 |
|---|---|
| **対象基盤** | 自社管理オンプレミス大規模ベアメタル Kubernetes マルチクラスタ（1,000〜5,000+ ノード、複数ラック／複数 DC、25GbE/100GbE、ToR BGP） |
| **対象カーネル** | **Linux &ge; 6.7 単一ターゲット**（`netkit L3` + `BPF_NETKIT_PEER` + `TCX` 専用） |
| **CNI / MCS 独立性** | メイン CNI（`eth0`）無改変・CNI プラグイン不要。MCS 依存は標準 `ServiceExport` / `ServiceImport`（`ClusterSetIP:4433`）のみ |
| **TUN デバイス** | **完全ゼロ**（Router / Gateway ともに `/dev/net/tun` 不使用） |
| **プロトコル & IP ファミリ** | 任意 L4 透過（TCP / UDP / SCTP / ICMP / ICMPv6 等、L4 終端禁止）＋ **Dual-Stack（4/6 クロスファミリ独立）** |
| **クラスタ間 CIDR 統制** | **クラスタ間で Pod CIDR 非重複**（自社 IPAM 統制前提）。オンプレ標準の **Node 単位連続 `Node.spec.podCIDR`** を活用 |
| **権限分離** | 特権配線（`mado-node-agent`：`setns`/bpffs・ネットワーク非露出・秘密鍵なし）とパケット終端（`mado-router`：`hostNetwork: false`・`CAP_SYS_ADMIN` なし）を物理分離 |
| **暗号化・認証ポリシー** | 標準 **TLS 1.3 mTLS QUIC Datagrams (RFC 9484)**（FIPS 140-3 `aws-lc-fips` 対応）が既定。認証は **`KubernetesPKI`（既定）** と **`SpiffeWorkloadAPI`（Opt-In・無改造 SPIRE）** をクラスタ単位で選択・混在可。`PlaintextOptOut` はホスト側アクティブ暗号監視付きで明示 Allowlist 時のみ許可 |
| **スケール & シャーディング** | **HRW `ServiceExport` シャーディング × シャード内全 GW フルメッシュ**（&le;2,000 ノード: `S=1`、5,000+ ノード: `S=4..N`、On-Demand 遅延接続） |
| **現実的メモリ予算** | 2 DaemonSets（静的 Rust バイナリ＋shim＋BPF Map）合算で **約 70–90 MiB / ノード**（5,000 ノード全体で約 350–450 GiB、Gateway は ~50–60 MiB / シャード） |

---

## 2. コンポーネント構成と厳格な権限分離・封じ込め

メイン CNI 無改変・CNI プラグイン不要を維持しつつ、**ホスト特権層（配線＋アンダーレイ監視）** と **ネットワーク終端層（QUIC/eBPF/mTLS 秘密鍵）** を **2 つの独立 DaemonSet（静的 Rust バイナリ）** へ物理分離する。

| コンポーネント | 配置 | 形態 | `hostNetwork` / `hostPID` | 権限・封じ込め・責務 |
|---|---|---|---|---|
| **`mado-node-agent`** | Workload | DaemonSet | `true` / `false`（`/var/run/netns` のみ） | **ネットワーク非露出・mTLS 秘密鍵不可・生パケット処理 0**。<br>・`CAP_SYS_ADMIN` + `CAP_NET_ADMIN` + `CAP_BPF` のみ。<br>・**必須封じ込め**: **`seccompProfile`**（`setns(CLONE_NEWNET)`/`bpf`/netlink のみ許可、`mount`/`ptrace`/`init_module`/`kexec` 等全拒否）、**`readOnlyRootFilesystem: true`**、メトリクスは `127.0.0.1`/UDS 限定。<br>・**UDS サーバ責務**: `/run/mado/agent.sock`（`0750`＋専用 UID/GID＋`SO_PEERCRED` 検証）を **`mado-node-agent` 側で listen**（更新時の新旧 Router ソケット衝突防止）。Router からの UDS 応答は常に非信頼入力（固定長・厳格タイムアウト・パス/ifindex 指示不可）。<br>・責務: 自ノード Pod へ `mado0` 配線（`netkit` primary はホスト netns 永続配置）、単一共有 BPF uRPF 登録、Pod-IP リース監査イベント出力、ホスト netlink による `underlayCryptoGuard` 監視（同一 UDS で Router へ通知）、Router 更新時の `router_state_map[0..1]` 切替＆ピンマップ動的確保・解放。 |
| **`mado-router`** | Workload | DaemonSet | `false` / `false` | **`CAP_SYS_ADMIN` なし・ホスト特権パス非マウント**（限定共有: UDS 空ディレクトリ `/run/mado` `0750`、非秘密キャッシュ専用 `hostPath` `DirectoryOrCreate` `/var/lib/mado-router-cache` `0700` [※`ephemeralCacheOnly: true` 時は非マウント・`emptyDir(Memory)` 限定]、SPIFFE Opt-In 時のみ `spiffe-csi-driver` 読み取り専用 UDS）。<br>・**必須封じ込め**: **`seccompProfile`・`readOnlyRootFilesystem: true`・`allowPrivilegeEscalation: false`・`mountPropagation: None`**。<br>・権限: Pod 閉域 `CAP_BPF` + `CAP_NET_ADMIN`（自 Pod netns の TCX アタッチ用）＋ `CAP_NET_RAW`（`Encrypted` / `optOutFallback: Encrypted` / `FallbackToEncrypted` / Encrypted DR のいずれかが有効な場合は起動時から付与・ソケットのみ遅延確保）。<br>・証明書・キャッシュ境界: **ノード毎エフェメラル mTLS 秘密鍵（メモリ/`tmpfs` のみ、ディスク永続化絶対禁止）**。キャッシュ保存物は非秘密の `EgressPolicySnapshot` と公開検証用 `Node-CIDR-Proof` のみ（再起動時はキャッシュ済み Proof の `sub`/`cnf_jkt`/`exp` 整合検証後に使用）。<br>・責務: UDS クライアント（起動・再起動時は `/readyz=200` 前に全既存 Pod の `(pod_ip, pod_epoch)` フルスナップショット同期を完了）、HRW シャーディング、Flow-First (`policy_gen`) LPM、ロックフリーレートクォータ＋5s LRU 占有監視、TCX eBPF、TCP RST 合成。 |
| **`mado-controller`** | Workload / Gateway | Deployment (2–3) | `false` / `false` | CRD Reconcile、`ServiceImport` 直接 Watch、シャード別 `ServiceExport`/Deployment/Service/PDB 管理、Admission Webhook（Validating / Opt-In Mutating）、`EgressBackend` 単位の分割 `EgressPolicySnapshot` 生成、自クラスタ `Node.spec.podCIDRs` 署名 `Node-CIDR-Proof` 発行 API（署名秘密鍵は専用 SA + `resourceNames` 限定 RBAC または Vault Transit/KMS 隔離）、Gateway 側 **署名付き HTTPS ローカルスナップショット配信**（`--mode=workload\|gateway` で 1 バイナリ共用）。 |
| **`mado-gateway`** | Gateway | Deployment (シャード別) | `false` / `false` | **K8s API RBAC 完全ゼロ・QoS `Guaranteed` 推奨（CPU `requests == limits`）**。<br>・**必須封じ込め**: **`seccompProfile`・`readOnlyRootFilesystem: true`・`allowPrivilegeEscalation: false`・`mountPropagation: None`**。<br>・権限: Pod 閉域 **`CAP_NET_ADMIN` + `CAP_BPF` + `CAP_NET_RAW`（`gw-user AF_PACKET` 必須）**（`/dev/net/tun` ゼロ）。<br>・責務: クラスタ/TrustDomain 別専用 `RootCertStore` ピニングによる mTLS 検証＋`Node-CIDR-Proof` 検証（Opt-Out `pt_sessions` 64B インライン ＆ Encrypted/GSO ユーザー空間双方）・PodCIDR 所有権衝突ガード・TCX eBPF・`table inet mado_nat`・`ctnetlink DESTROY` / `EgressRingBuf` 監査ログ・`GOAWAY` 無停止ドレイン。 |
| **`madoctl`** | 運用者端末 | 単体 CLI | — | `madoctl trace <ns>/<pod> <dst_ip>:<port> [proto]` による 1 コマンド経路・ドロップ理由診断。 |

---

## 3. End-to-End パケット経路

```text
Client Pod (mado0 1本のみ・CNI無改変・Pod専用ラベル不要)
   │  [Linux >= 6.7] netkit L3 + BPF_NETKIT_PEER (全Pod共有の単一BPFプログラム + ifindex Map)
   │    • 静的 uRPF (Source IP Lock): pkt.src_ip != client_uRPF_map[ifindex].ip -> 即ドロップ
   │    • 無停止 Router 更新 2-Slot: router_state_map[0=active, 1=draining]
   │      (定常時 draining==0 は追加ルックアップ 0 回・ピンマップ未確保=0B; 更新窓中のみ動的確保 16k〜32k)
   ▼
mado-router (hostNetwork: false, hostPID: false, CAP_SYS_ADMIN なし, プラガブル mTLS)
   │  • mado-in (tcx/ingress — Opt-Out Fast Path, AF_PACKET 0 経由):
   │      1. 【Flow-First 最先頭】rt_flow_table (既定 32,768 / 高密度ノード拡張可 131,072) 参照:
   │         - ヒット && pin.policy_gen == cfg.policy_gen && pin.pod_epoch == pod_policy_map[src_ip].pod_epoch:
   │           → 99%+ の確立済みパケットは LPM / クォータを全スキップし即カプセル化
   │         - 緊急ポリシー更新時: cfg.policy_gen++ (EgressBackend/Route変更時のみ) -> 次パケットで即遮断
   │         - draining 状態 (DRAINING_NO_NEW_FLOWS) でのミスは新規生成禁止 -> 即 DROP/RST
   │         - 死亡 GW ヒットの TCP 非 SYN は RFC 9293 TCP RST 即合成
   │      2. 【新規フロー / ポリシー再評価時のみ】
   │         - ロックフリー 1 秒エポックレートクォータ (newFlowsPerSecPerPod=200既定 + 5s共有LRU占有監視)
   │         - O(1) pod_policy_map[src_ip] -> (policy_group_id, pod_epoch) -> lpm_route_map -> (pool_id, proto/port許可)
   │           ※ 管理者 EgressBackend 上限違反・未許可プロトコルは即 POOL_BLACKHOLE
   │      3. 新規フロー割当: HRW Primary シャード内全 GW へ PERCPU ロックレス RR
   │      4. TCP SYN MSS Clamping (bpf_l4_csum_replace O(1) 差分更新のみ)
   │      5. アライメント済み予約帯 (49152 + slot*N, N=8既定, セッション終了時スロット再利用) で対称ハッシュ外側 UDP sport 付与
   │         ※ wire_dst_ip == ClusterSetIP (非SocketLB環境) 時は自動で N=1 縮退
   │      6. カーネルネイティブ ENCAP (非GSO含め ENCAP_L3/L4/L2(16) 指定、bpf_loop 廃止、Jumbo 9000B 対応)
   │         -> bpf_redirect_neigh(eth0)
   │  • eth0 (tcx/ingress — Opt-Out / Encrypted 共通戻り検証強化):
   │      - Opt-Out: 0x1E47 + (data_sid, wire_dst_ip, aligned_port_range) 検証 (不一致は TCX_DROP)
   │      - 剥離後 (Opt-Out・Encrypted 双方共通): rt_flow_table 逆5-tuple (ICMP Error は埋め込み元5-tuple) 照合
   │        ＋ pin.pod_epoch == pod_policy_map[client_pod_ip].pod_epoch && pin.policy_gen == cfg.policy_gen 検証
   │      - bpf_redirect(mado-in)
   │  • Encrypted (QUIC) / CAP_BPF 不在時: 遅延確保 AF_PACKET + Quinn へ透過フォールバック (戻りも同一検証適用)
   ▼  UDP/4433 (100% 標準 MCS ClusterSetIP / シャード毎 ServiceImport)
mado-gateway (hostNetwork: false, 単一 netns, /dev/net/tun ゼロ, K8s API RBAC ゼロ)
   │  • eth0 (tcx/ingress eBPF):
   │      - 0x1E47: pt_sessions[data_sid] (max 65,536, 厳密 64B / 1キャッシュライン, has_v4/has_v6 必須) で
   │        peer_ip + (sport >> shift == base >> shift) + (has_af && (inner_src_ip & mask == net)) を 1 回参照で検証
   │      - 0x40 (QUIC) & GSO パススルー: TCX_PASS -> Quinn ユーザー空間で inner_src_ip ∈ session.verified_node_pod_cidrs
   │        を必須検証 (空配列・不一致は破棄 + mado_gateway_spoofed_src_ip_drops_total 計上) -> gw-user (AF_PACKET) -> gw-kern
   │  • nftables (table inet mado_nat — Default Drop 厳格化):
   │      - raw prerouting/output: udp dport/sport 4433 notrack
   │      - forward / input: policy drop! 許可は ct mark 0x100 && ct state established,related 等のみ
   │      - deniedDestinationCIDRs: IPv4/IPv6 特殊網 (::ffff:0:0/96 含) + GW eth0 CIDR + net1 BGP ピア IP 自動拒否
   │      - Outbound: ct mark 0x100 -> masquerade fully-random (or snat to <static_pool> fully-random)
   │      - 監査ログ (opt-in): ctnetlink DESTROY / EgressRingBuf (stdout JSON 禁止)
   │  • gw-kern (tcx/egress eBPF — 戻り経路):
   │      - [高速既定: 均一 /24 (IPv6 /64)] O(1) BPF_MAP_TYPE_HASH (inner_dst_ip & mask -> session, ~15ns)
   │      - [可変長 / 混在プレフィックス長]  BPF_MAP_TYPE_LPM_TRIE (~1 MiB, 書込 0, 追い出し 0)
   │      - [更新窓 / 非連続 IPAM]          Split LRU (TCP 1M + UDP 256k; 更新窓中は新Router往路のみ記録しミスは旧Routerへ)
   │      - Opt-Out: カーネルネイティブ ENCAP (+44B/+64B, 64KB GSO / 9000B Jumbo 対応) -> bpf_redirect_neigh(eth0)
   ▼  egressInterface (Multus 外部 VLAN net1 または専用 Egress NIC) + ToR BGP (BFD 300ms×3)
External Network / Partner / Internet
```
