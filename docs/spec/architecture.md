# Mado（窓）— 全体アーキテクチャ & 権限分離仕様

> 全体インデックス: [README.md](README.md) ｜ 関連 ADR: [0001](../development/architecture-decisions/0001-cluster-scoped-podcidr-and-5tuple-return-table.md), [0002](../development/architecture-decisions/0002-clusterprofile-direct-discovery.md), [0003](../development/architecture-decisions/0003-k8s-native-config-distribution.md), [0007](../development/architecture-decisions/0007-standardize-optout-geneve-and-http3-rekey.md)

---

## 1. 対象プラットフォーム前提と不変条件

| 項目 | 確定仕様 |
|---|---|
| **対象基盤** | 自社管理オンプレミス大規模ベアメタル Kubernetes マルチクラスタ（1,000〜5,000+ ノード、複数ラック／複数 DC、25GbE/100GbE、ToR BGP） |
| **対象カーネル** | **Linux &ge; 6.7 単一ターゲット**（`netkit L3` + `BPF_NETKIT_PEER` + `TCX` 専用） |
| **CNI / IPAM / MCS 独立性** | メイン CNI（`eth0`）無改変・CNI プラグイン不要・MCS 実装不要。**Cilium Multi-Pool IPAM 等の動的／エフェメラル PodCIDR に完全対応**。クラスタ間ディスカバリは SIG-Multicluster **`ClusterProfile`（`multicluster.x-k8s.io/v1alpha1`）** 経由の直接 K8s API 取得（Pod IP 直接 / LoadBalancer VIP 両対応、内部 Trait で拡張可能） |
| **TUN デバイス** | **完全ゼロ**（Router / Gateway ともに `/dev/net/tun` 不使用） |
| **プロトコル & IP ファミリ** | 任意 L4 透過（TCP / UDP / SCTP / ICMP / ICMPv6 等、L4 終端禁止）＋ **Dual-Stack（4/6 クロスファミリ独立）** |
| **クラスタ間 CIDR 統制** | **クラスタ間で Pod CIDR 非重複**（自社 IPAM 統制前提）。ノード単位の静的 `Node.spec.podCIDR` 連続性は要求しない |
| **権限分離 & K8s ネイティブ配信** | 特権配線（`mado-node-agent`：`setns`/bpffs・ネットワーク非露出・秘密鍵なし）とパケット終端（`mado-router`：`hostNetwork: false`・`CAP_SYS_ADMIN` なし）を物理分離。設定配信は K8s ネイティブ Watch に統一し、`mado-router`・`mado-gateway` は `Secret` / `ClusterProfile` / 書込権限ゼロの読み取り専用最小 RBAC のみを持つ |
| **暗号化・認証ポリシー** | 標準 **TLS 1.3 mTLS QUIC Datagrams (RFC 9484)**（FIPS 140-3 `aws-lc-fips` 対応）が既定。認証は **`KubernetesPKI`（既定）** と **`SpiffeWorkloadAPI`（Opt-In・無改造 SPIRE）** をクラスタ単位で選択・混在可。`PlaintextOptOut` は明示 Allowlist 時のみ許可（自動フォールバックなし・明示設定のみで管理、ADR 0006） |
| **スケール & シャーディング** | **HRW シャード別 `Service`/`EndpointSlice` × シャード内全 GW フルメッシュ**（&le;2,000 ノード: `S=1`、5,000+ ノード: `S=4..N`、On-Demand 遅延接続） |
| **現実的メモリ予算** | Workload 2 DaemonSets 合算で **約 70–90 MiB / ノード**（5,000 ノード全体で約 350–450 GiB）。Gateway Pod は **約 260–380 MiB / Pod**（5-tuple 戻り表 2M TCP + 512k UDP 込み；カーネル `nf_conntrack` 1M ~335 MiB は別枠） |

---

## 2. コンポーネント構成と厳格な権限分離・封じ込め

メイン CNI 無改変・CNI プラグイン不要を維持しつつ、**ホスト特権層（配線＋アンダーレイ監視）** と **ネットワーク終端層（QUIC/eBPF/mTLS 秘密鍵）** を **2 つの独立 DaemonSet（静的 Rust バイナリ）** へ物理分離する。

| コンポーネント | 配置 | 形態 | `hostNetwork` / `hostPID` | 権限・封じ込め・責務 |
|---|---|---|---|---|
| **`mado-node-agent`** | Workload | DaemonSet | `true` / `false`（`/var/run/netns` のみ） | **ネットワーク非露出・mTLS 秘密鍵不可・生パケット処理 0**。<br>・`CAP_SYS_ADMIN` + `CAP_NET_ADMIN` + `CAP_BPF` のみ。<br>・**必須封じ込め**: **`seccompProfile`**（`setns(CLONE_NEWNET)`/`bpf`/netlink のみ許可、`mount`/`ptrace`/`init_module`/`kexec` 等全拒否）、**`readOnlyRootFilesystem: true`**、メトリクスは `127.0.0.1`/UDS 限定。<br>・**UDS gRPC サーバ責務**: `/run/mado/agent.sock`（`0750`＋専用 UID/GID＋`SO_PEERCRED` 検証）を **`mado-node-agent` 側で listen**（gRPC over UDS・`tonic` TLS 無効、更新時の新旧 Router ソケット衝突防止）。Router からの UDS 応答は常に非信頼入力（64 KiB 上限・同時実行制限・厳格タイムアウト・パス/ifindex 指示不可）。<br>・責務: 自ノード Pod へ `mado0` 配線（`netkit` primary はホスト netns 永続配置）、単一共有 BPF uRPF 登録、Pod-IP リース監査イベント出力、Router 更新時の `router_state_map[0..1]` 切替＆ピンマップ動的確保・解放。 |
| **`mado-router`** | Workload | DaemonSet | `false` / `false` | **`CAP_SYS_ADMIN` なし・ホスト特権パス非マウント**（限定共有: UDS 空ディレクトリ `/run/mado` `0750`、非秘密キャッシュ専用 `hostPath` `DirectoryOrCreate` `/var/lib/mado-router-cache` `0700` [※`ephemeralCacheOnly: true` 時は非マウント・`emptyDir(Memory)` 限定]、SPIFFE Opt-In 時のみ `spiffe-csi-driver` 読み取り専用 UDS）。<br>・**必須封じ込め**: **`seccompProfile`・`readOnlyRootFilesystem: true`・`allowPrivilegeEscalation: false`・`mountPropagation: None`**。<br>・権限: Pod 閉域 `CAP_BPF` + `CAP_NET_ADMIN`（自 Pod netns の TCX アタッチ用）＋ `CAP_NET_RAW`（`Encrypted` モード有効時のみ起動時から付与・ソケットのみ遅延確保）。<br>・**最小 K8s RBAC**: **`EgressRouterConfig` の `get, list, watch` および自ノード `CertificateSigningRequest` の `create, get` のみ**（`Pod`・`Node`・`Secret`・`ClusterProfile`・`ConfigMap` 権限ゼロ）。<br>・証明書・キャッシュ境界: **ノード毎エフェメラル mTLS 秘密鍵（メモリ/`tmpfs` のみ、ディスク永続化絶対禁止）**。キャッシュ保存物は非秘密の `EgressRouterConfig` のみ。<br>・責務: UDS クライアント（起動・再起動時は `/readyz=200` 前に全既存 Pod の `(pod_ip, pod_epoch)` フルスナップショット同期を完了）、HRW シャーディング、Flow-First (`policy_gen`) LPM、ロックフリーレートクォータ＋5s LRU 占有監視、TCX eBPF、TCP RST 合成。 |
| **`mado-controller`** | Workload / Gateway | Deployment (2–3) | `false` / `false` | **純粋な K8s Reconciler + CSR Approver（自前 HTTPS 配信サーバ・Proof 発行 API・Webhook サーバすべてゼロ）**。<br>・Workload モード: `EgressBackend` / `EgressRoute` / `Namespace` Reconcile、CSR 自動承認、`ClusterProfile` 経由でのリモート Gateway `EndpointSlice`/`Service`（および任意で Gateway CA `ConfigMap`）取得、`EgressBackend` 単位の **`EgressRouterConfig`**（解決済みポリシー・Gateway 宛先・`caBundlePEM` 同梱）生成。<br>・Gateway モード: `EgressGateway` Reconcile、シャード別 Deployment/Service/PDB 管理、必要時の `ClusterProfile` 経由リモート Workload CA `ConfigMap` のローカル同期（`--mode=workload\|gateway` で 1 バイナリ共用）。 |
| **`mado-gateway`** | Gateway | Deployment (シャード別) | `false` / `false` | **QoS `Guaranteed` 推奨（CPU `requests == limits`）**。<br>・**必須封じ込め**: **`seccompProfile`・`readOnlyRootFilesystem: true`・`allowPrivilegeEscalation: false`・`mountPropagation: None`**。<br>・権限: Pod 閉域 **`CAP_NET_ADMIN` + `CAP_BPF` + `CAP_NET_RAW`（`gw-user AF_PACKET` 必須）**（`/dev/net/tun` ゼロ、ホスト `rtnetlink` 禁止）。<br>・**最小 K8s RBAC**: **`EgressGateway` CRD と CA 証明書専用 `ConfigMap`（`data["ca.crt"]`）の `get, list, watch` のみ**（`Secret`・`ClusterProfile`・書込権限完全ゼロ；自サーバ証明書は `Secret` ボリュームマウントで読み込み）。<br>・責務: クラスタ/TrustDomain 別専用 `RootCertStore` ピニングによる mTLS 検証、クラスタ単位 `allowedClusterCIDRs` 検証（Opt-Out LPM ＆ Encrypted/GSO ユーザー空間双方）、TCX eBPF、5-tuple 戻り表（`BPF_NOEXIST` + FIN/RST 能動削除）、`table inet mado_nat`、`ctnetlink DESTROY` / `EgressRingBuf` 監査ログ、`GOAWAY` 無停止ドレイン。 |
| **`madoctl`** | 運用者端末 | 単体 CLI | — | `madoctl trace <ns>/<pod> <dst_ip>:<port> [proto]` による 1 コマンド経路・ドロップ理由診断。 |

---

## 3. End-to-End パケット経路

```text
Client Pod (mado0 1本のみ・CNI無改変・Pod専用ラベル不要・Multi-Pool IPAM対応)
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
   │         - 緊急ポリシー更新時: cfg.policy_gen++ (EgressRouterConfig の policyGeneration 更新時のみ) -> 即遮断
   │         - draining 状態 (DRAINING_NO_NEW_FLOWS) でのミスは新規生成禁止 -> 即 DROP/RST
   │         - 死亡 GW ヒットの TCP 非 SYN は RFC 9293 TCP RST 即合成
   │      2. 【新規フロー / ポリシー再評価時のみ】
   │         - ロックフリー 1 秒エポックレートクォータ (newFlowsPerSecPerPod=200既定 + 5s共有LRU占有監視)
   │         - O(1) pod_policy_map[src_ip] -> (policy_group_id, pod_epoch) -> lpm_route_map -> (pool_id, proto/port許可)
   │           ※ 管理者 EgressBackend 上限違反・未許可プロトコルは即 POOL_BLACKHOLE
   │      3. 新規フロー割当: HRW Primary シャード内全 GW へ PERCPU ロックレス RR
   │      4. TCP SYN MSS Clamping (bpf_l4_csum_replace O(1) 差分更新のみ)
   │      5. アライメント済み予約帯 (49152 + slot*N, N=8既定, セッション終了時スロット再利用) で対称ハッシュ外側 UDP sport 付与
   │         ※ 複数 GW 分散の LoadBalancer VIP 宛時は自動で N=1 縮退
   │      6. カーネルネイティブ Geneve (RFC 8926, 20B) ENCAP (非GSO含め ENCAP_L3/L4/L2(20) 指定、bpf_loop 廃止、Jumbo 9000B 対応)
   │         -> bpf_redirect_neigh(eth0)
   │  • eth0 (tcx/ingress — Opt-Out / Encrypted 共通戻り検証強化):
   │      - Opt-Out (UDP/6081 Geneve): Geneve 20B + (data_sid, wire_dst_ip, aligned_port_range) 検証 (不一致は TCX_DROP)
   │      - 剥離後 (Opt-Out・Encrypted 双方共通): rt_flow_table 逆5-tuple (ICMP Error は埋め込み元5-tuple) 照合
   │        ＋ pin.pod_epoch == pod_policy_map[client_pod_ip].pod_epoch && pin.policy_gen == cfg.policy_gen 検証
   │      - bpf_redirect(mado-in)
   │  • Encrypted (QUIC UDP/4433): 遅延確保 AF_PACKET + Quinn へ透過送出 (戻りも同一検証適用)
   ▼  UDP/4433 (純粋 QUIC / HTTP/3 / RFC 9484) ・ UDP/6081 (Opt-Out 標準 Geneve RFC 8926, ポート変更可)
mado-gateway (hostNetwork: false, 単一 netns, /dev/net/tun ゼロ, 最小読み取り RBAC のみ)
   │  • eth0 (tcx/ingress eBPF):
   │      - Opt-Out (UDP/6081 Geneve & gso_size == 0): Geneve Option TLV の data_sid -> pt_sessions[data_sid] (max 65,536, 厳密 32B) で peer_ip + aligned_port_range + cluster_id を検証
   │        → cluster_cidrs LPM Trie で inner_src_ip ∈ allowedClusterCIDRs[cluster_id] を検証
   │        → gw_return_flows (5-tuple, IPv4/IPv6 分離): 既存一致時は書込 0、新規のみ BPF_NOEXIST で登録
   │          (TCP FIN/RST 観測時は能動削除)
   │      - Encrypted (UDP/4433 QUIC) & GSO パススルー: TCX_PASS -> Quinn ユーザー空間で inner_src_ip ∈ session.allowed_cluster_cidrs
   │        を必須検証 (不一致は破棄 + mado_gateway_spoofed_src_ip_drops_total 計上) -> gw_return_flows 登録 -> gw-user (AF_PACKET) -> gw-kern
   │  • nftables (table inet mado_nat — Default Drop 厳格化):
   │      - raw prerouting/output: udp dport/sport {4433, 6081} notrack
   │      - forward / input: policy drop! 許可は ct mark 0x100 && ct state established,related 等のみ
   │      - deniedDestinationCIDRs: IPv4/IPv6 特殊網 (::ffff:0:0/96 含) + GW eth0 CIDR + net1 BGP ピア IP 自動拒否
   │      - Outbound: ct mark 0x100 -> masquerade fully-random (or snat to <static_pool> fully-random)
   │      - 監査ログ (opt-in): ctnetlink DESTROY / EgressRingBuf (stdout JSON 禁止)
   │  • gw-kern (tcx/egress eBPF — 5-tuple 戻り経路):
   │      - gw_return_flows (IPv4/IPv6 分離・TCP 2M + UDP 512k 推奨; conntrack の 1.5〜2 倍) で逆 5-tuple (ICMP Error は埋め込み元 5-tuple) 照合 -> session (data_sid / QUIC)
   │        ※ TCP FIN/RST 観測時は能動削除、追い出し発生時は mado_gateway_return_map_evictions_total 計上
   │      - Opt-Out: カーネルネイティブ Geneve ENCAP (+48B/+68B, 64KB GSO / 9000B Jumbo 対応) -> bpf_redirect_neigh(eth0)
   ▼  egressInterface (Multus 外部 VLAN net1 または専用 Egress NIC) + ToR BGP (BFD 300ms×3)
External Network / Partner / Internet
```
