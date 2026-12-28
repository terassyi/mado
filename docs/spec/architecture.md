# Mado（窓）— 全体アーキテクチャ & 権限分離仕様

> 全体インデックス: [README.md](README.md) ｜ 関連 ADR: [0001](../development/architecture-decisions/0001-cluster-scoped-podcidr-and-5tuple-return-table.md), [0002](../development/architecture-decisions/0002-clusterprofile-direct-discovery.md), [0003](../development/architecture-decisions/0003-k8s-native-config-distribution.md), [0008](../development/architecture-decisions/0008-encrypted-only-rfc9484-and-remove-plaintext-optout.md), [0009](../development/architecture-decisions/0009-k8s-v137-pod-certificate-request-and-cluster-trust-bundle.md)

---

## 1. 対象プラットフォーム前提と不変条件

| 項目 | 確定仕様 |
|---|---|
| **対象基盤** | 自社管理オンプレミス大規模ベアメタル Kubernetes マルチクラスタ（1,000〜5,000+ ノード、複数ラック／複数 DC、25GbE/100GbE、ToR BGP） |
| **対象カーネル / K8s** | **Linux &ge; 6.7 単一ターゲット**（`netkit L3` + `BPF_NETKIT_PEER` + `TCX` 専用）・**Kubernetes v1.37+ GA**（`PodCertificateRequest`・`ClusterTrustBundle`・`MutatingAdmissionPolicy` GA 前提） |
| **CNI / IPAM / MCS 独立性** | メイン CNI（`eth0`）無改変・CNI プラグイン不要・MCS 実装不要。**Cilium Multi-Pool IPAM 等の動的／エフェメラル PodCIDR に完全対応**。クラスタ間ディスカバリは SIG-Multicluster **`ClusterProfile`（`multicluster.x-k8s.io/v1alpha1`）** 経由の直接 K8s API 取得（Pod IP 直接 / LoadBalancer VIP 両対応、内部 Trait で拡張可能） |
| **TUN デバイス** | **完全ゼロ**（Router / Gateway ともに `/dev/net/tun` 不使用） |
| **プロトコル & IP ファミリ** | 任意 L4 透過（TCP / UDP / SCTP / ICMP / ICMPv6 等、L4 終端禁止）＋ **Dual-Stack（4/6 クロスファミリ独立）** |
| **クラスタ間 CIDR 統制** | **クラスタ間で Pod CIDR 非重複**（自社 IPAM 統制前提）。ノード単位の静的 `Node.spec.podCIDR` 連続性は要求しない |
| **権限分離 & K8s ネイティブ配信** | 特権配線（`mado-node-agent`：`setns`/bpffs・ネットワーク非露出・秘密鍵なし）とパケット終端（`mado-router`：`hostNetwork: false`・`CAP_SYS_ADMIN` なし）を物理分離。設定配信は K8s ネイティブ Watch に統一し、`mado-router`（`EgressRouterConfig` RO のみ）・`mado-gateway`（`EgressGateway` + `ClusterTrustBundle` RO のみ・**eBPF / `CAP_BPF` 不要**）ともに **`ConfigMap` / `Secret` / `ClusterProfile` / 書込権限完全ゼロ**（ADR 0008 / 0009） |
| **暗号化・認証ポリシー** | v0.1.0 は **100% 純粋な TLS 1.3 mTLS QUIC Datagrams（RFC 9484 `CONNECT-IP` / UDP 4433 のみ、独自ワイヤ仕様完全ゼロ、FIPS 140-3 `aws-lc-fips` 対応）** に一本化（`PlaintextOptOut`［Geneve RFC 8926・ADR 0007］は v0.2+ 拡張へ延期、ADR 0008）。認証は **`KubernetesPKI`（既定・K8s 1.37 `PodCertificateRequest`）** と **`SpiffeWorkloadAPI`（Opt-In・v0.2+ 無改造 SPIRE）** をクラスタ単位で選択・混在可 |
| **外部ルーティング（BGP/BFD）** | 標準 **FRR（`bgpd` + `bfdd`）または BIRD** への外部委譲（Rust での BGP/BFD プロトコル自前実装禁止、ADR 0008） |
| **スケール & シャーディング** | **HRW シャード別 `Service`/`EndpointSlice` × シャード内全 GW フルメッシュ**（&le;2,000 ノード: `S=1`、5,000+ ノード: `S=4..N`、On-Demand 遅延接続） |
| **現実的メモリ予算** | Workload 2 DaemonSets 合算で **約 70–90 MiB / ノード**（5,000 ノード全体で約 350–450 GiB）。Gateway Pod は **約 260–380 MiB / Pod**（ユーザー空間 5-tuple 戻り表 2M TCP + 512k UDP 込み；カーネル `nf_conntrack` 1M ~335 MiB は別枠） |

---

## 2. コンポーネント構成と厳格な権限分離・封じ込め

メイン CNI 無改変・CNI プラグイン不要を維持しつつ、**ホスト特権層（配線＋アンダーレイ監視）** と **ネットワーク終端層（QUIC/eBPF/mTLS 秘密鍵）** を **2 つの独立 DaemonSet（静的 Rust バイナリ）** へ物理分離する。

| コンポーネント | 配置 | 形態 | `hostNetwork` / `hostPID` | 権限・封じ込め・責務 |
|---|---|---|---|---|
| **`mado-node-agent`** | Workload | DaemonSet | `true` / `false`（`/var/run/netns` のみ） | **ネットワーク非露出・mTLS 秘密鍵不可・生パケット処理 0**。<br>・`CAP_SYS_ADMIN` + `CAP_NET_ADMIN` + `CAP_BPF` のみ。<br>・**必須封じ込め**: **`seccompProfile`**（`setns(CLONE_NEWNET)`/`bpf`/netlink のみ許可、`mount`/`ptrace`/`init_module`/`kexec` 等全拒否）、**`readOnlyRootFilesystem: true`**、メトリクスは `127.0.0.1`/UDS 限定。<br>・**UDS gRPC サーバ責務**: `/run/mado/agent.sock`（`0750`＋専用 UID/GID＋`SO_PEERCRED` 検証）を **`mado-node-agent` 側で listen**（gRPC over UDS・`tonic` TLS 無効、更新時の新旧 Router ソケット衝突防止）。Router からの UDS 応答は常に非信頼入力（64 KiB 上限・同時実行制限・厳格タイムアウト・パス/ifindex 指示不可）。<br>・責務: 自ノード Pod へ `mado0` 配線（`netkit` primary はホスト netns 永続配置）、単一共有 BPF uRPF 登録、Pod-IP リース監査イベント出力、Router 更新時の `router_state_map[0..1]` 切替＆ピンマップ動的確保・解放。 |
| **`mado-router`** | Workload | DaemonSet | `false` / `false` | **`CAP_SYS_ADMIN` なし・ホスト特権パス非マウント**（限定共有: UDS 空ディレクトリ `/run/mado` `0750`、非秘密キャッシュ専用 `hostPath` `DirectoryOrCreate` `/var/lib/mado-router-cache` `0700` [※`ephemeralCacheOnly: true` 時は非マウント・`emptyDir(Memory)` 限定]、標準 `podCertificate` Projected Volume [RO]、SPIFFE Opt-In 時のみ `spiffe-csi-driver` RO UDS）。<br>・**必須封じ込め**: **`seccompProfile`・`readOnlyRootFilesystem: true`・`allowPrivilegeEscalation: false`・`mountPropagation: None`**。<br>・**起動時権限降格 & 権限**: コンテナは UID 0 で起動し、起動直後のみ `CAP_SETUID` + `CAP_SETGID` と `PR_SET_KEEPCAPS` を用いて Pod 閉域の `CAP_BPF` + `CAP_NET_ADMIN`（自 Pod `mado-in` の読み取り専用 TCX ガード用）＋ `CAP_NET_RAW`（`mado-in AF_PACKET` 用）を保持したまま専用非 root UID/GID へ降格し、`CAP_SETUID` / `CAP_SETGID` を即座に破棄してから `/run/mado/agent.sock` へ接続する（ADR 0005）。<br>・**最小 K8s RBAC**: **`EgressRouterConfig` の `get, list, watch` のみ**（`CertificateSigningRequest`・`Pod`・`Node`・`Secret`・`ClusterProfile`・`ConfigMap`・**書込権限すべて完全ゼロ**、ADR 0009）。<br>・証明書境界: **K8s 1.37 GA `PodCertificateRequest`（kubelet 鍵生成・自動ローテーション・ファイル監視ホットリロード）** または `CertManagerCSI`（同一ファイル監視実装）。<br>・責務: UDS クライアント（起動・再起動時は `/readyz=200` 前に全既存 Pod の `(pod_ip, pod_epoch)` フルスナップショット同期を完了）、HRW シャーディング、Flow-First (`policy_gen`) LPM＋ロックフリーレートクォータ（パケット無改変 TCX eBPF）、純粋 RFC 9484 QUIC Datagrams（`Quinn`）、ユーザー空間 MSS Clamping・戻り検証・TCP RST 合成。 |
| **`mado-controller`** | Workload / Gateway | Deployment (2–3) | `false` / `false` | **純粋な K8s Reconciler + `PodCertificateRequest` Signer（自前 HTTPS 配信サーバ・Proof 発行 API・Webhook サーバすべてゼロ）**。<br>・Workload モード: `EgressBackend` / `EgressRoute` / `Namespace` Reconcile、`PodCertificateRequest` Signer（`NodeRestriction` 保証済みの `spec.nodeName` 等を直接検証；外部 Signer 委譲も可）、`ClusterProfile` 経由でのリモート Gateway `EndpointSlice`/`Service`（および任意で Gateway `ClusterTrustBundle`）取得、`EgressBackend` 単位の **`EgressRouterConfig`**（解決済みポリシー・Gateway 宛先・`caBundlePEM` 同梱）生成。<br>・Gateway モード: `EgressGateway` Reconcile、シャード別 Deployment/Service/PDB 管理、必要時の `ClusterProfile` 経由リモート Workload `ClusterTrustBundle` のローカル同期（`--mode=workload\|gateway` で 1 バイナリ共用）。 |
| **`mado-gateway`** | Gateway | Deployment (シャード別) | `false` / `false` | **QoS `Guaranteed` 推奨（CPU `requests == limits`）**。<br>・**必須封じ込め**: **`seccompProfile`・`readOnlyRootFilesystem: true`・`allowPrivilegeEscalation: false`・`mountPropagation: None`**。**K8s User Namespaces（`hostUsers: false`）** 内で UID 0（ホスト上は非特権 UID へマップ）として動作し、`capabilities.drop: ["ALL"]` と組み合わせる。<br>・権限: Pod 閉域 **`CAP_NET_ADMIN` + `CAP_NET_RAW`（`gw-user AF_PACKET` + `table inet mado_nat`）のみ**（**`CAP_BPF`・eBPF 完全不要**、`/dev/net/tun` ゼロ、ホスト `rtnetlink` 禁止、ADR 0008）。<br>・**最小 K8s RBAC**: **`EgressGateway` CRD と `ClusterTrustBundle`（`certificates.k8s.io/v1`）の `get, list, watch` のみ**（`ConfigMap`・`Secret`・`ClusterProfile`・書込権限完全ゼロ；自サーバ証明書は `podCertificate` または `Secret` RO ボリュームマウントで読み込み、ADR 0009）。<br>・責務: クラスタ/TrustDomain 別専用 `RootCertStore` ピニングによる mTLS 検証、純粋 RFC 9484 QUIC Datagrams（`Quinn`）、メモリ安全な Rust ユーザー空間での `allowedClusterCIDRs` 検証＆ 5-tuple 戻り表（`insert_if_absent` + FIN/RST 能動削除）、`table inet mado_nat`、`ctnetlink DESTROY` / `UserspaceFlowEvents` 監査ログ、`GOAWAY` 無停止ドレイン＋ FRR/BIRD 委譲の Post-Drain BGP `/32` Withdraw。 |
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
mado-router (hostNetwork: false, hostPID: false, CAP_SYS_ADMIN なし, K8s 1.37 PodCertificateRequest)
   │  • mado-in (tcx/ingress — パケット無改変の高速ポリシーガード):
   │      1. 【Flow-First 最先頭】rt_flow_table (既定 32,768 / 高密度拡張可 131,072) 参照:
   │         - ヒット && pin.policy_gen == cfg.policy_gen && pin.pod_epoch == pod_policy_map[src_ip].pod_epoch:
   │           → LPM / クォータを全スキップし即 TCX_PASS -> AF_PACKET
   │         - 緊急ポリシー更新時: cfg.policy_gen++ (EgressRouterConfig の policyGeneration 更新時のみ) -> 0ms 遮断
   │         - draining 状態 (DRAINING_NO_NEW_FLOWS) でのミスは新規生成禁止 -> 即 TCX_DROP
   │      2. 【新規フロー / ポリシー再評価時のみ】
   │         - ロックフリー 1 秒エポックレートクォータ (newFlowsPerSecPerPod=200既定 + 5s共有LRU占有監視)
   │         - O(1) pod_policy_map[src_ip] -> (policy_group_id, pod_epoch) -> lpm_route_map -> (pool_id, proto/port許可)
   │           ※ 管理者 EgressBackend 上限違反・未許可プロトコルはカーネル内で即 TCX_DROP (POOL_BLACKHOLE)
   │         - 許可フローは rt_flow_table 登録 -> TCX_PASS -> AF_PACKET
   │  • ユーザー空間 Rust (mado-in AF_PACKET <-> Quinn UDP/4433):
   │      - 往路: HRW Primary シャード内全 GW へラウンドロビン、TCP SYN MSS Clamping、死亡 GW 非 SYN には RFC 9293 TCP RST 合成
   │        -> 純粋 RFC 9484 CONNECT-IP QUIC Datagram (Context ID = 0) として eth0 UDP/4433 送出
   │      - 復路: Quinn 復号 -> rt_flow_table 逆 5-tuple (ICMP Error は埋め込み元 5-tuple) 照合
   │        ＋ pin.pod_epoch == pod_policy_map[client_pod_ip].pod_epoch && pin.policy_gen == cfg.policy_gen 検証 (不一致は破棄)
   │        -> mado-in AF_PACKET -> Client Pod mado0
   ▼  UDP/4433 (100% 純粋 TLS 1.3 mTLS QUIC / HTTP/3 / RFC 9484 CONNECT-IP — 独自ワイヤ仕様 0)
mado-gateway (hostNetwork: false, 単一 netns, /dev/net/tun ゼロ, eBPF/CAP_BPF ゼロ, 最小読取 RBAC のみ)
   │  • ユーザー空間 Rust (Quinn UDP/4433 <-> gw-user AF_PACKET):
   │      - 往路: Quinn 復号 -> inner_src_ip ∈ session.allowed_cluster_cidrs 必須検証 (不一致は破棄 + spoofed_src_ip_drops_total)
   │        -> 5-tuple 戻り表 (IPv4/IPv6 分離・insert_if_absent 上書き禁止・TCP FIN/RST 能動削除) 登録
   │        -> gw-user (AF_PACKET) -> netkit L3 ペア -> gw-kern ingress
   │      - 復路: gw-kern -> gw-user (AF_PACKET) -> 逆 5-tuple (ICMP Error 埋め込み含む) で戻り表照合 (FIN/RST 能動削除)
   │        -> 対応 QUIC セッション (old/new Router 2-Slot 自然収容) へ RFC 9484 QUIC Datagram 返送
   │  • nftables (table inet mado_nat — Default Drop 厳格化):
   │      - raw prerouting/output: udp dport/sport 4433 notrack
   │      - forward / input: policy drop! 許可は ct mark 0x100 && ct state established,related 等のみ
   │      - deniedDestinationCIDRs: IPv4/IPv6 特殊網 (::ffff:0:0/96 含) + GW eth0 CIDR + net1 BGP ピア IP 自動拒否
   │      - Outbound: ct mark 0x100 -> masquerade fully-random (or snat to <static_pool> fully-random)
   │      - 監査ログ (opt-in): ctnetlink DESTROY / UserspaceFlowEvents (NEW+DESTROY + FailClosed、stdout JSON 禁止)
   ▼  egressInterface (Multus 外部 VLAN net1 または専用 Egress NIC) + FRR/BIRD ToR BGP (BFD 300ms×3)
External Network / Partner / Internet
```
