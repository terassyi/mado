# Mado（窓）— データ受け渡しデザイン（Control Plane / Data Plane / Kernel↔Userspace）

> 全体デザイン: [overview.md](overview.md) ｜ マップ・テーブル詳細: [router-gateway-maps.md](router-gateway-maps.md) ｜ 仕様正本: [../spec/architecture.md](../spec/architecture.md), [../spec/datapath.md](../spec/datapath.md), [../spec/operations.md](../spec/operations.md) ｜ ADR: [0008](../development/architecture-decisions/0008-encrypted-only-rfc9484-and-remove-plaintext-optout.md), [0009](../development/architecture-decisions/0009-k8s-v137-pod-certificate-request-and-cluster-trust-bundle.md)

本ドキュメントは、v0.1.0 の Mado 全体で **どのコンポーネントが、どの境界・プロトコルを使って、どのデータを誰へ受け渡すか** を「制御プレーン」「データプレーン（カーネル↔ユーザー空間境界）」「セッション確立・Make-Before-Break 更新」の 3 層で定義する。

---

## 1. 制御・設定データの受け渡し（Control Plane Handoff）

自前の設定配信サーバは持たず、**K8s ネイティブ Watch（＋ `ClusterProfile` 直接取得・K8s 1.37 `PodCertificateRequest` / `ClusterTrustBundle`）** と **ノード内 gRPC over UDS 同期バリア** の 2 系統に統一する。

```mermaid
flowchart TB
  subgraph GWCluster["Gateway Cluster"]
    GAPI["Gateway kube-apiserver<br/>(EndpointSlice / Service / ClusterTrustBundle)"]
    GCRD["EgressGateway CRD"]
    GCtrl["mado-controller (gateway)"]
    GCert["podCertificate or Secret Volume Mount (RO)"]
    GW["mado-gateway<br/>(RBAC: EgressGateway + ClusterTrustBundle RO)"]
  end

  subgraph WCluster["Workload Cluster"]
    WCRD["EgressBackend / EgressRoute / EgressNodeConfig"]
    WCtrl["mado-controller (workload)"]
    RConf["EgressRouterConfig CRD<br/>(Policy + Resolved GW IPs + caBundlePEM)"]
    PCR["K8s 1.37 PodCertificateRequest API (kubelet managed)"]
    WAPI["Workload kube-apiserver<br/>(Pod metadata / ClusterTrustBundle)"]
    Agent["mado-node-agent (hostNetwork)"]
    Router["mado-router (non-privileged)<br/>(RBAC: EgressRouterConfig RO only)"]
  end

  GAPI -.->|"ClusterProfile Watch<br/>(EndpointSlice / Service / optional ClusterTrustBundle)"| WCtrl
  WAPI -.->|"ClusterProfile Watch<br/>(optional remote ClusterTrustBundle)"| GCtrl

  WCRD -->|"Reconcile"| WCtrl
  WCtrl -->|"Write compiled config"| RConf
  RConf -->|"K8s Watch + local cache"| Router
  WCtrl -->|"Sign PCR (NodeRestriction verified)"| PCR
  PCR -->|"podCertificate Projected Volume (RO)"| Router

  WAPI -->|"Watch node Pods"| Agent
  Agent <-->|"gRPC over UDS /run/mado/agent.sock<br/>(SO_PEERCRED, sync barrier, PodEpoch)"| Router

  GCRD -->|"Reconcile"| GCtrl
  GCtrl -->|"Sync per-cluster ClusterTrustBundle"| GAPI
  GCRD -->|"K8s Watch (RO)"| GW
  GAPI -->|"Per-cluster ClusterTrustBundle Watch (RO)"| GW
  GCert -->|"RO file mount"| GW
```

### 受け渡し境界ごとの契約

| # | 送信元 → 受信先 | 受け渡し経路 | 渡すデータ | 保証・失敗時挙動 |
|---|---|---|---|---|
| 1 | Gateway K8s API → Workload `mado-controller` | `ClusterProfile` 直接 Watch | シャード別 `EndpointSlice`（Pod IP + `terminating`）/ `Service`（LoadBalancer VIP）/ 任意 `ClusterTrustBundle` | `mado-system` 限定最小 RBAC。リモート断時は直近有効キャッシュ維持（空更新破棄禁止） |
| 2 | Workload `mado-controller` → `mado-router` | `EgressRouterConfig` CRD（K8s Watch） | `policyGeneration`・コンパイル済みルール・解決済み GW 宛先一覧・`caBundlePEM` | Router は `/var/lib/mado-router-cache`（非秘密）へキャッシュし Controller 停止中も継続。書込 RBAC ゼロ |
| 3 | kubelet / `mado-controller` → `mado-router` | K8s 1.37 `PodCertificateRequest` + `podCertificate` Projected Volume (RO) | ノード固有エフェメラル鍵（kubelet 生成・ノード外不出）＋署名済みクライアント証明書 | `mado-router` に CSR RBAC・自前鍵生成/GC 不要。ファイル監視ホットリロードで Make-Before-Break 更新 |
| 4 | `mado-node-agent` ↔ `mado-router` | gRPC over UDS `/run/mado/agent.sock`（`tonic` TLS 無効・`0750`・`SO_PEERCRED`） | ① Pod アタッチ/デタッチ `(pod_ip, namespace, labels, pod_epoch)` 同期バリア<br>② Router 起動時フルスナップショット | **同期バリア**: Router の BPF 登録 ACK 完了まで `mado0` を配線しない。Router からの応答は非信頼入力（64 KiB 上限・厳格タイムアウト・パス/`ifindex` 指示不可） |
| 5 | Gateway `EgressGateway` + `ClusterTrustBundle` → `mado-gateway` | K8s Watch（読取専用）＋ RO ボリュームマウント | `allowedClients`・`allowedClusterCIDRs`・クラスタ別 `ClusterTrustBundle`（独立 `RootCertStore`）・サーバ証明書 | `ConfigMap`・`Secret`・`ClusterProfile`・書込 RBAC は完全ゼロ。空更新時は直近キャッシュ維持 |

---

## 2. データパス上のパケット受け渡し詳細（v0.1.0: 純粋 RFC 9484 QUIC 一本化）

`/dev/net/tun` は完全ゼロ。v0.1.0 は全トラフィックを **100% 純粋な TLS 1.3 mTLS QUIC Datagrams（RFC 9484 `CONNECT-IP` / UDP 4433）** で転送する（Geneve Opt-Out 高速パスは v0.2+ 拡張、ADR 0007 / 0008）。
Gateway 内に **`gw-user` ↔ `gw-kern` の `netkit L3` ペア** を置くことで、`Quinn`（`AF_PACKET`）と **`iifname == "gw-kern"` の `table inet mado_nat` パイプライン** を TUN ゼロで接続する。

### 2.1 往路（Outbound: Client Pod → External Network）ステップ詳細

| Step | 場所 / フック | 受け渡し機構 | パケットの状態変化 & 検証 |
|---|---|---|---|
| **O1** | Client Pod (`mado0`) → Host (`nk-pod`) | `netkit L3`（L2 ヘッダなし生 IP） | Client Pod がデフォルト／対象ルートで `mado0` へ送信。メイン CNI (`eth0`) は無改変。 |
| **O2** | Host `BPF_NETKIT_PEER` | `bpf_redirect_peer(router_ifindex)` | `client_urpf_map[ifindex]` で Source IP Lock 検証。定常時は `router_state_map[0]`（active）へゼロコピー直接配送（更新窓中のみ `client_router_pin_map` で新旧振分）。 |
| **O3** | `mado-router` (`mado-in` TCX ingress / パケット無改変) | `TCX_PASS` → `mado-in` `AF_PACKET`（拒否は即 `TCX_DROP`） | Flow-First で `RT_FLOW_TABLE` 照合（`policy_generation` + `pod_epoch` 一致なら即 `TCX_PASS`）。ミス時は `DRAINING_NO_NEW_FLOWS` 判定 → レートクォータ → `POD_POLICY_MAP` → `ROUTE_POLICY_LPM` → `BLACKHOLE_POOL_ID` はカーネル内で即 `TCX_DROP`、許可フローのみ `RT_FLOW_TABLE` 登録して `TCX_PASS`。 |
| **O4** | `mado-router` ユーザー空間（`Quinn`） | `AF_PACKET` 読取 → `Quinn` UDP/4433 | HRW Primary シャード内 GW へラウンドロビン（死亡 GW 非 SYN は RFC 9293 TCP RST 合成）、TCP SYN MSS Clamping 後、純粋 RFC 9484 `CONNECT-IP` QUIC Datagram（`Context ID = 0`）へ暗号化して `eth0` UDP/4433 送出。 |
| **O5** | `mado-gateway` ユーザー空間（eBPF ゼロ・`Quinn`） | `Quinn` 復号 → `gw-user` `AF_PACKET` → `gw-kern` ingress | 復号後、**単一検証パスで `inner_src_ip ∈ session.allowed_cluster_cidrs` を必須検証**（不一致は破棄 + `spoofed_src_ip_drops_total`）→ Rust シャード 5-tuple 戻り表へ **`insert_if_absent`** 登録（他セッション上書きは `ReturnFlowHijack` 破棄、TCP FIN/RST 能動削除）→ `gw-user` (`AF_PACKET`) へ生 L3 IP 送信 → 対向 `gw-kern` ingress へ到着。 |
| **O6** | `mado-gateway` (`table inet mado_nat` → `net1`) | Linux L3 ルーティング + `nftables` | `iifname == "gw-kern"` で `ct mark 0x100` 付与・`deniedDestinationCIDRs`（`::ffff:0:0/96`・`eth0`・BGP ピア含）拒否・`fully-random` SNAT/Masquerade → `net1`（外部 VLAN / FRR・BIRD ToR BGP）へ送出。 |

### 2.2 復路（Return: External Network → Client Pod）ステップ詳細

| Step | 場所 / フック | 受け渡し機構 | パケットの状態変化 & 検証 |
|---|---|---|---|
| **R1** | External (`net1`) → `mado-gateway` (`table inet mado_nat`) | `nftables` (`forward` `policy drop`) | `ct mark 0x100 && ct state established,related` のみ通過。逆 NAT により宛先 IP が元の Client Pod IP へ復元され、ルーティング表で `gw-kern` egress へ向かう。 |
| **R2** | `mado-gateway` ユーザー空間（`gw-user` `AF_PACKET` → `Quinn`） | `gw-kern` → `gw-user` `AF_PACKET` → `Quinn` UDP/4433 | 逆 5-tuple（**ICMP/ICMPv6 Error は埋め込み元 5-tuple を抽出**）で Rust 5-tuple 戻り表を照合（TCP FIN/RST 観測時は能動削除）→ 対応する `RouterSessionId` の QUIC 接続（2-Slot 旧/新 Router 自然収容）へ RFC 9484 QUIC Datagram として UDP/4433 返送。 |
| **R3** | `mado-router` ユーザー空間（`Quinn` → `mado-in` `AF_PACKET`） | `Quinn` 復号 → 戻り検証 → `mado-in` `AF_PACKET` | 復号後、逆 5-tuple（ICMP Error 埋め込み含む）で `RT_FLOW_TABLE` 照合 ＋ **`pin.pod_epoch == pod_policy_map[client_pod_ip].pod_epoch && pin.policy_generation == cfg.policy_generation`** を厳格検証（不一致は破棄 + `mado_router_return_verification_drops_total`）→ `mado-in` の `AF_PACKET` へ書き込み。 |
| **R4** | `mado-router` (`mado-in`) → Host `netkit` → Client Pod (`mado0`) | `netkit L3` ペア配送 | Client Pod の `mado0` へ L3 戻りパケットが到着（送信元・宛先とも透過）。 |

### 2.3 カーネル ↔ ユーザー空間のデータ受け渡し方式（4 パターンに限定）

| 方向 | 受け渡し機構 | 用途 | 特徴 |
|---|---|---|---|
| **ユーザー空間 → カーネル** | BPF Map 更新（`BPF_F_RDONLY_PROG` マップ群：Host・Router のみ） | uRPF・2-Slot・ポリシー LPM・Pod 世代・ランタイム設定 | 制御イベント時のみ書込。データパス eBPF からは読取専用で安全 |
| **カーネル → ユーザー空間（データ）** | `AF_PACKET`（Router: `mado-in` / Gateway: `gw-user`） | 純粋 RFC 9484 QUIC（`Quinn`）データ送受信 | `/dev/net/tun` 不使用。Gateway は eBPF / `CAP_BPF` 完全ゼロ |
| **カーネル → ユーザー空間（統計）** | `BPF_MAP_TYPE_PERCPU_HASH`（`AGENT_METRICS` / `ROUTER_METRICS`） | Host / Router eBPF の転送・ドロップ統計 | ロックレス・アトミック競合ゼロ。スクレイプ時に全コア合算 |
| **カーネル → ユーザー空間（イベント）** | `BPF_MAP_TYPE_RINGBUF`（`ROUTER_DROP_EVENTS`） | Router ドロップ通知（`madoctl trace`） | Gateway 監査はユーザー空間有界チャネル（`UserspaceFlowEvents`）または `CtNetlinkDestroy` |

---

## 3. セッション確立 & Make-Before-Break 更新順序

1. **初回セッション確立（純粋 RFC 9484 `CONNECT-IP`）**:
   - `mado-router` → `mado-gateway`: TLS 1.3 mTLS QUIC 接続 ＋ Extended CONNECT（`:method = CONNECT`, `:protocol = connect-ip`）1 ストリーム要求（2 本目は `409 Conflict`）。
   - `mado-gateway`: ピア証明書 SAN から単一 `allowedClients[i]`（専用 `ClusterTrustBundle` 由来の独立 `RootCertStore`）を特定 → `RouterSessionId` 採番・`AuthenticatedQuicSession` 登録 → `200 OK` で返却。
2. **証明書ローテーション（Make-Before-Break・RFC 9001 §4.4）**:
   - kubelet が `podCertificate` Projected Volume の証明書を自動更新 → `mado-router` がファイル監視で検知 → 新証明書で新規 QUIC + `CONNECT-IP` 接続を確立 → 新規フローを新接続へ切替 → 旧接続は既存フロー完了後にクローズ（Gateway 5-tuple 戻り表により 0 切断）。
