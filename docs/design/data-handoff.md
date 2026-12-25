# Mado（窓）— データ受け渡しデザイン（Control Plane / Data Plane / Kernel↔Userspace）

> 全体デザイン: [overview.md](overview.md) ｜ マップ詳細: [router-gateway-maps.md](router-gateway-maps.md) ｜ 仕様正本: [../spec/architecture.md](../spec/architecture.md), [../spec/datapath.md](../spec/datapath.md), [../spec/operations.md](../spec/operations.md)

本ドキュメントは、Mado 全体で **どのコンポーネントが、どの境界・プロトコルを使って、どのデータを誰へ受け渡すか** を「制御プレーン」「データプレーン（カーネル↔ユーザー空間境界）」「観測・監査」の 3 層で定義する。

---

## 1. 制御・設定データの受け渡し（Control Plane Handoff）

自前の設定配信サーバは持たず、**K8s ネイティブ Watch（＋ `ClusterProfile` 直接取得）** と **ノード内 UDS 同期バリア** の 2 系統に統一する。

```mermaid
flowchart TB
  subgraph GWCluster["Gateway Cluster"]
    GAPI["Gateway kube-apiserver<br/>(EndpointSlice / Service / CA ConfigMap)"]
    GCRD["EgressGateway CRD"]
    GCtrl["mado-controller (gateway)"]
    GSecret["Secret Volume Mount (RO)<br/>serverCertSecretRef"]
    GW["mado-gateway<br/>(RBAC: EgressGateway + CA ConfigMap RO)"]
  end

  subgraph WCluster["Workload Cluster"]
    WCRD["EgressBackend / EgressRoute / EgressNodeConfig"]
    WCtrl["mado-controller (workload)"]
    RConf["EgressRouterConfig CRD<br/>(Policy + Resolved GW IPs + caBundlePEM)"]
    CSR["K8s CertificateSigningRequest API"]
    WAPI["Workload kube-apiserver<br/>(Pod metadata / CA ConfigMap)"]
    Agent["mado-node-agent (hostNetwork)"]
    Router["mado-router (non-privileged)<br/>(RBAC: EgressRouterConfig RO + own CSR)"]
  end

  GAPI -.->|"ClusterProfile Watch<br/>(EndpointSlice / Service / optional CA)"| WCtrl
  WAPI -.->|"ClusterProfile Watch<br/>(optional remote CA ConfigMap)"| GCtrl

  WCRD -->|"Reconcile"| WCtrl
  WCtrl -->|"Write compiled config"| RConf
  RConf -->|"K8s Watch + local cache"| Router
  Router <-->|"CSR create / approve"| CSR
  WCtrl -->|"Approve CSR (pod-uid -> nodeName)"| CSR

  WAPI -->|"Watch node Pods"| Agent
  Agent <-->|"gRPC over UDS /run/mado/agent.sock<br/>(SO_PEERCRED, sync barrier, PodEpoch)"| Router

  GCRD -->|"Reconcile"| GCtrl
  GCtrl -->|"Sync local CA ConfigMap"| GAPI
  GCRD -->|"K8s Watch (RO)"| GW
  GAPI -->|"CA ConfigMap Watch (RO)"| GW
  GSecret -->|"tmpfs / RO file mount"| GW
```

### 受け渡し境界ごとの契約

| # | 送信元 → 受信先 | 受け渡し経路 | 渡すデータ | 保証・失敗時挙動 |
|---|---|---|---|---|
| 1 | Gateway K8s API → Workload `mado-controller` | `ClusterProfile` 直接 Watch | シャード別 `EndpointSlice`（Pod IP + `terminating`）/ `Service`（LoadBalancer VIP）/ 任意 CA `ConfigMap` | `mado-system` 限定最小 RBAC。リモート断時は直近有効キャッシュ維持（空更新破棄禁止） |
| 2 | Workload `mado-controller` → `mado-router` | `EgressRouterConfig` CRD（K8s Watch） | `policyGeneration`・コンパイル済みルール・解決済み GW 宛先一覧・`caBundlePEM` | Router は `/var/lib/mado-router-cache`（非秘密）へキャッシュし Controller 停止中も継続 |
| 3 | `mado-router` ↔ K8s CSR / `mado-controller` | `certificates.k8s.io/v1` CSR API | ノード固有エフェメラル鍵の CSR → 署名済みクライアント証明書 | 秘密鍵はメモリ/`tmpfs` 限定。`pod-uid -> nodeName` 厳格照合で承認 |
| 4 | `mado-node-agent` ↔ `mado-router` | gRPC over UDS `/run/mado/agent.sock`（`tonic` TLS 無効・`0750`・`SO_PEERCRED`） | ① Pod アタッチ/デタッチ `(pod_ip, namespace, labels, pod_epoch)` 同期バリア<br>② Router 起動時フルスナップショット | **同期バリア**: Router の BPF 登録 ACK 完了まで `mado0` を配線しない。Router からの応答は非信頼入力（64 KiB 上限・厳格タイムアウト・パス/`ifindex` 指示不可） |
| 5 | Gateway `EgressGateway` + CA `ConfigMap` → `mado-gateway` | K8s Watch（読取専用）＋ Secret ボリュームマウント | `allowedClients`・`allowedClusterCIDRs`・CA `data["ca.crt"]`・サーバ鍵/証明書 | `Secret`・`ClusterProfile`・書込 RBAC は完全ゼロ。空 CA 更新時は直近キャッシュ維持 |

---

## 2. データパス上のパケット受け渡し詳細（往路 & 復路 × Opt-Out & Encrypted）

`/dev/net/tun` は完全ゼロ。**Opt-Out 高速パス（標準 Geneve RFC 8926 / UDP 6081）は往路・復路とも 100% カーネル内（eBPF）で完結**し、**Encrypted（純粋 QUIC / UDP 4433）および GSO パスのみ `AF_PACKET` でユーザー空間（`Quinn`）へ受け渡す**。
また、Gateway 内に **`gw-user` ↔ `gw-kern` の `netkit L3` ペア** を置くことで、Opt-Out（`bpf_redirect(gw_kern, BPF_F_INGRESS)`）と Encrypted（`AF_PACKET -> gw-user -> gw-kern`）の双方を **`iifname == "gw-kern"` の単一 `table inet mado_nat` パイプラインへ完全合流** させる。

### 2.1 往路（Outbound: Client Pod → External Network）ステップ詳細

| Step | 場所 / フック | 受け渡し機構 | パケットの状態変化 & 検証 |
|---|---|---|---|
| **O1** | Client Pod (`mado0`) → Host (`nk-pod`) | `netkit L3`（L2 ヘッダなし生 IP） | Client Pod がデフォルト／対象ルートで `mado0` へ送信。メイン CNI (`eth0`) は無改変。 |
| **O2** | Host `BPF_NETKIT_PEER` | `bpf_redirect_peer(router_ifindex)` | `client_urpf_map[ifindex]` で Source IP Lock 検証。定常時は `router_state_map[0]`（active）へゼロコピー直接配送（更新窓中のみ `client_router_pin_map` で新旧振分）。 |
| **O3** | `mado-router` (`mado-in` TCX ingress) | 経路分岐:<br>・Opt-Out → **O4a**<br>・Encrypted → **O4b** | Flow-First で `RT_FLOW_TABLE` 照合（`policy_generation` + `pod_epoch` 一致なら即決定）。ミス時はレートクォータ → `POD_POLICY_MAP` → `ROUTE_POLICY_LPM`（1 回引き）→ `GATEWAY_SLOTS_MAP` → `RT_FLOW_TABLE` 登録。TCP SYN は `bpf_l4_csum_replace` で MSS Clamping。 |
| **O4a** | `mado-router` Opt-Out（カーネル完結） | `bpf_skb_adjust_room` → `bpf_redirect_neigh(eth0)` | 外側 IP + UDP（`sport = base_port + (jhash(tuple) & port_mask)`, `dport = 6081`）+ 20B Geneve ヘッダ（RFC 8926 + `data_session_id` TLV）を付与し、`eth0` へ直接送出（**ユーザー空間 0 経由**）。 |
| **O4b** | `mado-router` Encrypted（ユーザー空間） | `TCX_PASS` → `mado-in` 遅延 `AF_PACKET` → `Quinn` UDP/4433 | `mado-router` Pod 内は `mado-in` からのカーネル転送を止め、`AF_PACKET` で生 L3 IP パケットを 1 回だけ受信。RFC 9484 `CONNECT-IP` QUIC Datagram に暗号化して `eth0` から UDP/4433 送出。 |
| **O5a** | `mado-gateway` (`eth0` TCX ingress / Opt-Out) | `bpf_skb_adjust_room`（剥離）→ `bpf_redirect(gw_kern, BPF_F_INGRESS)` | `UDP/6081` Geneve & `gso_size == 0` を確認 → `PT_SESSIONS[data_session_id]`（32B）で `peer_ip`・ポート帯検証 → `CLUSTER_CIDRS_LPM` で `inner_src_ip` 検証 → `GW_RETURN_FLOWS` 照合（一致時書込 0、新規のみ `BPF_NOEXIST`、他セッション上書きは `ReturnFlowHijack` ドロップ、TCP FIN/RST は能動削除）→ 外側ヘッダ剥離 → `gw-kern` ingress へ投入。 |
| **O5b** | `mado-gateway` (`eth0` TCX ingress / Encrypted・GSO) | `TCX_PASS` → `Quinn` → `gw-user` `AF_PACKET` → `gw-kern` ingress | `UDP/4433`（純粋 QUIC）または `gso_size > 0` を `Quinn` へ渡す。復号後、ユーザー空間で `inner_src_ip ∈ session.allowed_cluster_cidrs` を必須検証 → `GW_RETURN_FLOWS` へ `BPF_NOEXIST` 登録 → `gw-user` (`AF_PACKET`) へ生 L3 IP 送信 → 対向の `gw-kern` ingress へ合流。 |
| **O6** | `mado-gateway` (`table inet mado_nat` → `net1`) | Linux L3 ルーティング + `nftables` | `iifname == "gw-kern"` で `ct mark 0x100` 付与・`deniedDestinationCIDRs`（`::ffff:0:0/96`・`eth0`・BGP ピア含）拒否・`fully-random` SNAT/Masquerade → `net1`（外部 VLAN / ToR BGP）へ送出。 |

### 2.2 復路（Return: External Network → Client Pod）ステップ詳細

| Step | 場所 / フック | 受け渡し機構 | パケットの状態変化 & 検証 |
|---|---|---|---|
| **R1** | External (`net1`) → `mado-gateway` (`table inet mado_nat`) | `nftables` (`forward` `policy drop`) | `ct mark 0x100 && ct state established,related` のみ通過。逆 NAT により宛先 IP が元の Client Pod IP へ復元され、ルーティング表で `gw-kern` egress へ向かう。 |
| **R2** | `mado-gateway` (`gw-kern` TCX egress) | 逆 5-tuple 照合 → 経路分岐:<br>・Opt-Out → **R3a**<br>・Encrypted → **R3b** | 逆 5-tuple（**ICMP/ICMPv6 Error は埋め込み元 5-tuple を抽出**）で `GW_RETURN_FLOWS` を検索（TCP FIN/RST 観測時は能動削除）→ `ROUTER_SESSIONS[router_session_id]`（32B）から最新 `active_data_session_id`・`peer_ip`・`base_port`・`transport_mode` を取得。 |
| **R3a** | `mado-gateway` Opt-Out 返送（カーネル完結） | `bpf_skb_adjust_room` → `bpf_redirect_neigh(eth0)` | 外側 IP + UDP（`sport = 6081`, `dport = base_port + (jhash(tuple) & port_mask)`）+ 20B Geneve ヘッダ（`active_data_session_id` TLV）を付与し、`eth0` から直接返送（**ユーザー空間 0 経由**）。 |
| **R3b** | `mado-gateway` Encrypted 返送（ユーザー空間） | `TCX_PASS` → `gw-kern` → `gw-user` `AF_PACKET` → `Quinn` | `gw-kern` から対向 `gw-user` へ抜けた生 L3 IP パケットを `AF_PACKET` で受信し、対応 QUIC 接続の RFC 9484 Datagram として UDP/4433 返送。 |
| **R4a** | `mado-router` (`eth0` TCX ingress / Opt-Out) | デカプセル化 → `bpf_redirect(mado_in, 0)` | `UDP/6081` Geneve 20B + `(data_session_id, wire_dst_ip, aligned_port_range)` 検証 → 外側ヘッダ剥離 → 逆 5-tuple（ICMP Error 埋め込み含む）で `RT_FLOW_TABLE` 照合 ＋ **`pin.pod_epoch == pod_policy_map[client_pod_ip].pod_epoch && pin.policy_generation == cfg.policy_generation`** 検証（不一致は `TCX_DROP`）→ `mado-in` へ直接リダイレクト。 |
| **R4b** | `mado-router` (`eth0` → `Quinn` / Encrypted) | `TCX_PASS` → `Quinn` 復号 → `mado-in` `AF_PACKET` | QUIC 復号後、R4a と **同一の `RT_FLOW_TABLE` ＋ `pod_epoch` ＋ `policy_generation` 検証** を必須実行し、`mado-in` の `AF_PACKET` へ書き込み。 |
| **R5** | `mado-router` (`mado-in`) → Host `netkit` → Client Pod (`mado0`) | `netkit L3` ペア配送 | Client Pod の `mado0` へ L3 戻りパケットが到着（送信元・宛先とも透過）。 |

### 2.3 カーネル ↔ ユーザー空間のデータ受け渡し方式（4 パターンに限定）

| 方向 | 受け渡し機構 | 用途 | 特徴 |
|---|---|---|---|
| **ユーザー空間 → カーネル** | BPF Map 更新（`BPF_F_RDONLY_PROG` マップ群） | ポリシー・Pod 世代・セッション名簿・クラスタ CIDR・GW スロット | 制御イベント時のみ書込。データパス eBPF からは読取専用で安全 |
| **カーネル → ユーザー空間（データ）** | `AF_PACKET`（Router: 遅延確保 / Gateway: `gw-user`） | **Encrypted（QUIC）および GSO パススルーのみ** | `/dev/net/tun` 不使用。Opt-Out 定常パスでは一切経由しない |
| **カーネル → ユーザー空間（統計）** | `BPF_MAP_TYPE_PERCPU_HASH`（`*_METRICS`） | 全転送・ドロップのパケット数／バイト数 | ロックレス・アトミック競合ゼロ。ユーザー空間がスクレイプ時に全コア合算 |
| **カーネル → ユーザー空間（イベント）** | `BPF_MAP_TYPE_RINGBUF` | `ROUTER_DROP_EVENTS`（`madoctl trace`） / `GATEWAY_AUDIT_RINGBUF`（規制監査 `NEW`+`DESTROY`） | 単一リングバッファ。監査満杯時は `DropAndAlert` または `FailClosed` |

---

## 3. セッション確立 & 定期ローテーション時の受け渡し順序

1. **初回セッション確立（QUIC 制御ストリーム）**:
   - `mado-router` → `mado-gateway`: mTLS 接続 ＋ `CONNECT-IP` 1 ストリーム要求（2 本目は `409 Conflict`）。
   - `mado-gateway`: ピア証明書 SAN から単一 `allowedClients[i]`（独立 `RootCertStore`）を特定 → `RouterSessionId`・`DataSessionId` 採番 → `PT_SESSIONS` & `ROUTER_SESSIONS` 登録 → `200 OK` で返却。
   - `mado-router`: `SlotAllocator` で `slot_index` 確保 → `GATEWAY_SLOTS_MAP[slot_index]` 登録 → トラフィック開始。
2. **定期ローテーション（3 ステップ HTTP/3 `REKEY`・0 ロス・ADR 0007）**:
   - Step 1: Router が同一 mTLS QUIC 接続上で `POST /mado/v1/plaintext-sessions/rekey` を送信 → GW が `PT_SESSIONS[data_session_id_new]` のみ追加（`ROUTER_SESSIONS` は旧維持）して `200 OK` で返却。
   - Step 2: Router が新旧双方許容＋往路切替を `GATEWAY_SLOTS_MAP` へ反映 → `POST /mado/v1/plaintext-sessions/rekey/commit` を送信。
   - Step 3: GW が `commit` 受信後に初めて `ROUTER_SESSIONS[router_session_id].active_data_session_id` を原子切替して `200 OK` → グレース（10–30s）後に旧 `PT_SESSIONS` 削除。
