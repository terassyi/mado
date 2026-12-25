# Mado（窓）— 認証・ゼロトラスト・監査・暗号監視仕様

> 全体インデックス: [README.md](README.md) ｜ 関連: [crds.md](crds.md), [operations.md](operations.md) ｜ ADR: [0001](../development/architecture-decisions/0001-cluster-scoped-podcidr-and-5tuple-return-table.md), [0002](../development/architecture-decisions/0002-clusterprofile-direct-discovery.md), [0003](../development/architecture-decisions/0003-k8s-native-config-distribution.md)

---

## 1. プラガブル認証アーキテクチャ（`KubernetesPKI` 既定 / SPIFFE Opt-In）

SPIFFE/SPIRE を強制依存にせず、**「SPIFFE なしの標準 K8s PKI 環境でノード固有鍵により即稼働でき、既存 SPIFFE/SPIRE 基盤を持つクラスタからは無改造・無停止で Opt-In・段階的混在できる」** 2 層分離アーキテクチャを採用する。ノード単位 PodCIDR のクロス・クラスタ同期および `SignedProofToken` は **完全廃止** とする（ADR 0001）。

> **初期実装（v0.1.0）スコープ注記**: 本仕様は `SpiffeWorkloadAPI` を無破壊で後載せできる Trait・CRD・検証境界を定義する。v0.1.0 では `KubernetesPKI` を本実装し、`SpiffeWorkloadAPI` の実体実装および SPIRE E2E は v0.2+ 拡張とする（[roadmap.md](../development/roadmap.md)）。

### 1.1 ID プロバイダ（`identity.provider` — クラスタ単位で混在可）

| プロバイダ | 位置づけ | ノード固有鍵・証明書・CA 取得経路 | 厳格検証ルール（カスタム `rustls` Verifier 必須） |
|---|---|---|---|
| **`KubernetesPKI`** | **既定（SPIFFE 不要）** | **単一静的 Secret 共有を厳禁！** 各 `mado-router` Pod がメモリ/`tmpfs` 上でノード固有鍵を生成し、**K8s `CertificateSigningRequest` (CSR) API** または **`cert-manager-csi-driver`** で取得。<br>・CSR 承認不変条件: `mado-controller` は `csr.spec.username == system:serviceaccount:mado-system:mado-router` かつ `csr.spec.extra["authentication.kubernetes.io/pod-uid"]` → Informer `Pod.spec.nodeName` を照合し、申請 DNS SAN が厳密に `<nodeName>.<dnsSANDomain>` 1 本（`CA:FALSE`・`EKU: clientAuth`・他 SAN 禁止）の場合のみ承認。CSR 更新にも 40–60% 広域ジッター＋起動時ジッター＋完了 CSR 回収を適用。 | ・**CN フォールバック明示禁止**、**厳密に 1 本の DNS SAN のみ**許可。<br>・ワイルドカードは RFC 6125 単一ラベル（`^[^.]+\.`）のみ許可、ASCII 小文字＋末尾ドット除去へ正規化。<br>・クラスタ別 CA 分離（または X.509 Name Constraints）を推奨。 |
| **`SpiffeWorkloadAPI`** | **Opt-In（無改造 SPIRE・v0.2+）** | `spiffe-csi-driver`（`readOnly: true`）UDS ＋ **SPIFFE Federation**（`ClusterFederatedTrustDomain`＋`ClusterSPIFFEID.spec.federatesWith` 必須；GW が非 SPIFFE の場合は TLS ピン留め付き **SPIFFE Bundle Endpoint (HTTPS)** 自動同期）。 | ・複数 SVID 返却に備え **`svidHint`**（`ClusterSPIFFEID.spec.hint`）または `expectedSPIFFEIDPrefix` で決定選択。<br>・SPIFFE X.509-SVID 全構造検査（URI SAN 厳密 1 本、`CA:FALSE`、`KeyUsage: digitalSignature`・`keyCertSign`/`cRLSign` 禁止、EKU、ノード名単一セグメント `^[a-zA-Z0-9._-]+$` で `/` 禁止）。<br>・標準 1h 短命 SVID 受容（TTL 許容範囲: 下限 `>= 5m`、上限 `maxClientCertTTLHours` 規定）。 |

### 1.2 双方向 CA ピニング & `allowedClients[i]` 1:1 拘束
- **フラット `RootCertStore` 統合の厳禁**: Gateway はカスタム `rustls::server::danger::ClientCertVerifier` を実装し、`root_hint_subjects()` は空 `&[]`（QUIC 3 倍増幅防止）とする。ピア証明書 SAN（`spiffe://` の `trustDomain` または DNS SAN）から単一の `allowedClients[i]` を特定し、**そのクラスタ専用の `RootCertStore` のみ**でチェーン検証する。
- **新規ハンドシェイクでの期限切れ厳格拒否**: `ClientCertVerifier` は常に `not_after + clockSkewLeewaySeconds` のみ許容し、`expiredCertGraceSeconds` は **新規接続へ絶対適用しない**。
- **TLS → データパス 1:1 拘束**: TLS ハンドシェイクで確定した `allowedClients[i]`（`cluster_id`）を QUIC 接続および `pt_sessions[data_sid]` に固定し、そのクラスタの `allowedClusterCIDRs` / `allowPlaintextOptOut` / `maxConntrackPerCluster` のみを適用する。
- **Router 側 `acceptedServerVerifiers[]` も同一原則**: ライブ移行窓で PKI と SPIFFE を並記する際も、カスタム `ServerCertVerifier` で PKI CA と SPIFFE Federation Bundle をフラット統合せず、SAN 種別ごとに独立 `RootCertStore` で検証する。

### 1.3 `SpiffeWorkloadAPI` UDS 障害契約（v0.2+ 実装要件）
1. `spire-agent` 再起動等で UDS が切断されても直近の有効 SVID・Federated Trust Bundle をメモリ維持（空更新での破棄禁止）し、現 SVID 有効中は `/readyz` を落とさない。
2. ソケット再オープン含む指数バックオフ＋ジッターで自動再接続。初回起動時のみ初期 SVID/Bundle 取得完了まで `/readyz=503` とする。
3. 運用前提として `spire-agent` 側 Workload API レート制限および `ClusterSPIFFEID` の `mado-system` NS＋`mado-router` SA 限定スコープを必須とする。

---

## 2. 脅威モデル & クラスタ単位 PodCIDR 検証

Cilium Multi-Pool IPAM 等のエフェメラル PodCIDR に無改造対応するため、Mado は次の **2 層防御の脅威モデル** を明示的に採用する（ADR 0001）。

1. **Pod 侵害防御（ノード内・100% 遮断）**:
   - `mado-node-agent` の単一共有 `BPF_NETKIT_PEER` 静的 uRPF（Source IP Lock）により、侵害されたワークロード Pod が他 Pod の IP を騙るパケットをホスト入口で 100% ドロップする。
2. **クラスタ間防御（Gateway・100% 遮断）**:
   - Gateway は TLS ハンドシェイクで確定した `cluster_id` に紐づく **`allowedClusterCIDRs`**（複数プール CIDR を任意数登録可、空配列・`/0` は禁止）のみを Opt-Out（`cluster_cidrs` LPM Trie）および Encrypted/GSO ユーザー空間双方で許可し、他クラスタ・外部 IP 偽装を 100% 遮断する。
   - 既存フローの戻りハイジャックは Gateway 5-tuple 戻り表の **`BPF_NOEXIST`（既存所有者上書き禁止）** で構造的に防ぐ。
3. **明示的スコープ外**:
   - 非特権・`seccomp`・`readOnlyRootFilesystem`・`CAP_SYS_ADMIN` なしで封じ込めた `mado-router` コンテナ自体が侵害された場合の「同一クラスタ内他ノード Pod IP 偽装」は、本脅威モデルのスコープ外とする（必要時は `mado-node-agent` の Pod-IP リース監査イベントと SIEM 相関で検知する）。

---

## 3. K8s ネイティブ設定配信・CA 同期・最小 RBAC（ADR 0002 / 0003）

自前の署名付き HTTPS 配信サーバおよび Proof 発行 API は設けない。

- **Workload 側（`mado-router`）**:
  - `mado-controller (workload)` が `EgressBackend` / `EgressRoute` / `Namespace` および `ClusterProfile` 由来の Gateway エンドポイント一覧・解決済み Gateway CA（`caBundlePEM`）を **`EgressRouterConfig`** CRD へ出力する。
  - `mado-router` の RBAC は **`EgressRouterConfig` の `get, list, watch` と自ノード `CertificateSigningRequest` の `create, get` のみ** とし、`Pod` / `Node` / `Secret` / `ClusterProfile` / `ConfigMap` への権限は完全ゼロとする。
- **Gateway 側（`mado-gateway`）**:
  - `mado-gateway` の RBAC は **`EgressGateway` CRD と CA 証明書専用 `ConfigMap`（`data["ca.crt"]`）の `get, list, watch` のみ** とし、`Secret` / `ClusterProfile` / 書込権限は完全ゼロとする。
  - 自サーバ証明書は `Secret` の読み取り専用ボリュームマウントで取得する。
- **CA Bundle のクラスタ間受け渡し（片方向・双方向両対応）**:
  - **片方向**: 運用者（GitOps / `trust-manager` 等）がローカル `ConfigMap`（`caConfigMapRef`）へ配置する。
  - **双方向**: `mado-controller` が `ClusterProfile` 経由で相手クラスタの `mado-system` 内 CA `ConfigMap` を最小読み取り RBAC（`resourceNames` 限定推奨）で取得し、Workload 側は `EgressRouterConfig.caBundlePEM` へ埋め込み、Gateway 側はローカル CA `ConfigMap` へ同期する。空データ・不正 PEM 応答時は **フェイルセーフで直近有効キャッシュを維持＋Critical アラート**とする。

---

## 4. `table inet mado_nat`（Default Drop）& 監査ログ & `underlayCryptoGuard`

### 4.1 Gateway `nftables` 防御
- `table inet mado_nat` の `forward` / `input` チェーンは **`policy drop`** とし、`ct mark 0x100 ct state established,related` 以外の戻り通過を禁止。
- `raw prerouting` / `output` で `UDP/4433 notrack` を設定しトンネル自体の conntrack 消費をゼロ化。
- `deniedDestinationCIDRs` に IPv4 特殊網に加え、IPv6（`::1/128`, `fe80::/10`, `fc00::/7`, `ff00::/8`, **`::ffff:0:0/96`**）および **Gateway `eth0` アンダーレイ CIDR・`egressInterface` (`net1`) ToR BGP ピア IP** を自動内蔵拒否。
- `masquerade` / `snat` は `fully-random`（`NF_NAT_RANGE_PROTO_RANDOM_FULLY`）必須、`tcp_loose=0`。

### 4.2 高 CPS / 規制コンプライアンス監査ログ & 短命 Pod 相関
- **`stdout` JSON 出力禁止**: 高 CPS 時の CPU 逆転を防ぐためバイナリ／バッチ OTLP または Syslog 転送のみ。
- **モード分離**:
  - 一般高 CPS（既定 opt-in）: `source: CtNetlinkDestroy`（1 フロー = 1 イベント）。フロー終了時発火の性質上 `onBufferFull: FailClosed` は技術的に成立しないため、**CRD CEL（`x-kubernetes-validations`）で `CtNetlinkDestroy + FailClosed` を拒否**する。
  - **PCI-DSS / SOC2 規制クラスタ**: `enabled: true` かつ **`source: EgressRingBuf`（`NEW` + `DESTROY` 両イベント記録：GW クラッシュ時も長寿命 C2 開始証跡を保全し `FailClosed` が機能）**を必須要件とする。
- **Pod-IP リース監査イベント（短命 Pod の 100% 決定的 SIEM 相関）**: `mado-node-agent` が Pod アタッチ／デタッチ（CAS）時に同期で `{ ts, event: "attach"|"detach", node, pod_ip, ifindex, pod_epoch, namespace, pod_name, pod_uid, service_account }` を出力する。

### 4.3 `underlayCryptoGuard`（PlaintextOptOut 向けアクティブ暗号監視）
- ホスト側 `mado-node-agent` がホスト netlink で Cilium WireGuard / XFRM IPsec 状態を監視し、ローカル UDS 経由で `mado-router` へ通知（`CustomCommand` 禁止）。
- `failureThreshold: 3`（15s）＋ `recoveryCooldownSeconds: 300` により単発誤検知フラッピングを防止。
- 既定は `onViolation: AlertOnly`（5,000 ノード一斉誤検知による Encrypted CPU メルトダウン防止）。PCI-DSS 等の規制セグメントでは `dataMode: Encrypted` 強制または Encrypted 余力 Preflight 済み `onViolation: FallbackToEncrypted` を必須とする。
