# Mado（窓）— 認証・ゼロトラスト・監査・暗号監視仕様

> 全体インデックス: [README.md](README.md) ｜ 関連: [crds.md](crds.md), [operations.md](operations.md) ｜ ADR: [0001](../development/architecture-decisions/0001-cluster-scoped-podcidr-and-5tuple-return-table.md), [0002](../development/architecture-decisions/0002-clusterprofile-direct-discovery.md), [0003](../development/architecture-decisions/0003-k8s-native-config-distribution.md), [0008](../development/architecture-decisions/0008-encrypted-only-rfc9484-and-remove-plaintext-optout.md), [0009](../development/architecture-decisions/0009-k8s-v137-pod-certificate-request-and-cluster-trust-bundle.md)

---

## 1. プラガブル認証アーキテクチャ（`KubernetesPKI` 既定 / SPIFFE Opt-In）

SPIFFE/SPIRE を強制依存にせず、**「SPIFFE なしの標準 K8s PKI 環境でノード固有鍵により即稼働でき、既存 SPIFFE/SPIRE 基盤を持つクラスタからは無改造・無停止で Opt-In・段階的混在できる」** 2 層分離アーキテクチャを採用する。ノード単位 PodCIDR のクロス・クラスタ同期および `SignedProofToken` は **完全廃止** とする（ADR 0001）。

> **初期実装（v0.1.0）スコープ注記**: 本仕様は `SpiffeWorkloadAPI` を無破壊で後載せできる Trait・CRD・検証境界を定義する。v0.1.0 では `KubernetesPKI` を本実装し、`SpiffeWorkloadAPI` の実体実装および SPIRE E2E は v0.2+ 拡張とする（[roadmap.md](../development/roadmap.md)）。

### 1.1 ID プロバイダ（`identity.provider` — クラスタ単位で混在可）

| プロバイダ | 位置づけ | ノード固有鍵・証明書・CA 取得経路 | 厳格検証ルール（カスタム `rustls` Verifier 必須） |
|---|---|---|---|
| **`KubernetesPKI`** | **既定（SPIFFE 不要・K8s 1.37 GA）** | **単一静的 Secret 共有を厳禁！** **Kubernetes v1.37 GA `PodCertificateRequest`（`certificates.k8s.io/v1`、KEP-4317）＋ `podCertificate` Projected Volume**（または `cert-manager-csi-driver`）を使用。**kubelet 本体がノード上で秘密鍵を生成（ノード外不出）・自動ローテーション**し、`mado-router` は読み取り専用ボリュームをファイル監視でホットリロードするだけ（自前 CSR クライアント・ジッター更新・CSR GC・CSR RBAC すべて不要、ADR 0009）。<br>・Signer 不変条件: `mado-controller`（または外部 Signer）は `kube-apiserver` / `NodeRestriction` が保証済みの `spec.nodeName`・`podName`・`podUID`・`serviceAccountName`（`mado-system:mado-router`）を検証し、DNS SAN が厳密に `<nodeName>.<dnsSANDomain>` 1 本（`CA:FALSE`・`EKU: clientAuth`・他 SAN 禁止）の証明書のみを発行する。 | ・**CN フォールバック明示禁止**、**厳密に 1 本の DNS SAN のみ**許可。<br>・ワイルドカードは RFC 6125 単一ラベル（`^[^.]+\.`）のみ許可、ASCII 小文字＋末尾ドット除去へ正規化。<br>・クラスタ別 CA 分離（または X.509 Name Constraints）を推奨。 |
| **`SpiffeWorkloadAPI`** | **Opt-In（無改造 SPIRE・v0.2+）** | `spiffe-csi-driver`（`readOnly: true`）UDS ＋ **SPIFFE Federation**（`ClusterFederatedTrustDomain`＋`ClusterSPIFFEID.spec.federatesWith` 必須；GW が非 SPIFFE の場合は TLS ピン留め付き **SPIFFE Bundle Endpoint (HTTPS)** 自動同期）。 | ・複数 SVID 返却に備え **`svidHint`**（`ClusterSPIFFEID.spec.hint`）または `expectedSPIFFEIDPrefix` で決定選択。<br>・SPIFFE X.509-SVID 全構造検査（URI SAN 厳密 1 本、`CA:FALSE`、`KeyUsage: digitalSignature`・`keyCertSign`/`cRLSign` 禁止、EKU、ノード名単一セグメント `^[a-zA-Z0-9._-]+$` で `/` 禁止）。<br>・標準 1h 短命 SVID 受容（TTL 許容範囲: 下限 `>= 5m`、上限 `maxClientCertTTLHours` 規定）。 |

### 1.2 双方向 CA ピニング & `allowedClients[i]` 1:1 拘束
- **フラット `RootCertStore` 統合の厳禁**: Gateway はカスタム `rustls::server::danger::ClientCertVerifier` を実装し、`root_hint_subjects()` は空 `&[]`（QUIC 3 倍増幅防止）とする。ピア証明書 SAN（`spiffe://` の `trustDomain` または DNS SAN）から単一の `allowedClients[i]` を特定し、**そのクラスタ専用の `RootCertStore` のみ**でチェーン検証する。
- **新規ハンドシェイクでの期限切れ厳格拒否**: `ClientCertVerifier` は常に `not_after + clockSkewLeewaySeconds` のみ許容し、`expiredCertGraceSeconds` は **新規接続へ絶対適用しない**。
- **TLS → データパス 1:1 拘束**: TLS ハンドシェイクで確定した `allowedClients[i]`（`cluster_id`）を QUIC 接続セッションに固定し、そのクラスタの `allowedClusterCIDRs` / `maxConntrackPerCluster` のみを適用する。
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
   - Gateway は TLS ハンドシェイクで確定した `cluster_id` に紐づく **`allowedClusterCIDRs`**（複数プール CIDR を任意数登録可、空配列・`/0` は禁止）のみをメモリ安全な Rust ユーザー空間の単一検証パスで許可し、他クラスタ・外部 IP 偽装を 100% 遮断する。
   - 既存フローの戻りハイジャックは Gateway 5-tuple 戻り表の **`insert_if_absent`（既存所有者上書き禁止）** で構造的に防ぐ。
3. **明示的スコープ外**:
   - 非特権・`seccomp`・`readOnlyRootFilesystem`・`CAP_SYS_ADMIN` なしで封じ込めた `mado-router` コンテナ自体が侵害された場合の「同一クラスタ内他ノード Pod IP 偽装」は、本脅威モデルのスコープ外とする（必要時は `mado-node-agent` の Pod-IP リース監査イベントと SIEM 相関で検知する）。

---

## 3. K8s ネイティブ設定配信・`ClusterTrustBundle` CA 同期・最小 RBAC（ADR 0002 / 0003 / 0009）

自前の署名付き HTTPS 配信サーバおよび Proof 発行 API は設けない。

- **Workload 側（`mado-router`）**:
  - `mado-controller (workload)` が `EgressBackend` / `EgressRoute` / `Namespace` および `ClusterProfile` 由来の Gateway エンドポイント一覧・解決済み Gateway CA（`caBundlePEM`）を **`EgressRouterConfig`** CRD へ出力する。
  - `mado-router` の RBAC は **`EgressRouterConfig` の `get, list, watch` のみ** とし、`CertificateSigningRequest` / `Pod` / `Node` / `Secret` / `ClusterProfile` / `ConfigMap` / **書込権限すべて完全ゼロ** とする（ADR 0009）。
- **Gateway 側（`mado-gateway`）**:
  - `mado-gateway` の RBAC は **`EgressGateway` CRD と `ClusterTrustBundle`（`certificates.k8s.io/v1` GA）の `get, list, watch` のみ** とし、汎用 `ConfigMap` / `Secret` / `ClusterProfile` / 書込権限は完全ゼロとする（ADR 0009）。
  - 自サーバ証明書は `podCertificate` または `Secret` の読み取り専用ボリュームマウントで取得する。
  - **独立 `RootCertStore` ピニング厳守**: 複数クラスタの CA を単一の `ClusterTrustBundle` や単一マウントファイルへフラット結合することを厳禁とし、必ず **クラスタごとに 1 `ClusterTrustBundle` オブジェクト** を個別に読み込み、クラスタ専用 `RootCertStore` へ拘束する。
- **CA Bundle のクラスタ間受け渡し（片方向・双方向両対応）**:
  - **片方向**: 運用者（GitOps / `trust-manager` 等）がローカルのクラスタ別 `ClusterTrustBundle` へ配置する。
  - **双方向**: `mado-controller` が `ClusterProfile` 経由で相手クラスタの `ClusterTrustBundle` を最小読み取り RBAC で取得し、Workload 側は `EgressRouterConfig.caBundlePEM` へ埋め込み、Gateway 側はローカル `ClusterTrustBundle` へ同期する。空データ・不正 PEM 応答時は **フェイルセーフで直近有効キャッシュを維持＋Critical アラート**とする。

---

## 4. `table inet mado_nat`（Default Drop）& 監査ログ

### 4.1 Gateway `nftables` 防御
- `table inet mado_nat` の `forward` / `input` チェーンは **`policy drop`** とし、`ct mark 0x100 ct state established,related` 以外の戻り通過を禁止。
- `raw prerouting` / `output` で `UDP/4433 notrack` を設定しトンネル自体の conntrack 消費をゼロ化。
- `deniedDestinationCIDRs` に IPv4 特殊網に加え、IPv6（`::1/128`, `fe80::/10`, `fc00::/7`, `ff00::/8`, **`::ffff:0:0/96`**）および **Gateway `eth0` アンダーレイ CIDR・`egressInterface` (`net1`) ToR BGP ピア IP** を自動内蔵拒否。
- `masquerade` / `snat` は `fully-random`（`NF_NAT_RANGE_PROTO_RANDOM_FULLY`）必須、`tcp_loose=0`。

### 4.2 高 CPS / 規制コンプライアンス監査ログ & 短命 Pod 相関
- **`stdout` JSON 出力禁止**: 高 CPS 時の CPU 逆転を防ぐためバイナリ／バッチ OTLP または Syslog 転送のみ。
- **モード分離**:
  - 一般高 CPS（既定 opt-in）: `source: CtNetlinkDestroy`（1 フロー = 1 イベント）。フロー終了時発火の性質上 `onBufferFull: FailClosed` は技術的に成立しないため、**CRD CEL（`x-kubernetes-validations`）で `CtNetlinkDestroy + FailClosed` を拒否**する。
  - **PCI-DSS / SOC2 規制クラスタ**: `enabled: true` かつ **`source: UserspaceFlowEvents`（`NEW` + `DESTROY` 両イベント記録：Gateway ユーザー空間有界チャネルにより GW クラッシュ時も長寿命 C2 開始証跡を保全し `FailClosed` が構造的に機能）** を必須要件とする。
- **Pod-IP リース監査イベント（短命 Pod の 100% 決定的 SIEM 相関）**: `mado-node-agent` が Pod アタッチ／デタッチ（CAS）時に同期で `{ ts, event: "attach"|"detach", node, pod_ip, ifindex, pod_epoch, namespace, pod_name, pod_uid, service_account }` を出力する。
- **v0.1.0 全経路暗号化（ADR 0008）**: v0.1.0 のデータプレーンは 100% 純粋な TLS 1.3 mTLS QUIC（RFC 9484）のみとし、閉域高速パス（Geneve RFC 8926 `PlaintextOptOut`・ADR 0007）は v0.2+ 拡張へ延期する。
