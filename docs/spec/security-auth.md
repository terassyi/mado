# Mado（窓）— 認証・ゼロトラスト・監査・暗号監視仕様

> 全体インデックス: [README.md](README.md) ｜ 関連: [crds.md](crds.md), [operations.md](operations.md)

---

## 1. プラガブル認証アーキテクチャ（`KubernetesPKI` 既定 / SPIFFE Opt-In）

SPIFFE/SPIRE を強制依存にせず、**「SPIFFE なしの標準 K8s PKI 環境でノード固有鍵により即稼働でき、既存 SPIFFE/SPIRE 基盤を持つクラスタからは無改造・無停止で Opt-In・段階的混在できる」** 2 層分離アーキテクチャを採用する。クロス・クラスタ `{ node_id -> pod_cidr }` 同期は **完全廃止** する。

> **初期実装（v0.1.0）スコープ注記**: 本仕様は `SpiffeWorkloadAPI` を無破壊で後載せできる Trait・CRD・検証境界を定義する。v0.1.0 では `KubernetesPKI` を本実装し、`SpiffeWorkloadAPI` の実体実装および SPIRE E2E は v0.2+ 拡張とする（[roadmap.md](../development/roadmap.md)）。

### 1.1 ID プロバイダ（`identity.provider` — クラスタ単位で混在可）

| プロバイダ | 位置づけ | ノード固有鍵・証明書・CA 取得経路 | 厳格検証ルール（カスタム `rustls` Verifier 必須） |
|---|---|---|---|
| **`KubernetesPKI`** | **既定（SPIFFE 不要）** | **単一静的 Secret 共有を厳禁！** 各 `mado-router` Pod がメモリ/`tmpfs` 上でノード固有鍵を生成し、**K8s `CertificateSigningRequest` (CSR) API** または **`cert-manager-csi-driver`** で取得。<br>・CSR 承認不変条件: `mado-controller` は `csr.spec.username == system:serviceaccount:mado-system:mado-router` かつ `csr.spec.extra["authentication.kubernetes.io/pod-uid"]` → Informer `Pod.spec.nodeName` を照合し、申請 DNS SAN が厳密に `<nodeName>.<dnsSANDomain>` 1 本（`CA:FALSE`・`EKU: clientAuth`・他 SAN 禁止）の場合のみ承認。CSR 更新にも 40–60% 広域ジッター＋起動時ジッター＋完了 CSR 回収を適用。 | ・**CN フォールバック明示禁止**、**厳密に 1 本の DNS SAN のみ**許可。<br>・ワイルドカードは RFC 6125 単一ラベル（`^[^.]+\.`）のみ許可、ASCII 小文字＋末尾ドット除去へ正規化。<br>・クラスタ別 CA 分離（または X.509 Name Constraints）を推奨。 |
| **`SpiffeWorkloadAPI`** | **Opt-In（無改造 SPIRE・v0.2+）** | `spiffe-csi-driver`（`readOnly: true`）UDS ＋ **SPIFFE Federation**（`ClusterFederatedTrustDomain`＋`ClusterSPIFFEID.spec.federatesWith` 必須；GW が非 SPIFFE の場合は TLS ピン留め付き **SPIFFE Bundle Endpoint (HTTPS)** 自動同期）。 | ・複数 SVID 返却に備え **`svidHint`**（`ClusterSPIFFEID.spec.hint`）または `expectedSPIFFEIDPrefix` で決定選択。<br>・SPIFFE X.509-SVID 全構造検査（URI SAN 厳密 1 本、`CA:FALSE`、`KeyUsage: digitalSignature`・`keyCertSign`/`cRLSign` 禁止、EKU、ノード名単一セグメント `^[a-zA-Z0-9._-]+$` で `/` 禁止）。<br>・標準 1h 短命 SVID 受容（TTL 許容範囲: 下限 `>= 5m`、上限 `maxClientCertTTLHours` 規定）。 |

### 1.2 双方向 CA ピニング & `allowedClients[i]` 1:1 拘束
- **フラット `RootCertStore` 統合の厳禁**: Gateway はカスタム `rustls::server::danger::ClientCertVerifier` を実装し、`root_hint_subjects()` は空 `&[]`（QUIC 3 倍増幅防止）とする。ピア証明書 SAN（`spiffe://` の `trustDomain` または DNS SAN）から単一の `allowedClients[i]` を特定し、**そのクラスタ専用の `RootCertStore` のみ**でチェーン検証する。
- **新規ハンドシェイクでの期限切れ厳格拒否**: `ClientCertVerifier` は常に `not_after + clockSkewLeewaySeconds` のみ許容し、`expiredCertGraceSeconds` は **新規接続へ絶対適用しない**。
- **TLS → L7 1:1 拘束**: TLS ハンドシェイクで確定した `allowedClients[i]` を QUIC 接続状態に固定し、L7 `CONNECT-IP` ではそのエントリの `cidrProofTrust` / `allowedClusterCIDRs` / `allowPlaintextOptOut` のみを適用する。
- **Router 側 `acceptedServerVerifiers[]` も同一原則**: ライブ移行窓で PKI と SPIFFE を並記する際も、カスタム `ServerCertVerifier` で PKI CA と SPIFFE Federation Bundle をフラット統合せず、SAN 種別ごとに独立 `RootCertStore` で検証する。

### 1.3 `SpiffeWorkloadAPI` UDS 障害契約（v0.2+ 実装要件）
1. `spire-agent` 再起動等で UDS が切断されても直近の有効 SVID・Federated Trust Bundle をメモリ維持（空更新での破棄禁止）し、現 SVID 有効中は `/readyz` を落とさない。
2. ソケット再オープン含む指数バックオフ＋ジッターで自動再接続。初回起動時のみ初期 SVID/Bundle/Proof 取得完了まで `/readyz=503` とする。
3. 運用前提として `spire-agent` 側 Workload API レート制限および `ClusterSPIFFEID` の `mado-system` NS＋`mado-router` SA 限定スコープを必須とする。

---

## 2. 統一・無改造 Node PodCIDR バインド（`SignedProofToken`）

### 2.1 発行プロトコル（3 重検証・`TokenReview` ゼロ・5,000 ノード耐性）
- `mado-router` は Workload 側 `mado-controller` のローカル HTTPS API へ **自らのクライアント証明書/SVID による mTLS（暗号学的 PoP）** で接続し、短命 **Projected ServiceAccount Token**（`aud: "mado-controller.<cluster>"`, `expirationSeconds: 600`, `boundObjectRef: Pod`）を提示する。
- `mado-controller` は以下 **3 重検証** を必須実行し、不一致時は即 **`403 Forbidden`** とする：
  1. **mTLS ピア検証**: ピア証明書を自クラスタの信頼 CA / SPIFFE Trust Bundle で厳格検証。
  2. **ローカル OIDC JWKS 検証（`kube-apiserver` 同期 `TokenReview` ゼロ）**: K8s OIDC JWKS（定期リフレッシュ＋`unknown_kid` 時再取得）で SA Token の署名・`iss`・`aud`・`sub == system:serviceaccount:mado-system:mado-router` を検証し、ローカル Informer キャッシュで `kubernetes.io.pod.uid` に該当する Pod の**実在・非削除（`deletionTimestamp == nil`）**と `Pod.spec.nodeName` → `Node.spec.podCIDRs` / `Node.metadata.uid` を確定。
  3. **クロスノード一致検証**: ノード固有 ID モードでは **「mTLS ピア証明書から抽出したノード名 == SA Token 由来 `Pod.spec.nodeName`」を厳格一致**させる。全クレームはサーバ側で導出し、クライアント自己申告値を一切信頼しない。
- 更新は **TTL の 40–60% の広域一様ジッター**＋コントローラ側トークンバケット＋`Retry-After` バックオフとし、5,000 ノード同時復旧時のサンダリングハードを防ぐ。署名秘密鍵は専用 SA + `resourceNames` 限定 RBAC（推奨: Vault Transit / KMS）で完全隔離する。

### 2.2 必須 JWS ヘッダ & クレーム（FIPS 準拠・マルチ GW/DR 共通）
- **Header**: `{ alg: "EdDSA" (fipsMode: true 時は aws-lc-fips の "ES256" 強制), typ: "mado-node-cidr-proof+jwt", kid }`
- **Claims**: `{ iss, aud: "mado.terassyi.net/gateway", sub, cluster, node_name, node_uid, pod_cidrs, cnf_jkt?, iat, nbf, exp, jti }`
  - `aud` はマルチ GW / DR `ControllerCanaryCold` 切替時の複合障害耐性のため固定プロトコル識別子とする。
- **Gateway 検証不変条件**: ①署名検証（`kid` 一致）、②`exp - iat <= 72h`・`clockSkewLeewaySeconds: 60`、③`aud`/`iss`/`cluster` 一致、④身元バインド（標準: `sub == peer_mtls_identity`；共有 SA 縮退時: `cnf_jkt == sha256(peer_cert_spki)`）、⑤`pod_cidrs` 非空（最大 IPv4 1 本 + IPv6 1 本）・`pod_cidrs ⊆ allowedClusterCIDRs`・プレフィックス長下限（`minIPv4PrefixLen` / `minIPv6PrefixLen`）検証。
- **共有 SA 縮退モード（`bindProofToCertSPKI: true`）の制約**: 既存 SPIRE が `/ns/<ns>/sa/<sa>` 固定規約の場合の移行縮退用。SVID 30 分毎更新で公開鍵が変わるため Controller 停止耐性が SVID 残寿命（30〜60 分）へ制限される。Fetch-Before-Activate と SVID TTL 24h 延長を推奨し、Webhook で `exactSPIFFEID` 時の `bindProofToCertSPKI: true` 付け忘れを拒否する。
- **任意 Opt-In (`X509RFC3779`)**: 社内 PKI / SPIRE `CredentialComposer` で `Node.spec.podCIDR` を RFC 3779 拡張（**必ず `critical: false`**）として発行済みの環境では本モードも選択可。

### 2.3 Gateway PodCIDR 所有権衝突ガード & JWKS 無停止/緊急失効
- **PodCIDR 所有権衝突ガード**: Gateway 戻り表で既に別 `(cluster_name, node_name)` / `node_uid` が所有するアクティブな `pod_cidr` への新規登録は **原則拒否**。新規 Proof の `iat` が厳密に新しく **かつ** 旧所有セッションへの **非同期・レート制限付きアクティブ QUIC `PING`（2–3s タイムアウト、イベントループ／マップロック非ブロック）** がタイムアウトした場合のみ上書きを許可し、`mado_gateway_pod_cidr_ownership_conflict_total`（High アラート）を計上する。
- **JWKS 自動取得 & 空 JWKS ポイズニング防止**: Gateway 側 `mado-controller` が各クラスタの `jwksConfigMapRef` または **クラスタ一意 MCS Service 名 `mado-controller-<clusterName>`** の `jwksEndpoint`（TLS 信頼ピン必須、Webhook で `https://`・非リンクローカル SSRF 検証）を取得・キャッシュ。空配列（`len(keys) == 0`）または不正応答時は **フェイルセーフで直近有効キャッシュを維持＋Critical アラート**とする。
- **通常 Dual-Key ローテ**: 新 `kid` 配信 → 署名切替 → `>= max(ttlHours) (72h)` 待機＋`mado_gateway_cidr_proof_verifications_total{kid="<old>"} == 0` 確認 → 旧 `kid` 削除。
- **緊急鍵失効**: 漏洩 `kid` 削除を検知すると Gateway は該当 `kid` の全アクティブセッションへ即時 `GOAWAY`＋構造化拒否（`401` + `x-mado-proof-error: unknown_kid`、猶予 0）を返却。健全な `mado-router` はローカルキャッシュを即時破棄しジッター付きで新 `kid` の Proof を再取得する。

---

## 3. Gateway 署名付き HTTPS ローカルスナップショット配信

- Gateway クラスタの `mado-controller` は、**HTTPS（ピン留めサーバ証明書または mTLS、`NetworkPolicy` で `mado-gateway` Pod のみに接続制限）** で `mado-gateway` へスナップショット（`local_ready_replicas`・解決済み `allowedClients`・CA/SPIFFE Trust Bundles・JWKS・`deniedDestinationCIDRs`）を配信する。
- スナップショットには **Ed25519（`fipsMode: true` 時は `ES256`）署名＋厳密単調増加 `version`**（etcd `resourceVersion` / Lease 永続カウンタ等により HA Controller 切替時も巻き戻らない採番、アンチロールバック: `new.version >= current.version` 必須）を付与する。
- `mado-gateway` は読み取り専用公開鍵で検証しメモリ＋`emptyDir` キャッシュを保持するため、**K8s RBAC ゼロ・クラスタ追加/鍵更新時の Gateway 再起動ゼロ・MitM/ロールバック遮断・Controller 停止中認証継続**を同時に満たす。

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
  - 一般高 CPS（既定 opt-in）: `source: CtNetlinkDestroy`（1 フロー = 1 イベント）。フロー終了時発火の性質上 `onBufferFull: FailClosed` は技術的に成立しないため、**Admission Webhook で `CtNetlinkDestroy + FailClosed` を拒否**する。
  - **PCI-DSS / SOC2 規制クラスタ**: `enabled: true` かつ **`source: EgressRingBuf`（`NEW` + `DESTROY` 両イベント記録：GW クラッシュ時も長寿命 C2 開始証跡を保全し `FailClosed` が機能）**を必須要件とする。
- **Pod-IP リース監査イベント（短命 Pod の 100% 決定的 SIEM 相関）**: `mado-node-agent` が Pod アタッチ／デタッチ（CAS）時に同期で `{ ts, event: "attach"|"detach", node, pod_ip, ifindex, pod_epoch, namespace, pod_name, pod_uid, service_account }` を出力する。

### 4.3 `underlayCryptoGuard`（PlaintextOptOut 向けアクティブ暗号監視）
- ホスト側 `mado-node-agent` がホスト netlink で Cilium WireGuard / XFRM IPsec 状態を監視し、ローカル UDS 経由で `mado-router` へ通知（`CustomCommand` 禁止）。
- `failureThreshold: 3`（15s）＋ `recoveryCooldownSeconds: 300` により単発誤検知フラッピングを防止。
- 既定は `onViolation: AlertOnly`（5,000 ノード一斉誤検知による Encrypted CPU メルトダウン防止）。PCI-DSS 等の規制セグメントでは `dataMode: Encrypted` 強制または Encrypted 余力 Preflight 済み `onViolation: FallbackToEncrypted` を必須とする。
