# Mado（窓）— 運用・無停止アップグレード・BGP/BFD・監視仕様

> 全体インデックス: [README.md](README.md) ｜ 関連: [datapath.md](datapath.md), [security-auth.md](security-auth.md) ｜ ADR: [0001](../development/architecture-decisions/0001-cluster-scoped-podcidr-and-5tuple-return-table.md), [0002](../development/architecture-decisions/0002-clusterprofile-direct-discovery.md), [0003](../development/architecture-decisions/0003-k8s-native-config-distribution.md), [0007](../development/architecture-decisions/0007-standardize-optout-geneve-and-http3-rekey.md)

---

## 1. Pod 動的配線の 5 必須不変条件

1. **システム保護の二重ハードコード**: `hostNetwork: true` の Pod、`kube-system`、CNI Namespace、`mado-system` へのアタッチを `ValidatingAdmissionPolicy`（CEL）と `mado-node-agent` 実行時の二重で拒否。
2. **同期バリア & 起動時フルスナップショット不変条件**:
   - 新規 Pod 検知時、`mado-node-agent` は ①UDS 経由で `mado-router` に `pod_policy_map[client_pod_ip]`（`policy_group_id` + `pod_epoch`）登録完了を同期確認 → ②ホスト側 `client_uRPF_map` / `client_ifindex` 登録 → ③最後に Pod 内 `mado0` ルートを設定（逆順禁止）。
   - `mado-router` 起動またはクラッシュ再起動時は、**`/readyz = 200` を返す前に `mado-node-agent` から UDS 経由で全既存 Pod の `(pod_ip, pod_epoch)` フルスナップショット同期を完了**する。
3. **IP 再利用 ABA 防止 & `pod_epoch` 更新**: `RTM_DELLINK` / Informer 削除 / 30s スイーパーでは `ifindex` 一致 CAS 削除を行い、同時に UDS 経由で `pod_policy_map[client_pod_ip].pod_epoch` を単調増加させることで旧 Pod 向け戻りパケットの誤配送を構造的に 0 にする。
4. **Pod-IP リース監査イベント**: アタッチ／デタッチ（CAS）時に同期で構造化イベントを出力し短命 Pod を SIEM で決定的相関。
5. **1st-Packet Fail-Close（`readinessGates` 廃止）**: プライベート Pod サブネットを Preflight 検証して物理 Fail-Close（直接抜去経路が残る例外環境のみ Opt-In `MutatingAdmissionPolicy` で `initContainer` 注入）。

---

## 2. コントロールプレーン停止耐性 & HRW シャーディング

- **Controller 全滅耐性**:
  - `mado-router` は最新の有効な `EgressRouterConfig` を専用キャッシュ `/var/lib/mado-router-cache`（または `emptyDir(Memory)`）に保持するため、**`mado-controller` 全滅中でも証明書有効期間中は新規起動 Pod の配線・ポリシー適用・外部通信が 100% 継続**する。
  - `mado-gateway` も `EgressGateway` と CA `ConfigMap` の最新有効状態をメモリキャッシュし、リモート apiserver 断や Controller 停止時は空更新での破棄を禁止して既存・新規通信を継続する。
- **HRW シャーディング（`ClusterProfile` 直接取得）**:
  - FNV-1a + SplitMix64 により `S=4 → S=5` ライブ増設時の移動ノードを ~20% に抑制。
  - `OnDemand` 遅延接続（自ノードにマッチ Pod &ge; 1 時のみ接続、idleTTL 5m）、`probeCoveragePercent: 90`、Primary シャード全滅時は HRW `ranked[1]` へ均等退避。
  - 無言 ToR/ラック断は QUIC Keepalive `1s` / 死活 `4s` ＋ ToR BGP BFD `300ms×3` で検知。

---

## 3. 3 層すべて無停止（Zero-Drop）アップグレード & 定期ローテーション

### 3.1 `mado-node-agent` 更新
- bpffs ピン留めにより **完全無停止（0 ロス）**。

### 3.2 `mado-router` 無停止更新（2-Slot 極性 & 動的ピンマップ）
- DaemonSet ローリングは **`maxSurge: 5%`（上限 50〜100 ノード並列）** とし、5,000 ノード全展開を 1 時間以内に完了。
- **Client 側 `client_router_pin_map` の更新窓動的確保**: 定常時（`draining == 0`）は未確保（**定常 RAM 0 B**）。更新窓中のみ `mado-node-agent` が動的に作成（既定 `16,384`、最大 `32,768`）してドレイン終了後に解放する。参照時は必ず `entry.upgrade_epoch == cfg.upgrade_epoch` を検証。
- **更新窓中の転送規則（`draining != 0`）**:
  - 新規 TCP SYN / 新規 UDP → `active`（新 Router）へ送り `client_router_pin_map` へ記録。
  - 一致エントリが無い既存 TCP 非 SYN → `draining`（旧 Router）へ維持。
- **旧 Router 安全不変条件（`DRAINING_NO_NEW_FLOWS`）**: `draining` Router は `rt_flow_table` に無いフローの新規生成を絶対禁止（即 `TCX_DROP` / RST）し、終了まで `EgressRouterConfig`（`policyGeneration`）購読を継続。
- **Gateway 側の自然な 2-Slot 収容**:
  - Gateway は全フローを 5-tuple 戻り表（`5-tuple -> router_session_id`）で管理しているため、`old_router` と `new_router` が別 `router_session_id` として同時にアクティブになるだけで、既存アイドル／サーバプッシュ TCP は確実に `old_router` へ、新規フローは `new_router` へ返送される（`dual_router_flag` 不要）。

### 3.3 同一 Router Pod 定期ローテーション（3 ステップ HTTP/3 `REKEY`・ADR 0007）
- **不変条件**: 同一 Router Pod の定期再接続では **`router_session_id` および Router 側 `slot_idx` / `slot_gen` を維持**する（5-tuple 戻り表の書き換えゼロ）。SVID/証明書更新は RFC 9001 §4.4 に従い Make-Before-Break 新規接続を使い、同一証明書有効期間内の `data_sid` 更新は **同一 mTLS QUIC 接続上の標準 HTTP/3 `POST` API**（独自 RFC 9297 Capsule 不使用）を用いる。Gateway からの早期更新・ドレイン要求は標準 HTTP/3 `GOAWAY`（RFC 9114 §5.2）のみを用いる。
- **3 ステップ ACK 駆動切替（0.5 RTT 欠損排除）**:
  1. Router が `POST /mado/v1/plaintext-sessions/rekey` を送信 → Gateway が新 `pt_sessions[data_sid_new]` のみ登録（`router_sessions[router_session_id].active_data_sid` は `data_sid_old` 維持）し、`200 OK` で `data_sid_new` を返却。
  2. Router が自側 BPF へ `data_sid_new` 登録（新旧双方許容＋往路切替）し、`POST /mado/v1/plaintext-sessions/rekey/commit` を送信。
  3. Gateway が `commit` 受信後に初めて `router_sessions[router_session_id].active_data_sid` を `data_sid_new` へ原子切替して `200 OK` を返し、グレース（10–30s）後に旧 `pt_sessions[data_sid_old]` を削除。
- **寿命クランプと Hold-On 境界**:
  - Router 再接続時刻: `min(max_connection_age_jittered, cert_not_after - margin)`。
  - Gateway 強制切断: `session_hard_deadline = min(now + max_session_age, peer_cert_not_after + expiredCertGraceSeconds)`（**`max_session_age >= max(24h, max_connection_age + expiredCertGraceSeconds)`**）。
  - `expiredCertGraceSeconds`（既定 `0s`、最大 `14400s`）は **既存確立済みセッション延命専用**（新規ハンドシェイク絶対禁止）。

### 3.4 `mado-gateway` 無停止ドレイン & Post-Drain BGP `/32` Withdraw
1. **Step 1 (`SIGTERM`)**: **`/readyz` は `200 OK` 維持、かつ BGP `/32` 広報も維持したまま**（既存対称フローの戻り経路を切らない）。`EndpointSlice` は `terminating=true, serving=true`（Workload Controller が `ClusterProfile` 経由でサブ秒検知）。
2. **Step 2 (`GOAWAY`)**: 全アクティブセッションへ並列・ジッター付き（0〜5s）で `GOAWAY` 送出。
3. **Step 3 (Drain 完了待ち)**: 伝播猶予＋ `active_flows == 0` 待ち（最大 `drain.timeoutSeconds = 60s`）。
4. **Step 4 (最後に BGP Withdraw)**: **全フロー完了後に初めて外部 BGP `/32` を Withdraw** し、`bgpPostDrainCooldownSeconds`（10s）経過後にのみ別 Pod へ同 IP を再割当可能とする。
5. **`StaticPartner` 排他制約**: `maxSurge: 0, maxUnavailable: 1`（またはプールに `N+1` 予備 `/32`）を強制し、同一 `/32` の同時二重広報による ToR ECMP 破壊を禁止。

---

## 4. Day-2 無停止ライブ移行手順（`KubernetesPKI` → `SpiffeWorkloadAPI`・v0.2+）

1. **Phase 1（受入拡張・無再起動）**: Gateway の `allowedClients[cluster].authMethods[]` に `Spiffe` を追加（PKI と並存）、Workload 側 `EgressBackend.spec.backends[].tls.acceptedServerVerifiers[]` に `Spiffe` を追加。
2. **Phase 2（Workload クライアント移行）**: `EgressNodeConfig.spec.clientIdentity.provider` を `SpiffeWorkloadAPI` へ切替し、`mado-router` DaemonSet を `maxSurge: 5%` で無停止ローリング（5-tuple 戻り表により 0 切断）。
3. **Phase 3（Gateway サーバ証明書移行）**: `EgressGateway.spec.tls.identity.provider` を `SpiffeWorkloadAPI` へ切替し単一ローリング置換（Phase 1 により 0 切断；未移行 PKI クラスタ残存時のみ `ClusterSPIFFEID.spec.dnsNameTemplates` に `serverName` 付与）。
4. **Phase 4（旧 PKI 撤去）**: 全接続移行確認後、`authMethods[]`・`acceptedServerVerifiers[]` から `KubernetesPKI` を削除。

---

## 5. オンコール診断 & 必須アラート

- **診断 CLI**: `madoctl trace <ns>/<pod> <dst_ip>:<port> [proto]` による 1 コマンド経路・ドロップ理由特定。
- **必須 Prometheus アラート**:
  - `mado_datapath_rx_gso_passthrough_total > 0`（`rx-udp-gro-forwarding` による意図せぬユーザー空間落ち検知）
  - `mado_gateway_audit_dropped_events_total > 0`（監査ログ欠損検知）
  - `mado_gateway_spoofed_src_ip_drops_total > 0`（Opt-Out / Encrypted 双方のクラスタ外 Pod IP スプーフィング検知）
  - `mado_gateway_return_flow_hijack_drops_total > 0`（`BPF_NOEXIST` による既存フロー所有者上書き試行検知）
  - `mado_gateway_return_map_evictions_total > 0`（5-tuple 戻り表の追い出し発生検知）
  - `mado_gateway_expired_cert_grace_active_sessions > 0`（期限超過 Hold-On 継続セッション検知）
  - `mado_router_return_verification_drops_total > 0`（未要求インバウンド注入／IP 再利用漏洩／LRU 追い出し戻りドロップ検知）
  - `mado_router_upgrade_pin_map_evictions_total > 0`（Router 更新窓中ピンマップ溢れ検知）
  - `mado_spiffe_workload_api_connected == 0` / `mado_tls_cert_remaining_seconds < 1200` / `mado_controller_remote_sync_errors_total > 0`
  - `mado_gateway_conntrack_entries / max > 0.75` & `mado_gateway_snat_port_allocation_errors_total > 0`
