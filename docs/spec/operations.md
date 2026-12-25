# Mado（窓）— 運用・無停止アップグレード・BGP/BFD・監視仕様

> 全体インデックス: [README.md](README.md) ｜ 関連: [datapath.md](datapath.md), [security-auth.md](security-auth.md)

---

## 1. Pod 動的配線の 5 必須不変条件

1. **システム保護の二重ハードコード**: `hostNetwork: true` の Pod、`kube-system`、CNI Namespace、`mado-system` へのアタッチを Validating Webhook と `mado-node-agent` 実行時の二重で拒否。
2. **同期バリア & 起動時フルスナップショット不変条件**:
   - 新規 Pod 検知時、`mado-node-agent` は ①UDS 経由で `mado-router` に `pod_policy_map[client_pod_ip]`（`policy_group_id` + `pod_epoch`）登録完了を同期確認 → ②ホスト側 `client_uRPF_map` / `client_ifindex` 登録 → ③最後に Pod 内 `mado0` ルートを設定（逆順禁止）。
   - `mado-router` 起動またはクラッシュ再起動時は、**`/readyz = 200` を返す前に `mado-node-agent` から UDS 経由で全既存 Pod の `(pod_ip, pod_epoch)` フルスナップショット同期を完了**する。
3. **IP 再利用 ABA 防止 & `pod_epoch` 更新**: `RTM_DELLINK` / Informer 削除 / 30s スイーパーでは `ifindex` 一致 CAS 削除を行い、同時に UDS 経由で `pod_policy_map[client_pod_ip].pod_epoch` を単調増加させることで旧 Pod 向け戻りパケットの誤配送を構造的に 0 にする。
4. **Pod-IP リース監査イベント**: アタッチ／デタッチ（CAS）時に同期で構造化イベントを出力し短命 Pod を SIEM で決定的相関。
5. **1st-Packet Fail-Close（`readinessGates` 廃止）**: プライベート Pod サブネットを Preflight 検証して物理 Fail-Close（直接抜去経路が残る例外環境のみ Opt-In Mutating Webhook で `initContainer` 注入）。

---

## 2. コントロールプレーン停止耐性 & HRW シャーディング

- **Controller 全滅耐性**: `mado-router` は分割 `EgressPolicySnapshot` と `Node-CIDR-Proof`（TTL 24–72h）を専用キャッシュ `/var/lib/mado-router-cache` に保持するため、**`mado-controller` 全滅中でも新規起動 Pod の配線・ポリシー適用・外部通信が 100% 継続**する。
- **HRW `ServiceExport` シャーディング**:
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
- **旧 Router 安全不変条件（`DRAINING_NO_NEW_FLOWS`）**: `draining` Router は `rt_flow_table` に無いフローの新規生成を絶対禁止（即 `TCX_DROP` / RST）し、終了まで `EgressPolicySnapshot`（`policy_gen`）購読を継続。
- **Gateway 側 `dual_router_flag` 極性 & `(cluster_name, node_name)` 相関**:
  - 同一ノード相関キーは `peer_mtls_identity` ではなく **`(cluster_name, node_name)`**（PKI→SPIFFE ライブ移行窓でも同一ノード相関）。
  - 更新窓中（`router_epoch` 増加、`dual_router_flag == 1`）、Gateway は **戻り既定表（Hash/LPM）を `old_router` に維持したまま `new_router` 発の往路のみ Split 5-tuple LRU へ記録**する（既存アイドル／サーバプッシュ TCP は確実に `old_router` へ帰還）。
  - `old_router` セッション終了時に戻り既定表を `new_router` へ原子切替し `dual_router_flag = 0` に戻す。

### 3.3 同一 Router Pod 定期ローテーション（3 ステップ `REKEY_DATA_SID_ACK`）
- **不変条件**: 同一 Router Pod の定期再接続では **`router_epoch` を上げず、`dual_router_flag` も立てず、かつ Router 側 `slot_idx` / `slot_gen` も維持**する。SVID 更新は RFC 9001 §4.4 に従い Make-Before-Break 新規接続を使い、同一証明書有効期間内の `data_sid` 更新は制御ストリーム内インバンド `REKEY_DATA_SID` を用いる。
- **3 ステップ ACK 駆動切替（0.5 RTT 欠損排除）**:
  1. Gateway が新 `pt_sessions[data_sid_new]` のみ登録（戻り既定表は `data_sid_old` 維持）し、`200 OK` / `REKEY_DATA_SID_OFFER` 返却。
  2. Router が自側 BPF へ `data_sid_new` 登録（新旧双方許容＋往路切替）し、`REKEY_DATA_SID_ACK` を送信。
  3. Gateway が `ACK` 受信後に初めて戻り既定表を `data_sid_new` へ原子切替し、グレース（10–30s）後に旧接続・`data_sid_old` を削除。
- **寿命クランプと Hold-On 境界**:
  - Router 再接続時刻: `min(max_connection_age_jittered, cert_not_after - margin, proof_exp - margin)`。
  - Gateway 強制切断: `session_hard_deadline = min(now + max_session_age, peer_cert_not_after + expiredCertGraceSeconds, proof_exp)`（**`max_session_age >= max(24h, max_connection_age + expiredCertGraceSeconds)`**）。
  - `expiredCertGraceSeconds`（既定 `0s`、最大 `14400s`）は **既存確立済みセッション延命専用**（新規ハンドシェイク絶対禁止）。`unknown_kid` 緊急失効・`proof.exp` 超過は常に猶予 0。

### 3.4 `mado-gateway` 無停止ドレイン & Post-Drain BGP `/32` Withdraw
1. **Step 1 (`SIGTERM`)**: **`/readyz` は `200 OK` 維持、かつ BGP `/32` 広報も維持したまま**（既存対称フローの戻り経路を切らない）。`EndpointSlice` は `terminating=true, serving=true`。
2. **Step 2 (`GOAWAY`)**: 全アクティブセッションへ並列・ジッター付き（0〜5s）で `GOAWAY` 送出。
3. **Step 3 (Drain 完了待ち)**: MCS 伝播猶予（15–30s）＋ `active_flows == 0` 待ち（最大 `drain.timeoutSeconds = 60s`）。
4. **Step 4 (最後に BGP Withdraw)**: **全フロー完了後に初めて外部 BGP `/32` を Withdraw** し、`bgpPostDrainCooldownSeconds`（10s）経過後にのみ別 Pod へ同 IP を再割当可能とする。
5. **`StaticPartner` 排他制約**: `maxSurge: 0, maxUnavailable: 1`（またはプールに `N+1` 予備 `/32`）を強制し、同一 `/32` の同時二重広報による ToR ECMP 破壊を禁止。

---

## 4. Day-2 無停止ライブ移行手順（`KubernetesPKI` → `SpiffeWorkloadAPI`・v0.2+）

1. **Phase 1（受入拡張・無再起動）**: Gateway の `allowedClients[cluster].authMethods[]` に `Spiffe` を追加（PKI と並存）、Workload 側 `EgressBackend.spec.backends[].tls.acceptedServerVerifiers[]` に `Spiffe` を追加。
2. **Phase 2（Workload クライアント移行）**: `EgressNodeConfig.spec.clientIdentity.provider` を `SpiffeWorkloadAPI` へ切替し、`mado-router` DaemonSet を `maxSurge: 5%` で無停止ローリング（`(cluster_name, node_name)` 相関により 0 切断）。
3. **Phase 3（Gateway サーバ証明書移行）**: `EgressGateway.spec.tls.identity.provider` を `SpiffeWorkloadAPI` へ切替し単一ローリング置換（Phase 1 により 0 切断；未移行 PKI クラスタ残存時のみ `ClusterSPIFFEID.spec.dnsNameTemplates` に `serverName` 付与）。
4. **Phase 4（旧 PKI 撤去）**: 全接続移行確認後、`authMethods[]`・`acceptedServerVerifiers[]` から `KubernetesPKI` を削除。

---

## 5. オンコール診断 & 必須アラート

- **診断 CLI**: `madoctl trace <ns>/<pod> <dst_ip>:<port> [proto]` による 1 コマンド経路・ドロップ理由特定。
- **必須 Prometheus アラート**:
  - `mado_datapath_rx_gso_passthrough_total > 0`（`rx-udp-gro-forwarding` による意図せぬユーザー空間落ち検知）
  - `mado_gateway_audit_dropped_events_total > 0`（監査ログ欠損検知）
  - `mado_gateway_spoofed_src_ip_drops_total > 0`（Opt-Out / Encrypted 双方のノード間 Pod IP スプーフィング検知）
  - `mado_gateway_pod_cidr_ownership_conflict_total > 0`（PodCIDR 所有権衝突・再割当ハイジャック試行検知）
  - `mado_gateway_expired_cert_grace_active_sessions > 0`（期限超過 Hold-On 継続セッション検知）
  - `mado_router_return_verification_drops_total > 0`（未要求インバウンド注入／IP 再利用漏洩／LRU 追い出し戻りドロップ検知）
  - `mado_router_upgrade_pin_map_evictions_total > 0`（Router 更新窓中ピンマップ溢れ検知）
  - `mado_underlay_crypto_guard_status == 0`（アンダーレイ暗号異常検知）
  - `mado_spiffe_workload_api_connected == 0` / `mado_tls_cert_remaining_seconds < 1200` / `mado_cidr_proof_remaining_seconds < 21600` / `mado_gateway_cidr_proof_verifications_total{result!="ok"}` / `mado_controller_jwks_fetch_errors_total > 0`
  - `mado_gateway_conntrack_entries / max > 0.75` & `mado_gateway_snat_port_allocation_errors_total > 0`
