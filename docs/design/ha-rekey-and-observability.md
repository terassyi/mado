# Mado（窓）— HA・無停止更新・Make-Before-Break・BGP ドレイン・監査・`madoctl` デザイン

> 全体デザイン: [overview.md](overview.md) ｜ データパス: [datapath-and-ebpf.md](datapath-and-ebpf.md) ｜ マップ・テーブル詳細: [router-gateway-maps.md](router-gateway-maps.md) ｜ 仕様正本: [../spec/operations.md](../spec/operations.md), [../spec/security-auth.md](../spec/security-auth.md) ｜ ADR: [0008](../development/architecture-decisions/0008-encrypted-only-rfc9484-and-remove-plaintext-optout.md), [0009](../development/architecture-decisions/0009-k8s-v137-pod-certificate-request-and-cluster-trust-bundle.md) ｜ 対象ステップ: `M6.1`–`M7.3`

本ドキュメントは、HA（HRW シャーディング・DR）・3 層 Zero-Drop 更新・Make-Before-Break 証明書ローテーション・Post-Drain BGP `/32` Withdraw（FRR/BIRD 外部委譲）・規制監査ログ・`madoctl trace` の実装設計を定義する。

---

## 1. HRW シャーディング・`OnDemand`・DR（`M6.1`）

- **HRW シャーディング（`mado-proto::sharding`）**:
  - `rank_shards(node_key, shard_count)`（FNV-1a + SplitMix64）で全ノードに決定的なシャード優先順位 `[ranked[0], ranked[1], ...]` を付与する（`S=4 -> 5` ライブ増設時の移動率 ~20%）。
  - Primary シャード（`ranked[0]`）内の全健全 Gateway Pod へフルメッシュ接続し、新規フローをラウンドロビンで振り分ける（高帯域ノードは `encryptedConnsPerGateway: 1..4` で並列化可能）。
  - Primary シャードが全滅（到達可能 GW 0 台）したら自動的に `ranked[1]` へ退避する（ノードごとに `ranked[1]` が均等分散されるためホットスポット化しない）。
- **`OnDemand` 遅延接続**:
  - 自ノードにマッチする Pod が 1 台以上出現したタイミングで初回接続し、マッチ Pod が 0 になってから `idleTTL = 5m` 経過でクローズする。
- **死活検知 & DR**:
  - QUIC Keepalive `1s` / 死活判定 `4s`（無言 ToR / ラック断を 4 秒以内に検知）＋ 死亡 GW ヒットの既存 TCP 非 SYN には Router が RFC 9293 TCP RST を即合成する。
  - DR バックエンドは `ControllerCanaryCold`（普段は最小限のカナリア接続のみ維持し、Primary 障害時のみ `reconnectJitterSeconds` 分散で一斉昇格）。

---

## 2. 3 層 Zero-Drop 更新 & Make-Before-Break ローテーション（`M6.2`, `M6.3`）

### 2.1 3 層それぞれの Zero-Drop 機構

| 層 | Zero-Drop 機構 | Typestate / 形式検証対応 |
|---|---|---|
| **`mado-node-agent`** | Host BPF プログラム・マップを `/sys/fs/bpf/mado/agent/` へピン留め。再起動中もカーネル転送は 0 ロス。 | — |
| **`mado-router`** | `maxSurge: 5%`（上限 50–100 ノード並列）。2-Slot（`router_state_map[0..1]`）＋更新窓中のみ動的確保する `client_router_pin_map`（定常 RAM 0 B）＋旧 Router の `DRAINING_NO_NEW_FLOWS`。Gateway は Rust 5-tuple 戻り表で自然に旧/新 QUIC セッションへ返送。 | `M1.2` TLA+② |
| **`mado-gateway`** | Post-Drain BGP `/32` Withdraw（`DrainLifecycle<Serving -> Draining -> Withdrawn -> Released>`）。全フロー完了後にのみ FRR/BIRD へ `/32` 撤回を指示＋10s クールダウン。 | `M1.3` TLA+③ |

### 2.2 同一 Router 証明書ローテーション（Make-Before-Break・RFC 9001 §4.4）

v0.1.0 は純粋 RFC 9484 QUIC 一本化（ADR 0008）および K8s 1.37 `PodCertificateRequest`（ADR 0009）を採用するため、3 ステップ HTTP/3 `REKEY`（ADR 0007）は v0.2+ へ延期され、v0.1.0 の定期更新は標準の **Make-Before-Break 新規 QUIC 接続** のみで完結する：

1. kubelet が `podCertificate` Projected Volume の証明書を自動更新（または `CertManagerCSI` 更新）。
2. `mado-router` がファイル変更を検知し、新証明書で対象 Gateway へ新規 QUIC + RFC 9484 `CONNECT-IP` 接続を確立（旧接続は維持）。
3. 新規フローを新 QUIC 接続へ切替、旧 QUIC 接続の既存フローは Gateway 5-tuple 戻り表経由でそのまま完了するまで維持し、グレース期間後に旧接続をクローズ（0 切断）。
- **寿命クランプ**:
  - Router 再接続時刻: `min(max_connection_age_jittered, cert_not_after - margin)`
  - Gateway 強制切断: `min(now + max_session_age, peer_cert_not_after + expired_cert_grace_seconds)`（`expired_cert_grace_seconds` は既存セッション延命専用、新規ハンドシェイクへ絶対適用しない）。

### 2.3 Gateway 無停止ドレイン & Post-Drain BGP `/32` Withdraw（FRR / BIRD 委譲）

- **Rust での BGP-4 / BFD 自前実装禁止（ADR 0008）**: BGP/BFD プロトコル処理は標準の **FRR（`bgpd` + `bfdd`）または BIRD**（サイドカー／外部ルータ）へ完全委譲し、`mado-gateway` は `BgpSpeakerPort` 経由で制御インターフェースのみを呼び出す。
- **Typestate 強制（`DrainLifecycle<Serving -> Draining -> Withdrawn -> Released>`）**:
  1. `Serving -> Draining`（`SIGTERM` 受信）: `/readyz` は `200 OK` 維持、**FRR/BIRD による BGP `/32` 広報も維持**（`EndpointSlice` は `terminating=true, serving=true` を Workload Controller が `ClusterProfile` 経由でサブ秒検知）。全アクティブセッションへ 0–5s ジッター付き標準 HTTP/3 `GOAWAY`（RFC 9114 §5.2）送出。
  2. `Draining -> Withdrawn`（`active_flows == 0` または `drain.timeoutSeconds` 満了）: ここで初めて `BgpSpeakerPort::withdraw_prefix()` を呼べる型トークン `WithdrawPermit` を発行し、FRR/BIRD へ外部 BGP `/32` Withdraw を指示。
  3. `Withdrawn -> Released`（`bgpPostDrainCooldownSeconds = 10s` 経過後）: 同じ `/32` IP の別 Pod への再割当を解放。
- **BFD**: FRR `bfdd` / BIRD BFD（`intervalMs: 300, multiplier: 3`）で無言 ToR / リンク断をサブ秒検知。

---

## 3. 高 CPS / 規制監査ログ & 短命 Pod SIEM 相関（`M7.1`）

- **`stdout` JSON 出力禁止**: OTLP バッチまたは Syslog バッチ（`AuditBatchSink` Trait）のみ。
- **2 モード（CRD CEL で矛盾禁止）**:
  - `CtNetlinkDestroy`（一般高 CPS 向け・既定 opt-in）: 1 フロー = 1 イベント。`onBufferFull: DropAndAlert` のみ許可（`FailClosed` は CRD CEL で拒否）。
  - `UserspaceFlowEvents`（PCI-DSS / SOC2 規制クラスタ向け）: Gateway ユーザー空間有界チャネルで `FlowNew` と `FlowDestroy` の両方を記録。満杯時 `onBufferFull: FailClosed` が構造的に機能し、GW クラッシュ時も接続開始証跡を保全する（v0.2+ で Geneve 高速パス追加時は eBPF `RINGBUF` へ拡張可能）。
- **短命 Pod 相関**: `mado-node-agent` の同期 Pod-IP リース監査イベント（`attach` / `detach` + `pod_epoch` + `pod_uid` + `service_account`）と Gateway のフロー監査イベントを `(cluster, pod_ip, timestamp)` で 100% 決定的に相関する。

---

## 4. `madoctl trace` & Prometheus 可観測性（`M7.3`）

### 4.1 `madoctl trace <namespace>/<pod> <dst_ip>:<port> [proto]`
- **禁止依存**: `aya`, `aya-ebpf`, `mado-bpf-loader`, `mado-tunnel`（運用者端末 CLI として純粋に K8s API / 診断情報から経路を解決）。
- **診断フロー（1 コマンドで全ドロップ理由を特定）**:
  1. K8s API から対象 Pod（IP, Node, Namespace, Labels, `hostNetwork`）と `EgressRouterConfig` / `EgressRoute` / `EgressBackend` を取得。
  2. `mado-proto::policy` と `mado-proto::sharding` の **本番と同一の純粋関数** を実行し、適用される `policy_group_id`・`BLACKHOLE_POOL_ID` 判定・HRW Primary/Backup シャード・選択 GW エンドポイントを再現。
  3. 対象ノードの `mado-router` / `mado-gateway` が公開する `DropReason` 集計と照合し、ドロップ理由コード（`UrpfMismatch`, `PolicyBlackhole`, `RateQuotaExceeded`, `ClusterCidrSpoof`, `ReturnFlowHijack` 等）を人間可読に出力する。

### 4.2 必須 Prometheus メトリクス（仕様名と完全一致）

| コンポーネント | 必須メトリクス | アラート条件 |
|---|---|---|
| Gateway | `mado_gateway_spoofed_src_ip_drops_total` | `> 0` |
| Gateway | `mado_gateway_return_flow_hijack_drops_total` | `> 0` |
| Gateway | `mado_gateway_return_map_evictions_total` | `> 0` |
| Gateway | `mado_gateway_audit_dropped_events_total` | `> 0` |
| Gateway | `mado_gateway_expired_cert_grace_active_sessions` | `> 0` |
| Gateway | `mado_gateway_conntrack_entries` / `mado_gateway_snat_port_allocation_errors_total` | `> 0.75 * max` / `> 0` |
| Router | `mado_router_return_verification_drops_total` | `> 0` |
| Router | `mado_router_upgrade_pin_map_evictions_total` | `> 0` |
| Auth / Controller | `mado_tls_cert_remaining_seconds` / `mado_controller_remote_sync_errors_total` | `< 1200` / `> 0` |

---

## 5. Mockable 境界 Trait（静的ディスパッチ既定）

```rust
/// Delegates BGP-4 / BFD prefix announcement and withdrawal to external FRR (`bgpd`/`bfdd`) or BIRD.
pub trait BgpSpeakerPort {
    type Error: core::error::Error + Send + Sync + 'static;
    async fn announce_prefix(&self, prefix: IpNetwork) -> Result<(), Self::Error>;
    async fn withdraw_prefix(&self, token: WithdrawPermit, prefix: IpNetwork) -> Result<(), Self::Error>;
}

pub trait AuditBatchSink {
    type Error: core::error::Error + Send + Sync + 'static;
    async fn flush_batch(&self, events: &[AuditFlowEvent]) -> Result<(), Self::Error>;
}
```
