---
name: mado-spec-review
description: >-
  Use when designing, implementing, or reviewing changes in a Mado subsystem
  (architecture, datapath/eBPF, security/auth, CRDs/admission policies, or operations/HA)
  to verify compliance with the canonical v3.0 specification invariants in docs/spec/.
---

# Mado Spec Invariant Review

変更対象領域に対応する正本仕様（v3.0・ADR 0001〜0009 反映版）を確認し、必須不変条件が破られていないかレビューする手順。

## 対象領域ごとの参照先と重点チェック

1. **全体・権限分離 (`node-agent/`, `router/`, `gateway/`, `controller/`, `ctl/`)**
   - 正本: [docs/spec/architecture.md](../../../docs/spec/architecture.md)
   - チェック: `/dev/net/tun` ゼロ、`eth0` 無改変、`mado-node-agent` ネットワーク非露出・秘密鍵なし、`mado-router` 非特権（`CAP_SYS_ADMIN` なし・`EgressRouterConfig` RO のみ・書込 RBAC ゼロ）、`mado-gateway`（v0.1.0 は `aya`/`aya-ebpf`/`mado-bpf-loader`/`rtnetlink` 禁止・`EgressGateway` + `ClusterTrustBundle` RO のみ・`ConfigMap`/`Secret`/`ClusterProfile`/書込 RBAC ゼロ）。
   - ロードマップ・単一正本整合（`docs/development/roadmap.md §2` / `code-style.md §1`）: 承認根拠のない新規トップレベルディレクトリ・`exclude`・重複 `Cargo.lock`・`ci.yml` へのバージョンハードコードがあれば `[nit]` に格下げせず **`BLOCK`** として指摘し、ドキュメント矛盾も即座に報告する。

2. **データパス・eBPF (`ebpf-common/`, `ebpf/`, `bpf-loader/`, `proto/`, `tunnel/`)**
   - 正本: [docs/spec/datapath.md](../../../docs/spec/datapath.md)
   - チェック:
     - v0.1.0 ワイヤは UDP/4433 の 100% 純粋 RFC 9484 `CONNECT-IP` QUIC（Extended CONNECT + `Context ID = 0`、独自 Capsule / 独自ヘッダゼロ、1 QUIC 接続 = 1 ストリーム・2 本目 `409 Conflict`）。
     - eBPF はパケット無改変 2 本のみ（Host `netkit_peer`・Router `mado-in` TCX）。パケットリサイズや `bpf_loop` を持ち込んでいないか。
     - `rt_flow_table` Flow-First で `policy_gen` と `pod_epoch` の両方を往路・復路（ICMP Error 埋め込み元 5-tuple 含む）で検証しているか。
     - Gateway ユーザー空間が単一検証パスで `inner_src_ip ∈ session.allowed_cluster_cidrs` を強制し、5-tuple 戻り表（IPv4/IPv6 分離・`conntrack` の 1.5〜2 倍）が `insert_if_absent`（所有者上書き禁止）・TCP FIN/RST 能動削除・`evictions` メトリクスを満たしているか。
     - 3 層タイムアウト順序（Router `rt_flow_table` > Gateway 5-tuple 戻り表 >= Gateway `nf_conntrack`）を守っているか。

3. **認証・ゼロトラスト・監査 (`tls/`, `controller/`, `gateway/`, `tunnel/`)**
   - 正本: [docs/spec/security-auth.md](../../../docs/spec/security-auth.md)
   - チェック: K8s 1.37 GA `PodCertificateRequest` + `ClusterTrustBundle`（クラスタ別 1 オブジェクト厳守・フラット結合禁止）、独立 `RootCertStore` ピニング、`allowedClients[i]` 1:1 拘束、空 CA 更新時の直近キャッシュ維持、`table inet mado_nat`（default drop・`notrack`）、秘密鍵非永続化。

4. **CRD・`ClusterProfile`・Admission Policy (`crd/`, `controller/`)**
   - 正本: [docs/spec/crds.md](../../../docs/spec/crds.md)
   - チェック: API Group `mado.terassyi.net/v1alpha1` の 5 CRD（`EgressRouterConfig` 含）および `ClusterProfile` / `PodCertificateRequest` / `ClusterTrustBundle` 整合、CRD CEL / `ValidatingAdmissionPolicy` / `MutatingAdmissionPolicy` 拒否ルール（空/`/0` `allowedClusterCIDRs`、`returnFlowTable < conntrack`、`CtNetlinkDestroy + FailClosed` 禁止、`EgressNodeConfig` シングルトン等）、SPIFFE Opt-In スキーマ互換維持。

5. **運用・HA・無停止更新 (`node-agent/`, `router/`, `gateway/`, `ctl/`)**
   - 正本: [docs/spec/operations.md](../../../docs/spec/operations.md)
   - チェック: UDS 同期バリア（`mado0` 配線前）、`ifindex` CAS 削除 + `pod_epoch`、2-Slot Router 更新、Make-Before-Break 証明書ローテーション（RFC 9001 §4.4）、Post-Drain BGP `/32` Withdraw（FRR/BIRD 外部委譲・自前 BGP 実装禁止）。
