---
name: mado-spec-review
description: >-
  Use when designing, implementing, or reviewing changes in a Mado subsystem
  (architecture, datapath/eBPF, security/auth, CRDs/webhooks, or operations/HA)
  to verify compliance with the canonical v2.5 specification invariants in docs/spec/.
---

# Mado Spec Invariant Review

変更対象領域に対応する正本仕様を確認し、必須不変条件が破られていないかレビューする手順。

## 対象領域ごとの参照先と重点チェック

1. **全体・権限分離 (`node-agent/`, `router/`, `gateway/`, `controller/`, `ctl/`)**
   - 正本: [docs/spec/architecture.md](../../../docs/spec/architecture.md)
   - チェック: `/dev/net/tun` ゼロ、`eth0` 無改変、`mado-gateway` K8s API RBAC ゼロ、`mado-node-agent` ネットワーク非露出・秘密鍵なし、`mado-router` 非特権（`CAP_SYS_ADMIN` なし）。

2. **データパス・eBPF (`ebpf-common/`, `ebpf/`, `bpf-loader/`, `proto/`)**
   - 正本: [docs/spec/datapath.md](../../../docs/spec/datapath.md)
   - チェック:
     - `PtSessionVal` が厳密 **64 バイト**（1 キャッシュライン）で、`has_v4` / `has_v6` フラグ確認後に `(inner_src_ip & mask) == net` を検証しているか。
     - `rt_flow_table` Flow-First で `policy_gen` と `pod_epoch` の両方を往路・復路（ICMP Error 埋め込み元 5-tuple 含む）で検証しているか。
     - Encrypted / GSO パススルー経路でもユーザー空間で PodCIDR 検証を行っているか。
     - `bpf_loop` チェックサムを使わず `BPF_F_ADJ_ROOM_ENCAP_*` を使っているか。
     - 3 層タイムアウト順序（Router `rt_flow_table` > Gateway 戻り表 >= Gateway `nf_conntrack`）を守っているか。
     - `CONNECT-IP` は 1 QUIC 接続 = 1 ストリーム（2 本目は `409 Conflict`）。

3. **認証・ゼロトラスト・監査 (`tls/`, `controller/`, `gateway/`, `tunnel/`)**
   - 正本: [docs/spec/security-auth.md](../../../docs/spec/security-auth.md)
   - チェック: 独立 `RootCertStore` ピニング、`SignedProofToken` 3 重検証、PodCIDR 所有権衝突ガード、アンチロールバック `version`、`table inet mado_nat`（default drop・`notrack`）、秘密鍵メモリ/`tmpfs` 限定。

4. **CRD・Admission Webhook (`crd/`, `controller/`)**
   - 正本: [docs/spec/crds.md](../../../docs/spec/crds.md)
   - チェック: API Group `mado.terassyi.net/v1alpha1` の 5 CRD 整合、Validating Webhook 拒否ルール、SPIFFE Opt-In スキーマ互換維持。

5. **運用・HA・無停止更新 (`node-agent/`, `router/`, `gateway/`, `ctl/`)**
   - 正本: [docs/spec/operations.md](../../../docs/spec/operations.md)
   - チェック: UDS 同期バリア（`mado0` 配線前）、`ifindex` CAS 削除 + `pod_epoch`、2-Slot Router 更新、3 ステップ `REKEY_DATA_SID_ACK`、Post-Drain BGP `/32` Withdraw。
