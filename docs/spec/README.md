# Mado（窓）— Multi-Cluster L4 Egress Gateway 仕様インデックス

**Mado（窓）** は、オンプレミス自社大規模ベアメタル Kubernetes マルチクラスタ基盤（1,000〜5,000+ ノード、25GbE/100GbE、ToR BGP / Multus 外部 VLAN、プライベート Pod サブネット、非重複 Pod CIDR 統制、Cilium Multi-Pool IPAM 等エフェメラル PodCIDR 対応）向けの **CNI / MCS 独立・TUN ゼロ・L4 透過マルチクラスタ Egress Gateway** です。

- **API Group**: `mado.terassyi.net/v1alpha1`
- **仕様バージョン**: v3.0（ADR 0001〜0003 反映版：クラスタ単位 PodCIDR 検証＋5-tuple 戻り表、`ClusterProfile` 直接取得、K8s ネイティブ Watch 配信統一）
- **対象環境**: Linux &ge; 6.7（`netkit L3` + `BPF_NETKIT_PEER` + `TCX`）、最新安定版 Kubernetes、Pure Rust（`aya` + `kube-rs`）

---

## 仕様ドキュメント一覧（領域別）

| ドキュメント | 対象領域 | 主な内容 |
|---|---|---|
| [**architecture.md**](architecture.md) | 全体構成・権限分離 | プラットフォーム前提・不変条件、2-DaemonSet 権限分離（5 バイナリ）、End-to-End パケット経路、現実的メモリ予算 |
| [**datapath.md**](datapath.md) | データパス・eBPF | Flow-First `rt_flow_table`、戻り厳格検証、Opt-Out 予約帯マルチポート RSS、ゼロ `bpf_loop` ENCAP、32B `pt_sessions` + クラスタ CIDR LPM、5-tuple 戻り表（`BPF_NOEXIST` + FIN/RST 能動削除）、3 層タイムアウト・サイジング |
| [**security-auth.md**](security-auth.md) | 認証・ゼロトラスト・監査 | プラガブル認証（`KubernetesPKI` 既定 / `SpiffeWorkloadAPI` Opt-In）、独立 `RootCertStore` ピニング、クラスタ単位 `allowedClusterCIDRs` 防御、脅威モデル、K8s 最小 RBAC 配信、`table inet mado_nat`、高 CPS/規制監査、`underlayCryptoGuard` |
| [**crds.md**](crds.md) | Kubernetes API・CRD | `mado.terassyi.net/v1alpha1` 5 CRD（`EgressGateway`, `EgressNodeConfig`, `EgressBackend`, `EgressRoute`, `EgressRouterConfig`）、`ClusterProfile` 連携、CRD CEL / Admission Policy 不変条件 |
| [**operations.md**](operations.md) | 運用・HA・無停止手順 | Pod 動的配線 5 不変条件、HRW シャーディング、3 層 Zero-Drop アップグレード、3 ステップ `REKEY_DATA_SID_ACK`、Post-Drain BGP `/32` Withdraw・BFD、PKI→SPIFFE 無停止ライブ移行、`madoctl trace` & 必須アラート |

---

## 開発ドキュメント & ADR

- [**開発ロードマップ & マイルストーン**](../development/roadmap.md) — クリーンルーム Cargo Workspace 構成、ビルド/CI 高速化、形式証明（TLA+/Kani）・TDD 戦略、M0〜M7
- [**Architecture Decision Records (ADR)**](../development/architecture-decisions/README.md) — 主要な設計判断ログ（ADR 0001〜0003）

---

## 設計の核心原則（5 箇条）

1. **真の CNI / IPAM / MCS 独立 & TUN 完全ゼロ**: メイン CNI（`eth0`）無改変・CNI プラグイン不要・`/dev/net/tun` 不使用・MCS 実装不要。Cilium Multi-Pool IPAM 等の動的／エフェメラル PodCIDR に無改造対応し、クラスタ間ディスカバリは SIG-Multicluster `ClusterProfile`（`multicluster.x-k8s.io/v1alpha1`）による直接 K8s API 取得（Pod IP / LoadBalancer VIP 両対応）を用いる。
2. **特権配線とパケット終端の物理分離 & K8s 最小 RBAC**: ホスト特権配線（`mado-node-agent`：ネットワーク非露出・秘密鍵なし）とパケット終端（`mado-router`：非特権・`CAP_SYS_ADMIN` なし）を 2 つの独立 DaemonSet に分離し、`mado-router`・`mado-gateway` ともに K8s ネイティブ Watch で `Secret`・`ClusterProfile`・書込権限ゼロの最小読み取り RBAC のみを持つ（自前配信プロトコルゼロ）。
3. **認証レイヤー分離 & SPIFFE Opt-In 柔軟性**: 認証は `mado-router` ↔ `mado-gateway` 間のセッション確立時 1 回のみ。既定はノード毎エフェメラル鍵の `KubernetesPKI`、既存 SPIRE 基盤へは無改造で `SpiffeWorkloadAPI` を Opt-In・混在収容可能。
4. **全経路 PodCIDR 検証 & 防御的 5-tuple 戻り経路**: Pod 侵害は `mado-node-agent` の uRPF で 100% 遮断し、Gateway は Opt-Out（32B `pt_sessions` + クラスタ CIDR LPM）および Encrypted/GSO 双方で `allowedClusterCIDRs` を強制検証する。戻り経路は Gateway 5-tuple 戻り表（`conntrack` の 1.5〜2 倍・`BPF_NOEXIST`・FIN/RST 能動削除）と Router `rt_flow_table` + `pod_epoch` + `policy_gen` で完全防御する。
5. **3 層すべて Zero-Drop 運用**: Agent（bpffs ピン留め）・Router（2-Slot + 動的ピンマップ）・Gateway（Post-Drain BGP `/32` Withdraw + BFD）の全層で無停止更新・縮退可能にする。
