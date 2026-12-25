# Mado（窓）— Multi-Cluster L4 Egress Gateway 仕様インデックス

**Mado（窓）** は、オンプレミス自社大規模ベアメタル Kubernetes マルチクラスタ基盤（1,000〜5,000+ ノード、25GbE/100GbE、ToR BGP / Multus 外部 VLAN、プライベート Pod サブネット、非重複 Pod CIDR 統制）向けの **CNI 独立・TUN ゼロ・L4 透過マルチクラスタ Egress Gateway** です。

- **API Group**: `mado.terassyi.net/v1alpha1`
- **仕様バージョン**: v2.5（3 観点独立再検証 全 Pass 確定版）
- **対象環境**: Linux &ge; 6.7（`netkit L3` + `BPF_NETKIT_PEER` + `TCX`）、最新安定版 Kubernetes、Pure Rust（`aya` + `kube-rs`）

---

## 仕様ドキュメント一覧（領域別）

| ドキュメント | 対象領域 | 主な内容 |
|---|---|---|
| [**architecture.md**](architecture.md) | 全体構成・権限分離 | プラットフォーム前提・不変条件、2-DaemonSet 権限分離（5 バイナリ）、End-to-End パケット経路、現実的メモリ予算 |
| [**datapath.md**](datapath.md) | データパス・eBPF | Flow-First `rt_flow_table`、戻り厳格検証、Opt-Out 予約帯マルチポート RSS、ゼロ `bpf_loop` ENCAP、厳密 64B `pt_sessions`、3 段戻り表、3 層タイムアウト・サイジング |
| [**security-auth.md**](security-auth.md) | 認証・ゼロトラスト・監査 | プラガブル認証（`KubernetesPKI` 既定 / `SpiffeWorkloadAPI` Opt-In）、独立 `RootCertStore` ピニング、`SignedProofToken` 3 重検証発行＆JWKS ローテ/緊急失効、PodCIDR 所有権衝突ガード、署名付き HTTPS スナップショット、`table inet mado_nat`、高 CPS/規制監査、`underlayCryptoGuard` |
| [**crds.md**](crds.md) | Kubernetes API・CRD | `mado.terassyi.net/v1alpha1` 5 CRD（`EgressGateway`, `EgressNodeConfig`, `EgressBackend`, `EgressRoute`, `EgressPolicySnapshot`）、Admission Webhook 不変条件 |
| [**operations.md**](operations.md) | 運用・HA・無停止手順 | Pod 動的配線 5 不変条件、HRW シャーディング、3 層 Zero-Drop アップグレード、3 ステップ `REKEY_DATA_SID_ACK`、Post-Drain BGP `/32` Withdraw・BFD、PKI→SPIFFE 無停止ライブ移行、`madoctl trace` & 必須アラート |

---

## 開発ドキュメント

- [**開発ロードマップ & マイルストーン**](../development/roadmap.md) — クリーンルーム Cargo Workspace 構成、ビルド/CI 高速化、形式証明（TLA+/Kani）・TDD 戦略、M0〜M7（31 ステップ）

---

## 設計の核心原則（5 箇条）

1. **CNI / MCS 独立 & TUN 完全ゼロ**: メイン CNI（`eth0`）無改変・CNI プラグイン不要・`/dev/net/tun` 不使用。クラスタ間連携は標準 MCS `ServiceExport` / `ServiceImport`（`ClusterSetIP:4433`）のみ。
2. **特権配線とパケット終端の物理分離**: ホスト特権配線（`mado-node-agent`：ネットワーク非露出・秘密鍵なし）とパケット終端（`mado-router`：非特権・`CAP_SYS_ADMIN` なし）を 2 つの独立 DaemonSet に分離し、`mado-gateway` は K8s API RBAC 完全ゼロとする。
3. **認証レイヤー分離 & SPIFFE Opt-In 柔軟性**: 認証は `mado-router` ↔ `mado-gateway` 間のセッション確立時 1 回のみ。既定はノード毎エフェメラル鍵の `KubernetesPKI`、既存 SPIRE 基盤へは無改造で `SpiffeWorkloadAPI` を Opt-In・混在収容可能。
4. **データパス O(1) ＆ 全経路 PodCIDR 検証**: Opt-Out 経路は 64B 1 キャッシュラインの `pt_sessions` で 0 追加ルックアップ検証、Encrypted/GSO 経路もユーザー空間で同一 PodCIDR 検証を強制し、戻り経路も `rt_flow_table` + `pod_epoch` + `policy_gen` で完全防御。
5. **3 層すべて Zero-Drop 運用**: Agent（bpffs ピン留め）・Router（2-Slot + 動的ピンマップ + `(cluster_name, node_name)` 相関）・Gateway（Post-Drain BGP `/32` Withdraw + BFD）の全層で既存長寿命 TCP を 0 切断で更新・縮退可能。
