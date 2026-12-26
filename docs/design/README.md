# Mado（窓）— デザインドキュメント（`docs/design/`）

`docs/spec/` が **何を満たすべきか（仕様・不変条件）**、`docs/development/` が **どう開発・検証するか（規約・ワークフロー）** であるのに対し、`docs/design/` は **どの型・typestate・Trait・モジュール・エラー構造で実装するか（現行の設計図）** をまとめる生きたドキュメントです。

- 個別のトレードオフや意思決定の履歴（なぜそう選んだか）は [../development/architecture-decisions/](../development/architecture-decisions/)（ADR）に残す。
- 仕様本文は複製せず、必ず `docs/spec/*.md §X.Y` への参照でつなぐ。

## 一覧

| ドキュメント | 対象領域 | 状態 |
|---|---|---|
| [overview.md](overview.md) | 全体デザイン（クレート層構造・依存グラフ・共通型/Trait/エラー設計・バイナリ配線） | Draft |
| [abi-and-proto.md](abi-and-proto.md) | Layer 0 デザイン（`mado-ebpf-common` 共有 ABI & `mado-proto` 純粋コア・Cilium 抽象化の Rust 型システム化） | Draft |
| [datapath-and-ebpf.md](datapath-and-ebpf.md) | データパス & eBPF デザイン（Host/Router パケット無改変 eBPF 2 本・純粋 RFC 9484 QUIC・Gateway Rust ユーザー空間） | Draft |
| [router-gateway-maps.md](router-gateway-maps.md) | Router BPF マップ & Gateway Rust テーブル詳細設計（全データ構造・フラグ・ライフサイクル・メモリ試算） | Draft |
| [data-handoff.md](data-handoff.md) | データ受け渡しデザイン（Control Plane / Data Plane / Kernel↔Userspace 境界・セッション確立・Make-Before-Break 更新） | Draft |
| [crd-and-controller.md](crd-and-controller.md) | CRD・認証（`mado-tls`）・`mado-controller` デザイン（K8s 1.37 `PodCertificateRequest` / `ClusterTrustBundle`・独立 `RootCertStore` ピニング） | Draft |
| [node-agent-and-uds.md](node-agent-and-uds.md) | `mado-node-agent` & gRPC over UDS 同期バリア デザイン（Typestate 配線・ABA 防止・2-Slot・`.proto`・`seccomp`） | Draft |
| [ha-rekey-and-observability.md](ha-rekey-and-observability.md) | HA・無停止更新・Make-Before-Break ローテーション・Post-Drain BGP Withdraw（FRR/BIRD 委譲）・監査・`madoctl trace` デザイン | Draft |
