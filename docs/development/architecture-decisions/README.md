# Architecture Decision Records (ADR)

Mado の重要な設計判断（仕様の具体化、技術選定、トレードオフ、境界設計）を記録する場所です。

- **言語**: 日本語（`docs/spec/`・`docs/development/` と統一）
- **ファイル名**: `NNNN-short-kebab-title.md`（例: `0001-typestate-for-handshake.md`）
- **テンプレート**: [0000-template.md](0000-template.md)
- **運用方針**:
  - 既存の ADR は原則書き換えず、方針が変わった場合は新しい ADR を追加して旧 ADR のステータスを `Superseded by NNNN` に更新する。
  - 進捗ログではなく「なぜその設計を選んだか」だけを残す（進捗正本は Git 履歴・PR・[../roadmap.md](../roadmap.md)）。

## ADR 一覧

| # | タイトル | Status |
|---|---|---|
| [0001](0001-cluster-scoped-podcidr-and-5tuple-return-table.md) | クラスタ単位 PodCIDR 検証 & 5-tuple 戻り表への転換 | Accepted |
| [0002](0002-clusterprofile-direct-discovery.md) | クラスタ間ディスカバリを `ClusterProfile` 直接 K8s API 取得へ移行 | Accepted |
| [0003](0003-k8s-native-config-distribution.md) | K8s ネイティブ設定配信（`EgressRouterConfig` + `EgressGateway`/CA `ConfigMap` Watch）への統一 | Accepted |
| [0004](0004-cel-admission-policies-instead-of-webhooks.md) | Admission Webhook サーバを廃止し CRD CEL & `Validating`/`MutatingAdmissionPolicy` へ統一 | Accepted |
| [0005](0005-grpc-over-uds-for-agent-router.md) | `mado-node-agent` ↔ `mado-router` 間 UDS RPC に gRPC over UDS（`tonic` TLS 無効）を採用 | Accepted |
| [0006](0006-no-implicit-transport-fallback-and-remove-underlay-guard.md) | トランスポート自動フォールバック（`optOutFallback`）および `underlayCryptoGuard` の廃止 | Accepted |
| [0007](0007-standardize-optout-geneve-and-http3-rekey.md) | Opt-Out データプレーンの Geneve（RFC 8926）標準化 & `REKEY` の標準 HTTP/3 `POST` API 化 | Accepted (v0.2+) |
| [0008](0008-encrypted-only-rfc9484-and-remove-plaintext-optout.md) | v0.1.0 の純粋 RFC 9484 QUIC 一本化（Geneve Opt-Out の v0.2+ 延期）・Gateway eBPF 延期・BGP/BFD の FRR/BIRD 委譲 | Accepted |
| [0009](0009-k8s-v137-pod-certificate-request-and-cluster-trust-bundle.md) | Kubernetes v1.37 GA `PodCertificateRequest` & `ClusterTrustBundle` 採用による鍵管理・CA 配布の標準化 | Accepted |
