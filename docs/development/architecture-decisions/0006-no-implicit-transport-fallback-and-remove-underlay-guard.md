# 0006: トランスポート自動フォールバック（`optOutFallback`）および `underlayCryptoGuard` の廃止

- **Status**: Accepted
- **Date**: 2026-12-25
- **Related Spec**: `docs/spec/architecture.md §1–2`, `docs/spec/security-auth.md §4`, `docs/spec/crds.md §3`
- **Related Milestone**: `M3.3`, `M4.3`, `M7.2`

## Context（背景・課題）

仕様 v3.0 時点では、`EgressBackend.spec.dataMode: PlaintextOptOut` に対して以下 2 つの暗黙切替・下層監視機構が残っていた：
1. `optOutFallback: Encrypted`（Opt-Out が成立しない場合に裏で自動的に `Encrypted` へフォールバックする設定）
2. `underlayCryptoGuard`（`mado-node-agent` がホスト netlink で Cilium WireGuard / XFRM IPsec を監視し、異常時に UDS 経由で通知・`FallbackToEncrypted` へ切替する機構）

しかしこれらには以下の設計上の欠点がある：
- **暗黙の自動フォールバックは予測不能なバグと障害増幅の温床**になる（例: 意図せず 5,000 ノードが一斉に `Encrypted` へ落ちて Gateway の CPU メルトダウンを招く、あるいは設定ミスに気づかず別モードで動き続ける）。
- `probeType: CiliumWireGuard` のような CNI 固有の監視ロジックを `mado-node-agent` に持つことは、Mado の「CNI 独立」の原則と矛盾する。下層ネットワークの暗号死活監視は CNI / インフラ監視側の責務である。

## Decision（決定事項）

1. **`dataMode`（`Encrypted` / `PlaintextOptOut`）は明示的な設定のみで管理し、暗黙の自動フォールバック（`optOutFallback` / `FallbackToEncrypted`）を完全廃止する**。
   - `dataMode: PlaintextOptOut` が指定され、Gateway 側で `allowPlaintextOptOut: false` や `CAP_BPF` 不在等で成立しない場合は、別モードへ勝手にフォールバックせず **Fail-Close エラー＆メトリクス／イベントで明示的に失敗** させる。
2. **`underlayCryptoGuard` 機能を廃止する**。
   - 下層の WireGuard / IPsec 監視は基盤・CNI の監視系へ委譲し、`mado-node-agent` の netlink 暗号プローブおよび UDS の `UnderlayCryptoGuardNotice` イベントを削除する。

## Alternatives Considered（検討した代替案）

- **`AlertOnly` のみ残して自動フォールバックだけ削除**: 監視コード・CNI 固有プローブ・CRD フィールド・UDS イベントが残り、CNI 独立性とシンプルさを損なうため不採用。

## Consequences（影響・リスク）

- **良い点**: モード切替の挙動が 100% 決定的かつ明示的になり、自動フォールバック起因のバグ・CPU メルトダウンが構造的に消滅。`mado-node-agent` の UDS gRPC API が「起動時フル同期・Pod アタッチ・Pod デタッチ」の 3 シーンのみに単純化。
- **注意点・制約**: `PlaintextOptOut` を選択するクラスタでは、運用者がインフラ側のアンダーレイ暗号化（WireGuard / IPsec / 物理網隔離）の監視・アラートを責任を持って運用する前提となる。
