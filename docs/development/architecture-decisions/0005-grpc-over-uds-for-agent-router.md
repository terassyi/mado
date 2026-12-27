# 0005: `mado-node-agent` ↔ `mado-router` 間 UDS RPC に gRPC over UDS（`tonic` TLS 無効）を採用

- **Status**: Accepted
- **Date**: 2026-12-25
- **Related Spec**: `docs/spec/architecture.md §2`, `docs/spec/operations.md §1`
- **Related Milestone**: `M2.3`, `M3.3`

## Context（背景・課題）

`mado-node-agent` と `mado-router` は 2 つの独立した DaemonSet であり、2-Slot 無停止ローリング更新中などでは新旧バージョンの混在が必ず発生する。また、同一の UDS ソケット `/run/mado/agent.sock` 上で、同期バリア RPC（`PodAttachSync` / `PodDetachBumpEpoch`）、起動時フルスナップショット（`FullSnapshot`）、および非同期プッシュ通知（`UnderlayCryptoGuardNotice`）を多重化する必要がある。

自前の固定長バイナリフレームではバージョン互換・多重化・キャンセル制御を自前実装するコストが高くなる。

## Decision（決定事項）

1. **`mado-node-agent` ↔ `mado-router` 間の UDS プロトコルに gRPC over UDS（`tonic` + `prost`）を採用する**。
   - **Listen 方向**: 従来どおり `mado-node-agent` 側が `/run/mado/agent.sock` を listen する（2-Slot Router 更新時のソケット衝突防止）。
   - **認証**: ディレクトリ `0750`＋専用非 root UID/GID＋`tonic::transport::server::Connected` による接続時 **`SO_PEERCRED`（UID/GID）厳格検証**。`mado-router` は `CAP_BPF` の Linux 制約（`init_user_ns` 必須）と非 root `SO_PEERCRED` 隔離を両立するため、コンテナ起動直後のみ `CAP_SETUID` / `CAP_SETGID` と `PR_SET_KEEPCAPS` を用いて `CAP_BPF` + `CAP_NET_ADMIN` + `CAP_NET_RAW` を保持したまま専用非 root UID/GID へ降格し、`CAP_SETUID` / `CAP_SETGID` を即座に破棄してから `/run/mado/agent.sock` へ接続する（`allowPrivilegeEscalation: false` 維持）。
2. **特権 Agent への攻撃面・依存境界ガードレール（必須不変条件）**:
   - `tonic` は **`default-features = false`（TLS feature 完全無効）** とし、`mado-node-agent` の禁止依存（`mado-tls`, `mado-tunnel`, `quinn`, `h3`, `rustls`）を `cargo tree`（`check-boundaries.sh`）で常時保証する。
   - `max_decoding_message_size`（64 KiB 上限）、`concurrency_limit_per_connection`、per-RPC タイムアウト（既定 2s）を必須とする。
   - `.proto` スキーマにファイルパスや `ifindex` を Router から指示できるフィールドを一切定義しない（Router からの入力は常に非信頼入力扱い）。
   - `mado-proto`（純粋コア）へ `tonic` / `tokio` 依存を持ち込まないため、gRPC ワイヤ定義と境界型変換は専用または薄い RPC 層に隔離し、ドメイン検証自体は純粋 Rust 型で保つ。

## Alternatives Considered（検討した代替案）

- **自前固定長バイナリフレーム**: 攻撃面最小・依存ゼロだが、別 DaemonSet 間のスキーマ進化・同期 RPC とプッシュ通知の多重化・キャンセル制御を自前保守する負担が大きいため不採用。

## Consequences（影響・リスク）

- **良い点**: Protobuf による前方/後方互換性、HTTP/2 多重化（Unary + Server-Streaming）、`CancellationToken` 連携が標準で得られ、実装容易性とローリング更新耐性が大きく向上する。
- **注意点・制約**: `hyper` / `h2` / `prost` が特権 `mado-node-agent` バイナリに入るため、サイズ上限・同時ストリーム上限・`SO_PEERCRED`・TLS feature 無効を必須ガードとして維持する（静的バイナリ +3–6 MiB、常駐数 MiB 増）。
