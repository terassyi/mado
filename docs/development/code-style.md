# Mado（窓）— コードスタイル & 実装規約

> 正本仕様: [../spec/README.md](../spec/README.md) ｜ ロードマップ: [roadmap.md](roadmap.md) ｜ 設計原則: [design-principles.md](design-principles.md) ｜ テスト戦略: [testing.md](testing.md)

Mado の全クレート（ユーザー空間・`no_std` 共通 ABI・`aya-ebpf`）に適用するコードスタイルおよび静的規約です。

---

## 1. ツール & 基本フォーマット

- **言語 / スタック**: Pure Rust（**Edition 2024**, `resolver = "2"`, `rust-toolchain.toml` で `stable` + `rustfmt` / `clippy` を固定。`aya` / `aya-ebpf`、`kube-rs`、`quinn` / `h3` / `rustls`）
- **フォーマット**: `cargo fmt`（標準設定ベース。手作業の整形議論を避け、CI で `cargo fmt -- --check` を強制）
- **Lint & Doc 検証**:
  - `cargo clippy --workspace --all-targets --all-features -- -D warnings`
  - `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features` および `cargo test --all-features --doc`
- **タスクランナー**: `justfile`（`check`, `format-check`, `lint`, `test`, `test-doc`, `ci`）をローカル／エージェント共通の標準入口にする。
- **依存管理**: バージョンと feature はルートの `[workspace.dependencies]` で一元管理し、各クレートでは `.workspace = true` を使用する。
- **外部クレート追加**: 必要理由・保守状況・FIPS/依存境界への影響を必ず確認し、標準ライブラリで十分なら追加しない。
- **ビルド高速化前提**: `mold` リンカ・`sccache`・`cargo-nextest`・`cargo-chef` を前提とし、不要な重厚マクロ依存や特徴フラグの無差別有効化を避ける。

### 推奨 `[workspace.lints]` 方針

- `unsafe_code`: 既定で厳格化（§2 参照）
- `clippy::unwrap_used` / `clippy::expect_used` / `clippy::panic`: 本番ライブラリ・デーモンパスでは原則禁止（テストコード・`xtask` は `#[cfg(test)]` 等で例外）
- `clippy::missing_safety_doc`: 有効
- `clippy::undocumented_unsafe_blocks`: 有効
- `missing_docs`: 公開クレート（`proto`, `ebpf-common`, `crd`, `tls`, `tunnel`）の public API は doc comment を記載する

---

## 2. `unsafe` とメモリ安全規約

1. **原則禁止の徹底**
   - 純粋ロジック・制御層（`proto`, `crd`, `tls`, `controller`, `ctl`）は原則 `#![forbid(unsafe_code)]` とする。
   - `unsafe` を許可するのは、eBPF カーネル境界（`ebpf/`, `bpf-loader/`）、`netns` / `setns` / `rtnetlink` / `SO_PEERCRED` 等の OS 境界（`node-agent/`）、`AF_PACKET` 等の低レベルソケット境界（`tunnel/`, `router/`, `gateway/`）のみとし、**最小のモジュール／関数に閉じ込める**。
2. **`// SAFETY:` コメント必須**
   - すべての `unsafe` ブロックおよび `unsafe fn` には、安全性が不変条件として成立する理由を `// SAFETY:` コメント（または `# Safety` doc セクション）で明記する。
3. **ABI 型（`ebpf-common`）**
   - `no_std`・外部依存ゼロを維持する。
   - BPF Map で共有する全構造体は `#[repr(C)]` とし、パディングを明示フィールド（例: `padding`）で埋め、**コンパイル時サイズアサートと Kani 証明**（例: `size_of::<PlaintextSessionEntry>() == 32`）を必ず付ける。
   - `zeroize` 対象となる秘密情報や認証鍵をディスク・ログへ流さない。

---

## 3. クレート境界 & モジュール設計

- **5 バイナリの禁止依存**は [../../AGENTS.md](../../AGENTS.md) §4 を正本とし、`.agents/skills/mado-verify/scripts/check-boundaries.sh` で常時検証する。
- **`mado-proto`**: 非同期ランタイム（`tokio` 等）・I/O・システムコール依存ゼロの純粋ロジックに保つ（`rstest` / `proptest` / `kani` を最速で回すため）。
- **マジックナンバー禁止**: Geneve 定数（`0x0800` / `0x86DD` / `0xFF00`）、サービスポート（`4433` / `6081`）、Opt-Out 予約帯ベース（`49152`）、タイムアウト階層などの仕様定数は名前付き定数として一元定義し、コメントで対応する仕様ファイル・節（例: `// spec: datapath.md §3.1`）を記す。
- **過度な抽象化禁止**: 抽象化・typestate・I/O 境界 Trait の基準は [design-principles.md](design-principles.md) を正本とする。

---

## 4. エラー処理 & パニック禁止

- **ライブラリクレート**（`proto`, `crd`, `tls`, `tunnel`, `bpf-loader`）: `thiserror` により **発生源・原因ごと 1 対 1 で細かい型付きエラー enum** を定義する。呼出側が回復・メトリクス計上・HTTP ステータス変換（`400` / `403` / `409` / `503`）を判断できるよう、エラー種別を潰さない。
- **エラーコンテキスト enum & `Result` エイリアス**:
  - どのフィールド／要素で失敗したかは文字列ではなく型安全なコンテキスト enum（`Display` 実装付き）で保持する（例: `ExpectedSequence(Field)` / `MissingField(Field)`）。
  - 下位クレートからの変換は `#[from]`（直接透過）と `#[source]`（文脈を付け直す）を使い分ける。
  - 各クレート／モジュールに `pub type Result<T> = std::result::Result<T, Error>;` を用意して戻り値を簡潔に揃える。
- **バイナリクレート**（`node-agent`, `router`, `gateway`, `controller`, `ctl`）: トップレベル・起動経路でのみ `anyhow`（または専用エラー）を使用してよい。
- **非信頼入力でパニックしない**: ネットワークパケット、UDS 応答、JWS トークン、CRD 入力、HTTP/3 ヘッダはすべて非信頼入力として扱い、`[]` インデックスアクセスや無検査キャストを避け、`get()`・`checked_*`・`try_from()` を用いる。
- **Fail-Close 原則**: 認証・認可・PodCIDR 検証・BPF マップ容量超過時は黙って通過させず、明示的にエラー返却／ドロップする。

---

## 5. ログ・メトリクス・機密保護

- **構造化ログ**: `tracing` を使用し、文字列結合ではなく構造化フィールド（例: `node = %node_name, slot_idx, pod_epoch`）で記録する。
- **ログ出力禁止物**:
  - mTLS 秘密鍵・TLS セッション鍵
  - 認証用クレデンシャル（`ClusterProfile` トークン・クライアント鍵素材等）
  - ServiceAccount トークン・認証ヘッダ・署名鍵素材
- **Prometheus メトリクス命名**: `docs/spec/` の名称と完全一致させる（例: `mado_router_return_verification_drops_total`, `mado_gateway_spoofed_src_ip_drops_total`, `mado_datapath_rx_gso_passthrough_total`）。形式は `mado_<component>_<name>_<unit>`。
- **高頻度パスでのログ禁止**: eBPF / パケット毎のホットパスに通常レベルのログを入れない（レート制限付きまたはカウンタメトリクスで観測）。

---

## 6. eBPF（`aya-ebpf`）固有規約

- **単一ターゲット**: Linux >= 6.7（`netkit L3` + `BPF_NETKIT_PEER` + `TCX`）。旧カーネル互換分岐を持ち込まない。
- **ゼロ `bpf_loop` チェックサム**: ソフトウェア `bpf_loop` チェックサムを使わず、カーネルネイティブ ENCAP（`BPF_F_ADJ_ROOM_ENCAP_*`）と `bpf_l4_csum_replace()` を使用する。
- **検証の厳格化**:
  - `pt_sessions`（32B）＋ `cluster_cidrs` LPM Trie により `inner_src_ip ∈ allowedClusterCIDRs[cluster_id]` を検証し、5-tuple 戻り表の新規登録には必ず `BPF_NOEXIST` を用いる。
  - 戻り経路では逆 5-tuple（ICMP Error は埋め込み元 5-tuple）＋ `pod_epoch` ＋ `policy_gen` を必ず検証する。
- **ベリファイア友好性**: 深いネストや不要な動的ループを避け、パケット境界チェック関数と早期 `TCX_DROP` / `TCX_PASS` を用いる。
- **ドロップ理由の追跡**: `madoctl trace` で原因を一意に特定できるよう、ドロップ箇所ごとにカウンタ / 理由コードを記録する。

---

## 7. 命名・コメント・言語方針

- **コード内はすべて英語**: 識別子（型・関数・変数・ファイル名）、doc comment、インラインコメント、エラーメッセージ、ログメッセージ、テスト名は **英語** で統一する。
- **Rust コードでは名前を省略しない（フルスペル原則）**:
  - 型名・フィールド名・関数名・変数名・モジュール名で、`Pt` / `Val` / `Idx` / `Gen` / `Cfg` / `Hdr` / `Sid` / `Af` / `Gw` / `Rt` / `Ext` / `Src` / `Dst` / `Len` / `Proto` などの独自・中途半端な省略をしない。
  - 読んで一目で意味が通るフルスペルを使う（例: `PlaintextSessionEntry`, `data_session_id`, `slot_index`, `slot_generation`, `policy_generation`, `outer_address_family`, `source_ip`, `destination_ip`, `external_ip`, `gateway_return_flow`, `header_length`, `protocol`）。
  - 例外は広く確立されたプロトコル・規格・業界標準の頭字語のみとする（例: `Ip`, `Ipv4`, `Ipv6`, `Tcp`, `Udp`, `Icmp`, `Tls`, `Quic`, `Cidr`, `Crd`, `Bgp`, `Bfd`, `Ebpf`, `Uds`, `Mtu`, `Mss`, `Rss`, `Nat`, `Urpf`, `Hrw`, `Id`, `Api`, `Dns`, `Ca`, `Pem`, `Csr`, `Lpm`）。
- **doc comment 規約**:
  - モジュール先頭に `//!` で目的と正本仕様／RFC 参照を記載する。
  - 公開関数・メソッドで `Result` を返す場合は `# Errors` セクションを書き、可能な限り runnable な `# Examples` doctest を添える。
- **GitHub / VCS 関連も英語**: コミットメッセージ、ブランチ名、PR タイトル／本文、Issue、レビューコメント、リリースノートは **英語** で書く。
- **設計・仕様ドキュメント**（`docs/spec/`、`docs/development/`）は日本語で維持してよい。
- **コメントは「なぜ」を書く**: コードを読めば分かる「何をしているか」ではなく、仕様不変条件への参照（`// spec: datapath.md §4.1`）、`// SAFETY:` の理由、非自明な制約（例: preventing `mask=0` bypass, ABA prevention, `N=1` fallback for non-SocketLB）を簡潔かつ具体的に記述する。

---

## 8. テスト規約（厳格 TDD）

- **配置**:
  - 単体テスト（L1）: 対象モジュール内 `#[cfg(test)] mod tests` またはクレート配下 `tests/`
  - 形式検証（L0）: Kani は `#[cfg(kani)]` モジュール内の `#[kani::proof]`、TLA+/Quint は `formal/`
  - eBPF 単体（L2A）: `rstest` × `BPF_PROG_TEST_RUN`
  - K8s API 単体（L2B）: `setup-envtest` × `kube-rs`
  - E2E（L3A/L3B）: `tests/netns-e2e/`・`tests/k8s-e2e/`
- **テーブルドリブン**: 境界値・正常系・異常系が並ぶ検証は `rstest` の `#[case(...)]` で表現し、テストケース名に検証条件が分かる名前を付ける。
- **否定条件の必須テスト**: 認証・Admission Policy（CEL）・PodCIDR・戻り検証では「正常に通ること」と同等以上に「**不正入力が確実に拒否されること**」をテストする。
- **スリープ依存の排除**: 統合テストでは固定 `sleep` を極力避け、条件待ち（タイムアウト付きポーリング）や同期バリアを用いる。
- テストピラミッド・手書き Fake（`test_support`）・形式検証基準の詳細は [testing.md](testing.md) を参照。

