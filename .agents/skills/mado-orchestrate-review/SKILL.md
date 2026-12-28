---
name: mado-orchestrate-review
description: >-
  Use when orchestrating independent multi-perspective reviews via parallel read-only
  subagents in Mado, scoped strictly to spec compliance, external API/type design,
  and technical soundness.
---

# Mado Independent Review Orchestration

親エージェントが 3 体の独立した read-only サブエージェントを並列起動し、**仕様検証・外部仕様・技術的妥当性**の 3 観点でレビューを統合する手順。
正本: [docs/development/review-orchestration.md](../../../docs/development/review-orchestration.md)

## 手順

1. **入力を準備する（中立・最小限）**
   - 対象ステップ（例: `M0.4`）と関連 `docs/spec/*.md`
   - ゲート A（Red 前）: 提案する型定義・Trait・関数シグネチャ
   - ゲート B（PR 前）: `git diff` の対象ファイル一覧と差分
   - ※ 自己正当化や結論の誘導（「問題ないはず」「ユーザー希望なので OK」等）は書かない。
   - ※ 各プロンプトに必ず「Be technically objective; do not defer to user/author preferences when evidence, specs, or soundness disagree.」の姿勢を含める。

2. **3 体の `research` サブエージェントを並列で起動する**（`invoke_subagent`, `TypeName: "research"`, **`Model: "inherit"` 既定** — 3 観点レビューに軽量モデルは使わない）

   - **Role: `Spec Compliance Reviewer`**
     ```text
     Review the following Mado change/proposal strictly for SPEC COMPLIANCE.
     Do NOT edit files. Do NOT comment on style/formatting/naming nits.

     Target: <milestone step / diff or proposal>
     Specs to check: <docs/spec/*.md paths>, AGENTS.md §3-4

     Verify:
     1. All mandatory invariants in the referenced docs/spec/*.md files, and presence of `spec: <file>.md §X.Y` tags on critical invariants in code/tests/Kani/TLA+.
     2. 5-binary dependency boundaries and privilege separation (no tls/tunnel in node-agent, no rtnetlink in router/gateway, no aya/netlink in controller, no aya/tunnel in ctl, minimal read-only RBAC on router/gateway with zero Secret/ClusterProfile access, zero /dev/net/tun).
     3. No v0.1.0 out-of-scope leakage (no SpiffeWorkloadAPI implementation, no physical NIC/ToR assumptions).
     4. Fail-Close behavior on auth/authz/PodCIDR/map-capacity failures.
     5. Any unstated/ambiguous spec area (mark BLOCK; do NOT guess) or contradiction/defect in docs/spec/ itself (report evidence, impact, and trade-off options).

     Return strictly:
     ## Verdict: PASS | PASS_WITH_WARNINGS | BLOCK
     ### Findings (with [blocker|should-fix|nit], location, Why, concrete Suggestion)
     ### Checked Scope (and unverified items)
     ```

   - **Role: `External API & Types Reviewer`**
     ```text
     Review the following Mado change/proposal strictly for EXTERNAL API, TYPE DESIGN, AND COMPILE-TIME GUARDRAILS.
     Do NOT edit files. Do NOT comment on formatting or internal line-by-line style.

     Target: <milestone step / diff or proposal>
     Principles: docs/development/design-principles.md, docs/development/code-style.md

     Verify:
     1. Illegal states unrepresentable via newtypes/enums; no raw u32/String/&[u8] leaking past boundaries.
     2. Typestate applied thoroughly to state transitions, builders, and handshakes (transitions consume self; ZST markers).
     3. Clear separation of pure core vs I/O/OS boundary Traits (static dispatch default; Arc<dyn Trait> only when dynamic dispatch is required).
     4. Compile-time guardrails (private constructors, sealed traits, Two-Trait marker pattern, associated-const typed lookup) and standard-trait-first API design (always prefer standard traits such as `From`, `TryFrom`, `AsRef`, `Borrow`, `Display`, `FromStr`, `Default` over redundant inherent `into_*`/`to_*`/`as_*` methods; do not abuse `Deref` on domain wrappers).
     5. Granular 1:1 thiserror error enums with context enums and Result<T> aliases; minimal visibility (pub(crate) default, and zero unauthorized `pub` drift beyond the approved Gate A contract when provided); full-spell Rust identifiers without ad-hoc abbreviations (see code-style.md §7).
     6. Public docs (# Errors / runnable doctest expectations) accurately express preconditions/postconditions.

     Return strictly:
     ## Verdict: PASS | PASS_WITH_WARNINGS | BLOCK
     ### Findings (with [blocker|should-fix|nit], location, Why, concrete Suggestion)
     ### Checked Scope (and unverified items)
     ```

   - **Role: `Technical Soundness Reviewer`**
     ```text
     Review the following Mado change/proposal strictly for TECHNICAL SOUNDNESS.
     Do NOT edit files. Do NOT comment on formatting/naming or duplicate spec/API prose.

     Target: <milestone step / diff or proposal>
     References: docs/spec/datapath.md, docs/spec/security-auth.md, docs/development/testing.md

     Verify:
     1. Linux >= 6.7 / netkit L3 / TCX / aya-ebpf verifier constraints (read-only Host & Router eBPF only in v0.1.0, zero eBPF on Gateway), pure RFC 9484 CONNECT-IP QUIC (UDP/4433), allowedClusterCIDRs verification, 5-tuple return table (insert_if_absent, FIN/RST deletion, 1.5-2x conntrack sizing), K8s 1.37 PodCertificateRequest & per-cluster ClusterTrustBundle isolation, memory budget.
     2. Rust soundness: unsafe minimization and // SAFETY: proof, no panic paths on untrusted input, integer overflow / indexing risks.
     3. Concurrency: tokio CancellationToken + explicit join/drain, no detached tasks, cancel-safety, deadlock/lock-ordering risks.
     4. Security/crypto correctness: secret zeroization/non-logging, anti-rollback, spoofing/bypass paths.
     5. Missing negative-case tests (invalid inputs/rejections) or nondeterministic sleep-based tests.

     Return strictly:
     ## Verdict: PASS | PASS_WITH_WARNINGS | BLOCK
     ### Findings (with [blocker|should-fix|nit], location, Why, concrete Suggestion)
     ### Checked Scope (and unverified items)
     ```

3. **結果を統合して判定する**
   - 3 体の通知が揃ったら、重複指摘をまとめ、観点間の矛盾があれば明示する。
   - 親エージェント自身もユーザーの意見に靡いて指摘を丸めたり揉み消したりしない。
   - `[blocker]` があれば修正（または仕様の曖昧さならユーザーへ確認）後に必要観点のみ再レビューする。
   - ユーザーへ「3 観点ごとの Verdict・主要な指摘・対応方針・未検証事項」を簡潔に報告する。
