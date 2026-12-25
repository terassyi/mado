@AGENTS.md

## Claude Code 補足

- 共通のプロジェクトルール・依存境界・TDD ワークフローは [AGENTS.md](AGENTS.md) を正本とする。
- 作業手順・チェックリストは以下のスキルファイルを参照すること（必要なものだけ読む）:
  - 1 ステップ TDD 進行: [.agents/skills/mado-tdd-step/SKILL.md](.agents/skills/mado-tdd-step/SKILL.md)
  - 仕様不変条件レビュー: [.agents/skills/mado-spec-review/SKILL.md](.agents/skills/mado-spec-review/SKILL.md)
  - 型体・外部仕様レビュー: [.agents/skills/mado-review/SKILL.md](.agents/skills/mado-review/SKILL.md)
  - 独立レビューオーケストレーション: [.agents/skills/mado-orchestrate-review/SKILL.md](.agents/skills/mado-orchestrate-review/SKILL.md)
  - 依存境界・検証手順: [.agents/skills/mado-verify/SKILL.md](.agents/skills/mado-verify/SKILL.md)
- `Cargo.toml` を追加・編集した際は `.agents/skills/mado-verify/scripts/check-boundaries.sh` を実行して 5 バイナリの禁止依存違反がないことを確認すること。
