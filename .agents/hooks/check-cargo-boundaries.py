#!/usr/bin/env python3
"""PostToolUse hook: Cargo.toml 編集時に依存境界チェックを実行し、違反時のみ警告する。"""

import json
import subprocess
import sys
from pathlib import Path


def main() -> None:
    try:
        payload = json.load(sys.stdin)
    except Exception:
        print("{}")
        return

    tool_call = payload.get("toolCall") or {}
    args = tool_call.get("args") or {}
    path = args.get("Path") or ""

    if not path.endswith("Cargo.toml"):
        print("{}")
        return

    repo_root = Path(__file__).resolve().parents[2]
    checker = repo_root / ".agents" / "skills" / "mado-verify" / "scripts" / "check-boundaries.sh"
    if not checker.is_file():
        print("{}")
        return

    proc = subprocess.run(
        ["bash", str(checker)],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        timeout=8,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        msg = (
            "[mado-boundary-check] 依存境界違反を検出しました。\n"
            f"{detail}\n"
            "AGENTS.md §4 の禁止依存ルールに従って修正してください。"
        )
        print(json.dumps({"overwriteResult": msg}, ensure_ascii=False))
        return

    print("{}")


if __name__ == "__main__":
    main()
