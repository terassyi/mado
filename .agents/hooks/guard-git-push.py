#!/usr/bin/env python3
"""PreToolUse hook: git push 実行前に必ずユーザー確認 (ask) を要求する。"""

import json
import re
import sys


PUSH_PATTERN = re.compile(r"(^|[;&|]\s*)git\s+(-[^\n]*\s+)?push(\s|$)")


def main() -> None:
    try:
        payload = json.load(sys.stdin)
    except Exception:
        print(json.dumps({"decision": "allow"}))
        return

    tool_call = payload.get("toolCall") or {}
    args = tool_call.get("args") or {}
    cmd = args.get("CommandLine") or ""

    if PUSH_PATTERN.search(cmd):
        print(
            json.dumps(
                {
                    "decision": "ask",
                    "reason": "git push always requires explicit user confirmation.",
                }
            )
        )
        return

    print(json.dumps({"decision": "allow"}))


if __name__ == "__main__":
    main()
