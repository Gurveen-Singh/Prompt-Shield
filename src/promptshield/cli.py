"""Tiny CLI:  echo "text" | promptshield   or   promptshield "text"."""
from __future__ import annotations

import json
import sys

from .scanner import PromptScanner, Verdict


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    text = " ".join(argv) if argv else sys.stdin.read()
    result = PromptScanner().scan(text)
    print(json.dumps(result.to_dict(), indent=2))
    return 1 if result.verdict is Verdict.BLOCK else 0


if __name__ == "__main__":
    raise SystemExit(main())
