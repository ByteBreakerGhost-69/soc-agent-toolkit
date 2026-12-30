"""Fail unless the release tag, pyproject.toml and the newest changelog entry name the same version."""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main(tag: str | None) -> int:
    package = re.search(r'^version = "(.+?)"', (ROOT / "pyproject.toml").read_text(encoding="utf-8"), re.M)
    changelog = re.search(r"^## (\S+)", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), re.M)
    versions = {
        "pyproject.toml": package.group(1) if package else None,
        "CHANGELOG.md": changelog.group(1) if changelog else None,
    }
    if tag:
        versions["release tag"] = tag.removeprefix("v")
    print(versions)
    return 0 if len(set(versions.values())) == 1 and None not in versions.values() else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else None))
