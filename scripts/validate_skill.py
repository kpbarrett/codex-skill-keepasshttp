#!/usr/bin/env python3
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml


REQUIRED_FILES = (
    "SKILL.md",
    "README.md",
    "Makefile",
    "pyproject.toml",
    "agents/openai.yaml",
    "references/protocol.md",
    "scripts/read_secret.py",
)


def fail(message: str) -> None:
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(1)


def read_skill_front_matter(path: Path) -> dict[str, str]:
    text = path.read_text(encoding="utf-8")
    if not text.startswith("---\n"):
        fail("SKILL.md must start with YAML front matter")
    try:
        _, front_matter, _ = text.split("---\n", 2)
    except ValueError:
        fail("SKILL.md front matter is not closed")
    data = yaml.safe_load(front_matter)
    if not isinstance(data, dict):
        fail("SKILL.md front matter must be a mapping")
    return data


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate the KeePassHTTP skill layout.")
    parser.add_argument("root", nargs="?", default=".", type=Path)
    args = parser.parse_args()

    root = args.root.resolve()
    for relative_path in REQUIRED_FILES:
        if not (root / relative_path).is_file():
            fail(f"missing required file: {relative_path}")

    skill_meta = read_skill_front_matter(root / "SKILL.md")
    if skill_meta.get("name") != "keepasshttp-secrets":
        fail("SKILL.md front matter must set name: keepasshttp-secrets")
    if not skill_meta.get("description"):
        fail("SKILL.md front matter must include a description")

    agent_config = yaml.safe_load((root / "agents/openai.yaml").read_text(encoding="utf-8"))
    interface = agent_config.get("interface") if isinstance(agent_config, dict) else None
    if not isinstance(interface, dict):
        fail("agents/openai.yaml must define an interface mapping")
    for key in ("display_name", "short_description", "default_prompt"):
        if not interface.get(key):
            fail(f"agents/openai.yaml interface is missing {key}")

    print("skill layout ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
