"""Checks that every relative link in the Markdown files points to a file or folder that exists."""
import re, sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent
bad = []
for md in root.rglob("*.md"):
    if ".git" in md.parts:
        continue
    for n, line in enumerate(md.read_text(encoding="utf-8").splitlines(), 1):
        for target in re.findall(r"\]\(([^)\s]+)\)", line):
            if re.match(r"[a-z]+:", target) or target.startswith("#"):
                continue
            path = target.split("#")[0]
            if path and not (md.parent / path).exists():
                bad.append(f"{md.relative_to(root).as_posix()}:{n}: {target}")
print("\n".join(bad) or "all relative links work")
sys.exit(1 if bad else 0)
