"""Check that the repository paths named in the documentation exist.

Std-only. Reads every *.md at the top level and under docs/, and the `//!` and `///` lines of src/**/*.rs, and looks for
paths that start with docs/, tests/, tools/ or src/ (inside backticks or markdown links). Each must exist, ignoring a
trailing `::item`, `#anchor`, `:line` or glob. Intra-doc links of rustdoc are checked by
`RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features`, not here.

    python tools/check_links.py        # exit 1 and a list when something dangles
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PATH = re.compile(r"(?<![\w/.-])((?:docs|tests|tools|src|\.github)/[A-Za-z0-9_./*-]+)")
LINK = re.compile(r"\]\(([^)#\s]+)(?:#[^)]*)?\)")


def exists(rel: str) -> bool:
    rel = rel.rstrip(".,;:)")
    if "*" in rel or "<" in rel or rel.endswith("_") or rel == "PLAN.md":
        return True
    return (ROOT / rel).exists()


def sources() -> list[Path]:
    files = [p for p in sorted(ROOT.glob("*.md")) if p.name != "PLAN.md"] + sorted((ROOT / "docs").rglob("*.md"))
    files += sorted((ROOT / "src").rglob("*.rs")) + sorted((ROOT / "tests").glob("*.rs"))
    return files


def main() -> int:
    bad: list[str] = []
    for f in sources():
        is_rs = f.suffix == ".rs"
        for n, line in enumerate(f.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if is_rs and not line.lstrip().startswith(("//!", "///", "//")):
                continue
            for m in PATH.finditer(line):
                if 'tlskit' in line.lower():
                    continue  # a path in tlskit's history, named as such
                if not exists(m.group(1)):
                    bad.append(f"{f.relative_to(ROOT)}:{n}: {m.group(1)}")
            if f.suffix == ".md":
                for m in LINK.finditer(line):
                    target = m.group(1)
                    if "://" in target or target.startswith("mailto:"):
                        continue
                    if not (f.parent / target).exists() and not (ROOT / target).exists():
                        bad.append(f"{f.relative_to(ROOT)}:{n}: link {target}")
    for b in bad:
        print(b)
    print(f"{len(bad)} dangling reference(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
