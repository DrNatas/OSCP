#!/usr/bin/env python3
"""Notes hygiene check for the OSCP vault.

Reports two kinds of issue so the vault keeps "one home per kind of
information" and the catalog of links stays honest:

  1. Duplicate note filenames  - the same basename living in more than
     one place (candidates for merging into a single home).
  2. Broken internal links     - Markdown/wikilinks pointing at a local
     file that does not exist.

This check is advisory: it always exits 0 so it never blocks a push.
Findings are printed for review in the CI log (and locally). Tighten it
to a hard failure later by setting STRICT = True.
"""

from __future__ import annotations

import os
import re
import sys
from urllib.parse import unquote

STRICT = False

# Directories never scanned or counted (tooling, local state, VCS).
SKIP_DIRS = {".git", ".obsidian", ".vscode", "node_modules", "__pycache__",
             "copilot", ".copilot", ".claude", "scripts"}

# Basenames allowed to repeat across folders (not real note duplicates).
ALLOWED_DUP = {"README.md", "SKILL.md", "LICENSE", "LICENSE.md", "index.md"}

# Link targets with these extensions are treated as local files to resolve.
LOCAL_EXTS = (".md", ".canvas", ".base", ".png", ".svg", ".jpg", ".jpeg",
              ".gif", ".webp", ".pdf", ".txt")

MD_LINK = re.compile(r"(?<!!)\[[^\]]*\]\(\s*<?([^)>\s]+)>?[^)]*\)")
IMG_LINK = re.compile(r"!\[[^\]]*\]\(\s*<?([^)>\s]+)>?[^)]*\)")
WIKILINK = re.compile(r"(?<!\\)\[\[([^\]|#]+)")
FENCE = re.compile(r"```.*?```|~~~.*?~~~", re.DOTALL)
INLINE_CODE = re.compile(r"`[^`\n]*`")


def strip_code(text: str) -> str:
    """Remove fenced and inline code so examples are not read as links."""
    text = FENCE.sub("", text)
    return INLINE_CODE.sub("", text)


def walk_files(root: str):
    """Yield every file path under root, skipping SKIP_DIRS."""
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            yield os.path.normpath(os.path.join(dirpath, name))


def is_external(target: str) -> bool:
    return target.startswith(
        ("http://", "https://", "mailto:", "tel:", "#", "data:")
    )


def check(root: str) -> tuple[int, int]:
    all_files = set(walk_files(root))
    md_files = sorted(f for f in all_files if f.lower().endswith(".md"))

    # 1) Duplicate note filenames.
    by_name: dict[str, list[str]] = {}
    for f in md_files:
        base = os.path.basename(f)
        if base in ALLOWED_DUP:
            continue
        by_name.setdefault(base, []).append(f)
    dups = {b: paths for b, paths in by_name.items() if len(paths) > 1}

    # 2) Broken internal links.
    existing = {os.path.normpath(p) for p in all_files}
    # For wikilinks: vault-relative paths and bare basenames, both without
    # extension, so [[OSCP/x/Note]] and [[Note]] both resolve.
    rel_stems = set()
    base_stems = set()
    for p in all_files:
        rel = os.path.relpath(p, root).replace(os.sep, "/")
        rel_stems.add(rel)
        rel_stems.add(os.path.splitext(rel)[0])
        base = os.path.basename(p)
        base_stems.add(base)
        base_stems.add(os.path.splitext(base)[0])
    broken: list[tuple[str, str]] = []
    for f in md_files:
        try:
            text = open(f, encoding="utf-8", errors="ignore").read()
        except OSError:
            continue
        text = strip_code(text)
        base_dir = os.path.dirname(f)
        targets = []
        for rx in (MD_LINK, IMG_LINK):
            targets += rx.findall(text)
        for raw in targets:
            target = unquote(raw.split("#")[0].strip())
            if not target or is_external(target):
                continue
            if not target.lower().endswith(LOCAL_EXTS):
                continue
            resolved = os.path.normpath(os.path.join(base_dir, target))
            if resolved not in existing:
                broken.append((f, target))
        for raw in WIKILINK.findall(text):
            # A table wikilink escapes the alias pipe as "\|", leaving a
            # trailing backslash on the captured name; drop it.
            name = unquote(raw.strip().rstrip("\\")).replace("\\", "/")
            if not name:
                continue
            pool = rel_stems if "/" in name else base_stems
            if name not in pool:
                broken.append((f, f"[[{name}]]"))

    # Report.
    print(f"Scanned {len(md_files)} notes under '{root}'.\n")

    if dups:
        print(f"Duplicate note filenames ({len(dups)}):")
        for base in sorted(dups):
            print(f"  {base}")
            for p in sorted(dups[base]):
                print(f"      {p}")
        print()
    else:
        print("No duplicate note filenames.\n")

    if broken:
        print(f"Broken internal links ({len(broken)}):")
        for src, target in broken:
            print(f"  {src} -> {target}")
        print()
    else:
        print("No broken internal links.\n")

    return len(dups), len(broken)


def main() -> int:
    root = sys.argv[1] if len(sys.argv) > 1 else "."
    dup_count, broken_count = check(root)
    total = dup_count + broken_count
    if total == 0:
        print("Notes check passed: nothing to report.")
        return 0
    print(f"Notes check found {dup_count} duplicate name(s) and "
          f"{broken_count} broken link(s).")
    if STRICT:
        print("STRICT mode: failing.")
        return 1
    print("Advisory only (STRICT=False): not failing the build.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
