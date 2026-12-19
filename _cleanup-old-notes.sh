#!/usr/bin/env bash
#
# _cleanup-old-notes.sh
# ---------------------
# Removes the superseded "Archive/" dumps from the OSCP vault.
#
# Why: 01-MASTER-REFERENCE.md, 02-ACTIVE-DIRECTORY-COMPLETE.md,
# 03-WINDOWS-EXPLOITATION.md and VAULT-INTEGRATION-SUMMARY.md are old
# consolidated command dumps. Their content is fully covered (and better
# organized) by the modular Reference/ library and the technique notes.
# Git keeps the full history, so nothing is lost — you can always
# `git show` or `git checkout` an old version.
#
# Safe to review first: this only STAGES deletions with `git rm`.
# Nothing is permanent until YOU run `git commit`.
#
# Usage:
#   bash _cleanup-old-notes.sh          # stage the deletions, show a report
#   # then review, run your note check, and commit:
#   python3 scripts/check_notes.py
#   git commit -m "Retire superseded Archive dumps; add methodology map"
#
set -uo pipefail

# Work from the repo root (the directory this script lives in).
cd "$(dirname "$0")" || exit 1

if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "ERROR: not inside a git repository. Run this from the repo root." >&2
  exit 1
fi

ARCHIVE_DIR="OSCP/08-Evidence-and-Reporting/Archive"

echo "== OSCP notes cleanup =="
echo

if [ -d "$ARCHIVE_DIR" ]; then
  echo "Retiring superseded archive dumps in: $ARCHIVE_DIR"
  git rm -r -- "$ARCHIVE_DIR"
  echo
else
  echo "Archive folder already gone (nothing to remove): $ARCHIVE_DIR"
  echo
fi

# Surface any lingering links to the archive so you can fix them before committing.
echo "Checking for any remaining references to the archive..."
if git grep -n -I -e "08-Evidence-and-Reporting/Archive" \
                  -e "01-MASTER-REFERENCE" \
                  -e "02-ACTIVE-DIRECTORY-COMPLETE" \
                  -e "03-WINDOWS-EXPLOITATION" \
                  -e "VAULT-INTEGRATION-SUMMARY" -- '*.md' ; then
  echo
  echo "  ^ The lines above still mention the archive. Update or remove them,"
  echo "    then re-run so nothing links to a deleted file."
else
  echo "  None found. Clean."
fi

echo
echo "== Done (staged, not committed) =="
echo "Next steps:"
echo "  1. Review:   git status   and   git diff --cached --stat"
echo "  2. Validate: python3 scripts/check_notes.py   (if present)"
echo "  3. Commit:   git commit -m \"Retire superseded Archive dumps; add methodology map\""
echo
echo "To undo before committing:   git restore --staged $ARCHIVE_DIR && git checkout -- $ARCHIVE_DIR"
