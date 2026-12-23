#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Furkan Köykıran
#
# Repository hygiene gate: zero em-dash characters (U+2014) and zero
# committed secret material in tracked or untracked working-tree files.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

excludes=(--exclude-dir=.git --exclude-dir=target --exclude-dir=node_modules --exclude-dir=dist --exclude-dir=__pycache__)
status=0

if grep -rIl "${excludes[@]}" $'\342\200\224' . ; then
  echo "hygiene: em-dash (U+2014) found in files listed above" >&2
  status=1
fi

secret_patterns=(
  'AKIA[0-9A-Z]{16}'
  'ghp_[A-Za-z0-9]{36}'
  'gho_[A-Za-z0-9]{36}'
  'github_pat_[A-Za-z0-9_]{20,}'
  'glpat-[A-Za-z0-9_-]{20,}'
  'sk_live_[0-9a-zA-Z]{16,}'
  'xox[baprs]-[0-9A-Za-z-]{10,}'
  '-----BEGIN [A-Z ]*PRIVATE KEY-----'
)

for pattern in "${secret_patterns[@]}"; do
  if grep -rInE "${excludes[@]}" -- "$pattern" . ; then
    echo "hygiene: potential secret matching $pattern" >&2
    status=1
  fi
done

if [[ "$status" -ne 0 ]]; then
  exit 1
fi
echo "hygiene: ok (no em-dash, no secret patterns)"
