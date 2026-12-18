#!/usr/bin/env bash
# Fails when tracked text files contain characters the project style forbids:
# em dash, en dash and typographic quotes. LICENSE is the upstream text and is
# excluded.
set -euo pipefail

pattern=$'\u2014|\u2013|\u201c|\u201d|\u2018|\u2019'
files=$(git ls-files -co --exclude-standard | grep -v -E '^(LICENSE|go\.sum|uv\.lock)$' || true)
[ -z "$files" ] && exit 0

# shellcheck disable=SC2086
if matches=$(LC_ALL=C.UTF-8 grep -n -E "$pattern" $files 2>/dev/null); then
  echo "Forbidden characters (em/en dash or typographic quotes) found:" >&2
  echo "$matches" >&2
  exit 1
fi
