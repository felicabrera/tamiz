#!/bin/sh
# Usage: tamiz-check <rules.conf>...
# Tests each rule file on its own inside a minimal nginx configuration and
# prints one line per file: "<path> ok" or "<path> error <message>".
set -u
status=0
for rules in "$@"; do
  conf=$(mktemp /tmp/tamiz-check.XXXXXX)
  {
    echo 'pid /tmp/tamiz-check.pid;'
    echo 'error_log /dev/stderr warn;'
    echo 'events {}'
    echo 'http {'
    echo '  server {'
    echo '    listen 127.0.0.1:65000;'
    echo '    modsecurity on;'
    echo "    modsecurity_rules_file $rules;"
    echo '  }'
    echo '}'
  } > "$conf"
  if out=$(nginx -t -c "$conf" 2>&1); then
    echo "$rules ok"
  else
    echo "$rules error $(echo "$out" | grep -v 'test is successful\|syntax is ok' | tr '\n' ' ')"
    status=1
  fi
  rm -f "$conf"
done
exit "$status"
