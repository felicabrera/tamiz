#!/bin/sh
# Usage: tamiz-check <rules.conf>...
# Tests each rule file on its own with the server-level configuration and
# prints one line per file: "<path> ok" or "<path> error <message>".
set -u
status=0
for rules in "$@"; do
  conf=$(mktemp /tmp/tamiz-check.XXXXXX)
  {
    echo 'ServerRoot /etc/httpd'
    echo 'Include conf.modules.d/*.conf'
    echo 'LoadModule security2_module modules/mod_security2.so'
    echo 'ServerName tamiz-check'
    echo 'Listen 127.0.0.1:65000'
    echo 'User apache'
    echo 'Group apache'
    echo 'SecDataDir /tmp'
    echo 'SecTmpDir /tmp'
    echo "Include $rules"
  } > "$conf"
  if out=$(httpd -t -f "$conf" 2>&1); then
    echo "$rules ok"
  else
    echo "$rules error $(echo "$out" | grep -v '^Syntax OK' | tr '\n' ' ')"
    status=1
  fi
  rm -f "$conf"
done
exit "$status"
