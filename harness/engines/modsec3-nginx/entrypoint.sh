#!/bin/sh
# Generates one server block per slot and starts nginx in the foreground.
# Slot i listens on port 8000+i, so requests keep their own Host header.
set -eu
slots="${TAMIZ_SLOTS:-8}"
run=/tamiz/run/modsec3
backend="${TAMIZ_BACKEND:-http://albedo:8080}"
out=/etc/tamiz/slots.conf
{
  # Port 80 only answers the health check; it never runs rules.
  echo 'server {'
  echo '  listen 80 default_server;'
  echo '  server_name _;'
  echo '  return 421;'
  echo '}'
  i=0
  while [ "$i" -lt "$slots" ]; do
    dir="$run/slot-$i"
    mkdir -p "$dir"
    [ -f "$dir/rules.conf" ] || echo 'SecRuleEngine Off' > "$dir/rules.conf"
    # The host truncates this file in place before each reload (the engines
    # keep it open across reloads), so it must exist and be writable by all
    # before the server creates it with its own owner and mode.
    touch "$dir/audit.log"
    echo 'server {'
    echo "  listen $((8000 + i));"
    echo "  server_name slot-$i;"
    echo "  error_log $dir/error.log info;"
    echo '  modsecurity on;'
    echo "  modsecurity_rules_file $dir/rules.conf;"
    echo '  location / {'
    echo "    proxy_pass $backend;"
    # shellcheck disable=SC2016 # nginx variable, not shell
    echo '    proxy_set_header Host $host;'
    echo '  }'
    echo '}'
    i=$((i + 1))
  done
} > "$out"
chmod -R a+rwX "$run"
exec nginx -g 'daemon off;'
