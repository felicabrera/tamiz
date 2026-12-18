#!/bin/sh
# Generates one virtual host per slot and starts httpd in the foreground.
# Slot i listens on port 8000+i, so requests keep their own Host header.
set -eu
slots="${TAMIZ_SLOTS:-8}"
run=/tamiz/run/modsec2
backend="${TAMIZ_BACKEND:-http://albedo:8080}"
mkdir -p /etc/tamiz
out=/etc/tamiz/slots.conf
{
  # Port 80 only answers the health check; it never runs rules.
  echo '<VirtualHost *:80>'
  echo '  ServerName default.invalid'
  echo '  SecRuleEngine Off'
  echo '  <Location />'
  echo '    Require all denied'
  echo '  </Location>'
  echo '</VirtualHost>'
  i=0
  while [ "$i" -lt "$slots" ]; do
    dir="$run/slot-$i"
    mkdir -p "$dir"
    [ -f "$dir/rules.conf" ] || echo 'SecRuleEngine Off' > "$dir/rules.conf"
    # The host truncates this file in place before each reload (the engines
    # keep it open across reloads), so it must exist and be writable by all
    # before the server creates it with its own owner and mode.
    touch "$dir/audit.log"
    port=$((8000 + i))
    echo "Listen $port"
    echo "<VirtualHost *:$port>"
    echo "  ServerName slot-$i"
    echo "  ErrorLog $dir/error.log"
    echo "  Include $dir/rules.conf"
    echo '  ProxyPreserveHost On'
    echo "  ProxyPass / $backend/"
    echo "  ProxyPassReverse / $backend/"
    echo '</VirtualHost>'
    i=$((i + 1))
  done
} > "$out"
chmod -R a+rwX "$run"
exec httpd -DFOREGROUND
