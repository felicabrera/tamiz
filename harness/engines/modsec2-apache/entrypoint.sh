#!/bin/sh
# Generates one virtual host per slot and starts httpd in the foreground.
set -eu
slots="${TAMIZ_SLOTS:-8}"
run=/tamiz/run/modsec2
backend="${TAMIZ_BACKEND:-http://albedo:8080}"
mkdir -p /etc/tamiz
out=/etc/tamiz/slots.conf
{
  # First virtual host is the default: requests without a known slot name
  # are refused instead of reaching an arbitrary slot.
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
    echo '<VirtualHost *:80>'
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
