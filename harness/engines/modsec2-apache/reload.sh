#!/bin/sh
# Graceful reload: running requests finish on the old configuration.
set -eu
httpd -t >/dev/null 2>&1 || { httpd -t; exit 1; }
exec httpd -k graceful
