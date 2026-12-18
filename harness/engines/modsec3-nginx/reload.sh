#!/bin/sh
# Graceful reload: old workers finish their requests on the old rules.
set -eu
nginx -t -q
exec nginx -s reload
