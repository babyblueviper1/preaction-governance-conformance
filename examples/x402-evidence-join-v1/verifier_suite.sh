#!/bin/sh
exec python3 -I "$(dirname "$0")/deployed_checks.py" "$1" --recipe suite
