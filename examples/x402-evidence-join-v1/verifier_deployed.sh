#!/bin/sh
EX3_FIXTURE="$(dirname "$0")/exhibit3_verdict_carrier.json" exec python3 -I "$(dirname "$0")/deployed_checks.py" "$1" --recipe deployed
