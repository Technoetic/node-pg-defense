#!/bin/sh
# Thin shell entry for the inventory fit; the logic lives in fitInventory.cjs so the answer is the same
# whichever entry point a CI job uses. node must be on PATH; the script is run from the project root.
# usage: fitInventory.sh attestation.md
set -eu
exec node scripts/fitInventory.cjs "$@"
