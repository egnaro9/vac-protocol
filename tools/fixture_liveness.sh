#!/bin/sh
# The verifier must prove it can both pass and BLOCK: the committed valid
# bundle verifies clean, and every committed tampered (tamper-*) and forged
# (attack-*) variant is refused. A gate that never fires certifies nothing,
# and a loop over a glob that matches nothing fires never: with no fixtures
# the literal pattern "fixtures/tamper-*" fails to verify and would count as
# refused. So every visited path must be a directory, and the count must
# reach the minimum below. Used by ci.yml and pages.yml.
#   usage: tools/fixture_liveness.sh [MIN]   (run from the repo root)
set -eu
min=${1:-25}
python -m vac.verify fixtures/valid > /dev/null
n=0
for d in fixtures/tamper-* fixtures/attack-*; do
  if [ ! -d "$d" ]; then
    echo "LIVENESS FAILURE: $d is not a fixture directory (empty glob?)"
    exit 1
  fi
  n=$((n + 1))
  if python -m vac.verify "$d" > /dev/null; then
    echo "LIVENESS FAILURE: $d verified clean, so the gate cannot block"
    exit 1
  fi
done
if [ "$n" -lt "$min" ]; then
  echo "LIVENESS FAILURE: only $n tamper/attack fixtures found, expected at least $min"
  exit 1
fi
echo "liveness: fixtures/valid verifies clean; all $n tamper/attack fixtures refused"
