#!/bin/bash
# run_all.sh -- every test, one after another (never in parallel).
cd "$(dirname "$0")"
mkdir -p build; fail=0
for t in run_protocol.sh run_tag.sh run_system.sh run_compat.sh run_throughput.sh run_onesided.sh run_forward.sh; do
    echo "===== $t"
    if bash $t > build/$t.log 2>&1; then echo "  ok"; else echo "  FAILED (see build/$t.log)"; fail=1; fi
    grep -E "^(PASS|FAIL)|SUSTAINED" build/$t.log | sed 's/^/  /'
done
exit $fail
