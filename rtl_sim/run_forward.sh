#!/bin/bash
# run_forward.sh -- plain-frame forwarding: correctness under load, gaps and
# backpressure (cut-through, oversize truncation, rank > 2 discarded), then
# throughput of one port and fairness with all three ports saturated.
source "$(dirname "$0")/common.sh"
iverilog -g2012 -DOVERSIZE -o build/tb_forward -s tb_forward tb_forward.sv $SWITCH_SRC
vvp -n build/tb_forward | tee build/forward.log
grep -q "^PASS" build/forward.log || { echo "run_forward.sh: failed"; exit 1; }
