#!/bin/bash
# run_throughput.sh [N] [P] -- throughput test: N requests (default 16),
# P payload words each (default 1). N=200 gives the steady-state rate.
source "$(dirname "$0")/common.sh"
N=${1:-16}; P=${2:-1}
python3 throughput_ref.py gen "$N" "$P"
rm -f throughput_responses.txt
iverilog -g2012 -o build/tb_throughput -s tb_throughput tb_throughput.sv $SWITCH_SRC
vvp -n build/tb_throughput | tee build/throughput.log
grep -q "^DONE" build/throughput.log || { echo "run_throughput.sh: testbench did not finish"; exit 1; }
python3 throughput_ref.py check
