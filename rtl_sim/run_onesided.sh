#!/bin/bash
# run_onesided.sh -- one server running 18 requests ahead of the other: the
# pending table (16 slots) fills, 2 requests are dropped, service continues.
source "$(dirname "$0")/common.sh"
rm -f served.txt
python3 throughput_ref.py gen 36 1 000000000000000000111111111111111111
iverilog -g2012 -o build/tb_onesided -s tb_onesided tb_onesided.sv $SWITCH_SRC
vvp -n build/tb_onesided | tee build/onesided.log
grep -q "^DONE" build/onesided.log || { echo "run_onesided.sh: failed"; exit 1; }
python3 throughput_ref.py check
rm -f served.txt
