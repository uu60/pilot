#!/bin/bash
# run_onesided.sh -- one server requesting alone: starved requests are
# dropped (not hung on), and service resumes for both servers.
source "$(dirname "$0")/common.sh"
rm -f served.txt
python3 throughput_ref.py gen 10 1 0000101111
iverilog -g2012 -o build/tb_onesided -s tb_onesided tb_onesided.sv $SWITCH_SRC
vvp -n build/tb_onesided | tee build/onesided.log
grep -q "^DONE" build/onesided.log || { echo "run_onesided.sh: failed"; exit 1; }
python3 throughput_ref.py check
rm -f served.txt
