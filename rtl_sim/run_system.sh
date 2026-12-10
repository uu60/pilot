#!/bin/bash
# run_system.sh -- full-system test (tb_system.sv + system_ref.py). ~2 min.
# BUNDLE=24 [RESP=1514] ./run_system.sh: the U55C kernel configuration.
source "$(dirname "$0")/common.sh"
python3 system_ref.py gen
rm -f responses.txt
DEFS=""; [ -n "$BUNDLE" ] && DEFS="-DSYS_BUNDLE=$BUNDLE -DSYS_RESP=${RESP:-1514}"
iverilog -g2012 $DEFS -o build/tb_system -s tb_system tb_system.sv $SWITCH_SRC
vvp -n build/tb_system | tee build/system.log
grep -q "^PASS" build/system.log || { echo "run_system.sh: testbench failed"; exit 1; }
python3 system_ref.py check
