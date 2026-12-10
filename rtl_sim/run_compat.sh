#!/bin/bash
# run_compat.sh -- software-compatible mode (tb_compat.sv + compat_ref.py):
# the C++ runtime's request frames in, its envelopes out, byte for byte.
# BUNDLE=24 [RESP=1514] ./run_compat.sh: the U55C kernel configuration.
source "$(dirname "$0")/common.sh"
python3 compat_ref.py gen
rm -f compat_responses.txt
DEFS=""; [ -n "$BUNDLE" ] && DEFS="-DSYS_BUNDLE=$BUNDLE -DSYS_RESP=${RESP:-1514}"
iverilog -g2012 $DEFS -o build/tb_compat -s tb_compat tb_compat.sv $SWITCH_SRC
vvp -n build/tb_compat | tee build/compat.log
grep -q "^PASS" build/compat.log || { echo "run_compat.sh: testbench failed"; exit 1; }
python3 compat_ref.py check
