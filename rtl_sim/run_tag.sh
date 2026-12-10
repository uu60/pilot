#!/bin/bash
# run_tag.sh -- the tag engine (pilot_siv_tag) alone against the RFC 8452
# reference (tag_ref.py -> tag_vectors.vh).
source "$(dirname "$0")/common.sh"
python3 tag_ref.py
iverilog -g2012 -o build/tb_tag -s tb_siv_tag tb_siv_tag.sv $R/pilot_siv_tag.v \
    $R/bmt_gfmul2.v $R/aes128_round_fpga.v $R/aes128_pipe_kt.v $R/aes128_key_expansion_fpga.v \
    $R/aes_func.v $R/ghash_single_cycle_fpga.v
vvp -n build/tb_tag | tee build/tag.log
grep -q "^PASS" build/tag.log || { echo "run_tag.sh: testbench failed"; exit 1; }
