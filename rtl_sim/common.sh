# common.sh -- sourced by the run_*.sh scripts. Sources: ../rtl.
# Icarus Verilog does not accept `automatic` on block variables, and one enum
# ?: line in pilot_switch_top.sv; build/ gets a patched COPY of the two
# .sv top files (`automatic` removed -- each such variable is assigned before it is
# read -- and the ?: line rewritten as the identical if/else). ../rtl is never
# modified.
set -e
cd "$(dirname "$0")"
R=../rtl
export PYTHONPATH=.
mkdir -p build
for f in $R/pilot_switch_top.sv $R/pilot_switch_cmac_top.sv; do
    sed 's/\bautomatic //' "$f" > build/$(basename "$f")
done
sed -i 's/state          <= in_tlast ? S_IDLE : S_DISCARD;/if (in_tlast) state <= S_IDLE; else state <= S_DISCARD;/' build/pilot_switch_top.sv
grep -q "if (in_tlast) state <= S_IDLE; else state <= S_DISCARD;" build/pilot_switch_top.sv \
    || { echo "could not patch the enum ?: line in pilot_switch_top.sv"; exit 1; }
SWITCH_SRC="$R/pilot_pkg.sv build/pilot_switch_top.sv $R/bmt_pregen.v $R/bmt_gfmul2.v
    $R/drbg_aes_ctr.v $R/aes128_round_fpga.v $R/aes128_pipe_kt.v
    $R/aes128_key_expansion_fpga.v $R/aes_func.v $R/ghash_single_cycle_fpga.v $R/pilot_siv_tag.v"
