#!/bin/bash
# run_runtime.sh -- the PILOT C++ runtime through the U55C switch (compat mode).
#
#   server 0  gputee   L2 on ens3f0np0      (QSFP0)
#   server 1  sev-cxl  L2 on enp129s0f0np0  (QSFP1)
#   client    ppdsa-u55c, TCP, not through the FPGA (it only simulates the
#                      data holder). Both servers reach it the same way, over
#                      ssh: each connects to its own 127.0.0.1:PORT, which is
#                        gputee:  ssh -L  -> ppdsa-u55c 127.0.0.1:PORT
#                        sev-cxl: ssh -R  -> gputee 127.0.0.1:PORT (the -L
#                                 entrance; sev-cxl has no ssh trust with ppdsa)
#                      The campus network blocks other ports between the hosts.
#
#   bash run_runtime.sh db_sort [--rows=8] [--multi_cols=1]   full pilot_db_sort with the client
#   bash run_runtime.sh server_sort [--rows=8 ...]            pilot_l2_server_sort, no client
#
# Needs: the pilot_sw xclbin loaded, "pilotctl mode <xclbin> compat";
# binaries in ~/pilot_hw on both server hosts with cap_net_raw (setcap), and
# pilot_db_sort in ~/pilot_hw on ppdsa-u55c (the client needs no capability).
CLIENT_HOST=${CLIENT_HOST:-ppdsa-u55c}
set -u
WHAT=${1:-db_sort}; shift || true
PORT=${PORT:-19560}
LANES=${LANES:-4}
# runtime bundle B: every AND exchange carries P = 2B payload words and B
# entries, a 102 + 68B byte response. The switch accepts P <= 18 (it sizes the
# payload limit for 24 entries), so B <= 9 here.
BIN=$HOME/pilot_hw
# Needs a bitstream that runs protocol v2 with provisioned session keys (the
# current one carries fixed demo keys and the previous format). Key files:
# --switch_public_key, --identity_key_dir (see README).
COMMON="--comm=l2 --simulation_level=simulator --in_path_max_parallelism=$LANES --in_path_bmt_bundle_size=${RT_BUNDLE:-8} $*"
case $WHAT in
    db_sort)     PROG=pilot_db_sort;        LINK="--l2_client_tcp_port=$PORT" ;;
    server_sort) PROG=pilot_l2_server_sort; LINK="" ;;
    *) echo "usage: $0 db_sort|server_sort [args]"; exit 2 ;;
esac
OUT=$(mktemp -d)
pids=()
cleanup() {
    kill "${pids[@]}" 2>/dev/null
    ssh sev-cxl "pkill -f '$BIN/$PROG'" 2>/dev/null
    [ -n "$LINK" ] && ssh $CLIENT_HOST "pkill -f '$BIN/$PROG --role=client'" 2>/dev/null
}
trap cleanup EXIT

if [ -n "$LINK" ]; then
    # the client first: a tunnel accepts a connection even while nothing listens behind it
    ssh $CLIENT_HOST "$BIN/$PROG --role=client $LINK $COMMON" > $OUT/client.log 2>&1 & pids+=($!); CLIENT=$!
    ssh $CLIENT_HOST "for i in \$(seq 200); do ss -ltn | grep -q '127.0.0.1:$PORT ' && exit 0; sleep 0.1; done; exit 1" \
        || { echo "client did not start listening on $CLIENT_HOST:$PORT"; exit 1; }
    ssh -N -o ExitOnForwardFailure=yes -L $PORT:127.0.0.1:$PORT $CLIENT_HOST & pids+=($!)
    ssh -N -o ExitOnForwardFailure=yes -R $PORT:127.0.0.1:$PORT sev-cxl & pids+=($!)
    sleep 2                                  # both forwards up before the servers connect
fi
t0=$(date +%s.%N)
ssh sev-cxl "$BIN/$PROG --role=server1 --l2_server1=enp129s0f0np0 $LINK $COMMON" > $OUT/server1.log 2>&1 & S1=$!
"$BIN/$PROG" --role=server0 --l2_server0=ens3f0np0 $LINK $COMMON > $OUT/server0.log 2>&1 & S0=$!
pids+=($S0 $S1)
rc=0
timeout 120 bash -c "while kill -0 $S0 2>/dev/null || kill -0 $S1 2>/dev/null; do sleep 0.2; done" || rc=124
[ $rc -eq 124 ] && { echo "TIMEOUT: a frame was probably lost (see pilotctl stats)"; cleanup; }
wait $S0; r0=$?; wait $S1; r1=$?
if [ -n "$LINK" ]; then wait $CLIENT; rc_c=$?; else rc_c=0; fi
t1=$(date +%s.%N)
for f in $OUT/*.log; do echo "----- $(basename $f)"; cat $f; done
echo "exit: server0=$r0 server1=$r1 client=$rc_c timeout=$rc  wall $(echo "$t1 - $t0" | bc) s  (logs in $OUT)"
[ $r0 -eq 0 ] && [ $r1 -eq 0 ] && [ $rc_c -eq 0 ] && [ $rc -eq 0 ]
