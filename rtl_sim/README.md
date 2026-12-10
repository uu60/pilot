# rtl_sim — simulations of the PILOT switch (2026-12-09)

These are simulations of `../rtl`, using Icarus Verilog and Python 3.

The Python models play the two servers:
- they build authenticated requests;
- they check every response the way the destination server would:
  - the response tag (RTAG) verifies with the right key, and fails with the other server's;
  - RSEQ increases correctly;
  - the header and the payload copy are correct;
  - every triple entry GCM-decrypts and authenticates;
  - no IV repeats;
  - the two servers' shares combine to c = a & b.

None of the checks rely on the RTL's own view of what is correct.

## How to run

Requirements:
- Icarus Verilog with `-g2012` (tested with the OSS CAD Suite build);
- Python 3;
- optionally the `cryptography` package, used only for extra cross-checks; skipped if missing.

```
bash run_all.sh               # every test, one after another, about 2 minutes
bash run_system.sh            # one test
bash run_throughput.sh 200    # steady-state throughput (200 requests)
```

The scripts compile `../rtl` without modifying it. `common.sh` makes a
patched copy of two files in `build/` for Icarus: it removes `automatic`, and
rewrites one enum `?:` line as the equivalent `if`/`else`. Generated files
(`*.vh`, `responses.txt`, `build/`) are recreated on every run.

## Tests

| Script | Testbench / model | What it covers | Pass criterion |
|---|---|---|---|
| `run_protocol.sh` | `test_protocol_v2.py` | The Python protocol model: RFC 8452 POLYVAL and AES-GCM-SIV test vectors, tags, replay rules, IV uniqueness across reboots | `PASS` |
| `run_tag.sh` | `tb_siv_tag.sv` + `tag_ref.py` | The tag engine `pilot_siv_tag` alone, against the RFC 8452 reference. Frames from all 4 keys, with and without a gap after every beat. | `PASS: 332 frames, tag latency 18 cycles after the last beat` |
| `run_system.sh` | `tb_system.sv` + `system_ref.py` | Whole switch, see "System test" below. `BUNDLE=24 bash run_system.sh` runs the U55C kernel configuration. | `PASS: 13 frames` and `PASS: 8 responses; 40 triple shares decrypted; 16 triples …` |
| `run_compat.sh` | `tb_compat.sv` + `compat_ref.py` | Software-compatible mode: 16 frames as the C++ runtime sends them (unprovisioned, pairs with odd counts, count above the bundle, payload at the limit, count 0, a duplicate). Every response must equal `PilotPacket::encodeEnvelope` byte for byte, every entry must pass BmtCrypto's AES-GCM decryption with AAD (the `cryptography` package, required here) and fail under the other key. | `PASS: 16 frames …` and `PASS: 14 responses identical to the runtime's envelopes …` |
| `run_forward.sh` | `tb_forward.sv` | Plain forwarding between the three ports, all sizes, fairness | `PASS: forwarding` |
| `run_throughput.sh [N]` | `tb_throughput.sv` + `throughput_ref.py` | 4 isolated requests, then N−4 back-to-back requests alternating servers, 64 real triples each. Measures cycles per request. | `PASS: N responses; …` plus the `SUSTAINED` line |
| `run_onesided.sh` | `tb_onesided.sv` + `throughput_ref.py` | One server requesting alone. Requests that can't be served (the generator is stopped) are dropped, not hung on, and service resumes for both servers. | `PASS` |

**System test.** The sequence is:
1. a request before the seed: dropped;
2. the seed is delivered; the bench checks the key wiring;
3. 4 valid requests from both servers: each answered on the other server's port;
4. a request with a wrong tag key: dropped;
5. a replayed request: dropped;
6. a duplicate of a pending request: dropped; a request with count 0;
7. the SEQ window: SEQ 4 then SEQ 3 from one server (reordered on the
   link): both served; SEQ 3 again: dropped.

It also checks the drop counters and the final SEQ/RSEQ values.

**Keys.** The test servers' keys come from `system_ref.py`, using
`x25519_ref.py` and `hkdf_ref.py` only to pick realistic keys. The benches
pass these keys to the switch as its key parameters.

## Results on this RTL

| Test | Result |
|---|---|
| Protocol model | PASS |
| Tag engine | PASS: 332 frames bit-exact, latency 18 cycles, constant |
| System | PASS: 4 responses, 32 shares decrypted, 16 triples verified, all drops correct |
| Throughput, 16 requests | PASS: 1,024 shares, 512 triples |
| Throughput, 200 requests | PASS: 12,800 shares, 6,400 triples |
| One-sided traffic | PASS |

**Also done, but not part of this folder:**
- **Post-route simulation.** The netlist Vivado placed and routed for the
  Alveo U55C was run with port-only versions of the system and throughput
  tests, and **both pass with results identical to the RTL**: the same
  responses and triples, the same latencies, and 141.81 cycles per request.
  It used Xilinx's UNISIM models for the block RAMs and DSP.
- **Formal verification** (SymbiYosys with Bitwuzla, bounded proofs per
  property group, all cover goals reached).
- **Mutation testing:** 71 of 75 behaviour-changing mutants caught.

## Performance (from these tests, at 200 MHz)

| Measure | Value |
|---|---|
| **Steady state**, back-to-back requests alternating servers (`run_throughput.sh 200`) | **159 cycles per request = 34.7 Gb/s of responses (3,454 B each) = 40.3 M complete triples/s** |
| Short burst from full FIFOs (`run_throughput.sh`, 16 requests) | 141.8 cycles per request = 38.9 Gb/s, until the FIFOs drain |
| One isolated request, first beat in → last response beat out | **125 cycles (625 ns)**: ingest 1, parse 3, TAG check 23, header 2, payload 2, 64 triple pops 65, output 28, done 1 |
| Triple generator | **5 cycles per triple** (40 M triples/s), limited by 5 PRNG draws per triple |
| Tag engine | Tag ready 18 cycles after a frame's last beat. Start-up about 8,300 cycles after reset. |

**What limits throughput.** Each request uses 32 triples on average (a pair
of requests, one per server, consumes 64). At 5 cycles each that's 160
cycles, more than the switch's own 125. So the generator sets the steady rate.

**Against 25 GbE:**
- **One 25 GbE link's worth of triples** (about 29 M triples/s): **met**,
  with 1.39× headroom.
- **Both servers' 25G links full at the same time:** not met. Each server
  receives about 17.4 Gb/s.

**History** (cycles for one isolated request):

| Version | Cycles |
|---|---|
| HMAC-SHA256 | 4,348 |
| AES-GCM-SIV tags | 284 |
| One pop per cycle, response tag computed while streaming | 168 |
| Word-RAM buffers, response streamed while being built | **125** |

## Files

| File | Role |
|---|---|
| `tb_system.sv`, `tb_compat.sv`, `tb_throughput.sv`, `tb_onesided.sv`, `tb_forward.sv`, `tb_siv_tag.sv` | Testbenches |
| `compat_ref.py` | The C++ runtime's frames and BmtCrypto, for `tb_compat` and the U55C hardware test |
| `system_ref.py` | Test servers and keys; frames for `tb_system`; response checker |
| `throughput_ref.py` | Request streams for the throughput and one-sided tests; checker |
| `tag_ref.py` | Tag-engine test vectors |
| `protocol_v2.py` | Protocol model: frames, GCM-SIV tags, server and switch rules |
| `gcm_ref.py` | Plain-Python AES-128 and AES-GCM |
| `auth_ref.py` | Request builder |
| `x25519_ref.py`, `hkdf_ref.py` | Used only to derive the test keys |
| `keyprov_ref.py` | Per-run session keys (server -> switch: X25519 + HKDF + AES-GCM, HMAC-SHA256 with the server identity key, first-key-only at the switch) of the C++ runtime; `python3 keyprov_ref.py` self-checks and prints the vector `runtime/test/BmtKeyProvisioningTest.cpp` checks byte for byte |
| `inpath_ref.py` | In-path protocol v2 of the C++ runtime (request / envelope, GCM-SIV MAC, per-lane rounds, share entries); `python3 inpath_ref.py` self-checks and prints the vectors `runtime/test/InPathProtocolTest.cpp` checks byte for byte. The RTL testbenches (`compat_ref.py`, `protocol_v2.py`) still model the current bitstream until the switch RTL is updated |
| `test_protocol_v2.py` | Self-test of the protocol model |
| `common.sh`, `run_*.sh` | Build and run scripts |
