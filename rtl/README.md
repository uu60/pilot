# rtl — PILOT switch RTL (2026-12-09)

An in-path FPGA switch for PILOT, with two servers and a client on 512-bit
AXI-Stream ports. It does two things:
- it forwards ordinary PILOT frames between the three ports;
- it answers authenticated **triple requests** with Beaver multiplication
  triples (a, b, c = a & b). Each server's XOR share of a triple is encrypted
  under that server's key.

Triples are generated and encrypted in the background, and requests and
responses are authenticated with AES-GCM-SIV tags.

Top module: **`pilot_switch_top`**. There are 11 files.

## Hierarchy

```
pilot_switch_top                 pilot_switch_top.sv  ports, word-RAM buffers, packet FSM,
 │                                                     seed gate, replay marks, response build
 ├─ u_tag  pilot_siv_tag          pilot_siv_tag.v      streaming AES-GCM-SIV tag engine
 │   │                                                 (request TAG check, response RTAG)
 │   ├─ u_aes  aes128_pipe_kt      aes128_pipe_kt.v     AES-128, key pipelined with the data
 │   └─ 5 x    bmt_gfmul2          bmt_gfmul2.v         2-stage GF(2^128) multiplier
 └─ u_bmt  bmt_pregen             bmt_pregen.v         streaming triple generator + 2 FIFOs
     ├─ u_prng  drbg_aes_ctr       drbg_aes_ctr.v       AES-128-CTR random source, 64 bits per cycle
     ├─ u_aes0  aes128_pipe_kt     aes128_pipe_kt.v     AES pipeline, server 0 key (+ boot key)
     ├─ u_aes1  aes128_encrypt_pipeline_fpga            AES pipeline, server 1 key
     │                             aes128_round_fpga.v
     └─ 4 x     bmt_gfmul2         bmt_gfmul2.v         GHASH of each GCM entry
pilot_pkg                         pilot_pkg.sv         constants, header layout
```

| File | Contents |
|---|---|
| `aes128_round_fpga.v` | One AES round, and the 11-cycle pipeline `aes128_encrypt_pipeline_fpga` |
| `aes128_key_expansion_fpga.v` | Combinational AES-128 key schedule |
| `aes_func.v` | S-box, SubBytes, ShiftRows, MixColumns, AddRoundKey, SubWord |
| `ghash_single_cycle_fpga.v` | GF(2^128) product `gf_pmul_128` and reduction `gf_reduce_128` (used by `bmt_gfmul2`) |

## Parameters

| Parameter | Default | Meaning |
|---|---|---|
| `MAX_FRAME_BYTES` | 8192 | Input and output buffer size. Must be a multiple of 64. |
| `BMT_FIFO_DEPTH` | 128 | Pre-generated triples held per server |
| `BMT_BUNDLE_SIZE` | 64 | The triple trailer is always padded to this many entries, so a response never reveals how many triples were asked for |
| `DATA_W` | 512 | AXI-Stream width. **Must be 512** (elaboration stops otherwise). |
| `AES_KEY_S0`, `AES_KEY_S1` | placeholders | Per-server AES-128 keys for the triple shares. Must differ (elaboration stops otherwise). |
| `MAC_KEY_S0`, `MAC_KEY_S1` | placeholders | Per-server 256-bit tag keys. Bits [255:128] are K_req (request tags), bits [127:0] are K_rsp (response tags). |
| `SEED_GATE` | 1 | 1: serve nothing and generate nothing until a seed arrives. 0: start from a fixed seed (testing only). |
| `MAX_RESP_BYTES` | `MAX_FRAME_BYTES` | Longest response the switch may send; it fixes the largest request payload. The U55C kernel uses 1514 (BMT_BUNDLE_SIZE 24) because the servers' DPUs drop longer frames. |

**The key defaults are placeholders.** Set real keys as generics at
integration, and keep them out of version control. Each server must be given
its key pair out of band.

## Ports

| Port | Use |
|---|---|
| `clk`, `rst_n` | One clock; active-low asynchronous reset |
| `seed_valid`, `seed_data[255:0]` | **Required once per reset.** The first nonzero seed is loaded into the PRNG; zero seeds and any later seeds are ignored. It must be fresh, secret random data on every boot. |
| `s0_*` / `m0_*` | Server 0: AXI-Stream in (`tdata`, `tkeep`, `tlast`, `tvalid`, `tready`) and out |
| `s1_*` / `m1_*` | Server 1: in and out |
| `s2_*` / `m2_*` | Client: in and out |
| `compat_mode` | 1 = software-compatible mode, 0 = v2 secure mode (see "Two modes"). Sampled at the start of each frame; change it only while the servers are quiet. |
| `pend_timeout[15:0]` | Pending-slot timeout in ticks of 2^14 cycles; 0 = never evict (default). |
| `pend_flush` | One-cycle pulse: free every pending slot. |
| `stats[32*15-1:0]` | Status words: auth, replay, unprovisioned, oversize, malformed, runt, pend_full, dup drops; last_seq_s0/1; resp_seq_s0/1; flags (bit 3 = mode of the last request); FIFO counts; pend evictions |

**Ingress requirement** (what an Ethernet MAC's AXI-Stream normally gives):
- every beat except the last is full (all 64 bytes kept);
- the last beat's kept bytes are contiguous from byte 0, in `tdata[511:504]`.

A frame that breaks this is dropped.

**Debug counters.** These are internal signals, not ports; probe them with an
ILA if needed: `auth_drops`, `replay_drops`, `unprovisioned_drops`,
`oversize_drops`, `malformed_drops`, `starved_drops`, `last_seq_s0/1` and
`resp_seq_s0/1`.

## Behaviour

**Accepting frames.**
- Frames are taken one at a time, from the first port with `tvalid`.
- Frames longer than `MAX_FRAME_BYTES` are discarded up to `tlast`; frames
  shorter than 26 bytes are dropped.

**Requests.** A frame is treated as a request if it goes from one server to
the other with the request flag and magic. A request is served only if all
of these hold:
- the switch has been seeded;
- its **TAG** verifies, using the sender's K_req;
- its SEQ (bytes 42..45) passes that server's 64-entry anti-replay window:
  above the highest SEQ seen (the window slides), or up to 63 below it and
  not seen before. The links reorder a few frames (about 1.6% through the
  servers' BlueField-2 DPUs), which a strict "SEQ > last" rule dropped;
- its sizes are consistent.

Otherwise it is dropped silently and counted.

**Responses.** A served request produces a response to the *other* server,
containing:
- a rebuilt header with a per-destination RSEQ;
- the request's payload, copied;
- `BMT_BUNDLE_SIZE` entries of 52 bytes each (IV 12 B, CT0 16 B, CT1 8 B,
  GCM tag 16 B): the real triples first, then zero padding;
- a 16-byte **RTAG** under the destination's K_rsp.

**One-sided traffic.** If one server keeps requesting while the other doesn't,
the generator can't refill (its FIFOs are paired). Such requests are dropped
(`starved_drops`) instead of hanging the switch.

**Pending slots.** The first request of a (lane, tag) pair parks its
triples' other halves in one of 16 slots until the peer's request arrives.
A second request for a pending (lane, tag) from the same server is dropped
(`dup`). With `pend_timeout` nonzero, a slot older than the timeout is freed
(`evictions`); this is off by default, because evicting a slot whose peer is
merely slow gives the two servers mismatched triples. `pend_flush` frees all
slots at once (e.g. after a server restarts).

**Everything else** is forwarded unchanged to the port its receiver rank names.

## Two modes

| | v2 secure mode (`compat_mode` = 0) | Software-compatible mode (`compat_mode` = 1) |
|---|---|---|
| Frames | v2 PILOT header with SEQ/RSEQ, request TAG, response RTAG | Exactly the C++ runtime's (`runtime/comm`): PilotWireMessageCodec v1 header, PilotPacket request / envelope, EtherType 0x88B5 |
| Request authentication | AES-GCM-SIV TAG under K_req, SEQ window | None (as the software switch) |
| Triple entries | AES-128-GCM, no AAD, IV = P_sw ‖ counter | BmtCrypto: AES-128-GCM, AAD = u32 {1, dst, lane, tag, idx, P} ‖ payload words, so the runtime's `BmtCrypto::decrypt` accepts them |
| Response | header, payload, BMT_BUNDLE_SIZE entries (padded), RTAG | PilotPacket envelope: sender = requester, receiver = peer, only the real entries, trailer packed in 8-byte words |
| Pairing | (lane, tag); the first request fixes the count | Same (SoftwareBmtEngine) |
| Duplicate while pending | dropped | dropped. **Differs from the software engine**, which serves it again. |

In compat mode the GCM tag with AAD is derived from the no-AAD tag the
generator already made: GHASH is linear, so tag(idx) = tag_noAAD ⊕ Base ⊕
{idx, 0}·H^(a+2), where Base is the GHASH of the AAD with idx = 0 and the
length block, and a is the number of AAD blocks. A small engine (two
`bmt_gfmul2`) computes Base and the H powers per request while the frame is
in AUTH: about 21–30 cycles for small payloads, 80 for 18 payload words.

| Cryptography | Algorithm |
|---|---|
| TAG and RTAG | AES-128-GCM-SIV tag (RFC 8452): empty plaintext, fixed zero nonce, over a 14-byte pseudo-header plus frame bytes 14..tag−1. Computed as the frame streams. |
| Triple shares | AES-128-GCM under the destination server's key. IV = P_sw (48 bits, fresh per boot) ‖ a 48-bit counter, so no IV ever repeats under a key. |
| Randomness | xoshiro256++ seeded from `seed_data` (a stand-in; decide whether a cryptographically secure generator is required) |

## FPGA result (Alveo U55C, xcu55c-fsvh2892-2L-e, Vivado 2025.2)

Out-of-context synthesis and full place and route, with one 200 MHz clock
(`create_clock -period 5.000 [get_ports clk]`):

| | Result |
|---|---|
| Setup, worst slack | **+0.057 ns, met** (0 failing endpoints) |
| Hold, worst slack | +0.026 ns, met |
| LUTs | 100,790 (7.7%) |
| Registers | 135,449 (5.2%) |
| Block RAM tiles | 45 (2.2%) |
| DSPs | 1 |

**The margin is thin.** The worst path is mostly wiring, from the
high-fanout `keys_valid` to the generator's tag FIFO enables. Registering a
local copy of `keys_valid` inside `bmt_pregen` should recover several tenths
of a nanosecond.

**Synthesis memory.** Run Vivado single-threaded
(`set_param general.maxThreads 1`). With 4 threads, synthesis ran out of
memory on a 32 GB machine.

## Build notes

- **Top:** `pilot_switch_top`. Compile the `.sv` files as SystemVerilog,
  `pilot_pkg.sv` first.
- **Defines.** Do **not** define these; they belong to the formal and
  mutation flows, and they include property files that aren't in this folder:
  - `FORMAL`
  - `PILOT_FIXED_KEYS`
  - `PREGEN_PROPS`
  - `PRNG_PROPS`
  - `SIV_PROPS`
- **`FORMAL` in `pilot_siv_tag.v`.**
  - Without `FORMAL` (synthesis and simulation): the key-power table is held
    as 4 per-lane block-RAM copies.
  - With `FORMAL`: the original single table is used.

  Both behave the same.
- **Icarus Verilog** needs a patched copy of `pilot_switch_top.sv` and
  `prng_xoshiro256pp.sv`; `../rtl_sim/common.sh` makes it. Vivado needs no
  changes.

Tests, simulation results and performance figures are in `../rtl_sim/README.md`.
