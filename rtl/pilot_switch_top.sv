`timescale 1ns / 1ps
// ============================================================================
// pilot_switch_top.sv — PILOT in-path BMT switch (v3)
//
// v3 changes (2026-12-09), matching the software switch
// (switch_simulator/main.cpp + runtime/comm/src/comm/switch/SoftwareBmtEngine.cpp):
//   - PAIRING BY (lane, tag). v2 paired server 0's k-th triple with server
//     1's k-th triple in FIFO order, which is wrong as soon as the servers'
//     lanes interleave differently (fixed-lane parallelism) or one request
//     is dropped. Now, as SoftwareBmtEngine's g_pendingShares: the first
//     request of a (lane, tag) pops a bundle from BOTH FIFOs, sends the
//     destination's half and parks its own half in a pending slot; the
//     peer's request with the same (lane, tag) is answered from that slot.
//     PEND_SLOTS slots (>= the number of lanes). A request that would need a
//     new slot while all are in use is dropped (pend_full_drops); a second
//     request from the SAME server for a pending (lane, tag) is dropped
//     (dup_drops) instead of handing out the same triples twice.
//   - The triple generator's PRNG is AES-128-CTR (drbg_aes_ctr.v), not
//     xoshiro256++: a server sees raw generator output in its shares.
//   - BMT_BUNDLE_SIZE must be 1..BMT_FIFO_DEPTH (0 let the response overrun
//     the output buffer).
//   - Plain frames are forwarded CUT-THROUGH (output starts after the first
//     beat instead of after the whole frame); ingress arbitration is
//     round-robin instead of fixed priority; receiver ranks above 2 are
//     discarded instead of aliasing onto ports 0..2.
//   - Byte order: ports are big-endian beats (byte 0 in tdata[511:504]).
//     pilot_switch_cmac_top.sv wraps this module for an AMD CMAC / standard
//     little-endian AXI-Stream.
//
// v2 notes follow.
//
// Changes from v1:
//   - BMT shares are pre-generated and pre-encrypted in the background
//     by bmt_pregen. The packet FSM just pops from the FIFO.
//   - No CAM needed: each triple is independently encrypted and popped.
//     Both servers get fresh entries from their respective FIFOs.
//   - BMT trailer format: per triple = [IV 12B][CT0 16B][CT1_hi 8B][TAG 16B]
//     = 52 bytes per triple.
//   - No more pairing / two-arrival logic. Each request is processed
//     independently.
//
// Request authentication (2026-10-01):
//   The link to the servers is untrusted, so every request is authenticated
//   before it consumes triples. A request now carries
//     bytes 42..45   SEQ  (the former reserved word of the PILOT header),
//                    32-bit big-endian, strictly increasing per server
//     bytes T..T+15  TAG = HMAC-SHA256(mac_key_s<sender>, bytes 14..T-1)[0:16]
//                    with T = 86 + payload_size*8 (right after the payload)
//   [2026-11-20, PROTOCOL_v2: TAG/RTAG are now the AES-GCM-SIV tag computed by
//    pilot_siv_tag (u_tag), K_req/K_rsp split from MAC_KEY_Si; the HMAC text
//    below describes v1 and is kept for the history of the structure.]
//   mac_key_s0/s1 are hardcoded (see "Keys" below). S_AUTH runs pilot_hmac over ibuf and serves the
//   request only if the tag matches AND SEQ is greater than the last SEQ
//   accepted from that server; otherwise the request is dropped and counted
//   (auth_drops / replay_drops). The SEQ high-water mark moves only on an
//   authenticated request, so a forged SEQ cannot burn sequence numbers.
//   Ethernet bytes 0..13 are not covered (rewritten by the network); every
//   PILOT field the switch acts on is.
//
// Response authentication (2026-10-02):
//   The triples are encrypted by bmt_pregen BEFORE any request exists, so their
//   GCM encryption cannot name the request. Instead the assembled response is
//   MAC'd as a whole, with the DESTINATION server's MAC key:
//     bytes 42..45   RSEQ, 32-bit big-endian, per destination server, 1, 2, ...
//                    (the response's reserved word, formerly zero)
//     bytes L..L+15  RTAG = HMAC-SHA256(mac_key_s<dst>, bytes 14..L-1)[0:16],
//                    L = 102 + payload*8 + bmt_count*52 (end of the trailer)
//   RTAG covers the header (incl. the echoed request tag, ranks and RSEQ), the
//   e/f payload and every triple's IV, ciphertext and GCM tag. A server accepts
//   a response only if RTAG verifies and RSEQ is above the last it accepted, so
//   triples cannot be replayed, reordered between responses or moved to
//   another request's response. S_RMAC runs the same pilot_hmac as S_AUTH (the
//   two never overlap). A request's MAC'd bytes cannot be read as a response's
//   or vice versa: requests carry flags bit 0 and REQUEST_MAGIC at 46..53,
//   responses FLAG_SWITCH_ENV and ENVELOPE_MAGIC.
//
// Keys (2026-10-07): HARDCODED, key provisioning deferred (pilot_keyprov.sv,
//   X25519 + HKDF, stays on the shelf). The four keys are the parameters
//   AES_KEY_S0/S1 and MAC_KEY_S0/S1; each server must be given its pair
//   (AES_KEY_Si, MAC_KEY_Si) out of band. Formal uses free constants instead
//   (see "Keys: hardcoded" below), so the proofs hold for any keys.
//
//   SEED GATE: with fixed keys, a PRNG seed that repeats across boots repeats
//   the GCM IVs under the same key (IV reuse breaks GCM) and repeats the
//   triples. So keys_valid -- which releases bmt_pregen and enables request
//   service -- rises only after a seed has arrived on seed_valid/seed_data,
//   and the seed is loaded before the first PRNG draw. Until then every
//   request is dropped as unprovisioned (unprovisioned_drops). The seed must
//   be fresh TRNG data on every boot. SEED_GATE=0 disables the gate
//   (keys_valid the cycle after reset; the default seed is then used).
//
//   (2026-10-07) An ALL-ZERO seed is ignored: it is xoshiro256++'s fixed
//   point, so it would freeze the PRNG at zero -- every triple zero, every
//   GCM IV identical. Exactly one seed is used per reset: bmt_pregen now
//   admits one nonzero seed and ignores every later one (its own gate,
//   proven by bmt_seed.sby), so the old re-seed pass-through is gone.
//   SEED_GATE=0 loads DEFAULT_SEED (the PRNG's former reset state) instead,
//   because bmt_pregen generates nothing until it has been seeded.
// ============================================================================
import pilot_pkg::*;

module pilot_switch_top #(
    // Must fit the largest PILOT request. With the default
    // IN_PATH_BMT_BUNDLE_SIZE=64, a bundle request carries bmt_count=64 and
    // payload_size=128, giving 102 + 128*8 + 64*52 = 4454 output bytes.
    // 2048 silently wraps obuf_wr; 8192 leaves headroom for a larger bundle.
    parameter MAX_FRAME_BYTES = 8192,
    parameter BMT_FIFO_DEPTH  = 128,
    // Hardware-side padding of the BMT trailer. Any request asking for a
    // nonzero number of triples is rounded UP to BMT_BUNDLE_SIZE, so the
    // encrypted trailer is always the same length and never reveals how many
    // triples the caller actually wanted. e/f payload is NOT padded here: it
    // is forwarded verbatim at whatever length the request specifies.
    // Must be 1..BMT_FIFO_DEPTH (checked at elaboration).
    parameter BMT_BUNDLE_SIZE = 64,
    // Largest response frame (no FCS). Default: MAX_FRAME_BYTES. Set it to
    // 1514 for links at the standard MTU of 1500 (e.g. the BlueField DPUs
    // on the U55C test bed drop anything longer); with a bundle of 24 that
    // leaves (1514 - 118 - 24*52) / 8 = 18 payload words per request.
    parameter MAX_RESP_BYTES = MAX_FRAME_BYTES,
    // Pending (lane, tag) slots for pairing: at least the number of lanes
    // (--in_path_max_parallelism). Power of 2.
    parameter PEND_SLOTS = 16,
    // AXI-Stream data width in bits. Must be a power of 2, >= 8.
    parameter DATA_W = 512,
    // Keys, HARDCODED into the bitstream. The defaults are PLACEHOLDERS --
    // override at integration and keep the real values out of version
    // control. The two AES keys must differ (checked at elaboration below).
    parameter logic [127:0] AES_KEY_S0 = 128'h000102030405060708090a0b0c0d0e0f,
    parameter logic [127:0] AES_KEY_S1 = 128'h101112131415161718191a1b1c1d1e1f,
    parameter logic [255:0] MAC_KEY_S0 = 256'h202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f,
    parameter logic [255:0] MAC_KEY_S1 = 256'h404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f,
    // 1: hold request service and triple generation until a PRNG seed has
    //    arrived (see SEED GATE in the header). 0: start after reset.
    parameter bit SEED_GATE = 1'b1
) (
    input  logic        clk,
    input  logic        rst_n,


    // PRNG seed: REQUIRED with SEED_GATE=1 -- fresh TRNG data every boot
    input  logic         seed_valid,
    input  logic [255:0]  seed_data,

    // Mode and pending-slot control (v3.1). Quasi-static host settings; the
    // mode is latched when the switch is idle between frames.
    //   compat_mode   1 = software-compatible: the frames and the triple
    //                 encryption of the C++ runtime's software switch
    //                 (PilotWireMessageCodec v1, PilotPacket request /
    //                 envelope, SoftwareBmtEngine pairing, BmtCrypto AES-GCM
    //                 with its 24-byte AAD + clear payload). No request
    //                 authentication, no SEQ / RSEQ / RTAG.
    //                 0 = protocol v2 (TAG, SEQ with a 64-entry anti-replay
    //                 window, RSEQ, RTAG).
    //   pend_timeout  free a pending (lane, tag) slot whose partner has not
    //                 arrived within this many ticks of 2^14 cycles (82 us at
    //                 200 MHz); 0 = never (the software switch never does).
    //   pend_flush    one-cycle pulse: free every pending slot
    input  logic         compat_mode,
    input  logic [15:0]  pend_timeout,
    input  logic         pend_flush,

    // --- Port 0: Server 0 ---
    input  logic [DATA_W-1:0]   s0_tdata,
    input  logic [DATA_W/8-1:0] s0_tkeep,
    input  logic                s0_tlast,
    input  logic                s0_tvalid,
    output logic                s0_tready,

    output logic [DATA_W-1:0]   m0_tdata,
    output logic [DATA_W/8-1:0] m0_tkeep,
    output logic                m0_tlast,
    output logic                m0_tvalid,
    input  logic                m0_tready,

    // --- Port 1: Server 1 ---
    input  logic [DATA_W-1:0]   s1_tdata,
    input  logic [DATA_W/8-1:0] s1_tkeep,
    input  logic                s1_tlast,
    input  logic                s1_tvalid,
    output logic                s1_tready,

    output logic [DATA_W-1:0]   m1_tdata,
    output logic [DATA_W/8-1:0] m1_tkeep,
    output logic                m1_tlast,
    output logic                m1_tvalid,
    input  logic                m1_tready,

    // --- Port 2: Client ---
    input  logic [DATA_W-1:0]   s2_tdata,
    input  logic [DATA_W/8-1:0] s2_tkeep,
    input  logic                s2_tlast,
    input  logic                s2_tvalid,
    output logic                s2_tready,

    output logic [DATA_W-1:0]   m2_tdata,
    output logic [DATA_W/8-1:0] m2_tkeep,
    output logic                m2_tlast,
    output logic                m2_tvalid,
    input  logic                m2_tready,

    // Status for a host register block (v3). Registered; quasi-static.
    //   word  0 auth_drops        1 replay_drops      2 unprovisioned_drops
    //         3 oversize_drops    4 malformed_drops   5 runt_drops
    //         6 pend_full_drops   7 dup_drops         8 last_seq_s0
    //         9 last_seq_s1      10 resp_seq_s0      11 resp_seq_s1
    //        12 {16'b0, slots in use[7:0], 5'b0, tag_ready, keys_valid, bmt_seeded}
    //        13 {8'b0, fifo_cnt_s1[11:0], fifo_cnt_s0[11:0]}
    //        14 pend_evictions (slots freed by pend_timeout)
    //   word 12 bit 3 = the latched mode (1 = software-compatible)
    output logic [32*15-1:0]    stats
);

    localparam ADDR_W = $clog2(MAX_FRAME_BYTES);

    // COUNT width, one bit wider than the INDEX width.
    //
    // ADDR_W indexes the buffers: 0 .. MAX_FRAME_BYTES-1. But wr_byte,
    // ibuf_len, obuf_wr, obuf_len, out_byte_ptr and copy_idx are COUNTS, and
    // a full frame makes them reach MAX_FRAME_BYTES itself -- one value too
    // many. At ADDR_W bits that truncates to zero: an 8192-byte frame set
    // ibuf_len to 0, and wr_byte wrapped to 0 mid-ingest so the next writes
    // landed on top of the header.
    //
    // Found by pilot_switch.sby: a_wr_byte_no_wrap failed at step 7 with
    // wr_byte going backwards while still in S_INGEST.
    localparam CNT_W  = ADDR_W + 1;

    // Largest payload, in 8-byte words, whose assembled response still fits.
    //
    //   102 header + payload*8 + BMT_BUNDLE_SIZE*52 <= MAX_FRAME_BYTES
    //
    // req_payload_size comes off the wire as a full 32-bit field with no
    // clamp -- req_bmt_count is clamped, so the omission looks accidental.
    // S_COPY_EF and S_POP_BMT then both write at obuf_wr with no bound check,
    // so a large declared payload walks obuf_wr past the end of the buffer.
    //
    // Checking once here rather than guarding every write site: the request
    // is rejected before any work is done, and no partial frame is built.
    //
    // Rejection is a SILENT DROP, matching the software switch
    // (pilot_tap_switch.cpp), which does `continue` on any frame it cannot
    // handle -- no error response, no reply. Note the software has a 64 KB
    // receive buffer and no size limit of its own, so this rejection is a
    // hardware-imposed behaviour the reference does not have.
    //   ... + 16 bytes of RTAG (response authentication, see the header).
    //   MAX_FRAME_BYTES must be >= 118 + BMT_BUNDLE_SIZE*52 (else no response
    //   fits at all); the proof configurations use 176 with a bundle of 1.
    localparam integer MAX_PAYLOAD_WORDS =
        (MAX_RESP_BYTES - 102 - 16 - BMT_BUNDLE_SIZE * 52) / 8;
    localparam KEEP_W = DATA_W / 8;  // bytes per beat

    // Request authentication (see the header comment).
    localparam int unsigned TAG_BYTES   = 16;
    localparam int unsigned MAC_START   = 14;    // first MAC'd byte (PILOT header)

    // =========================================================================
    // BMT pre-generator
    // =========================================================================
    wire pop_s0, pop_s1;
    wire [95:0]  pop_iv_s0,  pop_iv_s1;
    wire [127:0] pop_ct0_s0, pop_ct0_s1;
    wire [127:0] pop_ct1_s0, pop_ct1_s1;
    wire [127:0] pop_tag_s0, pop_tag_s1;
    wire         pop_valid_s0, pop_valid_s1;

    // ---- Keys: hardcoded ----
    // Synthesis and simulation use the parameters. Formal uses free
    // constants (the two AES keys assumed distinct), so every proof holds
    // for ANY keys, not just the defaults; the parameters are one such
    // choice, so the proofs cover the built design. Mutation campaigns
    // define PILOT_FIXED_KEYS: a miter's two instances must share the keys,
    // or the unmutated design is inequivalent to itself.
    // Equal AES keys stop elaboration. $error is the clear message where the
    // tool supports elaboration-time tasks; the missing module stops every
    // tool (Icarus ignores $error here), with its name in the error.
    if (AES_KEY_S0 == AES_KEY_S1) begin : g_key_check
        $error("pilot_switch_top: AES_KEY_S0 and AES_KEY_S1 must differ");
        ERROR_AES_KEY_S0_AND_S1_MUST_DIFFER u_err ();
    end
    logic [127:0] aes_key_s0, aes_key_s1;
    logic [255:0] mac_key_s0, mac_key_s1;
`ifdef FORMAL
`ifndef PILOT_FIXED_KEYS
    (* anyconst *) logic [127:0] f_aes_s0, f_aes_s1;
    (* anyconst *) logic [255:0] f_mac_s0, f_mac_s1;
    always @(*) assume (f_aes_s0 != f_aes_s1);
    assign aes_key_s0 = f_aes_s0;
    assign aes_key_s1 = f_aes_s1;
    assign mac_key_s0 = f_mac_s0;
    assign mac_key_s1 = f_mac_s1;
`else
    assign aes_key_s0 = AES_KEY_S0;
    assign aes_key_s1 = AES_KEY_S1;
    assign mac_key_s0 = MAC_KEY_S0;
    assign mac_key_s1 = MAC_KEY_S1;
`endif
`else
    assign aes_key_s0 = AES_KEY_S0;
    assign aes_key_s1 = AES_KEY_S1;
    assign mac_key_s0 = MAC_KEY_S0;
    assign mac_key_s1 = MAC_KEY_S1;
`endif

    // ---- Seed gate (see SEED GATE in the header) ----
    // The seed is latched; keys_valid rises the next cycle; in the first
    // cycle with keys_valid the generator has just left reset and loads the
    // latched seed on that edge, before its first draw. Later seed_valid
    // pulses are ignored until the next reset (one seed per reset).
    // DEFAULT_SEED is the PRNG's old reset state; used only with SEED_GATE=0.
    localparam logic [255:0] DEFAULT_SEED =
        {64'h5041525345434550, 64'hDEADBEEFCAFEBABE,
         64'h0123456789ABCDEF, 64'hFEDCBA9876543210};
    logic         keys_valid, have_seed, seeded;
    logic [255:0] seed_r;
    always_ff @(posedge clk or negedge rst_n)
        if (!rst_n) begin
            have_seed <= 1'b0; keys_valid <= 1'b0; seeded <= 1'b0;
            seed_r    <= SEED_GATE ? 256'b0 : DEFAULT_SEED;
        end else begin
            // A zero seed is not a seed (fixed point of xoshiro256++).
            if (seed_valid && seed_data != 256'b0 && !have_seed) begin
                seed_r    <= seed_data;
                have_seed <= 1'b1;
            end
            if (have_seed || !SEED_GATE) keys_valid <= 1'b1;
            if (keys_valid)              seeded     <= 1'b1;
        end
    // One load, in the first keys_valid cycle, of the latched (nonzero) seed.
    // seed_r is never zero here: with SEED_GATE=1 keys_valid waits for a
    // nonzero seed, with SEED_GATE=0 it holds DEFAULT_SEED or a nonzero seed.
    wire         bmt_seed_valid = keys_valid && !seeded;
    wire [255:0] bmt_seed_data  = seed_r;
    // bmt_pregen's own gate: high from the cycle after that load. Generation
    // starts only then (bmt_seed.sby).
    wire         bmt_seeded;

    // ---- Triple generator reset: held until keys_valid ----
    // (g_bmt_gate in the properties checks it)
    logic bmt_rst_n;
    assign bmt_rst_n = rst_n & keys_valid;

    // FIFO occupancy (the starvation guard in S_AUTH / S_WAIT_BMT)
    wire [$clog2(BMT_FIFO_DEPTH):0] fifo_cnt_s0, fifo_cnt_s1;
    wire [127:0] gcm_h0, gcm_h1;          // GCM H of each server's key (compat AAD)
    bmt_pregen #(.FIFO_DEPTH(BMT_FIFO_DEPTH)) u_bmt (
        .clk(clk), .rst_n(bmt_rst_n),     // held in reset until keys_valid
        .key_s0(aes_key_s0), .key_s1(aes_key_s1),
        .seed_valid(bmt_seed_valid), .seed_data(bmt_seed_data),
        .seeded(bmt_seeded),
        .fifo_count_s0(fifo_cnt_s0), .fifo_count_s1(fifo_cnt_s1),
        .pop_s0(pop_s0), .pop_iv_s0(pop_iv_s0),
        .pop_ct0_s0(pop_ct0_s0), .pop_ct1_s0(pop_ct1_s0),
        .pop_tag_s0(pop_tag_s0), .pop_valid_s0(pop_valid_s0),
        .pop_s1(pop_s1), .pop_iv_s1(pop_iv_s1),
        .pop_ct0_s1(pop_ct0_s1), .pop_ct1_s1(pop_ct1_s1),
        .pop_tag_s1(pop_tag_s1), .pop_valid_s1(pop_valid_s1),
        .gcm_h_s0(gcm_h0), .gcm_h_s1(gcm_h1)
    );

    // =========================================================================
    // Frame buffers (2026-11-27 redesign): word RAMs, one 64-byte beat a word
    // =========================================================================
    // Before: ibuf/obuf were MAX_FRAME_BYTES single-byte registers, written
    // and read at any byte offset -- a WORDS-way byte mux per read lane and a
    // 64-way write decode per byte (timing risk at 200 MHz, and the reason the
    // buffer proofs ran out of memory). Now each is a simple dual-port RAM of
    // MAX_FRAME_BYTES/64 words (block RAM), and every access is a whole word:
    //   ibuf  ingest writes beat k to word k; the tag feed, the payload copy
    //         and frame forwarding read whole words; header beats 0 and 1 are
    //         also kept in registers (hdr_w0/hdr_w1) for the parser.
    //   obuf  a byte packer (below) appends the response in order -- header,
    //         payload, triples, RTAG -- and writes it a word at a time; the
    //         output reads whole words and starts while the response is still
    //         being built.
    // INGRESS REQUIREMENT (standard for an Ethernet MAC's AXI-Stream): every
    // beat but the last is full; the last beat's kept bytes are contiguous
    // from byte 0 (tkeep[63] down). Any other tkeep drops the frame
    // (malformed_drops).
    localparam integer WORDS = MAX_FRAME_BYTES / 64;
    localparam integer WA_W  = $clog2(WORDS);
    if (DATA_W != 512 || (MAX_FRAME_BYTES % 64) != 0) begin : g_w_check
        $error("pilot_switch_top: DATA_W must be 512 and MAX_FRAME_BYTES a multiple of 64");
        ERROR_DATA_W_MUST_BE_512_AND_MAX_FRAME_BYTES_A_MULTIPLE_OF_64 u_err ();
    end
    // tag_len, rsp_len and rl_l are 14 bits wide
    if (MAX_FRAME_BYTES > 16384 || MAX_FRAME_BYTES < 118 + BMT_BUNDLE_SIZE * 52) begin : g_len_check
        $error("pilot_switch_top: MAX_FRAME_BYTES must be 118 + 52*BMT_BUNDLE_SIZE .. 16384");
        ERROR_MAX_FRAME_BYTES_OUT_OF_RANGE u_err ();
    end
    if (MAX_RESP_BYTES > MAX_FRAME_BYTES || MAX_RESP_BYTES < 118 + BMT_BUNDLE_SIZE * 52) begin : g_resp_check
        $error("pilot_switch_top: MAX_RESP_BYTES must be 118 + 52*BMT_BUNDLE_SIZE .. MAX_FRAME_BYTES");
        ERROR_MAX_RESP_BYTES_OUT_OF_RANGE u_err ();
    end
    if (BMT_BUNDLE_SIZE < 1 || BMT_BUNDLE_SIZE > BMT_FIFO_DEPTH) begin : g_bundle_check
        $error("pilot_switch_top: BMT_BUNDLE_SIZE must be 1..BMT_FIFO_DEPTH");
        ERROR_BMT_BUNDLE_SIZE_OUT_OF_RANGE u_err ();
    end
    if (PEND_SLOTS < 2 || (PEND_SLOTS & (PEND_SLOTS - 1)) != 0) begin : g_slot_check
        $error("pilot_switch_top: PEND_SLOTS must be a power of 2, >= 2");
        ERROR_PEND_SLOTS_NOT_A_POWER_OF_2 u_err ();
    end
    (* ram_style = "block" *) logic [511:0] ibuf_mem [0:WORDS-1];
    (* ram_style = "block" *) logic [511:0] obuf_mem [0:WORDS-1];
    logic            ib_we, ob_we;
    logic [WA_W-1:0] ib_wa, ib_ra, ob_wa, ob_ra;
    logic [511:0]    ib_wd, ob_wd, ib_rd, ob_rd;
    always_ff @(posedge clk) begin
        if (ib_we) ibuf_mem[ib_wa] <= ib_wd;
        ib_rd <= ibuf_mem[ib_ra];
    end
    always_ff @(posedge clk) begin
        if (ob_we) obuf_mem[ob_wa] <= ob_wd;
        ob_rd <= obuf_mem[ob_ra];
    end
    logic [CNT_W-1:0] ibuf_len;
    logic [CNT_W-1:0] obuf_len;
    // header beats 0 and 1 (bytes 0..127); byte i = hdr[1023 - 8*i -: 8]
    logic [511:0]  hdr_w0, hdr_w1;
    wire  [1023:0] hdr = {hdr_w0, hdr_w1};
`define HB(i) hdr[1023 - 8*(i) -: 8]


    // =========================================================================
    // State machine
    // =========================================================================
    typedef enum logic [3:0] {
        S_IDLE,
        S_INGEST,
        S_PARSE,
        S_BUILD_HDR,
        S_COPY_EF,
        S_POP_BMT,
        S_OUTPUT,
        S_DONE,
        S_DISCARD,  // oversized frame: consume to tlast, emit nothing
        S_AUTH,     // request: verify TAG and SEQ before serving it
        S_WAIT_BMT, // authentic request: wait (no pop yet) until its triples exist
        S_CT_TAIL   // cut-through forward: last beat in, fix the length, finish
    } state_t;

    state_t state;

    // Oversized frames are counted rather than dropped silently. Without an
    // observable signal an operator cannot distinguish "no traffic" from
    // "every frame discarded", and the switch would look healthy while
    // dropping everything.
    logic [31:0] oversize_drops;
    // BUG 6 (2026-09-14): S_PARSE classified and routed on ibuf bytes the
    // frame never delivered. A 51-byte frame was parsed as a request with
    // payload_size read from stale ibuf[82..85], and S_COPY_EF then copied
    // the previous frame's bytes into a response. Found by
    // a_copy_src_in_len (pilot_switch_props.sv, task `leak`).
    //   MIN_ROUTE_BYTES: bytes 0..25 hold the receiver rank -- below this a
    //                    frame cannot even be routed.
    //   REQ_HDR_BYTES:   every field the request test reads lies in
    //                    0..85; the payload starts at 86.
    localparam int unsigned MIN_ROUTE_BYTES = 26;
    localparam int unsigned REQ_HDR_BYTES   = 86;
    logic [31:0] runt_drops;
    logic [31:0] unprovisioned_drops;   // requests seen while !keys_valid
    logic [31:0] auth_drops;            // requests with a wrong TAG
    // v3: the v2 starvation guard is gone. Every request that needs triples
    // either pops BOTH FIFOs (first of its (lane, tag)) or none (answered
    // from a pending slot), so the FIFOs never diverge and the generator
    // never stalls on one full FIFO. A request waits in S_WAIT_BMT only
    // until the generator has produced its bundle (bundle <= FIFO depth).
    logic [31:0] pend_full_drops;       // first request of a (lane, tag), no free slot
    logic [31:0] dup_drops;             // same server, same pending (lane, tag)
    logic [31:0] replay_drops;          // authentic requests with a stale SEQ
    logic [31:0] malformed_drops;       // frames whose tkeep breaks the INGRESS REQUIREMENT
    logic [31:0] last_seq_s0, last_seq_s1;  // highest SEQ accepted per server
    // v2 anti-replay window (v3.1): bit k = SEQ (last_seq - k) accepted.
    // A request is fresh if its SEQ is above last_seq, or within the 64
    // below it and not yet seen -- the IPsec / DTLS window. Reordering on
    // the path (the BlueField DPUs reorder ~1.6% of frames) no longer
    // turns an authentic request into a replay drop; a repeat still is one.
    logic [63:0] seq_win_s0, seq_win_s1;
    logic        md;                        // latched compat_mode (S_IDLE)
    logic [31:0] pend_evictions;
    // compat response state (see the AAD engine)
    logic [31:0]  cn;                       // entries in this response
    logic         bh_pre;                   // S_BUILD_HDR: compat pre-cycle
    logic         ae_start, ae_done;
    logic [127:0] ae_fix;                   // tag correction for entry ent_i
    logic [15:0]  ae_ra;                    // ibuf word the engine reads
    logic [31:0] resp_seq_s0, resp_seq_s1;  // last RSEQ sent to each server

    // Parsed header fields
    logic [15:0] hdr_sender_rank, hdr_receiver_rank;
    logic [7:0]  hdr_msg_type;
    logic [31:0] hdr_tag, hdr_flags;
    logic [31:0] req_lane, req_bmt_count, req_bmt_count_raw, req_payload_size;
    logic        is_request;

    // Port selection
    logic [1:0]  in_port, out_port;

    // Counters
    logic [CNT_W-1:0] wr_byte;

    // =========================================================================
    // Pairing by (lane, tag) (v3, see the header)
    // =========================================================================
    // pm_mode, set when a request is accepted:
    //   PM_NONE  no triples asked (bmt_count 0): no pops, no slot
    //   PM_MISS  first request of its (lane, tag): pop both FIFOs; the
    //            destination's half goes into the response, the requester's
    //            own half into pending slot pm_slot (entry i at index i)
    //   PM_HIT   the peer's request is pending: answer from slot pm_slot
    localparam logic [1:0] PM_NONE = 2'd0, PM_MISS = 2'd1, PM_HIT = 2'd2;
    localparam integer SL_W = $clog2(PEND_SLOTS);
    localparam integer BI_W = (BMT_BUNDLE_SIZE > 1) ? $clog2(BMT_BUNDLE_SIZE) : 1;
    localparam integer BC_W = $clog2(BMT_BUNDLE_SIZE + 1);
    logic [1:0]        pm_mode;
    logic [SL_W-1:0]   pm_slot;
    logic [BC_W-1:0]   pm_cnt;                 // PM_HIT: entries held by the slot
    // slot table (registers) and slot entries (block RAM, 416 bits = one entry
    // without its 96 padding bits: IV 96 | CT0 128 | CT1_hi 64 | TAG 128)
    logic [PEND_SLOTS-1:0] ps_v, ps_own;     // valid; server whose request created it
    logic [15:0]       ps_age  [0:PEND_SLOTS-1];   // ticks since the slot was taken
    logic [13:0]       pt_div;                 // tick prescaler (2^14 cycles)
    logic              pt_tick;
    always_ff @(posedge clk or negedge rst_n)
        if (!rst_n) begin pt_div <= '0; pt_tick <= 1'b0; end
        else begin pt_div <= pt_div + 1'b1; pt_tick <= (pt_div == '1); end
    // at most one eviction per cycle (lowest slot first); registered
    logic              ev_v;
    logic [SL_W-1:0]   ev_idx;
    always_ff @(posedge clk or negedge rst_n)
        if (!rst_n) begin ev_v <= 1'b0; ev_idx <= '0; end
        else begin
            automatic logic v;
            automatic logic [SL_W-1:0] ix;
            v = 1'b0; ix = '0;
            for (int s = PEND_SLOTS - 1; s >= 0; s--)
                if (ps_v[s] && pend_timeout != 16'd0 && ps_age[s] >= pend_timeout) begin v = 1'b1; ix = s; end
            ev_v <= v; ev_idx <= ix;
        end
    logic [31:0]       ps_lane [0:PEND_SLOTS-1];
    logic [31:0]       ps_tag  [0:PEND_SLOTS-1];
    logic [BC_W-1:0]   ps_cnt  [0:PEND_SLOTS-1];
    (* ram_style = "block" *) logic [415:0] ps_mem [0:PEND_SLOTS * (1 << BI_W) - 1];
    logic              ps_we;
    logic [SL_W+BI_W-1:0] ps_wa, ps_ra;
    logic [415:0]      ps_wd, ps_rd;
    logic [BI_W-1:0]   ps_i;                   // PM_MISS: next entry index to park
    logic [BI_W-1:0]   ent_i;                  // compat: index of the entry being pushed
    always_ff @(posedge clk) begin
        if (ps_we) ps_mem[ps_wa] <= ps_wd;
    end

    // Lookup, registered every cycle from the parsed request (stable from
    // S_PARSE; the table changes only after a request is accepted, and the
    // decision comes >= 18 cycles into S_AUTH).
    logic              lk_hit, lk_dup, lk_free;
    logic [SL_W-1:0]   lk_idx, lk_fidx;
    logic [BC_W-1:0]   lk_cnt;
    always_ff @(posedge clk or negedge rst_n)
        if (!rst_n) begin
            lk_hit <= 1'b0; lk_dup <= 1'b0; lk_free <= 1'b0; lk_idx <= '0; lk_fidx <= '0; lk_cnt <= '0;
        end else begin
            automatic logic h, d, f;
            automatic logic [SL_W-1:0] hi, fi;
            automatic logic snd;
            h = 1'b0; d = 1'b0; f = 1'b0; hi = '0; fi = '0;
            snd = (hdr_sender_rank == RANK_SERVER1);
            for (int s = PEND_SLOTS - 1; s >= 0; s--) begin
                if (ps_v[s] && ps_lane[s] == req_lane && ps_tag[s] == hdr_tag) begin
                    if (ps_own[s] != snd) begin h = 1'b1; hi = s; end
                    else                   d = 1'b1;
                end
                if (!ps_v[s]) begin f = 1'b1; fi = s; end
            end
            lk_hit <= h; lk_dup <= d; lk_free <= f; lk_idx <= hi; lk_fidx <= fi;
            lk_cnt <= ps_cnt[hi];
        end

    // FIFO heads: the destination's half goes out, the source's is parked
    wire         dst_s1        = (out_port == 2'd1);
    wire         fifo_valid    = pop_valid_s0 && pop_valid_s1;
    wire [415:0] fifo_dst      = dst_s1 ? {pop_iv_s1, pop_ct0_s1, pop_ct1_s1[127:64], pop_tag_s1}
                                        : {pop_iv_s0, pop_ct0_s0, pop_ct1_s0[127:64], pop_tag_s0};
    wire [415:0] fifo_src      = dst_s1 ? {pop_iv_s0, pop_ct0_s0, pop_ct1_s0[127:64], pop_tag_s0}
                                        : {pop_iv_s1, pop_ct0_s1, pop_ct1_s1[127:64], pop_tag_s1};
    wire [31:0]  bmt_need      = (req_bmt_count_raw < req_bmt_count) ? req_bmt_count_raw
                                                                    : req_bmt_count;
    // registered (TIMING): one cycle old is safe -- while a request waits
    // nothing pops, so the FIFOs only grow. The FIFOs are always popped
    // together, so their counts differ only while a push is in progress.
    wire [$clog2(BMT_FIFO_DEPTH):0] fifo_min = (fifo_cnt_s0 < fifo_cnt_s1) ? fifo_cnt_s0 : fifo_cnt_s1;
    logic        bmt_have;
    always_ff @(posedge clk or negedge rst_n)
        if (!rst_n) bmt_have <= 1'b0;
        else        bmt_have <= ({{(32 - $clog2(BMT_FIFO_DEPTH) - 1){1'b0}}, fifo_min} >= bmt_need);
    // TIMING (2026-11-27): the 32-bit bmt_idx compares are replaced in
    // S_POP_BMT by registered down-counters (pop_real_left: real triples
    // still to pop, pop_pad_left: padding entries), so only a zero test of a
    // register sits in front of the pop strobe and the packer command.
    logic [31:0] pop_real_left, pop_pad_left;
    wire         pop_real_more = (pop_real_left != 32'd0);
    wire         pop_pad_more  = (pop_pad_left  != 32'd0);
    wire         pop_now       = (state == S_POP_BMT) && pop_real_more && (pm_mode == PM_MISS) && fifo_valid;
    wire         ps_adv        = (state == S_POP_BMT) && pop_real_more && (pm_mode == PM_HIT);
    assign pop_s0 = pop_now;
    assign pop_s1 = pop_now;
    // the real entry pushed this cycle (when pop_now or ps_adv)
    wire [415:0] real_entry    = (pm_mode == PM_HIT) ? ps_rd : fifo_dst;
    wire         real_ok       = pop_now || ps_adv;
    // MISS: park the requester's own half of entry ps_i
    assign ps_we = pop_now;
    assign ps_wa = {pm_slot, ps_i};
    assign ps_wd = fifo_src;
    // HIT: first-word-fall-through read of the slot. During S_COPY_EF
    // (at least one cycle, just before S_POP_BMT) the read address is held at
    // entry 0, so ps_rd holds entry 0 in the first S_POP_BMT cycle.
    wire  ps_load = (state == S_COPY_EF);
    wire  [SL_W+BI_W-1:0] ps_ra_n = ps_load ? {pm_slot, {BI_W{1'b0}}}
                                            : (ps_adv ? ps_ra + 1'b1 : ps_ra);
    always_ff @(posedge clk) begin
        ps_ra <= ps_ra_n;
        ps_rd <= ps_mem[ps_ra_n];
    end


    // =========================================================================
    // Request / response tags: AES-GCM-SIV tag engine (PROTOCOL_v2.md 3.1,
    // 25G step 4a). It takes the frame from byte 0 at one 512-bit beat per
    // beat_valid; the tag is ready a fixed 18 cycles after the last beat.
    //   request   beats = ibuf words 0 .. ceil(T/64)-1, read from ibuf_mem in
    //             S_AUTH (rq_fd_*); one more word is read so the received TAG
    //             (bytes T..T+15, which may straddle two words) is captured.
    //   response  beats = the packer's words, fed as they are produced, plus
    //             the partial last word before the RTAG (the packer's "tail");
    //             the length L is known when the response starts.
    // =========================================================================
    logic         tag_start;            // one-cycle pulse before the first beat
    logic [1:0]   tag_kid;              // {is_response, server}
    logic [13:0]  tag_len;              // tag offset X (bytes covered)
    logic [7:0]   tag_beat;             // beats fed so far
    logic [7:0]   tag_nbeat;            // ceil(X / 64)
    wire          tag_ready, tag_busy, tag_done;
    wire  [127:0] tag_out;
    logic         rtag_pending;         // response sent while its RTAG is computed

    // request feed: issue reads of words 0 .. tag_nbeat, data one cycle later
    logic         rq_fd_v;              // ib_rd holds word rq_fd_i this cycle
    logic [7:0]   rq_fd_k, rq_fd_i;
    logic [511:0] rx_wa, rx_wb;         // words T>>6 and T>>6 + 1
    // response feed: packer output (declared with the packer below)
    logic         pk_o_v, pk_o_ram, pk_o_tag;
    logic [511:0] pk_o_d;
    wire          rs_fd_v  = pk_o_v && pk_o_tag && !md;   // compat: no RTAG
    wire          tag_feed = (rq_fd_v && (rq_fd_i < tag_nbeat)) || rs_fd_v;
    wire  [511:0] tag_beat_data = rs_fd_v ? pk_o_d : ib_rd;

    pilot_siv_tag #(.MAXLEN(MAX_FRAME_BYTES - 16)) u_tag (
        .clk(clk), .rst_n(rst_n),
        .kgk0(mac_key_s0[255:128]),     // K_req_0
        .kgk1(mac_key_s1[255:128]),     // K_req_1
        .kgk2(mac_key_s0[127:0]),       // K_rsp_0
        .kgk3(mac_key_s1[127:0]),       // K_rsp_1
        .ready(tag_ready), .busy(tag_busy),
        .start(tag_start), .kid(tag_kid), .len(tag_len),
        .beat_valid(tag_feed), .beat_data(tag_beat_data),
        .tag_valid(tag_done), .tag(tag_out));

    // Received TAG of the request (S_AUTH): bytes T..T+15, T = 86 + 8P, so
    // T mod 64 = 8q + 6 for q = T[5:3] -- an 8-way select out of the two
    // captured words (no buffer-wide mux).
    wire  [1023:0] rx_win = {rx_wa, rx_wb};
    logic [127:0]  rx_tag;
    always_comb begin
        rx_tag = '0;
        for (int q = 0; q < 8; q++)
            if (tag_len[5:3] == q[2:0])
                rx_tag = rx_win[1023 - 8*(8*q + 6) -: 128];
    end
    wire [31:0] rx_seq   = {`HB(42), `HB(43), `HB(44), `HB(45)};
    // TIMING (2026-11-27): the S_AUTH decision used an 8-way select, a
    // 128-bit compare and a 32-bit compare in front of the FSM (12 LUT
    // levels). Each input is now registered; the decision is taken the cycle
    // after tag_done (tag_done_r), when tag_ok_r compares the held tag.
    // The decision waits for BOTH the tag (auth_td: tag_done seen, the cycle
    // after) and the received TAG (rx_v[2]: its last word captured, then
    // rx_tag_r, then tag_ok). Found by the proof (2026-11-27): deciding the
    // cycle after tag_done compared a stale rx_tag_r when the engine
    // finished within 2 cycles of the last beat (the real engine takes 18,
    // the formal stand-in any number) and accepted a request with a wrong
    // TAG.
    logic       rx_srv1, seq_ok, tag_ok, auth_td;
    logic       seq_adv;                   // accepted SEQ moves last_seq up
    logic [63:0] seq_wn;                   // the window after accepting rx_seq
    logic [2:0] rx_v;
    logic [127:0] rx_tag_r;
    wire        auth_go = auth_td && rx_v[2];

    // =========================================================================
    // Compat AAD engine (software-compatible mode, v3.1)
    // =========================================================================
    // BmtCrypto::encrypt (the C++ runtime) tags each entry with AES-128-GCM
    // over AAD = {u32 1, u32 dst, u32 lane, u32 tag, u32 idx, u32 P} ||
    // payload words (big-endian) and the 24-byte share. GHASH is linear, so
    // with a = ceil((24 + 8P) / 16) AAD blocks and the generator's tag
    // computed WITHOUT AAD (bmt_pregen: C0 H^3 + C1 H^2 + {0, 192} H + E(J0)):
    //
    //   tag(idx) = tag_gen ^ Base ^ {idx, 96'b0} * H^(a+2)
    //   Base     = GHASH_H(AAD with idx = 0, 0^128, 0^128, {8 * len(AAD), 0^64})
    //
    // (the two zero blocks stand in for the ciphertext blocks, whose part
    // is in tag_gen; the length block's AAD half is added here, its
    // ciphertext half is in tag_gen). H is the destination's.
    //
    // M1 runs the Horner chain over the a + 3 blocks, one per 3 cycles (the
    // multiplier is 2-stage; its input is registered). Block j >= 1 is AAD
    // bytes 16j .. 16j+15 = ibuf bytes 16j+62 .. 16j+77 (AAD byte 24 is
    // payload word 0, at ibuf byte 86), i.e. byte 14, 30, 46 or 62 of an
    // ibuf word; each step reads the next block's two words. M2 computes
    // H^(a+2) (a+1 steps), then pb[b] = {1 << b, 96'b0} * H^(a+2) for every
    // bit b of the entry index, so the correction of entry idx is the XOR
    // of Base and the pb of its set bits. ~3(a+3) cycles per response.
    localparam integer AE_JW = 14;
    logic             ae_run1, ae_run2, ae_d1, ae_d2;
    logic [1:0]       ae_c, ae_c2;
    logic [AE_JW-1:0] ae_j, ae_a, ae_k;
    logic [5:0]       ae_q;
    logic [127:0]     ae_h, ae_in, ae_in2, ae_w, ae_base, ae_b0, ae_len;
    logic [127:0]     ae_pb [0:BI_W-1];
    logic [511:0]     ae_x, ae_y;           // ibuf words holding the next block
    logic             ae_podd;              // P odd (the last AAD block is full)
    wire  [127:0]     ae_y1, ae_y2;
    wire              ae_pbph = ae_run2 && (ae_k > ae_a);   // M2 on the pb products
    bmt_gfmul2 u_ae_m1 (.clk(clk), .a(ae_in),  .b(ae_h),               .y(ae_y1));
    bmt_gfmul2 u_ae_m2 (.clk(clk), .a(ae_in2), .b(ae_pbph ? ae_w : ae_h), .y(ae_y2));

    // block j of the chain
    wire  [1023:0]    ae_win = {ae_x, ae_y};
    logic [127:0]     ae_blk;
    always_comb begin
        automatic logic [1:0] q;
        q = 2'(ae_j - 1'b1);
        ae_blk = '0;
        if (ae_j == '0)                   ae_blk = ae_b0;
        else if (ae_j < ae_a) begin
            case (q)
                2'd0:    ae_blk = ae_win[1023 - 8*14 -: 128];
                2'd1:    ae_blk = ae_win[1023 - 8*30 -: 128];
                2'd2:    ae_blk = ae_win[1023 - 8*46 -: 128];
                default: ae_blk = ae_win[1023 - 8*62 -: 128];
            endcase
            if (ae_j == 1)                       ae_blk[127:96] = 32'd0;   // idx (0 here)
            if (ae_j == ae_a - 1'b1 && !ae_podd) ae_blk[63:0]   = 64'd0;   // AAD ends mid-block
        end else if (ae_j == ae_a + 2'd2) ae_blk = ae_len;
        // ae_j == a, a+1: the zero blocks
    end
    // the words of block j+1: (16(j+1) + 62) >> 6, and the next one
    wire  [AE_JW+4:0] ae_nb = ({5'd0, ae_j} + 1'b1) * 16 + 62;
    assign ae_ra = (ae_c == 2'd0) ? 16'(ae_nb >> 6) : 16'((ae_nb >> 6) + 1'b1);

    always_ff @(posedge clk or negedge rst_n)
        if (!rst_n) begin
            ae_run1 <= 1'b0; ae_run2 <= 1'b0; ae_d1 <= 1'b0; ae_d2 <= 1'b0;
            ae_c <= '0; ae_c2 <= '0; ae_j <= '0; ae_a <= '0; ae_k <= '0; ae_q <= '0;
            ae_h <= '0; ae_in <= '0; ae_in2 <= '0; ae_w <= '0; ae_base <= '0;
            ae_b0 <= '0; ae_len <= '0; ae_x <= '0; ae_y <= '0; ae_podd <= 1'b0;
            for (int b = 0; b < BI_W; b++) ae_pb[b] <= '0;
        end else if (ae_start) begin
            ae_run1 <= 1'b1; ae_run2 <= 1'b1; ae_d1 <= 1'b0; ae_d2 <= 1'b0;
            ae_c <= '0; ae_c2 <= '0; ae_j <= '0; ae_k <= '0; ae_q <= '0;
            ae_a    <= AE_JW'((req_payload_size * 8 + 32'd39) >> 4);
            ae_podd <= req_payload_size[0];
            ae_h    <= (hdr_sender_rank == RANK_SERVER0) ? gcm_h1 : gcm_h0;    // the destination's
            ae_b0   <= {32'd1, 16'd0, ((hdr_sender_rank == RANK_SERVER0) ? RANK_SERVER1 : RANK_SERVER0),
                        req_lane, hdr_tag};
            ae_len  <= {64'(req_payload_size * 64 + 32'd192), 64'd0};
        end else begin
            // ---- M1: Horner, step j in 3 cycles ----
            if (ae_run1) begin
                ae_c <= (ae_c == 2'd2) ? 2'd0 : ae_c + 1'b1;
                if (ae_c == 2'd0) begin
                    if (ae_j == ae_a + 2'd3) begin      // all a + 3 blocks done
                        ae_base <= ae_y1;
                        ae_run1 <= 1'b0;
                        ae_d1   <= 1'b1;
                    end else
                        ae_in <= ((ae_j == '0) ? 128'd0 : ae_y1) ^ ae_blk;
                end
                if (ae_c == 2'd1) ae_x <= ib_rd;          // word (16(j+1)+62) >> 6
                if (ae_c == 2'd2) begin
                    ae_y <= ib_rd;                        // and the next
                    ae_j <= ae_j + 1'b1;
                end
            end
            // ---- M2: H^(a+2), then pb[b] ----
            if (ae_run2) begin
                if (ae_k <= ae_a) begin
                    // power steps k = 0 .. a: H^(k+1) * H
                    ae_c2 <= (ae_c2 == 2'd2) ? 2'd0 : ae_c2 + 1'b1;
                    if (ae_c2 == 2'd0) ae_in2 <= (ae_k == '0) ? ae_h : ae_y2;
                    if (ae_c2 == 2'd2) ae_k <= ae_k + 1'b1;
                end else if (ae_k == ae_a + 1'b1) begin
                    ae_w  <= ae_y2;                       // H^(a+2) (its 3 cycles are up)
                    ae_k  <= ae_k + 1'b1;
                    ae_q  <= '0;
                end else begin
                    // issue pb[q] for q < BI_W, one per cycle; capture 3 later
                    if (ae_q < BI_W) ae_in2 <= {32'(1) << ae_q, 96'd0};
                    if (ae_q >= 3 && ae_q < BI_W + 3) ae_pb[ae_q - 3] <= ae_y2;
                    ae_q <= ae_q + 1'b1;
                    if (ae_q == BI_W + 2) begin ae_run2 <= 1'b0; ae_d2 <= 1'b1; end
                end
            end
        end
    assign ae_done = ae_d1 && ae_d2 && !ae_start;   // not the previous request's
    always_comb begin
        ae_fix = ae_base;
        for (int b = 0; b < BI_W; b++)
            if (ent_i[b]) ae_fix = ae_fix ^ ae_pb[b];
    end
    always_ff @(posedge clk or negedge rst_n)
        if (!rst_n) begin rx_srv1 <= 1'b0; seq_ok <= 1'b0; tag_ok <= 1'b0; auth_td <= 1'b0; rx_v <= '0; rx_tag_r <= '0;
                          seq_adv <= 1'b0; seq_wn <= '0; end
        else begin
            rx_tag_r   <= rx_tag;
            rx_srv1    <= (hdr_sender_rank == RANK_SERVER1);
            begin
                automatic logic [31:0] ls, d, sh;
                automatic logic [63:0] w;
                ls = (hdr_sender_rank == RANK_SERVER1) ? last_seq_s1 : last_seq_s0;
                w  = (hdr_sender_rank == RANK_SERVER1) ? seq_win_s1 : seq_win_s0;
                d  = ls - rx_seq;                 // rx_seq <= ls: how far below
                sh = rx_seq - ls;                 // rx_seq >  ls: how far above
                seq_ok  <= (rx_seq > ls) || (d < 32'd64 && !w[d[5:0]]);
                seq_adv <= (rx_seq > ls);
                seq_wn  <= (rx_seq > ls) ? ((sh >= 32'd64) ? 64'd1 : ((w << sh[5:0]) | 64'd1))
                                         : (w | (64'd1 << d[5:0]));
            end
            tag_ok     <= (tag_out == rx_tag_r);
            if (state != S_AUTH) begin auth_td <= 1'b0; rx_v <= '0; end
            else begin
                if (tag_done) auth_td <= 1'b1;
                rx_v <= {rx_v[1:0], rx_v[0] | (rq_fd_v && rq_fd_i == tag_nbeat)};
            end
        end


    // =========================================================================
    // Input mux
    // =========================================================================
    logic [DATA_W-1:0] in_tdata;
    logic [KEEP_W-1:0] in_tkeep;
    logic              in_tlast, in_tvalid;

    always_comb begin
        case (in_port)
            2'd0: begin in_tdata=s0_tdata; in_tkeep=s0_tkeep; in_tlast=s0_tlast; in_tvalid=s0_tvalid; end
            2'd1: begin in_tdata=s1_tdata; in_tkeep=s1_tkeep; in_tlast=s1_tlast; in_tvalid=s1_tvalid; end
            2'd2: begin in_tdata=s2_tdata; in_tkeep=s2_tkeep; in_tlast=s2_tlast; in_tvalid=s2_tvalid; end
            default: begin in_tdata='0; in_tkeep='0; in_tlast=0; in_tvalid=0; end
        endcase
    end

    // Only accept beats in S_INGEST. S_IDLE snoops tvalid to pick the port and
    // transition, but must NOT assert tready there: it has no write path into
    // ibuf, so a beat accepted in S_IDLE would be silently dropped. The master
    // holds tdata/tvalid until tready, so nothing is lost by waiting one cycle.
    //
    // S_DISCARD must accept too (fixed 2026-11-25). It used to wait for
    // in_tvalid && in_tlast with tready low, so the master never advanced
    // past the beat it was holding: an oversized frame with two or more beats
    // left hung the switch for good, and one with exactly one beat left had
    // that tail taken as the start of the next frame. Found by the mutant
    // differential simulation (mcy_simdecide/) with a 320-byte frame at
    // MAX_FRAME_BYTES 256; the earlier benches drove beats without waiting
    // for tready.
    wire in_accept = (state == S_INGEST) || (state == S_DISCARD);
    assign s0_tready = in_accept && (in_port == 2'd0);
    assign s1_tready = in_accept && (in_port == 2'd1);
    assign s2_tready = in_accept && (in_port == 2'd2);

    // =========================================================================
    // Output mux
    // =========================================================================
    logic [DATA_W-1:0] out_tdata_r;
    logic [KEEP_W-1:0] out_tkeep_r;
    logic              out_tlast_r, out_tvalid_r, out_tready_w;
    logic              out_run;        // output engine active (from response start / forward)

    always_comb begin
        m0_tdata='0; m0_tkeep='0; m0_tlast=0; m0_tvalid=0;
        m1_tdata='0; m1_tkeep='0; m1_tlast=0; m1_tvalid=0;
        m2_tdata='0; m2_tkeep='0; m2_tlast=0; m2_tvalid=0;
        out_tready_w = 0;
        if (out_run) begin
            case (out_port)
                2'd0: begin m0_tdata=out_tdata_r; m0_tkeep=out_tkeep_r;
                            m0_tlast=out_tlast_r; m0_tvalid=out_tvalid_r;
                            out_tready_w=m0_tready; end
                2'd1: begin m1_tdata=out_tdata_r; m1_tkeep=out_tkeep_r;
                            m1_tlast=out_tlast_r; m1_tvalid=out_tvalid_r;
                            out_tready_w=m1_tready; end
                2'd2: begin m2_tdata=out_tdata_r; m2_tkeep=out_tkeep_r;
                            m2_tlast=out_tlast_r; m2_tvalid=out_tvalid_r;
                            out_tready_w=m2_tready; end
                default: out_tready_w = 1;
            endcase
        end
    end

    // =========================================================================
    // Ingest: beat k -> ibuf word k (whole beats only, see INGRESS REQUIREMENT)
    // =========================================================================
    wire       in_keep_full   = &in_tkeep;
    wire       in_keep_contig = ((in_tkeep & ~(in_tkeep >> 1)) & {1'b0, {(KEEP_W-1){1'b1}}}) == '0;
    wire       in_keep_ok     = in_tlast ? in_keep_contig : in_keep_full;
    // wr_byte is a multiple of 64 while beats arrive: the beat fits iff its
    // word index is below WORDS (a constant compare, no adder)
    wire       in_fits        = (wr_byte[CNT_W-1:6] < WORDS);
    // TIMING: a full beat adds 64 to wr_byte; the last beat's byte count (a
    // 64-bit popcount) is taken from the registered tkeep in S_PARSE.
    // The last beat's kept bytes are contiguous from byte 0 (a thermometer
    // code t[i] = last_keep[63-i] = (i < n)), so n is decoded directly: bit j
    // of n is set iff n lies in some [(2m+1)2^j, (2m+2)2^j) -- a 32-input OR
    // per bit instead of a 64-bit popcount. (A malformed tkeep gives a wrong
    // n, but that frame is dropped: ing_bad.)
    logic [KEEP_W-1:0] last_keep;
    wire  [7:0] last_nb;
    assign last_nb[7] = 1'b0;
    assign last_nb[6] = last_keep[0];                 // n = 64
    for (genvar j = 0; j < 6; j++) begin : g_nb
        wire [31:0] terms;
        for (genvar m = 0; m < 32; m++) begin : g_t
            localparam integer A = (2*m + 1) * (1 << j) - 1;
            localparam integer B = (2*m + 2) * (1 << j) - 1;
            if (A < 64) begin : g_in
                assign terms[m] = last_keep[63 - A] & ~last_keep[63 - B];
            end else begin : g_out
                assign terms[m] = 1'b0;
            end
        end
        assign last_nb[j] = |terms;
    end
    // TIMING: the RAM write and the header capture do not wait for the tkeep
    // check -- a frame that fails it is dropped and its words are never read.
    // The size check (in_fits, a compare of registered bits) does gate the
    // write (v3): a cut-through frame's early words may still be unread, so
    // an oversized beat must not wrap onto them.
    assign ib_we = (state == S_INGEST) && in_tvalid && in_fits;
    logic [1:0] ing_b;                     // beats taken so far (saturates at 2)
    logic       ing_bad;                   // a beat of this frame broke the INGRESS REQUIREMENT
    assign ib_wa = wr_byte[WA_W+5:6];
    assign ib_wd = in_tdata;

    // Cut-through decision (v3). Every field that can make a frame a request
    // (ranks, type, flags bit 0, REQUEST_MAGIC) lies in beat 0 (bytes 0..53).
    // A frame whose beat 0 rules it out is forwarded while it still arrives:
    // the output engine starts on ibuf as soon as beat 0 is written, instead
    // of after the last beat. Requests, short frames (one beat) and frames
    // that might be requests keep the store-and-forward path.
    wire [15:0] w0_sr  = {`HB(22), `HB(23)};
    wire [15:0] w0_rr  = {`HB(24), `HB(25)};
    wire        w0_req = ((w0_sr == RANK_SERVER0) || (w0_sr == RANK_SERVER1))
                      && ((w0_rr == RANK_SERVER0) || (w0_rr == RANK_SERVER1))
                      && (`HB(19) == MSG_TYPE_VECTOR) && ((`HB(41) & 8'h01) != 8'h00)
                      && ({`HB(46), `HB(47), `HB(48), `HB(49), `HB(50), `HB(51), `HB(52), `HB(53)} == REQUEST_MAGIC);
    // receiver ranks 0..2 are ports; anything else is discarded (port 3: the
    // output mux accepts and drops it)
    wire [1:0]  w0_port = (w0_rr > 16'd2) ? 2'd3 : w0_rr[1:0];
    logic       ct_mode, ct_dec, ctt_step;
    wire        ct_go   = (state == S_INGEST) && !ct_mode && !ct_dec && (ing_b != 2'd0) && !w0_req;
    logic [1:0] rr_last;                   // ingress round-robin: port served last

    // =========================================================================
    // Response byte packer
    // =========================================================================
    // The FSM issues ONE registered command per cycle; the packer executes it
    // the next cycle, so commands take effect in issue order:
    //   clear  empty the accumulator, restart the word counters
    //   push   append pk_cmd_len (1..64) bytes, left-aligned in pk_cmd_data
    //          (bytes past the length zero); each completed word goes to
    //          obuf_mem and, if it lies wholly before byte L, to the tag
    //   tail   give the tag engine the partial word holding byte L-1 (if any)
    //   flush  write the partial last word (zero-padded) to obuf_mem
    logic          pk_cmd_clear, pk_cmd_push, pk_cmd_tail, pk_cmd_flush;
    logic [511:0]  pk_cmd_data;
    logic [6:0]    pk_cmd_len;
    logic [511:0]  pk_acc;                 // bytes 0 .. pk_n-1 pending, rest zero
    logic [5:0]    pk_n;
    logic [WA_W:0] pk_wi;                  // words produced
    logic [WA_W:0] pk_wa;                  // words written to obuf_mem
    logic [WA_W-1:0] pk_o_a;
    logic [13:0]   rsp_len;                // L = 102 + 8P + 52*bmt_count
    wire  [1023:0] pk_sh   = {pk_cmd_data, 512'b0} >> {pk_n, 3'b000};
    wire  [1023:0] pk_wide = {pk_acc, 512'b0} | pk_sh;
    wire  [6:0]    pk_tot  = {1'b0, pk_n} + pk_cmd_len;
    always_ff @(posedge clk or negedge rst_n)
        if (!rst_n) begin
            pk_acc <= '0; pk_n <= '0; pk_wi <= '0; pk_wa <= '0;
            pk_o_v <= 1'b0; pk_o_ram <= 1'b0; pk_o_tag <= 1'b0; pk_o_d <= '0; pk_o_a <= '0;
        end else begin
            pk_o_v <= 1'b0;
            if (pk_o_v && pk_o_ram) pk_wa <= pk_wa + 1'b1;
            if (pk_cmd_clear) begin
                pk_acc <= '0; pk_n <= '0; pk_wi <= '0; pk_wa <= '0;
            end else if (pk_cmd_push) begin
                if (pk_tot >= 7'd64) begin
                    pk_o_v   <= 1'b1; pk_o_ram <= 1'b1;
                    pk_o_tag <= ({{(13-WA_W){1'b0}}, pk_wi} < {6'd0, rsp_len[13:6]});
                    pk_o_d   <= pk_wide[1023:512]; pk_o_a <= pk_wi[WA_W-1:0];
                    pk_wi    <= pk_wi + 1'b1;
                    pk_acc   <= pk_wide[511:0];
                end else
                    pk_acc   <= pk_wide[1023:512];
                pk_n <= pk_tot[5:0];
            end else if (pk_cmd_tail) begin
                if (pk_n != 6'd0) begin
                    pk_o_v <= 1'b1; pk_o_ram <= 1'b0; pk_o_tag <= 1'b1; pk_o_d <= pk_acc;
                end
            end else if (pk_cmd_flush) begin
                if (pk_n != 6'd0) begin
                    pk_o_v <= 1'b1; pk_o_ram <= 1'b1; pk_o_tag <= 1'b0; pk_o_d <= pk_acc;
                    pk_o_a <= pk_wi[WA_W-1:0]; pk_wi <= pk_wi + 1'b1;
                    pk_acc <= '0; pk_n <= '0;
                end
            end
        end
    assign ob_we = pk_o_v && pk_o_ram;
    assign ob_wa = pk_o_a;
    assign ob_wd = pk_o_d;

    // =========================================================================
    // Output engine: reads obuf (response) or ibuf (forwarded frame) a word at
    // a time, one beat per cycle under m*_tready. A response's word is read
    // only once the packer has written it (o_rd < pk_wa), so the response
    // streams while it is still being built; the beat holding the RTAG goes
    // out after the RTAG is written.
    // =========================================================================
    logic          o_start;                // FSM: restart the pointers (pulse)
    logic          o_src_ib;               // FSM: 1 = forward ibuf, 0 = response
    logic          o_ct;                   // FSM: cut-through forward, length not known yet
    // cut-through: ibuf words that may be sent = complete words written but
    // the newest one, held back so a truncated frame (oversize) still has a
    // word left to carry tlast
    wire  [WA_W:0] ct_av = wr_byte[CNT_W-1:6] - 1'b1;
    logic [WA_W:0] o_nw;                   // FSM: words to send
    logic [WA_W:0] o_rd, o_sent;           // words read / accepted
    logic          o_f;                    // a read is in flight (data next cycle)
    logic [WA_W:0] o_fi;
    logic          o_b_v, o_b_l;           // skid word
    logic [511:0]  o_b_d;
    logic [63:0]   o_b_k;
    wire  [WA_W:0] o_avail = o_src_ib ? (o_ct ? ct_av : o_nw) : pk_wa;
    wire           o_take  = out_tvalid_r && out_tready_w;
    wire           o_free  = !out_tvalid_r || out_tready_w;
    wire           o_done  = out_run && (o_sent == o_nw);
    // the word arriving from the RAM this cycle (read issued last cycle)
    wire  [511:0]  o_a_d   = o_src_ib ? ib_rd : ob_rd;
    wire           o_a_l   = (o_fi == o_nw - 1'b1);
    wire  [63:0]   o_a_k   = (o_a_l && obuf_len[5:0] != 6'd0) ? ~({64{1'b1}} >> obuf_len[5:0]) : {64{1'b1}};
    wire           o_b_next = o_free ? (o_b_v && o_f) : (o_b_v || o_f);
    wire           o_issue = out_run && !o_start && (o_rd < o_nw) && (o_rd < o_avail) && !o_b_next;
    assign ob_ra = o_rd[WA_W-1:0];
    always_ff @(posedge clk or negedge rst_n)
        if (!rst_n) begin
            o_rd <= '0; o_sent <= '0; o_f <= 1'b0; o_fi <= '0;
            o_b_v <= 1'b0; o_b_l <= 1'b0; o_b_d <= '0; o_b_k <= '0;
            out_tvalid_r <= 1'b0; out_tdata_r <= '0; out_tkeep_r <= '0; out_tlast_r <= 1'b0;
        end else if (o_start || !out_run) begin
            o_rd <= '0; o_sent <= '0; o_f <= 1'b0; o_b_v <= 1'b0; out_tvalid_r <= 1'b0;
        end else begin
            if (o_take) o_sent <= o_sent + 1'b1;
            o_f <= o_issue;
            if (o_issue) begin o_fi <= o_rd; o_rd <= o_rd + 1'b1; end
            if (o_free) begin
                if (o_b_v) begin
                    out_tdata_r <= o_b_d; out_tkeep_r <= o_b_k; out_tlast_r <= o_b_l; out_tvalid_r <= 1'b1;
                    o_b_v <= o_f;
                    if (o_f) begin o_b_d <= o_a_d; o_b_k <= o_a_k; o_b_l <= o_a_l; end
                end else if (o_f) begin
                    out_tdata_r <= o_a_d; out_tkeep_r <= o_a_k; out_tlast_r <= o_a_l; out_tvalid_r <= 1'b1;
                end else
                    out_tvalid_r <= 1'b0;
            end else if (o_f) begin
                o_b_v <= 1'b1; o_b_d <= o_a_d; o_b_k <= o_a_k; o_b_l <= o_a_l;
            end
        end

    // ibuf read port: request tag feed (S_AUTH), payload copy (S_BUILD_HDR /
    // S_COPY_EF), forwarding (output engine)
    logic [7:0] cp_rd;                     // payload copy: next ibuf word to read
    always_comb begin
        if (state == S_AUTH)                                   ib_ra = md ? ae_ra[WA_W-1:0] : rq_fd_k[WA_W-1:0];
        else if (state == S_BUILD_HDR || state == S_COPY_EF)   ib_ra = cp_rd[WA_W-1:0];
        else                                                   ib_ra = o_rd[WA_W-1:0];
    end

    // Response header (bytes 0..101), from the parsed request
    logic [31:0] cur_rseq;
    wire  [15:0] dst_rank_w  = (hdr_sender_rank == RANK_SERVER0) ? RANK_SERVER1 : RANK_SERVER0;
    // compat (PilotPacket::encodeEnvelope): trailer = cn entries of 52 bytes
    // packed into ceil(52 cn / 8) words, word 2 = FLAG(bit 63) | byte count
    wire  [31:0] cmp_tr_bytes = cn * 32'd52;
    wire  [31:0] env_tr_w    = md ? ((cmp_tr_bytes + 32'd7) >> 3) : req_bmt_count * 32'd3;
    wire  [31:0] env_items_w = 32'd7 + req_payload_size + env_tr_w;
    wire  [31:0] env_bytes_w = env_items_w << 3;
    wire  [815:0] rsp_hdr = {
        MAC_PREFIX, dst_rank_w[7:0],                 //  0.. 5 dst MAC
        MAC_PREFIX, (md ? hdr_sender_rank[7:0] : 8'h03), //  6..11 src MAC (compat: the requester's, as EthernetFrameCodec)
        ETHERTYPE,                                   // 12..13
        PILOT_MAGIC, PILOT_VERSION, MSG_TYPE_VECTOR, // 14..19
        PILOT_HEADER_LEN,                            // 20..21
        hdr_sender_rank, dst_rank_w,                 // 22..25
        hdr_tag, env_items_w, env_bytes_w,           // 26..37
        FLAG_SWITCH_ENV,                             // 38..41
        (md ? 32'd0 : cur_rseq),                     // 42..45 RSEQ (compat: reserved 0)
        ENVELOPE_MAGIC,                              // 46..53
        32'd0, req_payload_size,                     // 54..61 payload_size
        (md ? {1'b1, 31'd0, cmp_tr_bytes} : {32'd0, env_tr_w}), // 62..69 trailer_words (compat: FLAG | bytes)
        48'd0, hdr_sender_rank,                      // 70..77 src_rank
        48'd0, dst_rank_w,                           // 78..85 dst_rank
        32'd0, hdr_tag,                              // 86..93 tag
        32'd0, req_lane};                            // 94..101 lane
    assign cur_rseq = ((out_port == 2'd1) ? resp_seq_s1 : resp_seq_s0) + 32'd1;

    // payload copy: obuf byte 102 + x = ibuf byte 86 + x, so chunk k (64
    // bytes) = ibuf word 1+k bytes 22..63 then word 2+k bytes 0..21
    logic [511:0]     cp_prev;
    logic [CNT_W-1:0] cp_rem;              // payload chunks still to copy (64 bytes each, last cp_tl)
    wire  [511:0]     cp_chunk = {cp_prev[335:0], ib_rd[511:336]};
    // TIMING: the last chunk's length and mask are registered from the
    // payload size (stable from S_PARSE); a chunk is 64 bytes unless last.
    logic [6:0]       cp_tl;
    logic [511:0]     cp_tmask;
    logic [CNT_W-1:0] cp_nch;
    always_ff @(posedge clk) begin
        cp_tl    <= (req_payload_size[2:0] == 3'd0) ? 7'd64 : {req_payload_size[2:0], 3'b000};
        cp_tmask <= ~({512{1'b1}} >> {((req_payload_size[2:0] == 3'd0) ? 7'd64 : {req_payload_size[2:0], 3'b000}), 3'b000});
        cp_nch   <= (req_payload_size + 32'd7) >> 3;
    end
    wire              cp_last  = (cp_rem == 1);
    wire  [6:0]       cp_len   = cp_last ? cp_tl : 7'd64;
    wire  [511:0]     cp_mask  = cp_last ? cp_tmask : {512{1'b1}};
    logic             bh_step;

    // Parse checks, registered (TIMING, 2026-11-27): computed every cycle from
    // the header registers and ibuf_len, which are stable from the last beat
    // on; S_PARSE acts in its second cycle (parse_step), on these.
    logic [1:0]  parse_step;
    logic        pf_runt, pf_req, pf_psz_bad;
    logic [13:0] pf_t;
    logic [7:0]  pf_tnb;
    logic [WA_W:0] pf_fwd_nw;
    always_ff @(posedge clk or negedge rst_n)
        if (!rst_n) begin
            pf_runt <= 1'b0; pf_req <= 1'b0; pf_psz_bad <= 1'b0; pf_t <= '0; pf_tnb <= '0; pf_fwd_nw <= '0;
        end else begin
            automatic logic [15:0] sr, rr;
            automatic logic [31:0] psz;
            automatic logic [13:0] t;
            sr  = {`HB(22), `HB(23)};
            rr  = {`HB(24), `HB(25)};
            psz = {`HB(82), `HB(83), `HB(84), `HB(85)};
            t   = 14'(REQ_HDR_BYTES + psz * 8);
            pf_runt    <= (ibuf_len < MIN_ROUTE_BYTES);
            pf_req     <= (ibuf_len >= REQ_HDR_BYTES)
                          && ((sr == RANK_SERVER0) || (sr == RANK_SERVER1))
                          && ((rr == RANK_SERVER0) || (rr == RANK_SERVER1))
                          && `HB(19) == MSG_TYPE_VECTOR && `HB(41) & 8'h01
                          && {`HB(46), `HB(47), `HB(48), `HB(49), `HB(50), `HB(51), `HB(52), `HB(53)} == REQUEST_MAGIC;
            pf_psz_bad <= (psz > MAX_PAYLOAD_WORDS) || (REQ_HDR_BYTES + psz * 8 + (md ? 0 : TAG_BYTES) > ibuf_len);
            pf_t       <= t;
            pf_tnb     <= 8'((t + 14'd63) >> 6);
            pf_fwd_nw  <= (ibuf_len + 7'd63) >> 6;
        end
    wire [WA_W:0] pf_fwd_nw_now = (ibuf_len + 7'd63) >> 6;   // S_CT_TAIL (ibuf_len just set)

    // Response length and its derived counts, registered (TIMING): from the
    // parsed request fields, stable from S_PARSE on.
    logic [13:0]   rl_l;
    logic [7:0]    rl_nb;
    logic [WA_W:0] rl_nw;
    logic [31:0]   rl_real, rl_pad;
    always_ff @(posedge clk or negedge rst_n)
        if (!rst_n) begin rl_l <= '0; rl_nb <= '0; rl_nw <= '0; rl_real <= '0; rl_pad <= '0; end
        else begin
            automatic logic [13:0] l;
            // v2: header + payload + BUNDLE entries (+ RTAG, not in L);
            // compat: header + payload + the cn real entries, padded to a
            // multiple of 8 bytes (PilotPacket packs the trailer into words)
            if (md) l = 14'(102 + req_payload_size * 8 + ((cn * 52 + 7) & ~32'd7));
            else    l = 14'(102 + req_payload_size * 8 + req_bmt_count * 52);
            rl_l    <= l;
            rl_nb   <= 8'((l + 14'd63) >> 6);
            rl_nw   <= md ? ((l + 14'd63) >> 6) : ((l + 14'd16 + 14'd63) >> 6);
            // real entries: PM_HIT what the slot holds (the first request
            // of the pair fixed the count, as SoftwareBmtEngine), else
            // min(raw, padded). pm_mode is set when the request is accepted,
            // >= 2 cycles before S_COPY_EF reads these.
            begin
                automatic logic [31:0] nr;
                nr = md ? cn : (pm_mode == PM_HIT) ? {{(32 - BC_W){1'b0}}, pm_cnt} : bmt_need;
                rl_real <= nr;
                rl_pad  <= md ? 32'd0 : req_bmt_count - nr;
            end
        end

    // =========================================================================
    // Main FSM
    // =========================================================================
    logic [1:0] rt_ph;                     // S_OUTPUT phase (response): 1 wait RTAG, 2 flush, 3 send
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state        <= S_IDLE;
            in_port      <= 2'd0;
            out_port     <= 2'd0;
            wr_byte      <= '0;
            ibuf_len     <= '0;
            obuf_len     <= '0;
            is_request   <= 0;
            oversize_drops <= '0;
            runt_drops     <= '0;
            unprovisioned_drops <= '0;
            auth_drops   <= '0;
            pend_full_drops <= '0;
            dup_drops    <= '0;
            pm_mode      <= PM_NONE;
            pm_slot      <= '0;
            pm_cnt       <= '0;
            ps_v         <= '0;
            ps_own       <= '0;
            for (int s = 0; s < PEND_SLOTS; s++) begin
                ps_lane[s] <= '0; ps_tag[s] <= '0; ps_cnt[s] <= '0;
            end
            ps_i         <= '0;
            ct_mode      <= 1'b0;
            ct_dec       <= 1'b0;
            ctt_step     <= 1'b0;
            o_ct         <= 1'b0;
            rr_last      <= 2'd2;
            replay_drops <= '0;
            malformed_drops <= '0;
            last_seq_s0  <= '0;
            last_seq_s1  <= '0;
            seq_win_s0   <= '1;                   // as if every SEQ <= 0 was seen
            seq_win_s1   <= '1;
            md           <= 1'b0;
            cn           <= '0;
            ae_start     <= 1'b0;
            ent_i        <= '0;
            bh_pre       <= 1'b0;
            pend_evictions <= '0;
            for (int s = 0; s < PEND_SLOTS; s++) ps_age[s] <= '0;
            resp_seq_s0  <= '0;
            resp_seq_s1  <= '0;
            tag_start    <= 1'b0;
            tag_kid      <= '0;
            tag_len      <= '0;
            tag_beat     <= '0;
            tag_nbeat    <= '0;
            rtag_pending <= 1'b0;
            rq_fd_v      <= 1'b0;
            rq_fd_k      <= '0;
            rq_fd_i      <= '0;
            rx_wa        <= '0;
            rx_wb        <= '0;
            hdr_w0       <= '0;
            hdr_w1       <= '0;
            pk_cmd_clear <= 1'b0;
            pk_cmd_push  <= 1'b0;
            pk_cmd_tail  <= 1'b0;
            pk_cmd_flush <= 1'b0;
            pk_cmd_data  <= '0;
            pk_cmd_len   <= '0;
            rsp_len      <= '0;
            out_run      <= 1'b0;
            o_start      <= 1'b0;
            o_src_ib     <= 1'b0;
            o_nw         <= '0;
            cp_prev      <= '0;
            cp_rem       <= '0;
            cp_rd        <= 8'd1;
            bh_step      <= 1'b0;
            rt_ph        <= '0;
            parse_step   <= 2'd0;
            last_keep    <= '0;
            ing_b        <= 2'd0;
            ing_bad      <= 1'b0;
            pop_real_left <= '0;
            pop_pad_left <= '0;
        end else begin
            tag_start <= 1'b0;
            ae_start  <= 1'b0;
            if (tag_feed) tag_beat <= tag_beat + 8'd1;
            // pending slots: age, timeout eviction (one per cycle), flush.
            // A slot evicted while its partner is merely slow makes that
            // partner's request a new first half -- the two servers then
            // hold different triples. Hence pend_timeout defaults to 0 (off).
            if (pt_tick)
                for (int s = 0; s < PEND_SLOTS; s++)
                    if (ps_v[s] && ps_age[s] != 16'hFFFF) ps_age[s] <= ps_age[s] + 16'd1;
            if (pend_flush) ps_v <= '0;
            else if (ev_v && ps_v[ev_idx]) begin
                ps_v[ev_idx]   <= 1'b0;
                pend_evictions <= pend_evictions + 1;
            end
            pk_cmd_clear <= 1'b0;
            pk_cmd_push  <= 1'b0;
            pk_cmd_tail  <= 1'b0;
            pk_cmd_flush <= 1'b0;
            o_start      <= 1'b0;
            // request feed, data stage: capture the words around the TAG
            rq_fd_v <= 1'b0;
            if (rq_fd_v && rq_fd_i == {1'b0, tag_len[13:6]})          rx_wa <= ib_rd;
            if (rq_fd_v && rq_fd_i == {1'b0, tag_len[13:6]} + 8'd1)   rx_wb <= ib_rd;

            case (state)

            // =================================================================
            S_IDLE: begin
                md           <= compat_mode;
                wr_byte      <= '0;
                ing_b        <= 2'd0;
                ing_bad      <= 1'b0;
                ibuf_len     <= '0;
                ct_mode      <= 1'b0;
                ct_dec       <= 1'b0;

                // Round-robin (v3; was fixed priority 0 > 1 > 2, which let
                // a busy server starve the client port): start after the
                // port served last.
                begin
                    automatic logic [2:0] v;
                    automatic logic [1:0] pick;
                    automatic logic       any;
                    v = {s2_tvalid, s1_tvalid, s0_tvalid};
                    any = |v; pick = 2'd0;
                    case (rr_last)
                        2'd0:    pick = v[1] ? 2'd1 : v[2] ? 2'd2 : 2'd0;
                        2'd1:    pick = v[2] ? 2'd2 : v[0] ? 2'd0 : 2'd1;
                        default: pick = v[0] ? 2'd0 : v[1] ? 2'd1 : 2'd2;
                    endcase
                    if (any) begin
                        in_port <= pick;
                        rr_last <= pick;
                        state   <= S_INGEST;
                    end
                end
            end

            // =================================================================
            S_INGEST: begin
                // Cut-through start (see ct_go): the output engine forwards
                // ibuf words as they arrive; the length is fixed in S_CT_TAIL.
                if (ing_b != 2'd0) ct_dec <= 1'b1;
                if (ct_go) begin
                    ct_mode  <= 1'b1;
                    is_request <= 0;
                    out_port <= w0_port;
                    o_src_ib <= 1'b1;
                    o_ct     <= 1'b1;
                    o_nw     <= '1;                // unknown yet: never "last"
                    obuf_len <= '0;
                    o_start  <= 1'b1;
                    out_run  <= 1'b1;
                    rt_ph    <= 2'd3;
                end
                if (in_tvalid) begin
                    if (ing_b == 2'd0) hdr_w0 <= in_tdata;
                    if (ing_b == 2'd1) hdr_w1 <= in_tdata;
                    if (ing_b != 2'd2) ing_b <= ing_b + 2'd1;
                    // MALFORMED tkeep (see INGRESS REQUIREMENT): drop the frame.
                    // OVERSIZED FRAME GUARD: a beat that does not fit drops the
                    // frame (discarded rather than truncated: a truncated frame
                    // would hand the parser a partial header). With whole beats
                    // the guard is exact.
                    // TIMING: a bad tkeep only sets ing_bad; the frame is dropped
                    // in S_PARSE (its words are never read), so the 64-bit
                    // check is not in front of the FSM.
                    if (!in_keep_ok) ing_bad <= 1'b1;
                    if (!in_fits) begin
                        oversize_drops <= oversize_drops + 1;
                        if (ct_mode || ct_go) begin
                            // Cut-through frame too long: part of it is
                            // already out, so it is TRUNCATED here (every
                            // word written, the last carrying tlast) and the
                            // rest is discarded.
                            o_ct     <= 1'b0;
                            o_nw     <= wr_byte[CNT_W-1:6];
                            obuf_len <= wr_byte;
                            ct_mode  <= 1'b1;
                            if (in_tlast) state <= S_OUTPUT; else state <= S_DISCARD;
                        end else begin
                            if (in_tlast) state <= S_IDLE; else state <= S_DISCARD;
                        end
                    end else begin
                        // ibuf_mem write: ib_we (above)
                        if (in_tlast) begin
                            last_keep <= in_tkeep;        // ibuf_len = wr_byte + its count (S_PARSE)
                            if (ct_mode || ct_go) state <= S_CT_TAIL; else state <= S_PARSE;
                        end else
                            wr_byte <= wr_byte + KEEP_W;
                    end
                end
            end

            // =================================================================
            // Consume the rest of a dropped frame and emit nothing. Without
            // this the next beat would be taken as the start of a new frame
            // and the tail of the old one parsed as a header.
            // =================================================================
            S_DISCARD: begin
                if (in_tvalid && in_tlast)
                    begin  // a truncated cut-through frame finishes sending
                    if (ct_mode) state <= S_OUTPUT; else state <= S_IDLE;
                end
            end

            // =================================================================
            // Cut-through forward: the last beat is in. Fix the length (as
            // S_PARSE does), then let the output engine send the held-back
            // and last words and finish in S_OUTPUT.
            // =================================================================
            S_CT_TAIL: if (!ctt_step) begin
                ibuf_len <= wr_byte + last_nb;
                ctt_step <= 1'b1;
            end else begin
                ctt_step <= 1'b0;
                obuf_len <= ibuf_len;
                o_nw     <= pf_fwd_nw_now;
                o_ct     <= 1'b0;
                // a cut-through frame is already partly out; a bad tkeep is
                // counted, the frame is sent as it came
                if (ing_bad) malformed_drops <= malformed_drops + 1;
                state    <= S_OUTPUT;
            end

            // =================================================================
            S_PARSE: if (parse_step != 2'd2) begin
                if (parse_step == 2'd0) ibuf_len <= wr_byte + last_nb;
                parse_step <= parse_step + 2'd1;
            end else begin
                parse_step        <= 2'd0;
                hdr_msg_type      <= `HB(19);
                hdr_sender_rank   <= {`HB(22), `HB(23)};
                hdr_receiver_rank <= {`HB(24), `HB(25)};
                hdr_tag           <= {`HB(26), `HB(27), `HB(28), `HB(29)};
                hdr_flags         <= {`HB(38), `HB(39), `HB(40), `HB(41)};

                begin
                    automatic logic [15:0] sr;
                    automatic logic [15:0] rr;
                    automatic logic [7:0] mt;
                    automatic logic [31:0] fl;
                    automatic logic [63:0] pw0;
                    automatic logic [31:0] psz;
                    sr  = {`HB(22), `HB(23)};
                    rr  = {`HB(24), `HB(25)};
                    mt  = `HB(19);
                    fl  = {`HB(38), `HB(39), `HB(40), `HB(41)};
                    pw0 = {`HB(46), `HB(47), `HB(48), `HB(49), `HB(50), `HB(51), `HB(52), `HB(53)};
                    psz = {`HB(82), `HB(83), `HB(84), `HB(85)};

                    // (pilot_pkg functions inlined by hand: Yosys's mangled
                    // function scopes do not survive MCY's export.)
                    if (ing_bad) begin
                        malformed_drops <= malformed_drops + 1;
                        is_request <= 0;
                        state      <= S_IDLE;
                    end else if (pf_runt) begin
                        // Runt: not even the receiver rank arrived. Drop.
                        runt_drops <= runt_drops + 1;
                        is_request <= 0;
                        state      <= S_IDLE;
                    end else if (pf_req) begin

                        is_request       <= 1;
                        req_lane         <= {`HB(66), `HB(67), `HB(68), `HB(69)};
                        // Store both counts:
                        //   req_bmt_count     = padded (for header + trailer size)
                        //   req_bmt_count_raw = original (for real FIFO pops)
                        // S_POP_BMT pops real triples for [0..raw), then
                        // zero-fills entries [raw..padded) so the trailer is
                        // always BMT_BUNDLE_SIZE entries. bmt_count=0 stays 0.
                        begin
                            automatic logic [31:0] raw_bmt;
                            raw_bmt =  {`HB(74), `HB(75), `HB(76), `HB(77)};
                            req_bmt_count_raw <= raw_bmt;
                            if (BMT_BUNDLE_SIZE != 0 && raw_bmt != 32'd0)
                                req_bmt_count <= BMT_BUNDLE_SIZE[31:0];
                            else
                                req_bmt_count <= raw_bmt;
                        end
                        req_payload_size <= psz;
                        out_port         <= (sr == RANK_SERVER0) ? 2'd1 : 2'd0;

                        // Reject a request before keys are provisioned
                        // (u_bmt is in reset; there is nothing to serve),
                        // one whose response could not fit, or one whose
                        // declared payload plus TAG exceeds what actually
                        // arrived (the copy would read stale ibuf -- bug 6;
                        // so would the TAG read).
                        if (!keys_valid || !tag_ready) begin
                            // (tag_ready: the tag engine's power tables are
                            // built once after reset, ~8.3 k cycles)
                            unprovisioned_drops <= unprovisioned_drops + 1;
                            state               <= S_IDLE;
                        end else if (pf_psz_bad) begin
                            oversize_drops <= oversize_drops + 1;
                            state          <= S_IDLE;
                        end else if (md) begin
                            // compat: no request authentication (as the
                            // software switch). S_AUTH waits for the AAD
                            // engine, then pairs exactly as in v2.
                            ae_start <= 1'b1;
                            state    <= S_AUTH;
                        end else begin
                            // Authenticate first: tag over bytes 14 .. T-1
                            // (PH in place of 0..13), T = 86 + payload*8,
                            // with the sender's request key.
                            tag_start <= 1'b1;
                            tag_kid   <= {1'b0, sr == RANK_SERVER1};
                            tag_len   <= pf_t;
                            tag_beat  <= '0;
                            tag_nbeat <= pf_tnb;
                            rq_fd_k <= '0;
                            state   <= S_AUTH;
                        end
                    end else begin
                        // forward the frame as it arrived
                        is_request   <= 0;
                        out_port     <= (rr > 16'd2) ? 2'd3 : rr[1:0];   // > 2: discard
                        obuf_len     <= ibuf_len;
                        o_nw         <= pf_fwd_nw;
                        o_src_ib     <= 1'b1;
                        o_start      <= 1'b1;
                        out_run      <= 1'b1;
                        rt_ph        <= 2'd3;
                        state        <= S_OUTPUT;
                    end
                end
            end

            // =================================================================
            // Feed the request to the tag engine and wait for its tag. Serve
            // only an authentic, fresh request; the SEQ high-water mark moves
            // only on an authentic one.
            // =================================================================
            S_AUTH: begin
                cp_rd <= 8'd1;                            // payload copy starts at word 1
                if (!md && rq_fd_k <= tag_nbeat) begin    // read words 0 .. nbeat
                    rq_fd_v <= 1'b1;
                    rq_fd_i <= rq_fd_k;
                    rq_fd_k <= rq_fd_k + 8'd1;
                end
                if (md ? ae_done : auth_go) begin
                    if (!md && !tag_ok) begin
                        auth_drops <= auth_drops + 1;
                        state      <= S_IDLE;
                    end else if (!md && !seq_ok) begin
                        replay_drops <= replay_drops + 1;
                        state        <= S_IDLE;
                    end else if (bmt_need != 32'd0 && lk_dup) begin
                        // this server already has a request pending for
                        // this (lane, tag): serving it would pop a second
                        // bundle the peer never pairs with
                        dup_drops <= dup_drops + 1;
                        state     <= S_IDLE;
                    end else if (bmt_need != 32'd0 && !lk_hit && !lk_free) begin
                        pend_full_drops <= pend_full_drops + 1;
                        state           <= S_IDLE;
                    end else begin
                        if (!md) begin
                            if (rx_srv1) begin
                                seq_win_s1 <= seq_wn;
                                if (seq_adv) last_seq_s1 <= rx_seq;
                            end else begin
                                seq_win_s0 <= seq_wn;
                                if (seq_adv) last_seq_s0 <= rx_seq;
                            end
                        end
                        // compat: entries in this response (the first
                        // request of a pair fixes the count)
                        cn   <= (bmt_need == 32'd0) ? 32'd0 : lk_hit ? {{(32 - BC_W){1'b0}}, lk_cnt} : bmt_need;
                        ps_i <= '0;
                        if (bmt_need == 32'd0) begin
                            pm_mode <= PM_NONE;
                            state   <= S_BUILD_HDR;
                        end else if (lk_hit) begin
                            // the peer's half is waiting: serve it, free the slot
                            pm_mode        <= PM_HIT;
                            pm_slot        <= lk_idx;
                            pm_cnt         <= lk_cnt;
                            ps_v[lk_idx]   <= 1'b0;
                            state          <= S_BUILD_HDR;
                        end else begin
                            // first of its (lane, tag): take a slot for our half
                            pm_mode         <= PM_MISS;
                            pm_slot         <= lk_fidx;
                            ps_v[lk_fidx]   <= 1'b1;
                            ps_own[lk_fidx] <= rx_srv1;
                            ps_lane[lk_fidx] <= req_lane;
                            ps_tag[lk_fidx] <= hdr_tag;
                            ps_cnt[lk_fidx] <= bmt_need[BC_W-1:0];
                            ps_age[lk_fidx] <= '0;
                            if (bmt_have) state <= S_BUILD_HDR;
                            else          state <= S_WAIT_BMT;
                        end
                    end
                end
            end

            // =================================================================
            // PM_MISS: wait until the generator has produced the bundle (it
            // never stalls now: both FIFOs are always popped together).
            // =================================================================
            S_WAIT_BMT: begin
                cp_rd <= 8'd1;
                if (bmt_have)
                    state <= S_BUILD_HDR;
            end

            // =================================================================
            // Response: header (two pushes) while the first payload words are
            // read. On entry (bh_step 0) the response length L is fixed, the
            // tag engine is started with the destination's response key and
            // the output engine is started.
            // =================================================================
            S_BUILD_HDR: begin
                if (md && !bh_pre) begin
                    // compat: one cycle for rl_* to follow cn (set by the
                    // S_AUTH decision); word 1 is read again, harmlessly
                    bh_pre <= 1'b1;
                end else if (!bh_step) begin
                    rsp_len   <= rl_l;
                    tag_start <= !md;
                    tag_kid   <= {1'b1, out_port == 2'd1};
                    tag_len   <= rl_l;
                    tag_beat  <= '0;
                    tag_nbeat <= rl_nb;
                    obuf_len  <= md ? rl_l : rl_l + 14'd16;
                    o_nw      <= rl_nw;
                    o_src_ib     <= 1'b0;
                    o_start      <= 1'b1;
                    out_run      <= 1'b1;
                    pk_cmd_push  <= 1'b1;                 // header bytes 0..63
                    pk_cmd_data  <= rsp_hdr[815 -: 512];
                    pk_cmd_len   <= 7'd64;
                    if (!md) begin
                        if (out_port == 2'd1) resp_seq_s1 <= cur_rseq;
                        else                  resp_seq_s0 <= cur_rseq;
                    end
                    cp_rd        <= 8'd2;                 // word 1 read this cycle (cp_rd was 1)
                    bh_step      <= 1'b1;
                end else begin
                    pk_cmd_push  <= 1'b1;                 // header bytes 64..101
                    pk_cmd_data  <= {rsp_hdr[303:0], 208'd0};
                    pk_cmd_len   <= 7'd38;
                    cp_prev      <= ib_rd;                // ibuf word 1
                    cp_rd        <= 8'd3;                 // word 2 read this cycle
                    cp_rem       <= cp_nch;
                    bh_step      <= 1'b0;
                    bh_pre       <= 1'b0;
                    state        <= S_COPY_EF;
                end
            end

            // =================================================================
            S_COPY_EF: begin
                if (cp_rem != '0) begin
                    pk_cmd_push <= 1'b1;
                    pk_cmd_data <= cp_chunk & cp_mask;
                    pk_cmd_len  <= cp_len;
                    cp_prev     <= ib_rd;
                    cp_rd       <= cp_rd + 8'd1;
                    cp_rem      <= cp_rem - 1'b1;
                end else begin
                    pop_real_left <= rl_real;
                    pop_pad_left  <= rl_pad;
                    ent_i         <= '0;
                    state         <= S_POP_BMT;
                end
            end

            // =================================================================
            // Pop pre-encrypted BMT entries from the destination server's FIFO
            // Each entry: IV (12B) + CT0 (16B) + CT1_hi (8B) + TAG (16B) = 52B
            // =================================================================
            S_POP_BMT: begin
                if (pop_real_more || pop_pad_more) begin
                    if (pop_real_more) begin
                        // --- Real triple: PM_MISS pops both FIFOs (the
                        // destination's half out, ours parked at ps_i);
                        // PM_HIT reads the next parked entry ---
                        if (real_ok) begin
                            pk_cmd_push <= 1'b1;
                            // compat: tag ^= the AAD part (BmtCrypto, entry ent_i)
                            pk_cmd_data <= md ? {real_entry[415:128], real_entry[127:0] ^ ae_fix, 96'd0}
                                              : {real_entry, 96'd0};
                            ent_i       <= ent_i + 1'b1;
                            pk_cmd_len  <= 7'd52;
                            pop_real_left <= pop_real_left - 32'd1;
                            if (pop_now) ps_i <= ps_i + 1'b1;
                        end
                        // else: FIFO empty, stall (cannot happen after
                        // S_WAIT_BMT; kept as a guard)
                    end else begin
                        // --- Padding: 52 zero bytes ---
                        pk_cmd_push <= 1'b1;
                        pk_cmd_data <= '0;
                        pk_cmd_len  <= 7'd52;
                        pop_pad_left <= pop_pad_left - 32'd1;
                    end
                end else begin
                    // Trailer done: the partial word before byte L goes to the
                    // tag engine; the RTAG is appended when it is ready.
                    // compat: no RTAG -- flush the last word (its zero
                    // padding is the trailer's padding to 8 bytes).
                    if (md) begin
                        rt_ph        <= 2'd2;
                    end else begin
                        pk_cmd_tail  <= 1'b1;
                        rtag_pending <= 1'b1;
                        rt_ph        <= 2'd1;
                    end
                    state        <= S_OUTPUT;
                end
            end

            // =================================================================
            // Response: append the RTAG when ready, flush the last word, and
            // wait for the output engine; forwarded frame: wait for the output.
            // =================================================================
            S_OUTPUT: begin
                case (rt_ph)
                    2'd1: if (tag_done) begin
                              pk_cmd_push  <= 1'b1;
                              pk_cmd_data  <= {tag_out, 384'd0};
                              pk_cmd_len   <= 7'd16;
                              rtag_pending <= 1'b0;
                              rt_ph        <= 2'd2;
                          end
                    2'd2: begin
                              pk_cmd_flush <= 1'b1;
                              rt_ph        <= 2'd3;
                          end
                    default: if (o_done) state <= S_DONE;
                endcase
            end

            // =================================================================
            S_DONE: begin
                out_run      <= 1'b0;
                is_request   <= 0;
                cp_rd        <= 8'd1;
                pk_cmd_clear <= 1'b1;
                state        <= S_IDLE;
            end

            default: state <= S_IDLE;

            endcase
        end
    end
`undef HB

    // ---- status output (see the port list) ----
    always_ff @(posedge clk or negedge rst_n)
        if (!rst_n) stats <= '0;
        else stats <= {
            pend_evictions,
            {8'b0, 12'(fifo_cnt_s1), 12'(fifo_cnt_s0)},
            {16'b0, 8'($countones(ps_v)), 4'b0, md, tag_ready, keys_valid, bmt_seeded},
            resp_seq_s1, resp_seq_s0, last_seq_s1, last_seq_s0,
            dup_drops, pend_full_drops, runt_drops, malformed_drops,
            oversize_drops, unprovisioned_drops, replay_drops, auth_drops};

// ---------------------------------------------------------------------------
// Formal property attachment. Inert unless FORMAL is defined, which only
// `read -define FORMAL` in the SymbiYosys flow does. Vivado never defines it,
// so the synthesized netlist is unaffected.
// ---------------------------------------------------------------------------
`ifdef FORMAL
`include "pilot_switch_props_inst.vh"
`endif

endmodule
