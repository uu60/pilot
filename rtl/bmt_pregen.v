`timescale 1ns / 1ps
// ============================================================================
// bmt_pregen.v — Beaver-triple generator, STREAMING version (25G step 2,
//                PROTOCOL_v2.md). Same ports and FIFO entry format as v1.
//
// Generates Beaver triples (a, b, c = a & b), splits them into XOR shares,
// encrypts each server's share with AES-128-GCM under that server's key and
// pushes one 52-byte entry per server into per-server FIFOs, which the
// switch pops when it builds a response.
//
// Entry (per server, per triple):
//   iv  [95:0]  = P_sw (48, per boot) || ctr (48, 0, 1, 2, ...)   PROTOCOL_v2 5
//   ct0 [127:0] = {a_share, b_share} ^ E_K(IV || 2)
//   ct1 [127:0] = ({c_share, 64'h0} ^ E_K(IV || 3)) & upper-64 mask
//   tag [127:0] = GHASH_H(ct0, ct1, len) ^ E_K(IV || 1)
//
// PIPELINE (one triple per 5 cycles; v1: 77):
//   draw   5 draws from drbg_aes_ctr (AES-128-CTR), one per cycle: a, b, s0_a, s0_b, s0_c
//          (s1 = s0 ^ (a, b, c)); v1 also drew 4 IV words.
//   inject 3 blocks per server into two AES pipelines, one per key
//          (u_aes0 = key_s0, u_aes1 = key_s1): IV||1, IV||2, IV||3
//   aes    11-stage pipelines; outputs E(J0), KS0, KS1 on 3 cycles
//   ghash  GHASH(C0, C1, L) = C0*H^3 ^ C1*H^2 ^ L*H, with H^2, H^3 and
//          L*H computed once at boot: 2 multiplies per server per triple,
//          on 2 multipliers per server (bmt_gfmul2.v: 2-stage,
//          gf_pmul_128 + gf_reduce_128)
//   push   both FIFOs in the same cycle (pairing: entry k of each stream
//          is the same triple)
//
// BOOT (once per reset, after the seed): K_boot = two PRNG draws (never
// output); P_sw = AES(K_boot, 0)[127:80] (on u_aes0, key switched);
// H_i = AES(key_si, 0); H_i^2, H_i^3, L*H_i. Then generation starts.
//
// FLOW CONTROL: a triple is started only if both FIFOs have room for it and
// for every triple already in flight (credit counter `inflight`), so a push
// always has room and the two FIFOs are always pushed together (the v1
// any_full rule, kept for a pipeline). No push is ever dropped.
//
// Seed gate, FIFO pop interface and FIFO_DEPTH: unchanged from v1.
// ============================================================================

module bmt_pregen #(
    parameter FIFO_DEPTH = 128,  // entries per server
    // FORMAL ONLY: start in the run phase with ARBITRARY (but consistent, see
    // formal/step2/pregen) boot constants, so the triple datapath is proven
    // without unrolling the boot; the boot itself is proven separately.
    // Always 0 in the design.
    parameter FORMAL_SKIP_BOOT = 0
) (
    input  wire         clk,
    input  wire         rst_n,

    // AES keys (hardcoded at top level, directly wired in)
    input  wire [127:0] key_s0,    // encryption key for server 0's shares
    input  wire [127:0] key_s1,    // encryption key for server 1's shares

    // PRNG seed -- REQUIRED once per reset before any triple is generated.
    //   The first seed_valid with nonzero seed_data after reset loads the
    //   PRNG and raises `seeded`; every later seed_valid is ignored until the
    //   next reset. An all-zero seed is ignored.
    input  wire         seed_valid,
    input  wire [255:0] seed_data,
    output wire         seeded,

    // FIFO status
    output wire [$clog2(FIFO_DEPTH):0] fifo_count_s0,
    output wire [$clog2(FIFO_DEPTH):0] fifo_count_s1,

    // Pop interface for server 0's FIFO
    input  wire         pop_s0,
    output wire [95:0]  pop_iv_s0,
    output wire [127:0] pop_ct0_s0,
    output wire [127:0] pop_ct1_s0,
    output wire [127:0] pop_tag_s0,
    output wire         pop_valid_s0,

    // Pop interface for server 1's FIFO
    input  wire         pop_s1,
    output wire [95:0]  pop_iv_s1,
    output wire [127:0] pop_ct0_s1,
    output wire [127:0] pop_ct1_s1,
    output wire [127:0] pop_tag_s1,
    output wire         pop_valid_s1,

    // GCM hash keys H_i = AES(key_si, 0), valid once the boot has computed
    // them (before the first triple is generated). The switch uses them in
    // the software-compatible mode to add the per-response AAD to each
    // entry's tag (GHASH is linear; see pilot_switch_top, compat AAD engine).
    output wire [127:0] gcm_h_s0,
    output wire [127:0] gcm_h_s1
);

    localparam CNTW = $clog2(FIFO_DEPTH) + 1;
    localparam PTRW = $clog2(FIFO_DEPTH);
    localparam [127:0] MASK_8B   = {64'hFFFF_FFFF_FFFF_FFFF, 64'h0};
    localparam [127:0] LEN_BLOCK = {64'h0, 64'd192};          // 0 AAD, 24 B
    localparam [47:0]  CTR_LAST  = 48'hFFFF_FFFF_FFFE;        // never wraps

`ifdef PREGEN_PROPS
    (* anyconst *) reg [47:0]  fz_psw;
    (* anyconst *) reg [127:0] fz_h0, fz_h1, fz_h20, fz_h21, fz_h30, fz_h31, fz_l0, fz_l1;
`else
    wire [47:0]  fz_psw = 48'b0;
    wire [127:0] fz_h0 = 128'b0, fz_h1 = 128'b0, fz_h20 = 128'b0, fz_h21 = 128'b0,
                 fz_h30 = 128'b0, fz_h31 = 128'b0, fz_l0 = 128'b0, fz_l1 = 128'b0;
`endif

    // =========================================================================
    // PRNG and seed gate (as v1)
    // =========================================================================
    reg  seeded_r;
    wire prng_seed_load = seed_valid && (seed_data != 256'b0) && !seeded_r;
    assign seeded = seeded_r;

    always @(posedge clk or negedge rst_n)
        if (!rst_n)              seeded_r <= 1'b0;
        else if (prng_seed_load) seeded_r <= 1'b1;

    // A draw is rnd in a cycle with prng_adv high; the generator then steps.
    // 2026-12-09: AES-128-CTR (drbg_aes_ctr.v) instead of xoshiro256++ --
    // server 0's shares ARE raw draws, so the generator must be
    // cryptographic. It runs ahead into a buffer: a triple starts only when
    // all 5 of its draws are buffered (rnd_ok5), a boot draw waits for one.
    wire        prng_adv;
    wire [63:0] rnd;
    wire        rnd_ok, rnd_ok5;

    drbg_aes_ctr u_prng (
        .clk       (clk),
        .rst_n     (rst_n),
        .seed_valid(prng_seed_load),
        .seed_data (seed_data),
        .advance   (prng_adv),
        .rnd_out   (rnd),
        .avail1    (rnd_ok),
        .avail5    (rnd_ok5)
    );

    // =========================================================================
    // AES pipelines (one per server key). u_aes0's key is switched to K_boot
    // once at boot, for P_sw.
    // =========================================================================
    reg          aes0_use_kboot;
    reg  [127:0] kboot;
    wire [127:0] aes0_key = aes0_use_kboot ? kboot : key_s0;

    reg  [127:0] aes_in0, aes_in1;
    reg          aes_vin;
    wire [127:0] aes_out0, aes_out1;
    wire         aes_vout0, aes_vout1;

    // u_aes0: key-pipelined AES (aes128_pipe_kt): its key changes at boot
    // (K_boot, then key_s0); the vendor pipeline's combinational key expansion
    // would be a 49-LUT-level live path there. u_aes1's key is a constant
    // parameter, which synthesis folds, so it keeps the vendor pipeline.
    aes128_pipe_kt u_aes0 (
        .clk(clk), .rst_n(rst_n), .enable(1'b1),
        .plaintext(aes_in0), .key(aes0_key), .valid_in(aes_vin),
        .ciphertext(aes_out0), .valid_out(aes_vout0));

    aes128_encrypt_pipeline_fpga u_aes1 (
        .clk(clk), .rst_n(rst_n), .enable(1'b1),
        .plaintext(aes_in1), .key(key_s1), .valid_in(aes_vin),
        .ciphertext(aes_out1), .valid_out(aes_vout1));

    // =========================================================================
    // GF(2^128) multipliers, 2 per server (GHASH convention).
    //   Operand registers loaded at the end of cycle k -> result y valid
    //   from cycle k+3 (bmt_gfmul2: product register, then result register).
    // =========================================================================
    reg  [127:0] mA0_a, mA0_b, mB0_a, mB0_b, mA1_a, mA1_b, mB1_a, mB1_b;
    wire [127:0] mA0_y, mB0_y, mA1_y, mB1_y;

    bmt_gfmul2 u_mA0 (.clk(clk), .a(mA0_a), .b(mA0_b), .y(mA0_y));
    bmt_gfmul2 u_mB0 (.clk(clk), .a(mB0_a), .b(mB0_b), .y(mB0_y));
    bmt_gfmul2 u_mA1 (.clk(clk), .a(mA1_a), .b(mA1_b), .y(mA1_y));
    bmt_gfmul2 u_mB1 (.clk(clk), .a(mB1_a), .b(mB1_b), .y(mB1_y));

    // =========================================================================
    // Per-server FIFOs (register-based, as v1)
    // =========================================================================
    reg [95:0]  fifo_iv_s0  [0:FIFO_DEPTH-1];
    reg [127:0] fifo_ct0_s0 [0:FIFO_DEPTH-1];
    reg [127:0] fifo_ct1_s0 [0:FIFO_DEPTH-1];
    reg [127:0] fifo_tag_s0 [0:FIFO_DEPTH-1];
    reg [PTRW-1:0] wr_ptr_s0, rd_ptr_s0;
    reg [CNTW-1:0] count_s0;

    reg [95:0]  fifo_iv_s1  [0:FIFO_DEPTH-1];
    reg [127:0] fifo_ct0_s1 [0:FIFO_DEPTH-1];
    reg [127:0] fifo_ct1_s1 [0:FIFO_DEPTH-1];
    reg [127:0] fifo_tag_s1 [0:FIFO_DEPTH-1];
    reg [PTRW-1:0] wr_ptr_s1, rd_ptr_s1;
    reg [CNTW-1:0] count_s1;

    assign fifo_count_s0 = count_s0;
    assign fifo_count_s1 = count_s1;

    assign pop_iv_s0  = fifo_iv_s0[rd_ptr_s0];
    assign pop_ct0_s0 = fifo_ct0_s0[rd_ptr_s0];
    assign pop_ct1_s0 = fifo_ct1_s0[rd_ptr_s0];
    assign pop_tag_s0 = fifo_tag_s0[rd_ptr_s0];
    assign pop_valid_s0 = (count_s0 != 0);

    assign pop_iv_s1  = fifo_iv_s1[rd_ptr_s1];
    assign pop_ct0_s1 = fifo_ct0_s1[rd_ptr_s1];
    assign pop_ct1_s1 = fifo_ct1_s1[rd_ptr_s1];
    assign pop_tag_s1 = fifo_tag_s1[rd_ptr_s1];
    assign pop_valid_s1 = (count_s1 != 0);

    // Kept for observability (v1 names).
    wire both_full = (count_s0 == FIFO_DEPTH) && (count_s1 == FIFO_DEPTH);
    wire any_full  = (count_s0 == FIFO_DEPTH) || (count_s1 == FIFO_DEPTH);

    // =========================================================================
    // Boot sequence
    // =========================================================================
    localparam [3:0]
        B_WAIT_SEED = 4'd0,  // until seeded_r
        B_KB0       = 4'd1,  // draw K_boot[127:64]
        B_KB1       = 4'd2,  // draw K_boot[63:0]
        B_KSET      = 4'd3,  // u_aes0 key = K_boot; let round keys settle
        B_SEND0     = 4'd4,  // u_aes0(K_boot, 0) -> P_sw ; u_aes1(key_s1, 0) -> H1
        B_WAIT0     = 4'd5,
        B_KRESET    = 4'd6,  // u_aes0 key = key_s0; settle
        B_SEND1     = 4'd7,  // u_aes0(key_s0, 0) -> H0
        B_WAIT1     = 4'd8,
        B_SQ        = 4'd9,  // issue H*H and L*H
        B_SQW       = 4'd10,
        B_CUBE      = 4'd11, // issue H^2*H
        B_CUBEW     = 4'd12,
        B_RUN       = 4'd13; // generation enabled

    reg [3:0]   boot;
    reg [1:0]   bwait;
    reg [47:0]  p_sw;
    reg [127:0] h_s0, h_s1, h2_s0, h2_s1, h3_s0, h3_s1, lh_s0, lh_s1;
    wire        run = (boot == B_RUN);

    // =========================================================================
    // Draw stage: 5 draws per triple
    // =========================================================================
    reg  [2:0]  dcnt;                 // index of the next draw
    reg         drawing;              // inside a triple's draws (dcnt 1..4)
    reg  [63:0] d_a, d_b, d_s0a, d_s0b;
    reg  [47:0] ctr;
    reg  [3:0]  inflight;             // triples started, not yet pushed

    // room for one more triple in BOTH FIFOs, counting those in flight
    wire [CNTW+3:0] need0 = count_s0 + inflight;
    wire [CNTW+3:0] need1 = count_s1 + inflight;
    wire room = (need0 < FIFO_DEPTH) && (need1 < FIFO_DEPTH);
    wire start_triple = run && seeded_r && !drawing && room && (ctr != CTR_LAST) && rnd_ok5;
    wire draw_now     = start_triple || drawing;

    // the PRNG steps on every boot draw and every triple draw
    assign prng_adv = draw_now || (((boot == B_KB0) || (boot == B_KB1)) && rnd_ok);

    // triple complete (5th draw, s0_c = rnd) this cycle
    wire        t_done = drawing && (dcnt == 3'd4);
    wire [63:0] t_c    = d_a & d_b;

    // =========================================================================
    // Injection and in-flight plaintext queue
    // =========================================================================
    reg  [1:0]   inj;                 // 0 idle; 1..3: inject IV || inj
    reg  [95:0]  inj_iv;

    // depth 4 >= triples between "complete" and their last AES output (3)
    reg  [95:0]  q_iv   [0:3];
    reg  [127:0] q_p0_0 [0:3], q_p1_0 [0:3], q_p0_1 [0:3], q_p1_1 [0:3];
    reg  [1:0]   q_wp, q_rp;

    // =========================================================================
    // AES output capture -> GHASH -> push
    // =========================================================================
    reg  [1:0]   oidx;                // next AES output: 0 E(J0), 1 KS0, 2 KS1
    reg  [127:0] ej0_0, ej0_1, c0_0, c0_1;

    // E1: C0, C1, E(J0), IV of both servers; the multiplies are issued here.
    // E2..E4 carry them while the multipliers work; result valid at E4.
    reg          e1_v, e2_v, e3_v, e4_v;
    reg  [95:0]  e1_iv, e2_iv, e3_iv, e4_iv;
    reg  [127:0] e1_c0_0, e1_c1_0, e1_ej0_0, e1_c0_1, e1_c1_1, e1_ej0_1;
    reg  [127:0] e2_c0_0, e2_c1_0, e2_ej0_0, e2_c0_1, e2_c1_1, e2_ej0_1;
    reg  [127:0] e3_c0_0, e3_c1_0, e3_ej0_0, e3_c0_1, e3_c1_1, e3_ej0_1;
    reg  [127:0] e4_c0_0, e4_c1_0, e4_ej0_0, e4_c0_1, e4_c1_1, e4_ej0_1;

    assign gcm_h_s0 = h_s0;
    assign gcm_h_s1 = h_s1;

    wire [127:0] tag_0 = mA0_y ^ mB0_y ^ lh_s0 ^ e4_ej0_0;
    wire [127:0] tag_1 = mA1_y ^ mB1_y ^ lh_s1 ^ e4_ej0_1;
    wire         push  = e4_v;

    wire pop0 = pop_s0 && (count_s0 != 0);
    wire pop1 = pop_s1 && (count_s1 != 0);

    integer qi;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            boot <= FORMAL_SKIP_BOOT ? B_RUN : B_WAIT_SEED; bwait <= 2'd0;
            kboot <= 128'b0; aes0_use_kboot <= 1'b0;
            p_sw  <= FORMAL_SKIP_BOOT ? fz_psw : 48'b0;
            h_s0  <= FORMAL_SKIP_BOOT ? fz_h0  : 128'b0; h_s1  <= FORMAL_SKIP_BOOT ? fz_h1  : 128'b0;
            h2_s0 <= FORMAL_SKIP_BOOT ? fz_h20 : 128'b0; h2_s1 <= FORMAL_SKIP_BOOT ? fz_h21 : 128'b0;
            h3_s0 <= FORMAL_SKIP_BOOT ? fz_h30 : 128'b0; h3_s1 <= FORMAL_SKIP_BOOT ? fz_h31 : 128'b0;
            lh_s0 <= FORMAL_SKIP_BOOT ? fz_l0  : 128'b0; lh_s1 <= FORMAL_SKIP_BOOT ? fz_l1  : 128'b0;
            dcnt <= 3'd0; drawing <= 1'b0;
            d_a <= 64'b0; d_b <= 64'b0; d_s0a <= 64'b0; d_s0b <= 64'b0;
            ctr <= 48'b0; inflight <= 4'd0;
            inj <= 2'd0; inj_iv <= 96'b0;
            aes_in0 <= 128'b0; aes_in1 <= 128'b0; aes_vin <= 1'b0;
            q_wp <= 2'd0; q_rp <= 2'd0;
            for (qi = 0; qi < 4; qi = qi + 1) begin
                q_iv[qi] <= 96'b0;
                q_p0_0[qi] <= 128'b0; q_p1_0[qi] <= 128'b0;
                q_p0_1[qi] <= 128'b0; q_p1_1[qi] <= 128'b0;
            end
            oidx <= 2'd0;
            ej0_0 <= 128'b0; ej0_1 <= 128'b0; c0_0 <= 128'b0; c0_1 <= 128'b0;
            e1_v <= 1'b0; e2_v <= 1'b0; e3_v <= 1'b0; e4_v <= 1'b0;
            e1_iv <= 96'b0; e2_iv <= 96'b0; e3_iv <= 96'b0; e4_iv <= 96'b0;
            e1_c0_0 <= 128'b0; e1_c1_0 <= 128'b0; e1_ej0_0 <= 128'b0;
            e1_c0_1 <= 128'b0; e1_c1_1 <= 128'b0; e1_ej0_1 <= 128'b0;
            e2_c0_0 <= 128'b0; e2_c1_0 <= 128'b0; e2_ej0_0 <= 128'b0;
            e2_c0_1 <= 128'b0; e2_c1_1 <= 128'b0; e2_ej0_1 <= 128'b0;
            e3_c0_0 <= 128'b0; e3_c1_0 <= 128'b0; e3_ej0_0 <= 128'b0;
            e3_c0_1 <= 128'b0; e3_c1_1 <= 128'b0; e3_ej0_1 <= 128'b0;
            e4_c0_0 <= 128'b0; e4_c1_0 <= 128'b0; e4_ej0_0 <= 128'b0;
            e4_c0_1 <= 128'b0; e4_c1_1 <= 128'b0; e4_ej0_1 <= 128'b0;
            mA0_a <= 128'b0; mA0_b <= 128'b0; mB0_a <= 128'b0; mB0_b <= 128'b0;
            mA1_a <= 128'b0; mA1_b <= 128'b0; mB1_a <= 128'b0; mB1_b <= 128'b0;
            wr_ptr_s0 <= 0; rd_ptr_s0 <= 0; count_s0 <= 0;
            wr_ptr_s1 <= 0; rd_ptr_s1 <= 0; count_s1 <= 0;
        end else begin
            aes_vin <= 1'b0;

            // ---------------- boot ----------------
            case (boot)
                B_WAIT_SEED: if (seeded_r) boot <= B_KB0;
                B_KB0: if (rnd_ok) begin kboot[127:64] <= rnd; boot <= B_KB1; end
                B_KB1: if (rnd_ok) begin
                    kboot[63:0] <= rnd; aes0_use_kboot <= 1'b1;
                    bwait <= 2'd3; boot <= B_KSET;
                end
                B_KSET: if (bwait == 0) boot <= B_SEND0; else bwait <= bwait - 1'b1;
                B_SEND0: begin
                    aes_in0 <= 128'b0; aes_in1 <= 128'b0; aes_vin <= 1'b1;
                    boot <= B_WAIT0;
                end
                B_WAIT0: if (aes_vout0) begin
                    p_sw <= aes_out0[127:80];
                    h_s1 <= aes_out1;
                    aes0_use_kboot <= 1'b0;
                    bwait <= 2'd3; boot <= B_KRESET;
                end
                B_KRESET: if (bwait == 0) boot <= B_SEND1; else bwait <= bwait - 1'b1;
                B_SEND1: begin
                    aes_in0 <= 128'b0; aes_in1 <= 128'b0; aes_vin <= 1'b1;
                    boot <= B_WAIT1;
                end
                B_WAIT1: if (aes_vout0) begin
                    h_s0 <= aes_out0;
                    boot <= B_SQ;
                end
                B_SQ: begin     // A: H*H, B: L*H
                    mA0_a <= h_s0; mA0_b <= h_s0; mB0_a <= LEN_BLOCK; mB0_b <= h_s0;
                    mA1_a <= h_s1; mA1_b <= h_s1; mB1_a <= LEN_BLOCK; mB1_b <= h_s1;
                    bwait <= 2'd2; boot <= B_SQW;
                end
                B_SQW: if (bwait == 0) begin
                    h2_s0 <= mA0_y; lh_s0 <= mB0_y; h2_s1 <= mA1_y; lh_s1 <= mB1_y;
                    boot <= B_CUBE;
                end else bwait <= bwait - 1'b1;
                B_CUBE: begin   // A: H^2*H
                    mA0_a <= h2_s0; mA0_b <= h_s0; mA1_a <= h2_s1; mA1_b <= h_s1;
                    bwait <= 2'd2; boot <= B_CUBEW;
                end
                B_CUBEW: if (bwait == 0) begin
                    h3_s0 <= mA0_y; h3_s1 <= mA1_y;
                    boot <= B_RUN;
                end else bwait <= bwait - 1'b1;
                default: ;      // B_RUN: stay
            endcase

            // ---------------- draw ----------------
            if (draw_now) begin
                case (dcnt)
                    3'd0: d_a   <= rnd;
                    3'd1: d_b   <= rnd;
                    3'd2: d_s0a <= rnd;
                    3'd3: d_s0b <= rnd;
                    default: ;                 // 4: s0_c = rnd, used below
                endcase
                dcnt    <= (dcnt == 3'd4) ? 3'd0 : dcnt + 3'd1;
                drawing <= (dcnt != 3'd4);
            end

            // ---------------- triple complete: queue + start injection ------
            if (t_done) begin
                q_iv[q_wp]   <= {p_sw, ctr};
                q_p0_0[q_wp] <= {d_s0a, d_s0b};
                q_p1_0[q_wp] <= {rnd, 64'h0};
                q_p0_1[q_wp] <= {d_s0a ^ d_a, d_s0b ^ d_b};
                q_p1_1[q_wp] <= {rnd ^ t_c, 64'h0};
                q_wp   <= q_wp + 2'd1;
                inj_iv <= {p_sw, ctr};
                inj    <= 2'd1;
                ctr    <= ctr + 48'd1;
            end else if (inj != 2'd0) begin
                inj <= (inj == 2'd3) ? 2'd0 : inj + 2'd1;
            end

            if (inj != 2'd0) begin
                aes_in0 <= {inj_iv, 30'd0, inj};   // IV || 1, 2, 3
                aes_in1 <= {inj_iv, 30'd0, inj};
                aes_vin <= 1'b1;
            end

            // ---------------- AES outputs (run phase) ----------------
            e1_v <= 1'b0;
            if (run && aes_vout0) begin
                case (oidx)
                    2'd0: begin ej0_0 <= aes_out0; ej0_1 <= aes_out1; oidx <= 2'd1; end
                    2'd1: begin
                        c0_0 <= q_p0_0[q_rp] ^ aes_out0;
                        c0_1 <= q_p0_1[q_rp] ^ aes_out1;
                        oidx <= 2'd2;
                    end
                    default: begin
                        e1_v     <= 1'b1;
                        e1_iv    <= q_iv[q_rp];
                        e1_c0_0  <= c0_0;  e1_c0_1 <= c0_1;
                        e1_c1_0  <= (q_p1_0[q_rp] ^ aes_out0) & MASK_8B;
                        e1_c1_1  <= (q_p1_1[q_rp] ^ aes_out1) & MASK_8B;
                        e1_ej0_0 <= ej0_0; e1_ej0_1 <= ej0_1;
                        q_rp     <= q_rp + 2'd1;
                        oidx     <= 2'd0;
                    end
                endcase
            end

            // ---------------- GHASH: issue at E1, result at E4 ----------------
            if (run && e1_v) begin
                mA0_a <= e1_c0_0; mA0_b <= h3_s0; mB0_a <= e1_c1_0; mB0_b <= h2_s0;
                mA1_a <= e1_c0_1; mA1_b <= h3_s1; mB1_a <= e1_c1_1; mB1_b <= h2_s1;
            end
            e2_v <= e1_v; e3_v <= e2_v; e4_v <= e3_v;
            e2_iv <= e1_iv; e3_iv <= e2_iv; e4_iv <= e3_iv;
            e2_c0_0 <= e1_c0_0; e2_c1_0 <= e1_c1_0; e2_ej0_0 <= e1_ej0_0;
            e2_c0_1 <= e1_c0_1; e2_c1_1 <= e1_c1_1; e2_ej0_1 <= e1_ej0_1;
            e3_c0_0 <= e2_c0_0; e3_c1_0 <= e2_c1_0; e3_ej0_0 <= e2_ej0_0;
            e3_c0_1 <= e2_c0_1; e3_c1_1 <= e2_c1_1; e3_ej0_1 <= e2_ej0_1;
            e4_c0_0 <= e3_c0_0; e4_c1_0 <= e3_c1_0; e4_ej0_0 <= e3_ej0_0;
            e4_c0_1 <= e3_c0_1; e4_c1_1 <= e3_c1_1; e4_ej0_1 <= e3_ej0_1;

            // ---------------- push (both FIFOs, same cycle) ----------------
            if (push) begin
                fifo_iv_s0[wr_ptr_s0]  <= e4_iv;
                fifo_ct0_s0[wr_ptr_s0] <= e4_c0_0;
                fifo_ct1_s0[wr_ptr_s0] <= e4_c1_0;
                fifo_tag_s0[wr_ptr_s0] <= tag_0;
                wr_ptr_s0 <= (wr_ptr_s0 == FIFO_DEPTH-1) ? 0 : wr_ptr_s0 + 1;
                fifo_iv_s1[wr_ptr_s1]  <= e4_iv;
                fifo_ct0_s1[wr_ptr_s1] <= e4_c0_1;
                fifo_ct1_s1[wr_ptr_s1] <= e4_c1_1;
                fifo_tag_s1[wr_ptr_s1] <= tag_1;
                wr_ptr_s1 <= (wr_ptr_s1 == FIFO_DEPTH-1) ? 0 : wr_ptr_s1 + 1;
            end
            if (pop0) rd_ptr_s0 <= (rd_ptr_s0 == FIFO_DEPTH-1) ? 0 : rd_ptr_s0 + 1;
            if (pop1) rd_ptr_s1 <= (rd_ptr_s1 == FIFO_DEPTH-1) ? 0 : rd_ptr_s1 + 1;
            count_s0 <= count_s0 + (push ? 1'b1 : 1'b0) - (pop0 ? 1'b1 : 1'b0);
            count_s1 <= count_s1 + (push ? 1'b1 : 1'b0) - (pop1 ? 1'b1 : 1'b0);

            // credits: +1 when a triple starts, -1 when it is pushed
            inflight <= inflight + (start_triple ? 4'd1 : 4'd0) - (push ? 4'd1 : 4'd0);
        end
    end

// ---------------------------------------------------------------------------
// Formal properties: formal/step2/pregen (own define, so flows that read this
// file with -formal are unaffected). Vivado never defines it.
// ---------------------------------------------------------------------------
`ifdef PREGEN_PROPS
`include "bmt_pregen_props.vh"
`endif

endmodule
