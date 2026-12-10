`timescale 1ns / 1ps
// ============================================================================
// pilot_siv_tag.v -- streaming request/response tag engine (25G step 3,
// PROTOCOL_v2.md 3.1): the AES-128-GCM-SIV tag (RFC 8452) with an EMPTY
// plaintext and the fixed nonce 0^96, over
//     A = PH || frame[14 .. X-1]          (X = tag offset, len(A) = X)
//     PH = 0^8 || dir || rank || 0^4      (dir 1 request, 2 response)
// so A's 16-byte block j is frame bytes 16j..16j+15 with bytes 0..13 of the
// frame replaced by PH.
//
//   S   = POLYVAL(H, A || 0-pad || LE64(8X) || LE64(0));  S[15] &= 0x7F
//   tag = AES-128(K_enc, S)
//
// POLYVAL is computed as GHASH in the byte-reversed domain (RFC 8452
// appendix A): POLYVAL(H, X_1..X_m) = rev(GHASH(Hg, rev(X_1)..rev(X_m))),
// Hg = mulX_GHASH(rev(H)). Because X is given at the start, block j's GHASH
// weight Hg^(m-j) (m = blocks incl. the length block) is known when the block
// arrives: each 512-bit beat's 4 blocks are 4 independent multiplies by
// table powers, XOR-accumulated. No multiplier feedback, one beat per cycle.
//
// KEYS: kid = {is_response, server}: 0 K_req_0, 1 K_req_1, 2 K_rsp_0,
// 3 K_rsp_1 (key-generating keys, from MAC_KEY_Si). At boot, for each key:
// H, K_enc (RFC 8452 4, nonce 0) on the AES pipeline, Hg, and the power
// table Hg^1 .. Hg^NPOW. `ready` rises when done (~6.5 k cycles).
//
// FRAME PROTOCOL (one frame at a time):
//   start (1 cycle, ready && !busy): kid, len = X (14 <= X <= MAXLEN)
//   beats: beat_valid with beat_data = frame bytes 64k .. 64k+63 for
//          k = 0, 1, ..., ceil(X/64)-1 in order (byte 0 in [511:504]); gaps
//          allowed; bytes at or past X are ignored (the tag itself may be in
//          the last beat). Beat 0 may arrive in the start cycle.
//   tag_valid pulses with `tag` a fixed TAG_LAT cycles after the last beat.
// ============================================================================
module pilot_siv_tag #(
    parameter integer MAXLEN = 8176,                  // max X (bytes)
    // FORMAL ONLY: start in B_DONE with arbitrary (uninitialised) kenc / hg /
    // power tables, so the frame datapath is proven for ANY table contents
    // without unrolling the ~8 k-cycle boot. Always 0 in the design.
    parameter integer FORMAL_SKIP_BOOT = 0
) (
    input  wire         clk,
    input  wire         rst_n,
    input  wire [127:0] kgk0, kgk1, kgk2, kgk3,       // by kid
    output wire         ready,
    output wire         busy,
    input  wire         start,
    input  wire [1:0]   kid,
    input  wire [13:0]  len,
    input  wire         beat_valid,
    input  wire [511:0] beat_data,
    output reg          tag_valid,
    output reg  [127:0] tag
);
    localparam integer NBLK = (MAXLEN + 15) / 16;     // max data blocks
    localparam integer NPOW = NBLK + 1;               // powers Hg^1..Hg^NPOW
    localparam integer PW   = $clog2(NPOW + 1);
    localparam [127:0] R_GH = {8'hE1, 120'h0};

    // ---- helpers ------------------------------------------------------------
    function [127:0] rev16;                           // ByteReverse(16 bytes)
        input [127:0] x; integer q;
        begin for (q = 0; q < 16; q = q + 1) rev16[8*q +: 8] = x[127 - 8*q -: 8]; end
    endfunction
    function [127:0] mulx_gh;                         // mulX_GHASH
        input [127:0] v;
        begin mulx_gh = v[0] ? ((v >> 1) ^ R_GH) : (v >> 1); end
    endfunction

    // ---- AES pipeline (boot: key-generating keys; frames: K_enc[kid]) -------
    reg  [127:0] aes_key, aes_in;
    reg          aes_vin;
    wire [127:0] aes_out;
    wire         aes_vout;
    // key-pipelined AES (aes128_pipe_kt): the key changes per frame and per
    // boot key, so the vendor pipeline's combinational key expansion (49 LUT
    // levels) would be a live path.
    aes128_pipe_kt u_aes (
        .clk(clk), .rst_n(rst_n), .enable(1'b1), .plaintext(aes_in),
        .key(aes_key), .valid_in(aes_vin), .ciphertext(aes_out), .valid_out(aes_vout));

    // ---- multipliers: 4 lanes + 1 (length term / boot powers) --------------
    reg  [127:0] ma [0:4], mb [0:4];
    wire [127:0] my [0:4];
    genvar gl;
    generate for (gl = 0; gl < 5; gl = gl + 1) begin : g_mul
        bmt_gfmul2 u_m (.clk(clk), .a(ma[gl]), .b(mb[gl]), .y(my[gl]));
    end endgenerate

    // ---- per-key constants and the power table -------------------------------
    reg [127:0] kenc [0:3];
    reg [127:0] hg   [0:3];
`ifdef FORMAL
    reg [127:0] ptab [0:4*NPOW-1];                    // Hg_k^(e) at k*NPOW + e-1
`else
    // Synthesis / simulation (2026-12-09): one copy of the power table PER
    // LANE (g_ptab below), each with one write port (the boot) and one read
    // port (that lane's stage-2 read) -- a simple dual-port block RAM. The
    // single table had 4 lane reads plus the length-term read, which no RAM
    // offers: Vivado could neither map it (Synth 8-3391) nor dissolve its
    // 2048 x 128 bits into registers. The length term's power is Hg^1 =
    // hg[kid], which the boot writes with the same value as the table entry.
    // The proofs (FORMAL) keep the single table; tag_sim checks the copies.
    reg          pt_we;
    reg [PW+1:0] pt_wa;
    reg [127:0]  pt_wd;
`endif

    // =========================================================================
    // Boot
    // =========================================================================
    localparam [3:0] B_KEY = 0, B_SET = 1, B_SEND = 2, B_WAIT = 3, B_HG = 4,
                     B_P_ISSUE = 5, B_P_WAIT = 6, B_NEXT = 7, B_DONE = 8;
    reg [3:0]  bst;
    reg [1:0]  bk;                                    // key being prepared
    reg [2:0]  bcnt;                                  // blocks sent / received
    reg [1:0]  bwait;
    reg [127:0] bh;                                   // H of key bk
    reg [PW-1:0] be;                                  // power being made
    reg [127:0] bcur;                                 // Hg^be
    assign ready = (bst == B_DONE);

    function [127:0] kgk_of; input [1:0] k;
        kgk_of = (k == 2'd0) ? kgk0 : (k == 2'd1) ? kgk1 : (k == 2'd2) ? kgk2 : kgk3;
    endfunction

    // =========================================================================
    // Frame datapath
    // =========================================================================
    reg          f_busy;                              // frame in progress
    reg  [1:0]   f_kid;
    reg  [13:0]  f_len;
    reg  [9:0]   f_nblk;                              // ceil(X/16)
    reg  [7:0]   f_nbeat;                             // ceil(X/64)
    reg  [7:0]   f_beat;                              // next beat index
    assign busy = f_busy;

    // the frame being started or running: parameters seen this cycle
    wire [13:0]  c_len   = start ? len : f_len;
    wire [1:0]   c_kid   = start ? kid : f_kid;
    wire [9:0]   c_nblk  = start ? (len + 14'd15) >> 4 : f_nblk;
    wire [7:0]   c_nbeat = start ? (len + 14'd63) >> 6 : f_nbeat;
    wire [7:0]   c_beat  = start ? 8'd0 : f_beat;
    wire         take    = beat_valid && (start || f_busy);
    wire         last    = take && (c_beat == c_nbeat - 8'd1);

    // stage 1: masked, PH-substituted, byte-reversed blocks; table addresses
    reg  [511:0] blk_m;
    integer bi;
    always @(*) begin
        for (bi = 0; bi < 64; bi = bi + 1) begin
            if ({c_beat, 6'd0} + bi >= c_len)
                blk_m[511 - 8*bi -: 8] = 8'h00;                        // past X
            else if (c_beat == 8'd0 && bi < 14)
                blk_m[511 - 8*bi -: 8] = (bi == 8)  ? (c_kid[1] ? 8'h02 : 8'h01)
                                       : (bi == 9)  ? {7'd0, c_kid[0]}
                                       : 8'h00;                         // PH
            else
                blk_m[511 - 8*bi -: 8] = beat_data[511 - 8*bi -: 8];
        end
    end

    reg  [127:0] s1_blk  [0:3];
    reg  [3:0]   s1_v;
    reg  [PW+1:0] s1_addr [0:3];
    reg          s1_last;
    reg  [127:0] s2_blk  [0:3];
`ifdef FORMAL
    reg  [127:0] s2_pw   [0:3];
`define S2PW(i) s2_pw[i]
`else
    wire [511:0] s2_pw_flat;                          // lane i at [128*i +: 128]
`define S2PW(i) s2_pw_flat[128*(i) +: 128]
`endif
    reg  [3:0]   s2_v;
    reg          s2_last;
    reg  [3:0]   s3_v, s4_v, s5_v;
    reg          s3_last, s4_last, s5_last;
    reg  [127:0] acc;
    reg          len_v1, len_v2, len_v3, len_v4, len_v5;
    reg          fin;                                 // S ready for AES
    reg  [2:0]   fin_q;                               // tag AES in flight

`ifndef FORMAL
    // per-lane power-table copies (see ptab above): write = boot, read =
    // this lane's stage-2 power, registered as the RAM's output
    genvar gp;
    generate for (gp = 0; gp < 4; gp = gp + 1) begin : g_ptab
        (* ram_style = "block" *) reg [127:0] mem [0:4*NPOW-1];
        reg [127:0] rd;
        always @(posedge clk) begin
            if (pt_we) mem[pt_wa] <= pt_wd;
            rd <= mem[s1_addr[gp]];
        end
        assign s2_pw_flat[128*gp +: 128] = rd;
    end endgenerate
`endif

    integer li;
    // block j = 4*beat + lane (0-based); weight Hg^(nblk - j + 1); length block Hg^1
    function [PW+1:0] paddr; input [1:0] k; input [9:0] e;
        paddr = k * NPOW + e - 1;
    endfunction

    // =========================================================================
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            bst <= FORMAL_SKIP_BOOT ? B_DONE : B_KEY; bk <= 2'd0; bcnt <= 3'd0; bwait <= 2'd0;
            bh <= 128'b0; be <= 0; bcur <= 128'b0;
            aes_key <= 128'b0; aes_in <= 128'b0; aes_vin <= 1'b0;
`ifndef FORMAL
            pt_we <= 1'b0; pt_wa <= {(PW+2){1'b0}}; pt_wd <= 128'b0;
`endif
            f_busy <= 1'b0; f_kid <= 2'd0; f_len <= 14'd0; f_nblk <= 10'd0;
            f_nbeat <= 8'd0; f_beat <= 8'd0;
            s1_v <= 4'd0; s2_v <= 4'd0; s3_v <= 4'd0; s4_v <= 4'd0; s5_v <= 4'd0;
            s1_last <= 1'b0; s2_last <= 1'b0; s3_last <= 1'b0; s4_last <= 1'b0; s5_last <= 1'b0;
            len_v1 <= 1'b0; len_v2 <= 1'b0; len_v3 <= 1'b0; len_v4 <= 1'b0; len_v5 <= 1'b0;
            acc <= 128'b0; fin <= 1'b0; fin_q <= 3'd0;
            tag_valid <= 1'b0; tag <= 128'b0;
            for (li = 0; li < 5; li = li + 1) begin ma[li] <= 128'b0; mb[li] <= 128'b0; end
        end else begin
            aes_vin   <= 1'b0;
            tag_valid <= 1'b0;
`ifndef FORMAL
            pt_we     <= 1'b0;
`endif

            // ------------------------------ boot ------------------------------
            case (bst)
                B_KEY: begin aes_key <= kgk_of(bk); bwait <= 2'd3; bcnt <= 3'd0; bst <= B_SET; end
                B_SET: if (bwait == 0) bst <= B_SEND; else bwait <= bwait - 1'b1;
                B_SEND: begin                       // AES(K, LE32(c) || 0^96), c = 0..3
                    aes_in  <= {5'd0, bcnt, 120'd0};
                    aes_vin <= 1'b1;
                    if (bcnt == 3'd3) begin bcnt <= 3'd0; bst <= B_WAIT; end
                    else bcnt <= bcnt + 3'd1;
                end
                B_WAIT: if (aes_vout) begin         // first 8 bytes of each
                    case (bcnt)
                        3'd0: bh[127:64]          <= aes_out[127:64];
                        3'd1: bh[63:0]            <= aes_out[127:64];
                        3'd2: kenc[bk][127:64]    <= aes_out[127:64];
                        default: kenc[bk][63:0]   <= aes_out[127:64];
                    endcase
                    if (bcnt == 3'd3) bst <= B_HG;
                    bcnt <= bcnt + 3'd1;
                end
                B_HG: begin
                    hg[bk] <= mulx_gh(rev16(bh));
                    bcur   <= mulx_gh(rev16(bh));
`ifdef FORMAL
                    ptab[bk * NPOW] <= mulx_gh(rev16(bh));
`else
                    pt_we <= 1'b1; pt_wa <= bk * NPOW; pt_wd <= mulx_gh(rev16(bh));
`endif
                    be     <= 1;
                    bst    <= B_P_ISSUE;
                end
                B_P_ISSUE: begin                    // Hg^(be+1) = Hg^be * Hg
                    ma[4] <= bcur; mb[4] <= hg[bk];
                    bwait <= 2'd2; bst <= B_P_WAIT;
                end
                B_P_WAIT: if (bwait == 0) begin
`ifdef FORMAL
                    ptab[bk * NPOW + be] <= my[4];
`else
                    pt_we <= 1'b1; pt_wa <= bk * NPOW + be; pt_wd <= my[4];
`endif
                    bcur <= my[4];
                    if (be == NPOW - 1) bst <= B_NEXT;
                    else begin be <= be + 1'b1; bst <= B_P_ISSUE; end
                end else bwait <= bwait - 1'b1;
                B_NEXT: begin
                    if (bk == 2'd3) bst <= B_DONE;
                    else begin bk <= bk + 2'd1; bst <= B_KEY; end
                end
                default: ;                          // B_DONE
            endcase

            // ------------------------------ frames ----------------------------
            if (start && ready && !f_busy) begin
                f_busy  <= 1'b1;
                f_kid   <= kid; f_len <= len;
                f_nblk  <= (len + 14'd15) >> 4;
                f_nbeat <= (len + 14'd63) >> 6;
                f_beat  <= 8'd0;
                aes_key <= kenc[kid];               // held until this tag is out
                // length block (GHASH domain {0, 8X}) * Hg^1
`ifdef FORMAL
                ma[4] <= {64'd0, 47'd0, len, 3'b000}; mb[4] <= ptab[kid * NPOW];
`else
                ma[4] <= {64'd0, 47'd0, len, 3'b000}; mb[4] <= hg[kid];
`endif
            end
            len_v1 <= start && ready && !f_busy;
            len_v2 <= len_v1; len_v3 <= len_v2;

            // stage 1
            s1_v <= 4'd0; s1_last <= 1'b0;
            if (take && ready) begin
                for (li = 0; li < 4; li = li + 1) begin
                    s1_blk[li]  <= rev16(blk_m[511 - 128*li -: 128]);
                    s1_v[li]    <= ({c_beat, 2'd0} + li) < c_nblk;
                    s1_addr[li] <= paddr(c_kid, c_nblk - ({c_beat, 2'd0} + li) + 10'd1);
                end
                s1_last <= last;
                f_beat  <= c_beat + 8'd1;
            end
            // stage 2: power read
            for (li = 0; li < 4; li = li + 1) begin
                s2_blk[li] <= s1_blk[li];
`ifdef FORMAL
                s2_pw[li]  <= ptab[s1_addr[li]];
`endif
            end
            s2_v <= s1_v; s2_last <= s1_last;
            // stage 3: multiply issue (operand registers)
            for (li = 0; li < 4; li = li + 1) begin
                if (s2_v[li]) begin ma[li] <= s2_blk[li]; mb[li] <= `S2PW(li); end
            end
            s3_v <= s2_v; s3_last <= s2_last;
            s4_v <= s3_v; s4_last <= s3_last;
            s5_v <= s4_v; s5_last <= s4_last;
            // stage 6: accumulate (products valid 3 cycles after s3)
            begin : accum
                reg [127:0] x;
                x = (start && ready && !f_busy) ? 128'b0 : acc;    // new frame
                for (li = 0; li < 4; li = li + 1) if (s5_v[li]) x = x ^ my[li];
                if (len_v3) x = x ^ my[4];
                acc <= x;
            end
            // finish: after the last beat's products are in
            fin <= s5_last;
            if (fin) begin
                // S = rev(Sg) with S byte 15 bit 7 (= Sg bit 127) cleared
                aes_in  <= rev16({1'b0, acc[126:0]});
                aes_vin <= 1'b1;
                fin_q   <= 3'd1;
            end
            if (fin_q != 3'd0 && aes_vout) begin
                tag       <= aes_out;
                tag_valid <= 1'b1;
                fin_q     <= 3'd0;
                f_busy    <= 1'b0;
            end
        end
    end

`ifdef SIV_PROPS
`include "pilot_siv_tag_props.vh"
`endif

endmodule
