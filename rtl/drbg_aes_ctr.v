`timescale 1ns / 1ps
// ============================================================================
// drbg_aes_ctr.v -- AES-128 in counter mode as the triple generator's random
// source (replaces prng_xoshiro256pp, 2026-12-09).
//
// Why: server 0's share of every triple is three raw generator outputs
// (bmt_pregen: draws s0_a, s0_b, s0_c), so a server sees 192 of every 320
// generator bits. xoshiro256++ is not a cryptographic generator; from enough
// outputs its state, and with it the other server's shares, can be
// recovered. AES-CTR output is indistinguishable from random without the key.
//
//   seed_data[255:128]  AES key  K
//   seed_data[127:64]   counter block, high half (fixed)
//   seed_data[63:0]     counter block, low half: start value, +1 per block
//   block j = AES_K(seed_data[127:64] || (seed_data[63:0] + j))
//   draws: block 0 bits 127..64, block 0 bits 63..0, block 1 bits 127..64, ...
// The seed must be fresh, secret random data on every boot (as before).
// 2^64 blocks per seed; bmt_pregen stops long before (48-bit triple counter).
//
// Interface as prng_xoshiro256pp (seed_valid loads, advance steps, rnd_out
// is the current draw) plus availability: the AES pipeline (11 cycles) runs
// ahead into a 16-block buffer, avail5 = at least 5 draws buffered (one
// whole triple), avail1 = at least one. Production is up to 2 draws per
// cycle, consumption at most 1, so after the first fill the buffer does not
// run dry; the consumer still checks.
// ============================================================================
module drbg_aes_ctr (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         seed_valid,
    input  wire [255:0] seed_data,
    input  wire         advance,
    output wire [63:0]  rnd_out,
    output wire         avail1,
    output wire         avail5
);
    localparam integer D = 16;               // buffered blocks

    reg  [127:0] key;
    reg  [63:0]  ctr_hi, ctr_lo;
    reg          ld, run;                    // run: key on the AES key port >= 1 cycle
    reg  [127:0] buff [0:D-1];
    reg  [3:0]   wp, rp;
    reg  [4:0]   cnt;                        // blocks in the buffer
    reg  [4:0]   infl;                       // blocks inside the AES pipeline
    reg          half;                       // 1: the head block's high half was drawn
    wire [5:0]   room  = cnt + infl;
    wire         issue = run && (room < D);
    wire [127:0] ct;
    wire         vout;
    wire         pop   = advance && avail1 && half;

    // aes128_pipe_kt: a block entering at cycle t uses the key presented at
    // cycle t-1, so issuing starts the cycle after `run` rises (key loaded
    // two edges earlier).
    aes128_pipe_kt u_aes (
        .clk(clk), .rst_n(rst_n), .enable(1'b1),
        .plaintext({ctr_hi, ctr_lo}), .key(key), .valid_in(issue),
        .ciphertext(ct), .valid_out(vout));

    assign avail1  = (cnt != 5'd0);
    assign avail5  = (cnt >= 5'd3);          // 2*cnt - half >= 5
    assign rnd_out = half ? buff[rp][63:0] : buff[rp][127:64];

    always @(posedge clk or negedge rst_n)
        if (!rst_n) begin
            key <= 128'b0; ctr_hi <= 64'b0; ctr_lo <= 64'b0; ld <= 1'b0; run <= 1'b0;
            wp <= 4'd0; rp <= 4'd0; cnt <= 5'd0; infl <= 5'd0; half <= 1'b0;
        end else begin
            ld <= 1'b0;
            if (seed_valid) begin
                key    <= seed_data[255:128];
                ctr_hi <= seed_data[127:64];
                ctr_lo <= seed_data[63:0];
                ld     <= 1'b1;
            end else if (issue)
                ctr_lo <= ctr_lo + 64'd1;
            if (ld) run <= 1'b1;
            if (vout) begin
                buff[wp] <= ct;
                wp <= wp + 4'd1;
            end
            if (advance && avail1) half <= !half;
            if (pop) rp <= rp + 4'd1;
            cnt  <= cnt  + (vout  ? 5'd1 : 5'd0) - (pop  ? 5'd1 : 5'd0);
            infl <= infl + (issue ? 5'd1 : 5'd0) - (vout ? 5'd1 : 5'd0);
        end
endmodule
