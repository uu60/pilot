`timescale 1ns / 1ps
// ============================================================================
// aes128_pipe_kt.v -- AES-128 encryption pipeline, one block per cycle, with
// the key schedule PIPELINED alongside the data ("key travels with the block").
//
// Drop-in for aes128_encrypt_pipeline_fpga (same ports, same 11-cycle latency,
// same key timing: a block entering at cycle t is encrypted with the key
// presented at cycle t-1, exactly as the vendor pipeline's rk0 register).
//
// Why (25G timing estimate, timing_est/): the vendor pipeline expands all 11
// round keys COMBINATIONALLY from `key` (aes128_key_expansion_fpga), 49 LUT
// levels into its rk registers. Harmless for a constant key (synthesis folds
// it), but bmt_pregen's u_aes0 switches to K_boot at boot and pilot_siv_tag
// loads a new key per frame, so that path is live and cannot meet 5 ns.
// Here stage i computes round key i from round key i-1 held in a register
// next to the state (one key-schedule step: RotWord, SubWord, Rcon, 4 XORs),
// in parallel with the round function. Each block carries its own key, so a
// key change never affects blocks already in flight.
//
// Built only from the vendor's aes128_round_fpga and aes_sub_word (unmodified).
// ============================================================================
module aes128_pipe_kt (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         enable,
    input  wire [127:0] plaintext,
    input  wire [127:0] key,
    input  wire         valid_in,
    output wire [127:0] ciphertext,
    output wire         valid_out
);
    function [7:0] rcon; input integer i;          // round i = 1..10
        case (i)
            1: rcon = 8'h01; 2: rcon = 8'h02; 3: rcon = 8'h04; 4: rcon = 8'h08;
            5: rcon = 8'h10; 6: rcon = 8'h20; 7: rcon = 8'h40; 8: rcon = 8'h80;
            9: rcon = 8'h1b; default: rcon = 8'h36;
        endcase
    endfunction

    // stage 0: key register (as the vendor's rk0), then AddRoundKey
    reg  [127:0] rk0;
    reg  [127:0] st0, kq0;                         // kq0: round key 0 of the block in stage 0
    reg          v0;
    always @(posedge clk or negedge rst_n)
        if (!rst_n) begin
            rk0 <= 128'b0; st0 <= 128'b0; v0 <= 1'b0; kq0 <= 128'b0;
        end else if (enable) begin
            rk0   <= key;
            st0   <= plaintext ^ rk0;
            kq0   <= rk0;
            v0    <= valid_in;
        end

    // st/vv/kq: state, valid and round key leaving stage i (flattened)
    wire [128*11-1:0] st;
    wire [10:0]       vv;
    wire [128*10-1:0] kq;
    assign st[127:0] = st0;
    assign vv[0]     = v0;
    assign kq[127:0] = kq0;

    genvar i;
    generate
        for (i = 1; i <= 10; i = i + 1) begin : g_round
            // key-schedule step: round key i from round key i-1
            wire [127:0] kp = kq[128*(i-1) +: 128];
            wire [31:0] w0 = kp[127:96], w1 = kp[95:64], w2 = kp[63:32], w3 = kp[31:0];
            wire [31:0] sw;
            aes_sub_word u_sw (.word_in({w3[23:0], w3[31:24]}), .word_out(sw));
            wire [31:0] n0 = w0 ^ sw ^ {rcon(i), 24'h000000};
            wire [31:0] n1 = n0 ^ w1;
            wire [31:0] n2 = n1 ^ w2;
            wire [31:0] n3 = n2 ^ w3;
            wire [127:0] rk = {n0, n1, n2, n3};

            aes128_round_fpga u_round (
                .clk(clk), .rst_n(rst_n), .enable(enable),
                .is_final_round(i == 10 ? 1'b1 : 1'b0),
                .state_in(st[128*(i-1) +: 128]), .round_key(rk), .valid_in(vv[i-1]),
                .state_out(st[128*i +: 128]), .valid_out(vv[i]));

            if (i < 10) begin : g_kq
                reg [127:0] kr;
                always @(posedge clk or negedge rst_n)
                    if (!rst_n)       kr <= 128'b0;
                    else if (enable)  kr <= rk;
                assign kq[128*i +: 128] = kr;
            end
        end
    endgenerate

    assign ciphertext = st[128*10 +: 128];
    assign valid_out  = vv[10];
endmodule
