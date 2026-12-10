`timescale 1ns / 1ps
// ============================================================================
// bmt_gfmul2 -- GF(2^128) multiply in the GCM/GHASH bit convention, two
// register stages: polynomial product (gf_pmul_128), then reduction
// (gf_reduce_128) -- the same components and bit reflection as
// ghash_single_cycle_fpga. y = a * b, from the second edge after a, b.
// ============================================================================
module bmt_gfmul2 (
    input  wire         clk,
    input  wire [127:0] a,
    input  wire [127:0] b,
    output reg  [127:0] y
);
    function [127:0] reflect128;
        input [127:0] d;
        integer j;
        begin
            for (j = 0; j < 128; j = j + 1)
                reflect128[j] = d[127-j];
        end
    endfunction

    wire [127:0] a_r = reflect128(a);
    wire [127:0] b_r = reflect128(b);
    wire [255:0] product;
    reg  [255:0] product_r;
    wire [127:0] reduced;

    gf_pmul_128   u_pmul   (.a(a_r), .b(b_r), .p(product));
    gf_reduce_128 u_reduce (.c(product_r), .r(reduced));

    always @(posedge clk) begin
        product_r <= product;
        y         <= reflect128(reduced);
    end
endmodule
