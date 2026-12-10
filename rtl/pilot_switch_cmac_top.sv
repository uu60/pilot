`timescale 1ns / 1ps
// ============================================================================
// pilot_switch_cmac_top.sv -- pilot_switch_top with STANDARD (little-endian)
// AXI-Stream ports, for an AMD UltraScale+ CMAC (or any AXI-Stream MAC):
// byte 0 of a beat in tdata[7:0] with tkeep[0], the last beat's bytes
// contiguous from tkeep[0] up.
//
// pilot_switch_top numbers bytes the other way (byte 0 in tdata[511:504],
// tkeep[63]). Connected directly to a CMAC every frame whose length is not a
// multiple of 64 would be dropped as malformed, and every other frame would
// be parsed byte-reversed. This wrapper reverses the byte order on all six
// streams; it is wiring only (no logic, no latency).
//
// Not done here, and needed at integration:
//   - the CMAC strips the FCS on receive and inserts it on transmit
//     (ctl_rx_delete_fcs / ctl_tx_fcs_ins_enable), so the switch sees and
//     sends frames without FCS, as it expects;
//   - a response is 118 + 8*payload + 52*BMT_BUNDLE_SIZE bytes (3.4 KB with
//     a bundle of 64): either jumbo frames end to end, or a smaller bundle
//     and MAX_RESP_BYTES = 1514 for the standard MTU (the U55C kernel).
// ============================================================================
module pilot_switch_cmac_top #(
    parameter MAX_FRAME_BYTES = 8192,
    parameter BMT_FIFO_DEPTH  = 128,
    parameter BMT_BUNDLE_SIZE = 64,
    parameter MAX_RESP_BYTES  = MAX_FRAME_BYTES,
    parameter PEND_SLOTS      = 16,
    parameter logic [127:0] AES_KEY_S0 = 128'h000102030405060708090a0b0c0d0e0f,
    parameter logic [127:0] AES_KEY_S1 = 128'h101112131415161718191a1b1c1d1e1f,
    parameter logic [255:0] MAC_KEY_S0 = 256'h202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f,
    parameter logic [255:0] MAC_KEY_S1 = 256'h404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f,
    parameter bit SEED_GATE = 1'b1
) (
    input  logic         clk,
    input  logic         rst_n,
    input  logic         seed_valid,
    input  logic [255:0] seed_data,
    input  logic         compat_mode,
    input  logic [15:0]  pend_timeout,
    input  logic         pend_flush,

    input  logic [511:0] s0_tdata, input logic [63:0] s0_tkeep, input logic s0_tlast, input logic s0_tvalid, output logic s0_tready,
    output logic [511:0] m0_tdata, output logic [63:0] m0_tkeep, output logic m0_tlast, output logic m0_tvalid, input logic m0_tready,
    input  logic [511:0] s1_tdata, input logic [63:0] s1_tkeep, input logic s1_tlast, input logic s1_tvalid, output logic s1_tready,
    output logic [511:0] m1_tdata, output logic [63:0] m1_tkeep, output logic m1_tlast, output logic m1_tvalid, input logic m1_tready,
    input  logic [511:0] s2_tdata, input logic [63:0] s2_tkeep, input logic s2_tlast, input logic s2_tvalid, output logic s2_tready,
    output logic [511:0] m2_tdata, output logic [63:0] m2_tkeep, output logic m2_tlast, output logic m2_tvalid, input logic m2_tready,
    output logic [32*15-1:0] stats
);
    // reverse the 64 bytes of a beat / the 64 bits of a tkeep
    function automatic logic [511:0] rev_d(input logic [511:0] d);
        for (int i = 0; i < 64; i++) rev_d[8*i +: 8] = d[8*(63-i) +: 8];
    endfunction
    function automatic logic [63:0] rev_k(input logic [63:0] k);
        for (int i = 0; i < 64; i++) rev_k[i] = k[63-i];
    endfunction

    logic [511:0] m0_d, m1_d, m2_d;
    logic [63:0]  m0_k, m1_k, m2_k;

    pilot_switch_top #(
        .MAX_FRAME_BYTES(MAX_FRAME_BYTES), .BMT_FIFO_DEPTH(BMT_FIFO_DEPTH),
        .BMT_BUNDLE_SIZE(BMT_BUNDLE_SIZE), .MAX_RESP_BYTES(MAX_RESP_BYTES), .PEND_SLOTS(PEND_SLOTS),
        .AES_KEY_S0(AES_KEY_S0), .AES_KEY_S1(AES_KEY_S1),
        .MAC_KEY_S0(MAC_KEY_S0), .MAC_KEY_S1(MAC_KEY_S1), .SEED_GATE(SEED_GATE)
    ) u_sw (
        .clk(clk), .rst_n(rst_n), .seed_valid(seed_valid), .seed_data(seed_data),
        .compat_mode(compat_mode), .pend_timeout(pend_timeout), .pend_flush(pend_flush),
        .s0_tdata(rev_d(s0_tdata)), .s0_tkeep(rev_k(s0_tkeep)), .s0_tlast(s0_tlast), .s0_tvalid(s0_tvalid), .s0_tready(s0_tready),
        .m0_tdata(m0_d), .m0_tkeep(m0_k), .m0_tlast(m0_tlast), .m0_tvalid(m0_tvalid), .m0_tready(m0_tready),
        .s1_tdata(rev_d(s1_tdata)), .s1_tkeep(rev_k(s1_tkeep)), .s1_tlast(s1_tlast), .s1_tvalid(s1_tvalid), .s1_tready(s1_tready),
        .m1_tdata(m1_d), .m1_tkeep(m1_k), .m1_tlast(m1_tlast), .m1_tvalid(m1_tvalid), .m1_tready(m1_tready),
        .s2_tdata(rev_d(s2_tdata)), .s2_tkeep(rev_k(s2_tkeep)), .s2_tlast(s2_tlast), .s2_tvalid(s2_tvalid), .s2_tready(s2_tready),
        .m2_tdata(m2_d), .m2_tkeep(m2_k), .m2_tlast(m2_tlast), .m2_tvalid(m2_tvalid), .m2_tready(m2_tready),
        .stats(stats));

    assign m0_tdata = rev_d(m0_d); assign m0_tkeep = rev_k(m0_k);
    assign m1_tdata = rev_d(m1_d); assign m1_tkeep = rev_k(m1_k);
    assign m2_tdata = rev_d(m2_d); assign m2_tkeep = rev_k(m2_k);
endmodule
