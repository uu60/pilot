// tb_onesided.sv -- one server running ahead of the other (v3, pairing by
// (lane, tag)). Requests (throughput_ref.py gen 36 1 0*18 1*18): server 0
// sends 18 requests (its m-th: lane 7 + m % 4, tag 0x100 + m), then server 1
// sends its 18 with the same (lane, tag)s.
//   server 0, m = 0..15   first of their pair: served, half parked (16 slots)
//   server 0, m = 16, 17  no free slot: DROPPED (pend_full_drops), not hung
//   server 1, m = 0..15   second of their pair: served from the slot
//   server 1, m = 16, 17  their server-0 request was dropped, so they are
//                         FIRST of a new pair: served, parked
// The generator never stalls (every first request pops both FIFOs).
// served.txt lists the served request indices for throughput_ref.py check.
`timescale 1ns/1ps
module tb_onesided;
    localparam integer DW = 512, KW = DW / 8;
    reg clk = 0, rst_n = 0;
    always #5 clk = ~clk;
    reg [7:0]  f_byte [0:63][0:1023];
    integer    f_len [0:63], f_port [0:63];
`include "throughput_frames.vh"
    reg  [DW-1:0] s_tdata [0:2];
    reg  [KW-1:0] s_tkeep [0:2];
    reg           s_tlast [0:2], s_tvalid [0:2];
    wire          s_tready [0:2];
    wire [DW-1:0] m_tdata [0:2];
    wire [KW-1:0] m_tkeep [0:2];
    wire          m_tlast [0:2], m_tvalid [0:2];
    reg           seed_valid = 1'b0;
    reg  [255:0]  seed_data  = 256'h5eed_0001_0203_0405_0607_0809_0a0b_0c0d_0e0f_1011_1213_1415_1617_1819;
    pilot_switch_top #(.AES_KEY_S0(V_ENC0), .AES_KEY_S1(V_ENC1),
                       .MAC_KEY_S0(V_MAC0), .MAC_KEY_S1(V_MAC1)) dut (
        .clk(clk), .rst_n(rst_n), .seed_valid(seed_valid), .seed_data(seed_data),
        .compat_mode(1'b0), .pend_timeout(16'd0), .pend_flush(1'b0),
        .s0_tdata(s_tdata[0]), .s0_tkeep(s_tkeep[0]), .s0_tlast(s_tlast[0]), .s0_tvalid(s_tvalid[0]), .s0_tready(s_tready[0]),
        .m0_tdata(m_tdata[0]), .m0_tkeep(m_tkeep[0]), .m0_tlast(m_tlast[0]), .m0_tvalid(m_tvalid[0]), .m0_tready(1'b1),
        .s1_tdata(s_tdata[1]), .s1_tkeep(s_tkeep[1]), .s1_tlast(s_tlast[1]), .s1_tvalid(s_tvalid[1]), .s1_tready(s_tready[1]),
        .m1_tdata(m_tdata[1]), .m1_tkeep(m_tkeep[1]), .m1_tlast(m_tlast[1]), .m1_tvalid(m_tvalid[1]), .m1_tready(1'b1),
        .s2_tdata(s_tdata[2]), .s2_tkeep(s_tkeep[2]), .s2_tlast(s_tlast[2]), .s2_tvalid(s_tvalid[2]), .s2_tready(s_tready[2]),
        .m2_tdata(m_tdata[2]), .m2_tkeep(m_tkeep[2]), .m2_tlast(m_tlast[2]), .m2_tvalid(m_tvalid[2]), .m2_tready(1'b1));

    reg [7:0] o_byte [0:8191];
    integer o_len = 0, n_resp = 0, fd, fs, q, lane, j;
    always @(posedge clk) if (rst_n)
        for (q = 0; q < 3; q = q + 1)
            if (m_tvalid[q]) begin
                for (lane = 0; lane < KW; lane = lane + 1)
                    if (m_tkeep[q][KW-1-lane]) begin o_byte[o_len] = m_tdata[q][(KW-1-lane)*8 +: 8]; o_len = o_len + 1; end
                if (m_tlast[q]) begin
                    $fwrite(fd, "%0d ", q);
                    for (j = 0; j < o_len; j = j + 1) $fwrite(fd, "%02x", o_byte[j]);
                    $fwrite(fd, "\n");
                    n_resp = n_resp + 1; o_len = 0;
                end
            end

    task send; input integer fi; integer p, beat, nb, b;
        begin
            p = f_port[fi];
            for (beat = 0; beat * KW < f_len[fi]; beat = beat + 1) begin
                @(negedge clk);
                s_tdata[p] = '0; s_tkeep[p] = '0;
                nb = f_len[fi] - beat * KW; if (nb > KW) nb = KW;
                for (b = 0; b < nb; b = b + 1) begin
                    s_tdata[p][(KW-1-b)*8 +: 8] = f_byte[fi][beat*KW + b];
                    s_tkeep[p][KW-1-b] = 1'b1;
                end
                s_tlast[p] = (beat * KW + nb == f_len[fi]);
                s_tvalid[p] = 1'b1;
                @(posedge clk); while (!s_tready[p]) @(posedge clk);
            end
            @(negedge clk); s_tvalid[p] = 1'b0; s_tlast[p] = 1'b0;
        end
    endtask

    integer i, r0, d0, cyc, errors = 0, exp;
    initial begin
        load_frames;
        fd = $fopen("throughput_responses.txt", "w");
        fs = $fopen("served.txt", "w");
        for (q = 0; q < 3; q = q + 1) begin s_tdata[q] = '0; s_tkeep[q] = '0; s_tlast[q] = 0; s_tvalid[q] = 0; end
        repeat (4) @(negedge clk); rst_n = 1;
        @(negedge clk); seed_valid = 1; @(negedge clk); seed_valid = 0;
        while (!(dut.tag_ready && dut.u_bmt.count_s0 == 128 && dut.u_bmt.count_s1 == 128)) @(negedge clk);
        for (i = 0; i < NF; i = i + 1) begin
            exp = !(i == 16 || i == 17);
            r0 = n_resp; d0 = dut.pend_full_drops;
            send(i);
            cyc = 0;
            while (cyc < 100000 && !(n_resp == r0 + 1 && dut.state == 0)
                   && !(dut.pend_full_drops != d0 && dut.state == 0)) begin
                @(negedge clk); cyc = cyc + 1;
            end
            $display("req %0d from s%0d: %s after %0d cycles (FIFOs s0=%0d s1=%0d, slots in use %0d, pend_full_drops=%0d)",
                     i, f_port[i], (n_resp == r0 + 1) ? "SERVED " : (dut.pend_full_drops != d0) ? "DROPPED" : "STUCK  ",
                     cyc, dut.u_bmt.count_s0, dut.u_bmt.count_s1, $countones(dut.ps_v), dut.pend_full_drops);
            if (n_resp == r0 + 1) $fwrite(fs, "%0d ", i);
            if ((n_resp == r0 + 1) != exp || cyc >= 100000) begin
                errors = errors + 1; $display("FAIL: request %0d", i);
            end
        end
        if ($countones(dut.ps_v) != 2) begin errors = errors + 1; $display("FAIL: %0d slots left, expected 2", $countones(dut.ps_v)); end
        $fclose(fd); $fclose(fs);
        if (errors == 0) $display("DONE: one-sided traffic handled, %0d responses, %0d dropped for a full table", n_resp, dut.pend_full_drops);
        else             $display("FAILED: %0d", errors);
        $finish;
    end
    initial begin #(10 * 2000000); $display("TIMEOUT"); $finish; end
endmodule
