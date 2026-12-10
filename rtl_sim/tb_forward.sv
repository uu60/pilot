// tb_forward.sv -- plain-frame forwarding (not requests), v3 (2026-12-09).
//
// Part 1, correctness: all three ports send random non-request frames at
// once (random lengths 20..3000 B incl. one-beat frames and exact multiples
// of 64, random receiver ranks 0..2 plus some rank 5 that must be
// discarded), with random gaps on the inputs and random tready on the
// outputs. Every frame must come out on its receiver's port, byte for byte,
// as one contiguous AXI-Stream frame; data must hold while tready is low.
// `ifdef OVERSIZE also one 9000-byte frame, which a cut-through switch has
// already started sending: it must come out TRUNCATED to MAX_FRAME_BYTES
// (8192) and be counted in oversize_drops.
//
// Part 2, performance (outputs always ready):
//   a. one port sending 1500-byte frames back to back: cycles per frame
//   b. all three ports saturated: frames accepted per input port
//      (fairness of the ingress arbiter)
// The bench uses only the switch's ports (plus oversize_drops under
// OVERSIZE), so it runs unchanged on the v2 RTL for comparison.
`timescale 1ns/1ps
module tb_forward;
    localparam integer DW = 512, KW = DW / 8;
    reg clk = 0, rst_n = 0;
    always #5 clk = ~clk;

`ifndef FWD_NPP
`define FWD_NPP 40
`endif
    localparam integer NPP = `FWD_NPP;            // frames per port, part 1
    localparam integer MAXB = 9216;
    reg [7:0] fb [0:2][0:NPP-1][0:MAXB-1];        // frame bytes per port
    integer   fl [0:2][0:NPP-1];                  // lengths
    integer   fdst [0:2][0:NPP-1];                // receiver rank

    reg  [DW-1:0] s_tdata [0:2];
    reg  [KW-1:0] s_tkeep [0:2];
    reg           s_tlast [0:2], s_tvalid [0:2];
    wire          s_tready [0:2];
    wire [DW-1:0] m_tdata [0:2];
    wire [KW-1:0] m_tkeep [0:2];
    wire          m_tlast [0:2], m_tvalid [0:2];
    reg  [2:0]    m_rdy = 3'b111;
    reg           bp_on = 1'b0;                   // random output backpressure

    pilot_switch_top dut (
        .clk(clk), .rst_n(rst_n), .seed_valid(1'b0), .seed_data(256'b0),
        .compat_mode(1'b0), .pend_timeout(16'd0), .pend_flush(1'b0),
        .s0_tdata(s_tdata[0]), .s0_tkeep(s_tkeep[0]), .s0_tlast(s_tlast[0]), .s0_tvalid(s_tvalid[0]), .s0_tready(s_tready[0]),
        .m0_tdata(m_tdata[0]), .m0_tkeep(m_tkeep[0]), .m0_tlast(m_tlast[0]), .m0_tvalid(m_tvalid[0]), .m0_tready(m_rdy[0]),
        .s1_tdata(s_tdata[1]), .s1_tkeep(s_tkeep[1]), .s1_tlast(s_tlast[1]), .s1_tvalid(s_tvalid[1]), .s1_tready(s_tready[1]),
        .m1_tdata(m_tdata[1]), .m1_tkeep(m_tkeep[1]), .m1_tlast(m_tlast[1]), .m1_tvalid(m_tvalid[1]), .m1_tready(m_rdy[1]),
        .s2_tdata(s_tdata[2]), .s2_tkeep(s_tkeep[2]), .s2_tlast(s_tlast[2]), .s2_tvalid(s_tvalid[2]), .s2_tready(s_tready[2]),
        .m2_tdata(m_tdata[2]), .m2_tkeep(m_tkeep[2]), .m2_tlast(m_tlast[2]), .m2_tvalid(m_tvalid[2]), .m2_tready(m_rdy[2]));

    integer errors = 0;
    always @(negedge clk) if (bp_on) m_rdy = $urandom; else m_rdy = 3'b111;

    // ---- AXIS hold check on the outputs ----
    reg [DW-1:0] pd [0:2]; reg [KW-1:0] pk [0:2]; reg [2:0] pv = 0, pr = 0, pl = 0;
    integer hold_err = 0;
    always @(posedge clk) begin : hold
        integer z;
        for (z = 0; z < 3; z = z + 1) begin
            if (pv[z] && !pr[z] && (!m_tvalid[z] || m_tdata[z] !== pd[z] || m_tkeep[z] !== pk[z] || m_tlast[z] !== pl[z]))
                hold_err = hold_err + 1;
            pv[z] = m_tvalid[z]; pr[z] = m_rdy[z]; pd[z] = m_tdata[z]; pk[z] = m_tkeep[z]; pl[z] = m_tlast[z];
        end
    end

    // ---- output capture and scoreboard ----
    reg [7:0] ob [0:2][0:MAXB-1];
    integer   olen [0:2];
    integer   used [0:2][0:NPP-1];                // part-1 frame matched already
    integer   n_out [0:2];
    integer   n_match = 0, n_trunc = 0;
    reg       scoring = 1'b0;
    task match; input integer q; integer p, k, b, ok, want;
        begin
            ok = 0;
            for (p = 0; p < 3 && !ok; p = p + 1)
                for (k = 0; k < NPP && !ok; k = k + 1)
                    if (!used[p][k] && fdst[p][k] == q) begin
                        want = (fl[p][k] > 8192) ? 8192 : fl[p][k];
                        if (olen[q] == want) begin
                            ok = 1;
                            for (b = 0; b < want && ok; b = b + 1)
                                if (ob[q][b] !== fb[p][k][b]) ok = 0;
                            if (ok) begin
                                used[p][k] = 1; n_match = n_match + 1;
                                if (fl[p][k] > 8192) n_trunc = n_trunc + 1;
                            end
                        end
                    end
            if (!ok) begin
                errors = errors + 1;
                if (errors < 6) begin
                    $display("FAIL: port %0d: a %0d-byte frame matches no frame sent to it (t=%0t)", q, olen[q], $time);
                    for (p = 0; p < 3; p = p + 1) for (k = 0; k < NPP; k = k + 1)
                        if (!used[p][k] && fdst[p][k] == q) begin
                            want = (fl[p][k] > 8192) ? 8192 : fl[p][k];
                            for (b = 0; b < want && b < olen[q] && ob[q][b] === fb[p][k][b]; b = b + 1) ;
                            if (b >= 0) $display("  closest: port %0d frame %0d (%0d B): first %0d bytes equal, then got %02x want %02x",
                                                  p, k, fl[p][k], b, ob[q][b], fb[p][k][b]);
                        end
                end
            end
        end
    endtask
    always @(posedge clk) if (rst_n) begin : cap
        integer q, l;
        for (q = 0; q < 3; q = q + 1)
            if (m_tvalid[q] && m_rdy[q]) begin
                for (l = 0; l < KW; l = l + 1)
                    if (m_tkeep[q][KW-1-l]) begin ob[q][olen[q]] = m_tdata[q][(KW-1-l)*8 +: 8]; olen[q] = olen[q] + 1; end
                if (m_tlast[q]) begin
                    n_out[q] = n_out[q] + 1;
                    if (scoring) match(q);
                    olen[q] = 0;
                end
            end
    end

    // ---- senders ----
    integer n_acc [0:2];                          // frames fully accepted per input port
    reg     gaps = 1'b0;
    task automatic send; input integer p; input integer k; integer beat, nb, b;   // automatic: three ports call it at once
        begin
            for (beat = 0; beat * KW < fl[p][k]; beat = beat + 1) begin
                @(negedge clk);
                if (gaps) while ($urandom % 4 == 0) begin s_tvalid[p] = 1'b0; @(negedge clk); end
                s_tdata[p] = '0; s_tkeep[p] = '0;
                nb = fl[p][k] - beat * KW; if (nb > KW) nb = KW;
                for (b = 0; b < nb; b = b + 1) begin
                    s_tdata[p][(KW-1-b)*8 +: 8] = fb[p][k][beat*KW + b];
                    s_tkeep[p][KW-1-b] = 1'b1;
                end
                s_tlast[p] = (beat * KW + nb == fl[p][k]);
                s_tvalid[p] = 1'b1;
                @(posedge clk); while (!s_tready[p]) @(posedge clk);
            end
            @(negedge clk); s_tvalid[p] = 1'b0; s_tlast[p] = 1'b0;
            n_acc[p] = n_acc[p] + 1;
        end
    endtask

    // a non-request frame: bytes 0..13 Ethernet, 14.. PILOT-like header with
    // msg type 1 (scalar), receiver rank at 24..25
    task make; input integer p; input integer k; input integer len; input integer dst; integer b;
        begin
            fl[p][k] = len; fdst[p][k] = dst;
            for (b = 0; b < len; b = b + 1) fb[p][k][b] = $urandom;
            if (len > 19) fb[p][k][19] = 8'd1;
            if (len > 25) begin fb[p][k][22] = 0; fb[p][k][23] = p; fb[p][k][24] = 0; fb[p][k][25] = dst; end
        end
    endtask

`ifdef FWD_TRACE
    always @(posedge clk) if (rst_n && $time < 440000)
        $display("%0t st=%0d inp=%0d tv=%b tl=%b ib=%0d wr=%0d ctm=%b ctd=%b ctgo=%b oct=%b run=%b oport=%0d nw=%0d rd=%0d sent=%0d av=%0d len=%0d ibl=%0d mtv=%b%b%b",
                 $time, dut.state, dut.in_port, dut.in_tvalid, dut.in_tlast, dut.ing_b, dut.wr_byte, dut.ct_mode, dut.ct_dec, dut.ct_go,
                 dut.o_ct, dut.out_run, dut.out_port, dut.o_nw, dut.o_rd, dut.o_sent, dut.o_avail, dut.obuf_len, dut.ibuf_len,
                 m_tvalid[2], m_tvalid[1], m_tvalid[0]);
`endif
    integer p, k, t0, t1, len, i, nsink;
    initial begin
        for (p = 0; p < 3; p = p + 1) begin
            s_tdata[p] = '0; s_tkeep[p] = '0; s_tlast[p] = 0; s_tvalid[p] = 0;
            olen[p] = 0; n_out[p] = 0; n_acc[p] = 0;
            for (k = 0; k < NPP; k = k + 1) used[p][k] = 0;
        end
        // ---- part 1 frames ----
        nsink = 0;
        for (p = 0; p < 3; p = p + 1)
            for (k = 0; k < NPP; k = k + 1) begin
                case ($urandom % 6)
                    0: len = 26 + $urandom % 38;           // one beat
                    1: len = 64 * (1 + $urandom % 20);     // exact beats
                    default: len = 65 + $urandom % 2935;
                endcase
                i = $urandom % 10;
                make(p, k, len, (i == 0) ? 5 : (i % 3));
                if (i == 0) begin used[p][k] = 1; nsink = nsink + 1; end   // discarded: never matched
            end
`ifdef OVERSIZE
        make(1, 7, 9000, 2);
        if (used[1][7]) begin used[1][7] = 0; nsink = nsink - 1; end   // it may have been drawn as a rank-5 frame
`endif
        repeat (4) @(negedge clk); rst_n = 1;
        repeat (4) @(negedge clk);

        // ---- part 1: all ports at once, gaps and backpressure ----
        scoring = 1'b1; gaps = 1'b1; bp_on = 1'b1;
        fork
            begin : f0 for (k = 0; k < NPP; k = k + 1) send(0, k); end
            begin : f1 integer kk; for (kk = 0; kk < NPP; kk = kk + 1) send(1, kk); end
            begin : f2 integer kj; for (kj = 0; kj < NPP; kj = kj + 1) send(2, kj); end
        join
        repeat (2000) @(negedge clk);
        for (p = 0; p < 3; p = p + 1) for (k = 0; k < NPP; k = k + 1)
            if (!used[p][k]) begin
                errors = errors + 1;
                if (errors < 10) $display("FAIL: frame %0d of port %0d (%0d B -> %0d) never came out", k, p, fl[p][k], fdst[p][k]);
            end
        if (hold_err != 0) begin errors = errors + 1; $display("FAIL: %0d AXIS hold violations", hold_err); end
        $display("part 1: %0d frames matched byte for byte (%0d truncated), %0d discarded (rank 5), %0d hold violations",
                 n_match, n_trunc, nsink, hold_err);
`ifdef OVERSIZE
        if (n_trunc != 1 || dut.oversize_drops != 1) begin errors = errors + 1; $display("FAIL: oversize frame not truncated and counted"); end
`endif

        // ---- part 2a: one port, 1500-byte frames back to back ----
        scoring = 1'b0; gaps = 1'b0; bp_on = 1'b0;
        for (k = 0; k < NPP; k = k + 1) make(0, k, 1500, 1);
        @(negedge clk);
        t0 = $time;
        for (k = 0; k < NPP; k = k + 1) send(0, k);
        while (n_out[1] < NPP + 0) @(negedge clk);
        t1 = $time;
        // ---- part 2b: three ports saturated for a fixed time ----
        for (p = 0; p < 3; p = p + 1) begin n_acc[p] = 0; for (k = 0; k < NPP; k = k + 1) make(p, k, 1500, 2 - p); end
        fork
            begin : g0 for (k = 0; k < NPP; k = k + 1) send(0, k); end
            begin : g1 integer kk; for (kk = 0; kk < NPP; kk = kk + 1) send(1, kk); end
            begin : g2 integer kj; for (kj = 0; kj < NPP; kj = kj + 1) send(2, kj); end
            begin : stop
                repeat (1200) @(negedge clk);
                $display("part 2b (all 3 ports saturated, 1200 cycles): frames accepted per input port: %0d %0d %0d",
                         n_acc[0], n_acc[1], n_acc[2]);
                disable g0; disable g1; disable g2;
            end
        join
        $display("part 2a: one port, 1500-byte frames back to back: %0d.%01d cycles per frame = %0d.%01d Gb/s at 200 MHz",
                 (t1 - t0) / 10 / NPP, ((t1 - t0) / NPP) % 10,
                 (1500 * 8 * 200 * NPP * 10 / (t1 - t0)) / 1000, ((1500 * 8 * 200 * NPP * 10 / (t1 - t0)) % 1000) / 100);
        if (errors == 0) $display("PASS: forwarding");
        else             $display("FAILED: %0d errors", errors);
        $finish;
    end
    initial begin #(10 * 3000000); $display("TIMEOUT"); $finish; end
endmodule
