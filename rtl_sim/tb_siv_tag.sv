// tb_siv_tag.sv -- pilot_siv_tag against protocol_v2.siv_mac (tag_ref.py).
// Each frame: start + beats at one per cycle (frames with odd index: a
// 1-cycle gap after every beat), tag compared; also reports the latency
// from the last beat to tag_valid and checks it is constant.
`timescale 1ns/1ps
module tb_siv_tag;
    reg clk = 0, rst_n = 0;
    always #5 clk = ~clk;
    reg [1:0]   v_kid [0:399];
    integer     v_len [0:399];
    reg [127:0] v_tag [0:399];
    reg [511:0] v_beat [0:399][0:127];
`include "tag_vectors.vh"
    reg start = 0, bv = 0; reg [1:0] kid = 0; reg [13:0] len = 0; reg [511:0] bd = 0;
    wire ready, busy, tv; wire [127:0] tag;
    pilot_siv_tag dut (.clk(clk), .rst_n(rst_n), .kgk0(KG0), .kgk1(KG1), .kgk2(KG2), .kgk3(KG3),
        .ready(ready), .busy(busy), .start(start), .kid(kid), .len(len),
        .beat_valid(bv), .beat_data(bd), .tag_valid(tv), .tag(tag));
    integer i, b, nb, errors = 0, t_last, lat, lat0 = -1, now = 0, t_boot;
    always @(posedge clk) now <= now + 1;
    initial begin
        load_vectors;
        repeat (3) @(negedge clk); rst_n = 1;
        while (!ready) @(negedge clk);
        t_boot = now;
        $display("boot: ready after %0d cycles", t_boot);
        for (i = 0; i < NV; i = i + 1) begin
            nb = (v_len[i] + 63) / 64;
            for (b = 0; b < nb; b = b + 1) begin
                start = (b == 0); kid = v_kid[i]; len = v_len[i];
                bv = 1; bd = v_beat[i][b];
                @(negedge clk);
                start = 0; bv = 0;
                if (b == nb - 1) t_last = now;          // last beat taken
                if (i % 2) @(negedge clk);              // gaps on odd frames
            end
            while (!tv) @(negedge clk);
            lat = now - t_last;
            if (lat0 < 0) lat0 = lat;
            if (tag !== v_tag[i]) begin
                errors = errors + 1;
                if (errors < 10) $display("FAIL frame %0d kid %0d X %0d: tag %h exp %h", i, v_kid[i], v_len[i], tag, v_tag[i]);
            end
            if (lat != lat0) begin errors = errors + 1; $display("FAIL frame %0d: latency %0d != %0d", i, lat, lat0); end
            @(negedge clk);
        end
        if (errors == 0) $display("PASS: %0d frames, tag latency %0d cycles after the last beat", NV, lat0);
        else             $display("FAILED: %0d errors", errors);
        $finish;
    end
    initial begin #(10 * 3000000); $display("TIMEOUT"); $finish; end
endmodule
