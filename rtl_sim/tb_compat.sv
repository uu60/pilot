// tb_compat.sv -- pilot_switch_top in the software-compatible mode
// (compat_mode = 1): the C++ runtime's frames (PilotWireMessageCodec v1,
// PilotPacket request) in, the runtime's envelopes out, every triple entry
// encrypted as BmtCrypto::encrypt does (AES-GCM with the 24-byte AAD and the
// clear payload). compat_ref.py writes the frames and checks
// compat_responses.txt byte for byte against PilotPacket::encodeEnvelope and
// decrypts every entry with OpenSSL's AES-GCM.
`timescale 1ns/1ps
module tb_compat;
    localparam integer DW = 512, KW = DW / 8;
    reg clk = 0, rst_n = 0;
    always #5 clk = ~clk;

    reg [7:0]  f_byte [0:15][0:511];
    integer    f_len [0:15], f_port [0:15], f_exp [0:15];
`include "compat_frames.vh"

    reg  [DW-1:0] s_tdata [0:2];
    reg  [KW-1:0] s_tkeep [0:2];
    reg           s_tlast [0:2], s_tvalid [0:2];
    wire          s_tready [0:2];
    wire [DW-1:0] m_tdata [0:2];
    wire [KW-1:0] m_tkeep [0:2];
    wire          m_tlast [0:2], m_tvalid [0:2];
    reg           seed_valid = 1'b0;
    reg  [255:0]  seed_data  = 256'h5eed_0001_0203_0405_0607_0809_0a0b_0c0d_0e0f_1011_1213_1415_1617_1819;
    wire          keys_valid = dut.keys_valid;

`ifndef SYS_BUNDLE
`define SYS_BUNDLE 64
`define SYS_RESP 8192
`endif
    // default keys: AES_KEY_S0/S1 = BmtCrypto's kServer0Key / kServer1Key
    pilot_switch_top #(.BMT_BUNDLE_SIZE(`SYS_BUNDLE), .MAX_RESP_BYTES(`SYS_RESP)) dut (
        .clk(clk), .rst_n(rst_n),
        .seed_valid(seed_valid), .seed_data(seed_data),
        .compat_mode(1'b1), .pend_timeout(16'd0), .pend_flush(1'b0),
        .s0_tdata(s_tdata[0]), .s0_tkeep(s_tkeep[0]), .s0_tlast(s_tlast[0]), .s0_tvalid(s_tvalid[0]), .s0_tready(s_tready[0]),
        .m0_tdata(m_tdata[0]), .m0_tkeep(m_tkeep[0]), .m0_tlast(m_tlast[0]), .m0_tvalid(m_tvalid[0]), .m0_tready(1'b1),
        .s1_tdata(s_tdata[1]), .s1_tkeep(s_tkeep[1]), .s1_tlast(s_tlast[1]), .s1_tvalid(s_tvalid[1]), .s1_tready(s_tready[1]),
        .m1_tdata(m_tdata[1]), .m1_tkeep(m_tkeep[1]), .m1_tlast(m_tlast[1]), .m1_tvalid(m_tvalid[1]), .m1_tready(1'b1),
        .s2_tdata(s_tdata[2]), .s2_tkeep(s_tkeep[2]), .s2_tlast(s_tlast[2]), .s2_tvalid(s_tvalid[2]), .s2_tready(s_tready[2]),
        .m2_tdata(m_tdata[2]), .m2_tkeep(m_tkeep[2]), .m2_tlast(m_tlast[2]), .m2_tvalid(m_tvalid[2]), .m2_tready(1'b1));

    // ---- capture output frames ----
    reg [7:0] o_byte [0:8191];
    integer   o_len, o_port, o_frames, o_total = 0;
    integer   q, lane;
    always @(posedge clk) if (rst_n)
        for (q = 0; q < 3; q = q + 1)
            if (m_tvalid[q]) begin
                for (lane = 0; lane < KW; lane = lane + 1)
                    if (m_tkeep[q][KW-1-lane]) begin
                        o_byte[o_len] = m_tdata[q][(KW-1-lane)*8 +: 8];
                        o_len = o_len + 1;
                    end
                o_port = q;
                if (m_tlast[q]) begin o_frames = o_frames + 1; o_total = o_total + 1; end
            end

    integer errors = 0, i, j, beat, nb, cyc, p;
    integer c_auth, c_replay, c_over, c_unprov, c_dup, c_full, fd;

    // ---- per-state cycle counts for the frame being measured ----
    // meas rises at the negedge the first beat is offered and falls after
    // the edge on which the response's last beat is accepted (m_tready = 1).
    reg     meas = 1'b0;
    integer st_cyc [0:15];
    integer t_tot, k;
    always @(posedge clk) if (meas) begin
        st_cyc[dut.state] = st_cyc[dut.state] + 1;
        t_tot = t_tot + 1;
        for (k = 0; k < 3; k = k + 1)
            if (m_tvalid[k] && m_tlast[k]) meas = 1'b0;
    end
    task meas_start; integer s;
        begin for (s = 0; s < 16; s = s + 1) st_cyc[s] = 0; t_tot = 0; meas = 1'b1; end
    endtask
    // state encoding: pilot_switch_top state_t order
    task meas_print;
        $display("    cycles: total %0d = IDLE %0d INGEST %0d PARSE %0d AUTH %0d BUILD_HDR %0d COPY_EF %0d POP_BMT %0d WAIT_BMT %0d OUTPUT %0d DONE %0d",
                 t_tot, st_cyc[0], st_cyc[1], st_cyc[2], st_cyc[9], st_cyc[3], st_cyc[4],
                 st_cyc[5], st_cyc[10], st_cyc[6], st_cyc[7]);
    endtask

    task check; input c; input [8*64-1:0] what;
        if (!c) begin errors = errors + 1; $display("FAIL (frame %0d): %0s", i, what); end
    endtask


    task send; input integer fi;
        begin
            p = f_port[fi];
            for (beat = 0; beat * KW < f_len[fi]; beat = beat + 1) begin
                @(negedge clk);
                s_tdata[p] = '0; s_tkeep[p] = '0;
                nb = f_len[fi] - beat * KW; if (nb > KW) nb = KW;
                for (j = 0; j < nb; j = j + 1) begin
                    s_tdata[p][(KW-1-j)*8 +: 8] = f_byte[fi][beat*KW + j];
                    s_tkeep[p][KW-1-j] = 1'b1;
                end
                s_tlast[p] = (beat * KW + nb == f_len[fi]);
                s_tvalid[p] = 1'b1;
                if (beat == 0) meas_start;
                @(posedge clk); while (!s_tready[p]) @(posedge clk);
            end
            @(negedge clk); s_tvalid[p] = 1'b0; s_tlast[p] = 1'b0;
        end
    endtask

    task run_frame; input integer fi;
        begin
            c_auth = dut.auth_drops; c_replay = dut.replay_drops;
            c_over = dut.oversize_drops; c_unprov = dut.unprovisioned_drops;
            c_dup = dut.dup_drops; c_full = dut.pend_full_drops;
            o_len = 0; o_frames = 0; o_port = -1;
            send(fi);
            cyc = 0;
            while (cyc < 400000 && !(o_frames == 1 && dut.state == 0)
                   && !(cyc > 5 && dut.state == 0 && f_exp[fi] != 0)) begin
                @(negedge clk); cyc = cyc + 1;
            end
            repeat (3) @(negedge clk);
            meas = 1'b0;
            case (f_exp[fi])
                0: begin
                    check(o_frames == 1, "no response");
                    check(o_port == 1 - f_port[fi], "response on wrong port");
                    check(dut.auth_drops == c_auth && dut.replay_drops == c_replay
                          && dut.oversize_drops == c_over, "counted a drop");
                end
                1: check(o_frames == 0 && dut.replay_drops == c_replay + 1 && dut.auth_drops == c_auth,
                         "not dropped as replay");
                2: check(o_frames == 0 && dut.auth_drops == c_auth + 1 && dut.replay_drops == c_replay,
                         "not dropped as bad MAC");
                4: check(o_frames == 0 && dut.unprovisioned_drops == c_unprov + 1,
                         "not dropped as unprovisioned");
                5: check(o_frames == 0 && dut.dup_drops == c_dup + 1,
                         "not dropped as a duplicate (lane, tag)");
                6: check(o_frames == 0 && dut.pend_full_drops == c_full + 1,
                         "not dropped for a full pending table");
            endcase
            if (o_frames == 1) begin
                $fwrite(fd, "%0d ", o_port);
                for (j = 0; j < o_len; j = j + 1) $fwrite(fd, "%02x", o_byte[j]);
                $fwrite(fd, "\n");
            end
            $display("frame %0d: exp %0d  out=%0d port=%0d len=%0d  auth=%0d replay=%0d unprov=%0d  (%0d cycles)",
                     fi, f_exp[fi], o_frames, o_port, o_len, dut.auth_drops, dut.replay_drops,
                     dut.unprovisioned_drops, cyc);
            if (f_exp[fi] == 0) meas_print;
        end
    endtask

    initial begin
        load_frames;
        fd = $fopen("compat_responses.txt", "w");
        for (p = 0; p < 3; p = p + 1) begin
            s_tdata[p] = '0; s_tkeep[p] = '0; s_tlast[p] = 0; s_tvalid[p] = 0;
        end
        o_len = 0; o_frames = 0; o_port = -1;
        repeat (4) @(negedge clk); rst_n = 1;
        repeat (2) @(negedge clk);
        i = -1;
        check(!keys_valid, "unprovisioned after reset (no seed yet)");

        // 1. a request before provisioning (frame 0)
        i = 0; run_frame(0);

        // 2. seed: opens the seed gate (keys are hardcoded parameters)
        i = -1;
        seed_valid = 1'b1; @(negedge clk); seed_valid = 1'b0;
        cyc = 0;
        while (!keys_valid && cyc < 100) begin @(negedge clk); cyc = cyc + 1; end
        $display("seed: keys_valid after %0d cycles", cyc);
        check(keys_valid, "keys_valid after the seed");
        while (!dut.tag_ready) @(negedge clk);           // tag engine tables (boot)
        $display("tag engine ready at cycle %0d", $time / 10);
        repeat (100) @(negedge clk);

        // 3. requests
        for (i = 1; i < NF; i = i + 1) run_frame(i);

        i = -1;
        check(o_total == NF - 2, "total responses");
        check(dut.md == 1'b1, "mode latched as compat");
        check(dut.last_seq_s0 == 0 && dut.last_seq_s1 == 0 && dut.resp_seq_s0 == 0 && dut.resp_seq_s1 == 0,
              "no SEQ / RSEQ state in compat");
        check(dut.auth_drops == 0 && dut.replay_drops == 0, "no authentication in compat");
        // lane 8's first half is still pending (its peer never came)
        check($countones(dut.ps_v) == 1, "pending slots left: exactly lane 8");
        $fclose(fd);
        if (errors == 0) $display("PASS: %0d frames, switch-side checks (compat)", NF);
        else             $display("FAILED: %0d errors", errors);
        $finish;
    end
endmodule
