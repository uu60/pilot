// tb_throughput.sv -- step-0 baseline measurements (HANDOFF_25G.md step 0).
// Same switch and keys as tb_system.sv; traffic from throughput_ref.py:
// requests alternating server 0 / server 1, each asking for 64 REAL triples
// (bmt_count = BMT_BUNDLE_SIZE = 64), DATA_W = 512, MAX_FRAME_BYTES 8192,
// BMT_FIFO_DEPTH 128 (all production defaults).
//
// Phase G  generator alone: from the seed until both FIFOs are full (128
//          triples, no pops): cycles per triple, PRNG draws per triple.
// Phase A  ISOLATED requests 0..NA-1: before each, the destination FIFO
//          holds >= 64 entries and the generator has stopped on a full FIFO,
//          so the switch never waits for the generator. Per request,
//          cycles from the cycle its first beat is offered to the cycle the
//          response's last beat leaves, split by FSM state.
// Phase B  BACK-TO-BACK requests NA..NF-1: the next request (the other
//          server's) is offered on its port the moment the previous one has
//          been fully ingested, so one is always waiting. Sustained cycles
//          per request (between response completions), cycles the switch
//          waited on an empty FIFO in S_POP_BMT, and whether the waiting
//          request's ingest ever overlaps the current response's egress.
// Every response goes to throughput_responses.txt; throughput_ref.py check
// verifies RTAG, RSEQ and every triple entry.
`timescale 1ns/1ps
module tb_throughput;
    localparam integer DW = 512, KW = DW / 8;
    localparam integer NA = 4;                   // isolated requests
    reg clk = 0, rst_n = 0;
    always #5 clk = ~clk;

    localparam integer MAXF = 1100;              // frames this bench can hold
    reg [7:0]  f_byte [0:MAXF-1][0:127];       // requests are short (110 B at P = 1)
    integer    f_len [0:MAXF-1], f_port [0:MAXF-1];
`include "throughput_frames.vh"                  // frames + keys V_ENC0/1, V_MAC0/1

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
        .clk(clk), .rst_n(rst_n),
        .seed_valid(seed_valid), .seed_data(seed_data),
        .s0_tdata(s_tdata[0]), .s0_tkeep(s_tkeep[0]), .s0_tlast(s_tlast[0]), .s0_tvalid(s_tvalid[0]), .s0_tready(s_tready[0]),
        .m0_tdata(m_tdata[0]), .m0_tkeep(m_tkeep[0]), .m0_tlast(m_tlast[0]), .m0_tvalid(m_tvalid[0]), .m0_tready(1'b1),
        .s1_tdata(s_tdata[1]), .s1_tkeep(s_tkeep[1]), .s1_tlast(s_tlast[1]), .s1_tvalid(s_tvalid[1]), .s1_tready(s_tready[1]),
        .m1_tdata(m_tdata[1]), .m1_tkeep(m_tkeep[1]), .m1_tlast(m_tlast[1]), .m1_tvalid(m_tvalid[1]), .m1_tready(1'b1),
        .s2_tdata(s_tdata[2]), .s2_tkeep(s_tkeep[2]), .s2_tlast(s_tlast[2]), .s2_tvalid(s_tvalid[2]), .s2_tready(s_tready[2]),
        .m2_tdata(m_tdata[2]), .m2_tkeep(m_tkeep[2]), .m2_tlast(m_tlast[2]), .m2_tvalid(m_tvalid[2]), .m2_tready(1'b1));

    // FSM state codes (pilot_switch_top state_t order)
    localparam S_IDLE = 0, S_INGEST = 1, S_PARSE = 2, S_BUILD_HDR = 3, S_COPY_EF = 4,
               S_POP_BMT = 5, S_OUTPUT = 6, S_DONE = 7, S_AUTH = 9, S_RMAC = 10;

    integer now = 0;
    always @(posedge clk) now <= now + 1;

    // ---- generator monitor ----
    integer n_push = 0, n_adv = 0, t_push_first = -1, t_push_last = 0;
    always @(posedge clk) if (rst_n) begin
        // streaming bmt_pregen (step 2): prng_adv = one draw this cycle
        // (includes the 2 boot draws for K_boot); push = both FIFOs written
        if (dut.u_bmt.prng_adv) n_adv = n_adv + 1;
        if (dut.u_bmt.push) begin
            n_push = n_push + 1;
            if (t_push_first < 0) t_push_first = now;
            t_push_last = now;
        end
    end

    // ---- output capture (all ports) ----
    reg [7:0] o_byte [0:8191];
    integer   o_len = 0, o_port = -1, n_resp = 0, fd;
    integer   t_resp_done [0:MAXF-1];
    integer   q, lane, j;
    always @(posedge clk) if (rst_n)
        for (q = 0; q < 3; q = q + 1)
            if (m_tvalid[q]) begin
                for (lane = 0; lane < KW; lane = lane + 1)
                    if (m_tkeep[q][KW-1-lane]) begin
                        o_byte[o_len] = m_tdata[q][(KW-1-lane)*8 +: 8];
                        o_len = o_len + 1;
                    end
                o_port = q;
                if (m_tlast[q]) begin
                    $fwrite(fd, "%0d ", o_port);
                    for (j = 0; j < o_len; j = j + 1) $fwrite(fd, "%02x", o_byte[j]);
                    $fwrite(fd, "\n");
                    t_resp_done[n_resp] = now;
                    n_resp = n_resp + 1;
                    o_len = 0;
                end
            end

    // ---- per-state accounting, indexed by the request being served ----
    // cur = request whose first beat was accepted most recently; all cycles
    // from its first offered beat to its last output beat are charged to it.
    integer st_cyc [0:MAXF-1][0:15];
    integer t_offer [0:MAXF-1], t_accept [0:MAXF-1];
    integer cur = -1, pop_wait = 0, ovl_accepts = 0, s, r;
    always @(posedge clk) if (rst_n && cur >= 0 && cur < NF) begin
        st_cyc[cur][dut.state] = st_cyc[cur][dut.state] + 1;
        // FIFO EMPTY (not the 1-cycle pop_inflight bubble every real pop has)
        if (dut.state == S_POP_BMT && dut.bmt_idx < dut.req_bmt_count_raw
            && !((dut.out_port == 2'd1) ? dut.pop_valid_s1 : dut.pop_valid_s0))
            pop_wait = pop_wait + 1;
        // an ingest beat accepted while a response is still being built/sent?
        for (q = 0; q < 2; q = q + 1)
            if (s_tvalid[q] && s_tready[q] &&
                (dut.state == S_OUTPUT || dut.state == S_RMAC || dut.state == S_POP_BMT))
                ovl_accepts = ovl_accepts + 1;
    end

    // offer frame fi on its port; returns once every beat is accepted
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
                if (beat == 0) t_offer[fi] = now;
                @(posedge clk); while (!s_tready[p]) @(posedge clk);
                if (beat == 0) begin t_accept[fi] = now; cur = fi; end
            end
            @(negedge clk); s_tvalid[p] = 1'b0; s_tlast[p] = 1'b0;
        end
    endtask

    // Ready for request fi: its destination FIFO (the OTHER server's) holds a
    // full bundle and the generator has stopped (any_full: one FIFO at 128).
    // "Both FIFOs full" is NOT reachable after a one-sided pop: bmt_pregen
    // stalls while EITHER FIFO is full, so the drained side only refills
    // once the other server's requests drain the full side.
    task wait_full; input integer fi;
        while (!(((f_port[fi] == 0) ? dut.u_bmt.count_s1 : dut.u_bmt.count_s0) >= 64
                 && (dut.u_bmt.count_s0 == 128 || dut.u_bmt.count_s1 == 128))) @(negedge clk);
    endtask

    task show; input integer fi; integer tot;
        begin
            tot = 0;
            for (s = 0; s < 16; s = s + 1) tot = tot + st_cyc[fi][s];
            $display("  req %0d (srv %0d, %0d B): %0d cycles = IDLE %0d INGEST %0d PARSE %0d AUTH %0d BUILD_HDR %0d COPY_EF %0d POP_BMT %0d RMAC %0d OUTPUT %0d DONE %0d",
                fi, f_port[fi], f_len[fi], tot, st_cyc[fi][S_IDLE], st_cyc[fi][S_INGEST],
                st_cyc[fi][S_PARSE], st_cyc[fi][S_AUTH], st_cyc[fi][S_BUILD_HDR],
                st_cyc[fi][S_COPY_EF], st_cyc[fi][S_POP_BMT], st_cyc[fi][S_RMAC],
                st_cyc[fi][S_OUTPUT], st_cyc[fi][S_DONE]);
        end
    endtask

    integer i, t0, n0, a0, gstart, nb_start, tB0, tB1;
    initial begin
        load_frames;
        fd = $fopen("throughput_responses.txt", "w");
        for (q = 0; q < 3; q = q + 1) begin
            s_tdata[q] = '0; s_tkeep[q] = '0; s_tlast[q] = 0; s_tvalid[q] = 0;
        end
        for (i = 0; i < MAXF; i = i + 1) for (s = 0; s < 16; s = s + 1) st_cyc[i][s] = 0;
        repeat (4) @(negedge clk); rst_n = 1;
        @(negedge clk); seed_valid = 1'b1; @(negedge clk); seed_valid = 1'b0;

        // ---- Phase G: generator from empty to both FIFOs full ----
        gstart = now;
        while (!(dut.u_bmt.count_s0 == 128 && dut.u_bmt.count_s1 == 128)) @(negedge clk);
        $display("PHASE G (generator, no pops): %0d triples pushed, first push at +%0d, last at +%0d",
                 n_push, t_push_first - gstart, t_push_last - gstart);
        $display("  steady rate: %0d cycles per triple (push-to-push over %0d triples); %0d PRNG draws for %0d triples = %0d.%02d per triple",
                 (t_push_last - t_push_first) / (n_push - 1), n_push - 1, n_adv, n_push,
                 n_adv / n_push, (n_adv * 100 / n_push) % 100);
        n0 = n_push; a0 = n_adv;
        while (!dut.tag_ready) @(negedge clk);     // tag engine tables (boot)
        $display("tag engine ready %0d cycles after the seed", now - gstart);

        // ---- Phase A: isolated requests, FIFOs full before each ----
        $display("PHASE A (isolated, FIFOs full; first offered beat -> last response beat):");
        for (i = 0; i < NA; i = i + 1) begin
            wait_full(i);
            repeat (5) @(negedge clk);
            send(i);
            while (n_resp < i + 1) @(negedge clk);
            repeat (2) @(negedge clk);
            cur = -1;
            show(i);
        end

        // ---- Phase B: back-to-back, alternating servers ----
        wait_full(NA);
        repeat (5) @(negedge clk);
        nb_start = n_resp; tB0 = now; pop_wait = 0; ovl_accepts = 0;
        fork
            begin : feeder
                for (i = NA; i < NF; i = i + 1) send(i);   // send() returns when accepted
            end
            begin : drain
                while (n_resp < NF) @(negedge clk);
            end
        join
        tB1 = t_resp_done[NF - 1];
        $display("PHASE B (back-to-back, %0d requests alternating servers, from first offer):", NF - NA);
        for (i = NA; i < NF && i < NA + 12; i = i + 1) show(i);
        $display("  completion-to-completion (steady, requests %0d..%0d): %0d cycles per request",
                 NA + 1, NF - 1, (t_resp_done[NF - 1] - t_resp_done[NA]) / (NF - NA - 1));
        for (i = NA + 1; i < NF && i < NA + 12; i = i + 1)
            $display("  req %0d: offered %0d cycles before the previous response completed, accepted %0d cycles after it",
                     i, t_resp_done[i - 1] - t_offer[i], t_accept[i] - t_resp_done[i - 1]);
        begin : sustained
            integer nreq, cyc, rb;
            nreq = NF - NA - 1;
            cyc  = t_resp_done[NF - 1] - t_resp_done[NA];
            rb   = f_len[NA] + 3344;                 // response = request + 3,344 B
            $display("  SUSTAINED over %0d requests: %0d.%02d cycles/request; at 200 MHz: %0d.%01d Gb/s out (%0d-byte responses), %0d.%02d M complete triples/s",
                     nreq, cyc / nreq, (cyc * 100 / nreq) % 100,
                     (200 * nreq * 8 * rb / cyc) / 1000, ((200 * nreq * 8 * rb / cyc) % 1000) / 100, rb,
                     (200 * nreq * 32 / cyc), ((20000 * nreq * 32 / cyc) % 100));
        end
        $display("  cycles waiting on an EMPTY FIFO in S_POP_BMT: %0d (one real pop per cycle since step 4a)", pop_wait);
        $display("  ingest beats accepted while a response was in POP_BMT/RMAC/OUTPUT: %0d", ovl_accepts);
        $display("  generator during phase B: %0d triples pushed in %0d cycles; FIFO counts at end s0=%0d s1=%0d",
                 n_push - n0, tB1 - tB0, dut.u_bmt.count_s0, dut.u_bmt.count_s1);
        $fclose(fd);
        $display("DONE: %0d responses", n_resp);
        $finish;
    end
    initial begin #(10 * 3000000); $display("TIMEOUT"); $finish; end
endmodule
