`timescale 1ns / 1ps
// ============================================================================
// pilot_sw_krnl.v -- Vitis RTL kernel (ap_ctrl_none) putting the PILOT
// switch between the two QSFP28 ports of an Alveo U55C, next to the XUP VNx
// cmac_0 / cmac_1 kernels:
//
//   cmac_0.M_AXIS -> s_axis_0 -> switch port 0 (server 0) -> m_axis_0 -> cmac_0.S_AXIS
//   cmac_1.M_AXIS -> s_axis_1 -> switch port 1 (server 1) -> m_axis_1 -> cmac_1.S_AXIS
//   switch port 2 (client) is not connected (no third QSFP): no input,
//   output accepted and discarded.
//
// Clocks: ap_clk (platform kernel clock, 300 MHz, the CMAC kernels' AXIS
// clock) for the AXI-Lite registers and the streams; ap_clk_2 for the switch
// core (it closes timing at 200 MHz out of context). Four asynchronous
// xpm_fifo_axis cross the streams; the AXI-Lite registers cross as
// quasi-static values (see pilot_sw.xdc).
//
// Registers (byte offsets, 32-bit):
//   0x10..0x2C  W   seed words 0..7, seed[255:224] at 0x10 ... seed[31:0] at 0x2C
//   0x30        W   bit 0: 1 = load the seed (one pulse to the core),
//                   bit 1: core reset (1 = held in reset). Read back: bit 1.
//   0x34        RW  bit 0: 1 = software-compatible mode (v1 PilotPacket
//                   frames, BmtCrypto AES-GCM with AAD, no SEQ/RSEQ/RTAG),
//                   0 = v2 secure mode. Latched by the core per request:
//                   change it only while the servers are quiet.
//   0x38        RW  bits 15:0: pending-slot timeout in ticks of 2^14 core
//                   cycles (0 = never evict; the default).
//   0x3C        W   bit 0: 1 = flush every pending slot (one pulse).
//   0x40..0x78  R   the core's 15 status words (pilot_switch_top `stats`):
//                   0x40 auth  0x44 replay  0x48 unprovisioned  0x4C oversize
//                   0x50 malformed  0x54 runt  0x58 pend_full  0x5C dup
//                   0x60 last_seq_s0  0x64 last_seq_s1  0x68 resp_seq_s0
//                   0x6C resp_seq_s1  0x70 flags (bit 3 = compat mode of
//                   the last request)  0x74 FIFO counts  0x78 pend evictions
//   0x80/0x84   R   frames received from QSFP0 / QSFP1 (ap_clk)
//   0x88/0x8C   R   frames sent to QSFP0 / QSFP1
//   0x90/0x94   R   cycles QSFP0 / QSFP1 input waited on a full FIFO
//   0x98        R   frames the switch sent to the client port (discarded)
//   0xFC        R   0x50494C33 ("PIL3")
// Status words come from another clock domain: read twice if a value must
// be exact.
// ============================================================================
module pilot_sw_krnl (
    input  wire          ap_clk,
    input  wire          ap_rst_n,
    input  wire          ap_clk_2,

    input  wire          s_axi_control_awvalid,
    output wire          s_axi_control_awready,
    input  wire [11:0]   s_axi_control_awaddr,
    input  wire          s_axi_control_wvalid,
    output wire          s_axi_control_wready,
    input  wire [31:0]   s_axi_control_wdata,
    input  wire [3:0]    s_axi_control_wstrb,
    input  wire          s_axi_control_arvalid,
    output wire          s_axi_control_arready,
    input  wire [11:0]   s_axi_control_araddr,
    output wire          s_axi_control_rvalid,
    input  wire          s_axi_control_rready,
    output wire [31:0]   s_axi_control_rdata,
    output wire [1:0]    s_axi_control_rresp,
    output wire          s_axi_control_bvalid,
    input  wire          s_axi_control_bready,
    output wire [1:0]    s_axi_control_bresp,

    input  wire [511:0]  s_axis_0_tdata,
    input  wire [63:0]   s_axis_0_tkeep,
    input  wire          s_axis_0_tlast,
    input  wire          s_axis_0_tvalid,
    output wire          s_axis_0_tready,
    output wire [511:0]  m_axis_0_tdata,
    output wire [63:0]   m_axis_0_tkeep,
    output wire          m_axis_0_tlast,
    output wire          m_axis_0_tvalid,
    input  wire          m_axis_0_tready,

    input  wire [511:0]  s_axis_1_tdata,
    input  wire [63:0]   s_axis_1_tkeep,
    input  wire          s_axis_1_tlast,
    input  wire          s_axis_1_tvalid,
    output wire          s_axis_1_tready,
    output wire [511:0]  m_axis_1_tdata,
    output wire [63:0]   m_axis_1_tkeep,
    output wire          m_axis_1_tlast,
    output wire          m_axis_1_tvalid,
    input  wire          m_axis_1_tready
);
    // =========================================================================
    // AXI-Lite slave (ap_clk)
    // =========================================================================
    reg  [31:0]  seed_w [0:7];
    reg          ctl_core_rst;
    reg          seed_tgl;                  // toggles on each "load seed" write
    reg  [31:0]  rx_frames0, rx_frames1, tx_frames0, tx_frames1, wait0, wait1, cl_frames;
    reg          ctl_compat;
    reg  [15:0]  ctl_pend_to;
    reg          flush_tgl;                 // toggles on each "flush" write
    wire [32*15-1:0] stats_core;
    (* ASYNC_REG = "TRUE" *) reg [32*15-1:0] stats_s1, stats_s2;
    always @(posedge ap_clk) begin stats_s1 <= stats_core; stats_s2 <= stats_s1; end

    reg          aw_ok, w_ok, bv, rv;
    reg  [11:0]  awa;
    reg  [31:0]  wd;
    reg  [31:0]  rd;
    assign s_axi_control_awready = !aw_ok && !bv;
    assign s_axi_control_wready  = !w_ok && !bv;
    assign s_axi_control_bvalid  = bv;
    assign s_axi_control_bresp   = 2'b00;
    assign s_axi_control_arready = !rv;
    assign s_axi_control_rvalid  = rv;
    assign s_axi_control_rdata   = rd;
    assign s_axi_control_rresp   = 2'b00;

    integer k;
    always @(posedge ap_clk) begin
        if (!ap_rst_n) begin
            aw_ok <= 1'b0; w_ok <= 1'b0; bv <= 1'b0; rv <= 1'b0;
            awa <= 12'b0; wd <= 32'b0; rd <= 32'b0;
            ctl_core_rst <= 1'b0; seed_tgl <= 1'b0;
            ctl_compat <= 1'b0; ctl_pend_to <= 16'b0; flush_tgl <= 1'b0;
            for (k = 0; k < 8; k = k + 1) seed_w[k] <= 32'b0;
        end else begin
            if (s_axi_control_awvalid && s_axi_control_awready) begin aw_ok <= 1'b1; awa <= s_axi_control_awaddr; end
            if (s_axi_control_wvalid && s_axi_control_wready)   begin w_ok  <= 1'b1; wd  <= s_axi_control_wdata;  end
            if (aw_ok && w_ok) begin
                aw_ok <= 1'b0; w_ok <= 1'b0; bv <= 1'b1;
                if (awa >= 12'h10 && awa <= 12'h2C) seed_w[(awa - 12'h10) >> 2] <= wd;
                if (awa == 12'h30) begin
                    ctl_core_rst <= wd[1];
                    if (wd[0]) seed_tgl <= !seed_tgl;
                end
                if (awa == 12'h34) ctl_compat  <= wd[0];
                if (awa == 12'h38) ctl_pend_to <= wd[15:0];
                if (awa == 12'h3C && wd[0]) flush_tgl <= !flush_tgl;
            end
            if (bv && s_axi_control_bready) bv <= 1'b0;
            if (s_axi_control_arvalid && s_axi_control_arready) begin
                rv <= 1'b1;
                case (s_axi_control_araddr)
                    12'h30:  rd <= {30'b0, ctl_core_rst, 1'b0};
                    12'h34:  rd <= {31'b0, ctl_compat};
                    12'h38:  rd <= {16'b0, ctl_pend_to};
                    12'h80:  rd <= rx_frames0;
                    12'h84:  rd <= rx_frames1;
                    12'h88:  rd <= tx_frames0;
                    12'h8C:  rd <= tx_frames1;
                    12'h90:  rd <= wait0;
                    12'h94:  rd <= wait1;
                    12'h98:  rd <= cl_frames;
                    12'hFC:  rd <= 32'h50494C33;
                    default: if (s_axi_control_araddr >= 12'h40 && s_axi_control_araddr <= 12'h78)
                                 rd <= stats_s2[32 * ((s_axi_control_araddr - 12'h40) >> 2) +: 32];
                             else rd <= 32'b0;
                endcase
            end
            if (rv && s_axi_control_rready) rv <= 1'b0;
        end
    end

    // frame / stall counters at the kernel boundary (ap_clk)
    always @(posedge ap_clk) begin
        if (!ap_rst_n) begin
            rx_frames0 <= 0; rx_frames1 <= 0; tx_frames0 <= 0; tx_frames1 <= 0; wait0 <= 0; wait1 <= 0;
        end else begin
            if (s_axis_0_tvalid && s_axis_0_tready && s_axis_0_tlast) rx_frames0 <= rx_frames0 + 1;
            if (s_axis_1_tvalid && s_axis_1_tready && s_axis_1_tlast) rx_frames1 <= rx_frames1 + 1;
            if (m_axis_0_tvalid && m_axis_0_tready && m_axis_0_tlast) tx_frames0 <= tx_frames0 + 1;
            if (m_axis_1_tvalid && m_axis_1_tready && m_axis_1_tlast) tx_frames1 <= tx_frames1 + 1;
            if (s_axis_0_tvalid && !s_axis_0_tready) wait0 <= wait0 + 1;
            if (s_axis_1_tvalid && !s_axis_1_tready) wait1 <= wait1 + 1;
        end
    end

    // =========================================================================
    // Core clock domain (ap_clk_2): reset, seed
    // =========================================================================
    wire core_rst_req = !ap_rst_n || ctl_core_rst;
    wire core_rst_n;
    xpm_cdc_async_rst #(.DEST_SYNC_FF(4), .RST_ACTIVE_HIGH(0)) u_rst (
        .src_arst(!core_rst_req), .dest_clk(ap_clk_2), .dest_arst(core_rst_n));
    // AXIS FIFO resets: active-low, source clock ap_clk
    wire fifo_rst_n = ap_rst_n && !ctl_core_rst;

    (* ASYNC_REG = "TRUE" *) reg [2:0] tgl_s;
    reg  seed_pulse;
    always @(posedge ap_clk_2) begin
        tgl_s      <= {tgl_s[1:0], seed_tgl};
        seed_pulse <= tgl_s[2] ^ tgl_s[1];
    end
    // flush: toggle crossing, as the seed load
    (* ASYNC_REG = "TRUE" *) reg [2:0] ftgl_s;
    reg  flush_pulse;
    always @(posedge ap_clk_2) begin
        ftgl_s      <= {ftgl_s[1:0], flush_tgl};
        flush_pulse <= ftgl_s[2] ^ ftgl_s[1];
    end
    // mode and timeout: quasi-static, two flops
    (* ASYNC_REG = "TRUE" *) reg        mode_c1, mode_c2;
    (* ASYNC_REG = "TRUE" *) reg [15:0] pto_c1, pto_c2;
    always @(posedge ap_clk_2) begin
        mode_c1 <= ctl_compat;  mode_c2 <= mode_c1;
        pto_c1  <= ctl_pend_to; pto_c2  <= pto_c1;
    end
    // seed words are written before the toggle and held: quasi-static
    (* ASYNC_REG = "TRUE" *) reg [255:0] seed_c1, seed_c2;
    always @(posedge ap_clk_2) begin
        seed_c1 <= {seed_w[0], seed_w[1], seed_w[2], seed_w[3], seed_w[4], seed_w[5], seed_w[6], seed_w[7]};
        seed_c2 <= seed_c1;
    end

    // =========================================================================
    // Stream clock crossings
    // =========================================================================
    wire [511:0] i0_d, i1_d, o0_d, o1_d;
    wire [63:0]  i0_k, i1_k, o0_k, o1_k;
    wire         i0_l, i1_l, o0_l, o1_l, i0_v, i1_v, o0_v, o1_v, i0_r, i1_r, o0_r, o1_r;

`define PILOT_AXIS_FIFO(NAME, SCLK, MCLK, SV, SR, SD, SK, SL, MV, MR, MD, MK, ML) \
    xpm_fifo_axis #(.CLOCKING_MODE("independent_clock"), .FIFO_DEPTH(512), .FIFO_MEMORY_TYPE("auto"), \
                    .TDATA_WIDTH(512), .TUSER_WIDTH(1), .TID_WIDTH(1), .TDEST_WIDTH(1), \
                    .CDC_SYNC_STAGES(3), .PACKET_FIFO("false"), .USE_ADV_FEATURES("0000")) NAME ( \
        .s_aclk(SCLK), .m_aclk(MCLK), .s_aresetn(fifo_rst_n), \
        .s_axis_tvalid(SV), .s_axis_tready(SR), .s_axis_tdata(SD), .s_axis_tkeep(SK), .s_axis_tlast(SL), \
        .s_axis_tstrb(SK), .s_axis_tid(1'b0), .s_axis_tdest(1'b0), .s_axis_tuser(1'b0), \
        .m_axis_tvalid(MV), .m_axis_tready(MR), .m_axis_tdata(MD), .m_axis_tkeep(MK), .m_axis_tlast(ML), \
        .m_axis_tstrb(), .m_axis_tid(), .m_axis_tdest(), .m_axis_tuser(), \
        .almost_empty_axis(), .almost_full_axis(), .dbiterr_axis(), .prog_empty_axis(), .prog_full_axis(), \
        .rd_data_count_axis(), .sbiterr_axis(), .wr_data_count_axis(), \
        .injectdbiterr_axis(1'b0), .injectsbiterr_axis(1'b0));

    `PILOT_AXIS_FIFO(u_fi0, ap_clk, ap_clk_2, s_axis_0_tvalid, s_axis_0_tready, s_axis_0_tdata, s_axis_0_tkeep, s_axis_0_tlast,
                     i0_v, i0_r, i0_d, i0_k, i0_l)
    `PILOT_AXIS_FIFO(u_fi1, ap_clk, ap_clk_2, s_axis_1_tvalid, s_axis_1_tready, s_axis_1_tdata, s_axis_1_tkeep, s_axis_1_tlast,
                     i1_v, i1_r, i1_d, i1_k, i1_l)
    `PILOT_AXIS_FIFO(u_fo0, ap_clk_2, ap_clk, o0_v, o0_r, o0_d, o0_k, o0_l,
                     m_axis_0_tvalid, m_axis_0_tready, m_axis_0_tdata, m_axis_0_tkeep, m_axis_0_tlast)
    `PILOT_AXIS_FIFO(u_fo1, ap_clk_2, ap_clk, o1_v, o1_r, o1_d, o1_k, o1_l,
                     m_axis_1_tvalid, m_axis_1_tready, m_axis_1_tdata, m_axis_1_tkeep, m_axis_1_tlast)
`undef PILOT_AXIS_FIFO

    // =========================================================================
    // The switch (little-endian ports for the CMAC)
    // =========================================================================
    wire        m2_v, m2_l;
    reg  [31:0] cl_frames_c;
    // The servers' BlueField-2 DPUs pass frames up to the standard 1514 bytes
    // only: a bundle of 24 triples, payload up to 18 words per request.
    pilot_switch_cmac_top #(.BMT_BUNDLE_SIZE(24), .MAX_RESP_BYTES(1514)) u_sw (
        .clk(ap_clk_2), .rst_n(core_rst_n),
        .seed_valid(seed_pulse), .seed_data(seed_c2),
        .s0_tdata(i0_d), .s0_tkeep(i0_k), .s0_tlast(i0_l), .s0_tvalid(i0_v), .s0_tready(i0_r),
        .m0_tdata(o0_d), .m0_tkeep(o0_k), .m0_tlast(o0_l), .m0_tvalid(o0_v), .m0_tready(o0_r),
        .s1_tdata(i1_d), .s1_tkeep(i1_k), .s1_tlast(i1_l), .s1_tvalid(i1_v), .s1_tready(i1_r),
        .m1_tdata(o1_d), .m1_tkeep(o1_k), .m1_tlast(o1_l), .m1_tvalid(o1_v), .m1_tready(o1_r),
        .s2_tdata(512'b0), .s2_tkeep(64'b0), .s2_tlast(1'b0), .s2_tvalid(1'b0), .s2_tready(),
        .m2_tdata(), .m2_tkeep(), .m2_tlast(m2_l), .m2_tvalid(m2_v), .m2_tready(1'b1),
        .compat_mode(mode_c2), .pend_timeout(pto_c2), .pend_flush(flush_pulse),
        .stats(stats_core));
    always @(posedge ap_clk_2)
        if (!core_rst_n) cl_frames_c <= 0;
        else if (m2_v && m2_l) cl_frames_c <= cl_frames_c + 1;
    (* ASYNC_REG = "TRUE" *) reg [31:0] cl_s1;
    always @(posedge ap_clk) begin cl_s1 <= cl_frames_c; cl_frames <= cl_s1; end
endmodule
