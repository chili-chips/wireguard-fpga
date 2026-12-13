// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// Wireguard-1GE FPGA * NLnet-sponsored open-source implementation
//--------------------------------------------------------------------------
// Description:
//   A port whose TX clock stops must not hold the data plane. dpe_demux
//   feeds the four Ethernet MACs (eth_mac), as in top. Ports 2 to 4 have a
//   link at 1000 Mb/s. Port 1 runs at 10 Mb/s through the reset (its PHY
//   clocks run at power-up), then loses its link: its RX clock and its TX
//   clock (the PHY's MII TXC at 10 Mb/s) stop.
//   1. 300 broadcast frames, one a microsecond: the demux takes every one
//      (no stall), ports 2 to 4 send all 300, port 1 none; port 1 counts
//      300 drops and reads its TX clock stopped, the others running; then
//      the demux is empty (the drain a table write waits for completes).
//   2. Port 1's PHY clocks start again (10 Mb/s): its TX clock reads running, two
//      frames to it go out.
//   3. 300 frames to port 1 back to back, far faster than 10 Mb/s: the
//      demux still takes every one at once; port 1 drops what its TX FIFO
//      cannot hold (full) and counts it.
//==========================================================================

module tb
  import dpe_pkg::*;
();
  glbl glbl ();  // the GSR the Xilinx primitive models read

  localparam int N_FRAMES = 300;
  localparam int BEATS = 4;  // a 64-byte frame
  localparam int STALL_CLKS = 2000;  // a beat that waits this long: the demux is stuck

  // rst resets the MACs' async and sync logic, as the system reset does
  // verilator lint_off SYNCASYNCNET
  logic clk, rst;
  // verilator lint_on SYNCASYNCNET
  logic gtx_clk, gtx_rst;
  logic clk125, clk25, clk2m5;  // the PHYs' clocks
  logic p1_clk_on = 1'b1;  // port 1's PHY clocks run (10 Mb/s)
  int   fails = 0;

  // 80 MHz at 1 ns precision: halves of 6, 6, 7, 6 ns, 12.5 ns on average
  initial begin
    clk = 1'b0;
    forever begin
      #6ns clk = 1'b1;
      #6ns clk = 1'b0;
      #7ns clk = 1'b1;
      #6ns clk = 1'b0;
    end
  end
  initial begin
    gtx_clk = 1'b0;
    clk125  = 1'b0;
    clk25   = 1'b0;
    clk2m5  = 1'b0;
  end
  always #4ns gtx_clk = ~gtx_clk;
  always #4ns clk125 = ~clk125;
  always #20ns clk25 = ~clk25;
  always #200ns clk2m5 = ~clk2m5;

  axis_if #(
      .DATA_W (DPE_DATA_W),
      .ID_W   (DPE_ID_W),
      .user_t (dpe_tuser_t)
  ) from_dpe (
      .clk (clk),
      .rst (rst)
  );
  axis_if #(
      .DATA_W (DPE_DATA_W),
      .ID_W   (DPE_ID_W),
      .user_t (dpe_tuser_t)
  ) to_port[DPE_PORTS] (
      .clk (clk),
      .rst (rst)
  );
  axis_if #(
      .DATA_W (DPE_DATA_W),
      .ID_W   (DPE_ID_W),
      .user_t (dpe_tuser_t)
  ) from_eth[4] (
      .clk (clk),
      .rst (rst)
  );

  dpe_demux u_demux (
      .from_dpe (from_dpe),
      .to_port  (to_port)
  );
  assign to_port[0].tready = 1'b1;  // the CPU takes every frame

  gmii_if gmii[4] ();
  logic [1:0] speed[4];
  logic [3:0] tx_clk_ok;
  logic [3:0] tx_drop;
  int frames_out[4];  // frames each port sent on its GMII pins
  int drops[4];  // its tx_drop pulses

  for (genvar k = 0; k < 4; k++) begin : g_eth
    if (k == 0) begin : g_port1
      assign gmii[k].rx_clk     = p1_clk_on & clk2m5;
      assign gmii[k].mii_tx_clk = p1_clk_on & clk2m5;
    end
    else begin : g_port234
      assign gmii[k].rx_clk     = clk125;
      assign gmii[k].mii_tx_clk = clk25;
    end
    assign gmii[k].rxd  = '0;
    assign gmii[k].rxdv = 1'b0;
    assign gmii[k].rxer = 1'b0;
    assign from_eth[k].tready = 1'b1;

    eth_mac u_eth (
        .gtx_clk   (gtx_clk),
        .gtx_rst   (gtx_rst),
        .gmii      (gmii[k]),
        .speed     (speed[k]),
        .tx_clk_ok (tx_clk_ok[k]),
        .tx_drop   (tx_drop[k]),
        .rx_fifo   (from_eth[k]),
        .tx_fifo   (to_port[k+1])
    );

    // counted after the reset (a random start value is no frame, no drop)
    initial frames_out[k] = 0;
    always @(posedge gmii[k].txen) begin
      if (!rst) frames_out[k] <= frames_out[k] + 1;
    end
    initial drops[k] = 0;
    always @(posedge clk) begin
      if (!rst && tx_drop[k]) drops[k] <= drops[k] + 1;
    end
  end

  task automatic check(input string what, input bit ok);
    $display("%t %s: %s", $time, ok ? "ok  " : "FAIL", what);
    if (!ok) fails++;
  endtask

  // one frame of BEATS beats to dst; 0 when a beat waited STALL_CLKS
  task automatic send(input dpe_addr_t dst, input byte_t n, output bit ok);
    ok = 1'b1;
    for (int b = 0; b < BEATS; b++) begin
      int w = 0;
      from_dpe.tvalid    <= 1'b1;
      from_dpe.tdata     <= {n, 8'(b), 112'h0102_0304_0506_0708_090A_0B0C_0D0E};
      from_dpe.tkeep     <= '1;
      from_dpe.tlast     <= b == BEATS - 1;
      from_dpe.tuser     <= '0;
      from_dpe.tuser.dst <= dst;
      from_dpe.tid       <= '0;
      @(posedge clk);
      while (!from_dpe.tready) begin
        if (++w == STALL_CLKS) begin
          ok = 1'b0;
          from_dpe.tvalid <= 1'b0;
          return;
        end
        @(posedge clk);
      end
    end
    from_dpe.tvalid <= 1'b0;
  endtask

  // the demux holds no beat: what a table write's drain waits for
  dpe_ports_t out_valid;
  for (genvar p = 0; p < DPE_PORTS; p++) begin : g_out_valid
    assign out_valid[p] = to_port[p].tvalid;
  end
  function automatic bit demux_empty();
    return !from_dpe.tvalid && out_valid == '0;
  endfunction

  initial begin
    bit ok;
    int sent, d0, out0;
    int base[4];  // frames out before phase 1: a random start may leave a stray txen edge
    // a rising edge of the resets before any clock edge: the PHY interface's
    // reset synchronizers assert on it (asynchronously), whatever their
    // random start value
    rst     = 1'b0;
    gtx_rst = 1'b0;
    from_dpe.tvalid = 1'b0;
    #1ns;
    rst     = 1'b1;
    gtx_rst = 1'b1;
    #2us;  // a few edges of every PHY clock: their domains reset too
    rst     = 1'b0;
    gtx_rst = 1'b0;
    #10us;
    p1_clk_on = 1'b0;  // port 1 loses its link
    #30us;  // the speed detect, the TX clock check

    // 1. port 1's TX clock stopped
    base = frames_out;
    check("port 1: no RX clock, 10 Mb/s; ports 2 to 4 1000 Mb/s",
          speed[0] == 2'b00 && speed[1] == 2'b10 && speed[2] == 2'b10 && speed[3] == 2'b10);
    check("port 1: TX clock stopped; ports 2 to 4 running", tx_clk_ok == 4'b1110);
    sent = 0;
    for (int n = 0; n < N_FRAMES; n++) begin
      send(DPE_ADDR_BCAST, 8'(n), ok);
      if (!ok) break;
      sent++;
      repeat (76) @(posedge clk);  // a frame a microsecond
    end
    check($sformatf("1: the demux took all %0d broadcast frames (took %0d)", N_FRAMES, sent),
          sent == N_FRAMES);
    #20us;
    check($sformatf("1: ports 2 to 4 sent all of them (%0d %0d %0d), port 1 none (%0d)",
                    frames_out[1] - base[1], frames_out[2] - base[2], frames_out[3] - base[3],
                    frames_out[0] - base[0]),
          frames_out[1] - base[1] == N_FRAMES && frames_out[2] - base[2] == N_FRAMES &&
          frames_out[3] - base[3] == N_FRAMES && frames_out[0] == base[0]);
    check($sformatf("1: port 1 counted %0d drops, the others none (%0d %0d %0d)", drops[0],
                    drops[1], drops[2], drops[3]),
          drops[0] == N_FRAMES && drops[1] == 0 && drops[2] == 0 && drops[3] == 0);
    check("1: the demux is empty (drained)", demux_empty());

    // 2. port 1's clocks start again: 10 Mb/s
    p1_clk_on = 1'b1;
    #30us;
    check("2: port 1: 10 Mb/s, TX clock running", speed[0] == 2'b00 && tx_clk_ok[0]);
    d0   = drops[0];
    out0 = frames_out[0];
    for (int n = 0; n < 2; n++) begin
      send(DPE_ADDR_ETH_1, 8'(n), ok);
      check("2: the demux took a frame to port 1", ok);
    end
    #200us;  // 2 frames at 10 Mb/s: about 120 us
    check($sformatf("2: port 1 sent both (%0d), no drop", frames_out[0] - out0),
          frames_out[0] - out0 == 2 && drops[0] == d0);

    // 3. far more than 10 Mb/s to port 1: its TX FIFO fills, it drops
    out0 = frames_out[0];
    sent = 0;
    for (int n = 0; n < N_FRAMES; n++) begin
      send(DPE_ADDR_ETH_1, 8'(n), ok);
      if (!ok) break;
      sent++;
    end
    check($sformatf("3: the demux took all %0d frames to port 1 back to back (took %0d)",
                    N_FRAMES, sent), sent == N_FRAMES);
    repeat (20) @(posedge clk);
    // 8 KB hold 128 frames of 64 bytes; a few more leave meanwhile
    check($sformatf("3: port 1 dropped and counted what its FIFO could not hold (%0d)",
                    drops[0] - d0), drops[0] - d0 >= N_FRAMES - 128 - 4 &&
          drops[0] - d0 <= N_FRAMES - 128 + 1);
    check("3: the demux is empty (drained)", demux_empty());
    check($sformatf("3: port 1 still sending (%0d so far)", frames_out[0] - out0),
          frames_out[0] - out0 >= 1);

    $display("RESULT: %s (%0d failed)", fails == 0 ? "PASS" : "FAIL", fails);
    $finish;
  end

  // a run that hangs ends here
  initial begin
    #3ms;
    $display("RESULT: FAIL (timeout)");
    $finish;
  end
endmodule

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
