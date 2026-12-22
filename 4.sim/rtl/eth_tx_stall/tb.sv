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
//   4. Port 1's TXC stops while it sends (its MAC in a frame, its TX FIFO
//      still full from 3), its RX clock runs on (10 Mb/s): the port reads
//      its TX clock stopped; 50 broadcast frames: the demux takes them all,
//      ports 2 to 4 send them, port 1 drops and counts them, the demux is
//      empty. TXC runs again: the port reads it running and sends on.
//      What the bench sees of the frame the stop cut: the MAC's clock just
//      paused, so the MAC goes on where it stopped, and the frame comes out
//      whole, its FCS good (checked: every frame port 1 sends in 4 has a
//      good FCS). On a board the PHY sees that pause too (it stopped its
//      own TXC): what it puts on the wire then is up to the PHY, at worst
//      one frame with a bad FCS, which the far end drops.
//   5. The cable pulled: port 1's RX clock and TXC stop, its TX clock mux
//      stays on TXC (10 Mb/s). Then a link at 1000 Mb/s: 125 MHz RX clock,
//      and the PHY drives no TXC. The mux must leave the stopped TXC for the
//      GTX clock (gmii_phy_if: BUFGCTRL with IGNORE1; the model,
//      4.sim/models/BUFGCTRL.sv, lets go of a clock without IGNORE only
//      after its high phase, as the primitive does): the port reads its TX
//      clock running and sends 20 frames, none dropped. With a BUFGMUX_CTRL
//      (IGNORE off) the port stays without a TX clock and drops them all.
//   6. Speed changes with TXC running: down to 10 Mb/s, two frames out with
//      a good FCS; up to 1000 Mb/s while TXC still runs, 20 frames out. Both
//      switches may put a short pulse on the TX clock (the model does):
//      gmii_phy_if holds the TX side in reset across them. Each switch away
//      from a running clock must come after the TX side saw its reset on an
//      edge of that clock (checked throughout).
//   7. The cable pulled at 1000 Mb/s, TXC stopped, while a long frame to
//      port 1 comes in slowly: the speed detect reads 10 Mb/s, the mux goes
//      to the stopped TXC, and the TX side stays in reset (no clock ends
//      it). The demux still takes the frame and 10 broadcast frames at
//      once, ports 2 to 4 send those, port 1 drops all 11, the demux is
//      empty. A link at 1000 Mb/s again: port 1 sends two frames, whole and
//      with a good FCS, and nothing of the cut one.
//   8. 20 frames to port 1 at 10 Mb/s, queued in its TX FIFO, then a link
//      at 1000 Mb/s: the TX reset across the switch wipes them and cuts the
//      one on the pins. Each is whole on the pins or counted dropped, once.
//      6 more frames to port 1 in that reset, from the TX FIFO's write side
//      entering it on: they are dropped as they come in while the FIFO
//      pulses its wiped frames, so tx_drop carries 2 on some clocks (both
//      counted: the sum checked, and the 2 seen).
//   9. A re-link at 10 Mb/s in a long frame to port 1 that comes in slowly:
//      the switch's reset comes and goes in the frame. Nothing of it goes
//      out, it is counted once, and two frames after it go out whole.
//      9b: the same up to 1000 Mb/s, the frame held still from the reset
//      on to after it (no beat in the reset: only the frame in progress
//      marks it dropped).
//   10. Broadcast frames, one each 2 us, across four speed changes of port
//      1: the demux takes each at once, ports 2 to 4 send all; each frame
//      to port 1 is whole on the pins or counted dropped, once.
//   11. Down to 10 Mb/s, two frames to port 1, and its TXC stops on the
//      first one's last nibble (its MAC holds the frame's end, not yet
//      counted done); then a link at 1000 Mb/s: the reset ends the frame on
//      the pins short of that nibble, and both frames are counted dropped,
//      none whole. Then two frames whole at 1000 Mb/s.
//   12. 100 frames to port 1 back to back at 1000 Mb/s, then down to 10
//      Mb/s with frames still queued: the GTX clock runs into the reset, so
//      the done count sees edges in it before the TX FIFO's flush reads it.
//      Each frame whole on the pins or counted dropped, once.
//   Throughout, each frame on port 1's pins is checked: whole (FCS and the
//   data send() made: no part lost, no two frames merged) or cut short by a
//   TX reset (counted as dropped: phases 8, 10, 11 and 12). And on each edge of
//   port 1's TX clock in its reset (risen before that edge), the MAC must
//   put no tx_en on the pins and no frame done to its TX FIFO.
//==========================================================================

module tb
  import dpe_pkg::*;
();
  glbl glbl ();  // the GSR the Xilinx primitive models read

  localparam int N_FRAMES = 300;
  localparam int N_STOP = 50;  // phase 4's broadcast frames
  localparam int N_RELINK = 20;  // phase 5's frames to port 1
  localparam int N_PULL = 10;  // phase 7's broadcast frames
  localparam int BEATS = 4;  // a 64-byte frame
  localparam int LONG_BEATS = 60;  // phase 7's long frame (960 bytes)
  localparam int STALL_CLKS = 2000;  // a beat that waits this long: the demux is stuck
  localparam int N_QUEUE = 20;  // phase 8's frames to port 1, queued at 10 Mb/s
  localparam int N_IN_RST = 6;  // phase 8's frames to port 1 in the TX reset
  localparam int N_BURST = 100;  // phase 12's frames to port 1, back to back at 1000 Mb/s
  localparam int N_SWITCH = 56;  // phase 9's broadcast frames, across three switches
  localparam int SLOW_GAP = 100;  // phase 9's long frame: a beat every 101 clocks (75 us)

  // rst resets the MACs' async and sync logic, as the system reset does
  // verilator lint_off SYNCASYNCNET
  logic clk, rst;
  // verilator lint_on SYNCASYNCNET
  logic gtx_clk, gtx_rst;
  logic clk125, clk25, clk2m5;  // the PHYs' clocks
  logic p1_rx_on = 1'b1;  // port 1's PHY clocks: RX (10 Mb/s)
  logic p1_txc_on = 1'b1;  // and the MII TXC
  logic p1_rx_1g = 1'b0;  // its RX clock at 1000 Mb/s (125 MHz)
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
      .rst_n (~rst)
  );
  axis_if #(
      .DATA_W (DPE_DATA_W),
      .ID_W   (DPE_ID_W),
      .user_t (dpe_tuser_t)
  ) to_port[DPE_PORTS] (
      .clk (clk),
      .rst_n (~rst)
  );
  axis_if #(
      .DATA_W (DPE_DATA_W),
      .ID_W   (DPE_ID_W),
      .user_t (dpe_tuser_t)
  ) from_eth[4] (
      .clk (clk),
      .rst_n (~rst)
  );

  dpe_demux u_demux (
      .from_dpe (from_dpe),
      .to_port  (to_port)
  );
  assign to_port[0].tready = 1'b1;  // the CPU takes every frame

  gmii_if gmii[4] ();
  logic [1:0] speed[4];
  logic [3:0] tx_clk_ok;
  logic [1:0] tx_drop[4];  // frames dropped this clock, up to 2
  int frames_out[4];  // frames each port sent on its GMII pins
  int drops[4];  // the frames its tx_drop counted

  for (genvar k = 0; k < 4; k++) begin : g_eth
    if (k == 0) begin : g_port1
      assign gmii[k].rx_clk     = p1_rx_1g ? clk125 : p1_rx_on & clk2m5;
      assign gmii[k].mii_tx_clk = p1_txc_on & clk2m5;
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
      if (!rst) drops[k] <= drops[k] + int'(tx_drop[k]);
    end
  end

  // clocks on which port 1's tx_drop carried 2: a frame its TX reset wiped
  // and one dropped as it came in, on the same clock
  int p1_drop2;
  initial p1_drop2 = 0;
  always @(posedge clk) begin
    if (!rst && tx_drop[0] == 2'd2) p1_drop2 <= p1_drop2 + 1;
  end

  // frames port 1's TX FIFO counted as wiped by a TX reset (its flush pulses)
  int p1_flush;
  initial p1_flush = 0;
  always @(posedge clk) begin
    if (!rst && g_eth[0].u_eth.tx_fifo_flush) p1_flush <= p1_flush + 1;
  end

  // port 1's TX clock (the mux's output), its reset, the mux's select (1:
  // TXC) and the reset across a switch
  logic p1_tx_clk, p1_tx_rst, p1_sel, p1_sw_rst;
  assign p1_tx_clk = g_eth[0].u_eth.eth.eth_mac_1g_gmii_inst.gmii_phy_if_inst.mac_gmii_tx_clk;
  assign p1_tx_rst = g_eth[0].u_eth.eth.eth_mac_1g_gmii_inst.gmii_phy_if_inst.mac_gmii_tx_rst;
  assign p1_sel = g_eth[0].u_eth.eth.eth_mac_1g_gmii_inst.gmii_phy_if_inst.tx_sel;
  assign p1_sw_rst = g_eth[0].u_eth.eth.eth_mac_1g_gmii_inst.gmii_phy_if_inst.tx_sw_rst;

  // on each edge of port 1's TX clock in its TX reset, the MAC puts no tx_en
  // on the pins (the pin flop's input) and no frame done to its TX FIFO (the
  // done count must hold from the reset on). Checked from 1 ns after the
  // reset rose: an edge in the same time step races it, as on a board
  logic p1_mac_tx_en, p1_frame_done;
  assign p1_mac_tx_en  = g_eth[0].u_eth.eth.eth_mac_1g_gmii_inst.gmii_phy_if_inst.mac_gmii_tx_en;
  assign p1_frame_done = g_eth[0].u_eth.eth.tx_frame_done;
  bit p1_rst_old = 1'b0;  // p1_tx_rst high for 1 ns or more
  int p1_rst_edges, p1_rst_bad;  // TX clock edges in the reset; of them, with tx_en or done

  initial begin
    forever begin
      @(posedge p1_tx_rst);
      #1ns;
      p1_rst_old = p1_tx_rst;
    end
  end
  initial begin
    forever begin
      @(negedge p1_tx_rst);
      p1_rst_old = 1'b0;
    end
  end
  initial begin
    p1_rst_edges = 0;
    p1_rst_bad   = 0;
    @(posedge rst);
    @(negedge rst);
    forever begin
      @(posedge p1_tx_clk);
      if (p1_rst_old) begin
        p1_rst_edges++;
        if (p1_mac_tx_en || p1_frame_done) begin
          p1_rst_bad++;
          $display("%t FAIL: port 1's TX reset: an edge with tx_en %0d, frame done %0d", $time,
                   p1_mac_tx_en, p1_frame_done);
        end
      end
    end
  end

  // port 1's frames: at 10 Mb/s (MII) a nibble a TX clock, at 1000 Mb/s
  // (GMII) a byte, low nibble first, sampled in the middle of the clock. With
  // p1_fcs on, each frame's FCS is checked: preamble and SFD off, the CRC-32
  // over the rest (FCS included) must leave the residue
  bit p1_fcs = 1'b0;
  int p1_fcs_good, p1_fcs_bad;
  bit [3:0] p1_nib[$];

  function automatic bit fcs_ok(input bit [3:0] nib[$]);
    bit [31:0] crc = '1;
    int i = 0;
    if (nib.size() % 2 != 0) return 1'b0;
    while (i + 1 < nib.size() && {nib[i+1], nib[i]} != 8'hD5) i += 2;  // the SFD
    if (i + 1 >= nib.size()) return 1'b0;
    for (int j = i + 2; j + 1 < nib.size(); j += 2) begin
      crc ^= {24'h0, nib[j+1], nib[j]};
      for (int b = 0; b < 8; b++) crc = (crc >> 1) ^ (crc[0] ? 32'hEDB8_8320 : 32'h0);
    end
    return crc == 32'hDEBB_20E3;
  endfunction

  // the frame's data as send() makes it: whole beats of 16 bytes, beat b
  // with its count of beats in byte 13, b in byte 14 and the frame's n in
  // byte 15. A frame cut short, a tail or two frames merged fail it
  function automatic bit data_ok(input bit [3:0] nib[$]);
    bit [7:0] by[$];
    int i = 0, beats;
    if (nib.size() % 2 != 0) return 1'b0;
    while (i + 1 < nib.size() && {nib[i+1], nib[i]} != 8'hD5) i += 2;  // the SFD
    for (int j = i + 2; j + 1 < nib.size(); j += 2) by.push_back({nib[j+1], nib[j]});
    if (by.size() < 20 || (by.size() - 4) % 16 != 0) return 1'b0;  // FCS off
    beats = (by.size() - 4) / 16;
    for (int b = 0; b < beats; b++) begin
      if (by[16*b] != 8'h0E || by[16*b+13] != 8'(beats) || by[16*b+14] != 8'(b) ||
          by[16*b+15] != by[15])
        return 1'b0;
    end
    return 1'b1;
  endfunction

  // every frame of port 1 after the reset: whole (FCS good, its data whole)
  // or broken: cut short by a TX reset (it ends in that reset), or worse
  // (p1_broken_bad: a frame partial, merged or bad with no reset to cut it)
  int p1_whole, p1_broken, p1_broken_bad;

  initial begin
    p1_fcs_good = 0;
    p1_fcs_bad  = 0;
    p1_whole    = 0;
    p1_broken   = 0;
    p1_broken_bad = 0;
    forever begin
      @(negedge p1_tx_clk);
      if (gmii[0].txen) begin
        p1_nib.push_back(gmii[0].txd[3:0]);
        if (!p1_sel) p1_nib.push_back(gmii[0].txd[7:4]);
      end
      else if (p1_nib.size() != 0) begin
        if (p1_fcs) begin
          if (fcs_ok(p1_nib)) p1_fcs_good++;
          else p1_fcs_bad++;
        end
        if (!rst) begin
          if (fcs_ok(p1_nib) && data_ok(p1_nib)) p1_whole++;
          else begin
            p1_broken++;
            if (p1_tx_rst) begin
              $display("%t port 1: a frame cut by a TX reset, %0d nibbles", $time, p1_nib.size());
            end
            else begin
              p1_broken_bad++;
              $display("%t FAIL: port 1: a broken frame out of reset, %0d nibbles (FCS %0d, data %0d)",
                       $time, p1_nib.size(), fcs_ok(p1_nib), data_ok(p1_nib));
            end
          end
        end
        p1_nib.delete();
      end
    end
  end

  // port 1's TX clock: a phase shorter than the GTX clock's half period
  // (4 ns) is a short pulse of a switch; the TX side must be in reset at it.
  // Counted from the first clock edge after the reset (before it, a random
  // start value is no edge)
  int p1_short, p1_short_bad;  // short phases; of them, out of reset

  initial begin
    time t_edge;
    p1_short     = 0;
    p1_short_bad = 0;
    @(posedge rst);
    @(negedge rst);
    @(p1_tx_clk);
    t_edge = $time;
    forever begin
      @(p1_tx_clk);
      if (!rst && $time - t_edge < 4) begin
        p1_short++;
        if (!p1_tx_rst) begin
          p1_short_bad++;
          $display("%t FAIL: port 1's TX clock: a %0d ns phase out of reset", $time,
                   $time - t_edge);
        end
      end
      t_edge = $time;
    end
  end

  // a switch of the mux away from a clock that runs (the GTX clock, or a TXC
  // that runs) must come after an edge of it found the TX side in the
  // switch's reset (a TX side that never saw it may take a short pulse
  // out of reset). Counted after the reset
  bit p1_armed = 1'b0;
  bit p1_rst_seen = 1'b0;  // an edge of the TX clock in this switch's reset
  int p1_sw, p1_sw_bad;  // switches; of them, before the TX side saw the reset

  initial begin
    @(posedge rst);
    @(negedge rst);
    p1_armed = 1'b1;
  end
  initial begin
    forever begin
      @(posedge p1_sw_rst);
      p1_rst_seen = 1'b0;
    end
  end
  initial begin
    forever begin
      @(posedge p1_tx_clk);
      if (p1_sw_rst) p1_rst_seen = 1'b1;
    end
  end
  initial begin
    p1_sw     = 0;
    p1_sw_bad = 0;
    forever begin
      @(p1_sel);
      if (p1_armed) begin
        p1_sw++;
        // to TXC: away from the GTX clock; to it: away from TXC, if it runs
        if (!p1_rst_seen && (p1_sel || p1_txc_on)) begin
          p1_sw_bad++;
          $display("%t FAIL: port 1's TX clock switched before the TX side saw the reset",
                   $time);
        end
      end
    end
  end

  int max_wait;  // the longest a beat waited for tready, from where it is cleared

  // port 1's last switch reset (gmii_phy_if tx_sw_rst): when it rose and fell
  time p1_sw_rise, p1_sw_fall;
  initial begin
    p1_sw_rise = 0;
    p1_sw_fall = 0;
    forever begin
      @(p1_sw_rst);
      if (p1_sw_rst) p1_sw_rise = $time;
      else p1_sw_fall = $time;
    end
  end

  task automatic check(input string what, input bit ok);
    $display("%t %s: %s", $time, ok ? "ok  " : "FAIL", what);
    if (!ok) fails++;
  endtask

  // one frame of beats beats to dst, gap clocks without tvalid after each
  // but the last; 0 when a beat waited STALL_CLKS. The first beat is driven
  // on a falling edge: a caller that comes from a delay may stand on a
  // rising edge, whose @(posedge clk) may then fire at once, and the next
  // beat would replace the first before the demux sees it
  // With pause_at, the frame stops before that beat (tvalid low) until
  // p1_hold is clear
  bit p1_hold = 1'b0;

  task automatic send(input dpe_addr_t dst, input byte_t n, output bit ok,
                      input int beats = BEATS, input int gap = 0, input int pause_at = 0);
    ok = 1'b1;
    @(negedge clk);
    for (int b = 0; b < beats; b++) begin
      int w = 0;
      if (b != 0 && b == pause_at) begin
        from_dpe.tvalid <= 1'b0;
        wait (!p1_hold);
        @(negedge clk);
      end
      if (b != 0 && gap != 0) begin
        from_dpe.tvalid <= 1'b0;
        repeat (gap) @(posedge clk);
      end
      from_dpe.tvalid    <= 1'b1;
      from_dpe.tdata     <= {n, 8'(b), 8'(beats), 104'h02_0304_0506_0708_090A_0B0C_0D0E};
      from_dpe.tkeep     <= '1;
      from_dpe.tlast     <= b == beats - 1;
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
      if (w > max_wait) max_wait = w;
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
    bit ok, mid_frame;
    int sent, d0, out0, good0, whole0, broken0, drop2_0, flush0;
    time t_first, t_last;  // phase 9: the long frame's first and last beat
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
    @(negedge clk2m5);  // a gate change in the clock's low phase: no short pulse
    p1_rx_on  = 1'b0;  // port 1 loses its link
    p1_txc_on = 1'b0;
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
    @(negedge clk2m5);
    p1_rx_on  = 1'b1;
    p1_txc_on = 1'b1;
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

    // 4. port 1's TXC stops in a frame, its TX FIFO full; its RX clock runs on
    p1_fcs = 1'b1;  // from the next frame on
    @(posedge gmii[0].txen);
    repeat (40) @(negedge clk2m5);  // 20 bytes into it
    mid_frame = gmii[0].txen;
    p1_txc_on = 1'b0;
    base = frames_out;
    d0   = drops[0];
    #20us;
    check($sformatf("4: TXC stopped in a frame (txen %0d): port 1 at 10 Mb/s, TX clock stopped",
                    mid_frame), mid_frame && speed[0] == 2'b00 && tx_clk_ok == 4'b1110);
    sent = 0;
    for (int n = 0; n < N_STOP; n++) begin
      send(DPE_ADDR_BCAST, 8'(n), ok);
      if (!ok) break;
      sent++;
      repeat (76) @(posedge clk);
    end
    check($sformatf("4: the demux took all %0d broadcast frames (took %0d)", N_STOP, sent),
          sent == N_STOP);
    #20us;
    check($sformatf("4: ports 2 to 4 sent all of them (%0d %0d %0d), port 1 none (%0d)",
                    frames_out[1] - base[1], frames_out[2] - base[2], frames_out[3] - base[3],
                    frames_out[0] - base[0]),
          frames_out[1] - base[1] == N_STOP && frames_out[2] - base[2] == N_STOP &&
          frames_out[3] - base[3] == N_STOP && frames_out[0] == base[0]);
    check($sformatf("4: port 1 counted %0d drops, the others none (%0d %0d %0d)", drops[0] - d0,
                    drops[1], drops[2], drops[3]),
          drops[0] - d0 == N_STOP && drops[1] == 0 && drops[2] == 0 && drops[3] == 0);
    check("4: the demux is empty (drained)", demux_empty());
    @(negedge clk2m5);
    p1_txc_on = 1'b1;
    #30us;
    check("4: TXC back: port 1's TX clock running", tx_clk_ok[0]);
    #150us;  // the cut frame's rest and two more at 10 Mb/s
    check($sformatf("4: port 1 sends on (%0d new frames), each FCS good (%0d good, %0d bad)",
                    frames_out[0] - base[0], p1_fcs_good, p1_fcs_bad),
          frames_out[0] - base[0] >= 2 && p1_fcs_good >= 2 && p1_fcs_bad == 0);

    // 5. the cable pulled while port 1 is on its MII TXC (10 Mb/s), then a
    // link at 1000 Mb/s, where the PHY drives no TXC: the port must leave the
    // stopped TXC for the GTX clock and send
    p1_fcs = 1'b0;  // GMII from here: no nibbles
    @(negedge clk2m5);
    p1_rx_on  = 1'b0;
    p1_txc_on = 1'b0;
    #30us;
    check("5: cable pulled: port 1 at 10 Mb/s, its TX clock stopped",
          speed[0] == 2'b00 && !tx_clk_ok[0]);
    @(negedge clk125);
    p1_rx_1g = 1'b1;  // the link back at 1000 Mb/s; TXC stays stopped
    #30us;
    check($sformatf("5: link at 1000 Mb/s (speed %0d): port 1's TX clock running (%0d)", speed[0],
                    tx_clk_ok[0]), speed[0] == 2'b10 && tx_clk_ok[0]);
    d0   = drops[0];
    out0 = frames_out[0];
    sent = 0;
    for (int n = 0; n < N_RELINK; n++) begin
      send(DPE_ADDR_ETH_1, 8'(n), ok);
      if (!ok) break;
      sent++;
      repeat (76) @(posedge clk);
    end
    #20us;
    check($sformatf("5: the demux took all %0d frames to port 1 (took %0d), port 1 sent them (%0d), no drop (%0d)",
                    N_RELINK, sent, frames_out[0] - out0, drops[0] - d0),
          sent == N_RELINK && frames_out[0] - out0 == N_RELINK && drops[0] == d0);

    // 6. switches with TXC running: down to 10 Mb/s (the mux takes TXC at
    // once), then up to 1000 Mb/s while TXC still runs (it leaves TXC at
    // once). Either may put a short pulse on the TX clock (the model does):
    // the TX side is in reset across it, and the port sends after each
    @(negedge clk2m5);
    p1_rx_on  = 1'b1;
    p1_txc_on = 1'b1;
    p1_rx_1g  = 1'b0;
    #30us;
    check($sformatf("6: down to 10 Mb/s (speed %0d), TX clock running (%0d)", speed[0],
                    tx_clk_ok[0]), speed[0] == 2'b00 && tx_clk_ok[0]);
    d0     = drops[0];
    out0   = frames_out[0];
    good0  = p1_fcs_good;
    p1_fcs = 1'b1;
    for (int n = 0; n < 2; n++) begin
      send(DPE_ADDR_ETH_1, 8'(n), ok);
      check("6: the demux took a frame to port 1", ok);
    end
    #200us;
    check($sformatf("6: port 1 sent both at 10 Mb/s (%0d), FCS good (%0d), no drop",
                    frames_out[0] - out0, p1_fcs_good - good0),
          frames_out[0] - out0 == 2 && p1_fcs_good - good0 == 2 && p1_fcs_bad == 0 &&
          drops[0] == d0);
    p1_fcs = 1'b0;
    @(negedge clk125);
    p1_rx_1g = 1'b1;  // TXC still runs
    #30us;
    check($sformatf("6: up to 1000 Mb/s, TXC running (speed %0d), TX clock running (%0d)",
                    speed[0], tx_clk_ok[0]), speed[0] == 2'b10 && tx_clk_ok[0]);
    out0 = frames_out[0];
    sent = 0;
    for (int n = 0; n < N_RELINK; n++) begin
      send(DPE_ADDR_ETH_1, 8'(n), ok);
      if (!ok) break;
      sent++;
      repeat (76) @(posedge clk);
    end
    #20us;
    check($sformatf("6: port 1 sent all %0d at 1000 Mb/s (%0d), no drop (%0d)", N_RELINK,
                    frames_out[0] - out0, drops[0] - d0),
          sent == N_RELINK && frames_out[0] - out0 == N_RELINK && drops[0] == d0);

    // 7. the cable pulled at 1000 Mb/s in a slow frame to port 1, TXC stopped:
    // the mux goes to the stopped TXC, and the TX side stays in its reset
    @(negedge clk2m5);
    p1_txc_on = 1'b0;  // the PHY drives no TXC at 1000 Mb/s
    p1_rx_on  = 1'b0;  // nor an RX clock once the cable is out
    #5us;
    d0   = drops[0];
    base = frames_out;
    fork
      send(DPE_ADDR_ETH_1, 8'd77, ok, LONG_BEATS, 40);  // a beat every 41 clocks
      begin
        repeat (400) @(posedge clk);  // 10 beats into it
        @(negedge clk125);
        p1_rx_1g = 1'b0;  // the cable pulled
      end
    join
    check("7: the demux took the long frame to port 1 whole, the cable pulled in it", ok);
    #20us;
    check($sformatf("7: port 1 at 10 Mb/s (%0d), on the stopped TXC (%0d), TX side in reset (%0d), TX clock stopped (%0d)",
                    speed[0], p1_sel, p1_tx_rst, tx_clk_ok[0]),
          speed[0] == 2'b00 && p1_sel && p1_tx_rst && !tx_clk_ok[0]);
    max_wait = 0;
    sent     = 0;
    for (int n = 0; n < N_PULL; n++) begin
      send(DPE_ADDR_BCAST, 8'(n), ok);
      if (!ok) break;
      sent++;
      repeat (76) @(posedge clk);
    end
    check($sformatf("7: the demux took all %0d broadcast frames (took %0d), no beat waited over 4 clocks (%0d)",
                    N_PULL, sent, max_wait), sent == N_PULL && max_wait <= 4);
    #20us;
    check($sformatf("7: ports 2 to 4 sent all of them (%0d %0d %0d), port 1 none (%0d)",
                    frames_out[1] - base[1], frames_out[2] - base[2], frames_out[3] - base[3],
                    frames_out[0] - base[0]),
          frames_out[1] - base[1] == N_PULL && frames_out[2] - base[2] == N_PULL &&
          frames_out[3] - base[3] == N_PULL && frames_out[0] == base[0]);
    check($sformatf("7: port 1 counted %0d drops (the long frame and %0d), the others none (%0d %0d %0d)",
                    drops[0] - d0, N_PULL, drops[1], drops[2], drops[3]),
          drops[0] - d0 == N_PULL + 1 && drops[1] == 0 && drops[2] == 0 && drops[3] == 0);
    check("7: the demux is empty (drained)", demux_empty());
    @(negedge clk125);
    p1_rx_1g = 1'b1;  // a link at 1000 Mb/s again, TXC still stopped
    #30us;
    check($sformatf("7: link at 1000 Mb/s (speed %0d): port 1's TX clock running (%0d)", speed[0],
                    tx_clk_ok[0]), speed[0] == 2'b10 && tx_clk_ok[0]);
    d0     = drops[0];
    out0   = frames_out[0];
    good0  = p1_fcs_good;
    p1_fcs = 1'b1;
    for (int n = 0; n < 2; n++) begin
      send(DPE_ADDR_ETH_1, 8'(n), ok);
      check("7: the demux took a frame to port 1", ok);
      repeat (76) @(posedge clk);
    end
    #20us;
    check($sformatf("7: port 1 sent just the two (%0d), FCS good (%0d, %0d bad), no drop",
                    frames_out[0] - out0, p1_fcs_good - good0, p1_fcs_bad),
          frames_out[0] - out0 == 2 && p1_fcs_good - good0 == 2 && p1_fcs_bad == 0 &&
          drops[0] == d0);

    // 8. frames queued in port 1's TX FIFO at 10 Mb/s, then a link at 1000
    // Mb/s: the TX reset across the switch wipes them and cuts the one on the
    // pins. Each frame is whole on the pins or counted as dropped, once
    p1_fcs = 1'b0;  // p1_whole and p1_broken from here
    @(negedge clk2m5);
    p1_rx_on  = 1'b1;
    p1_txc_on = 1'b1;
    p1_rx_1g  = 1'b0;
    #30us;
    check($sformatf("8: port 1 at 10 Mb/s (speed %0d), TX clock running (%0d)", speed[0],
                    tx_clk_ok[0]), speed[0] == 2'b00 && tx_clk_ok[0]);
    d0      = drops[0];
    whole0  = p1_whole;
    broken0 = p1_broken;
    sent    = 0;
    for (int n = 0; n < N_QUEUE; n++) begin
      send(DPE_ADDR_ETH_1, 8'(n), ok);
      if (!ok) break;
      sent++;
    end
    #100us;  // a frame or two out (67 us a frame at 10 Mb/s), the rest queued
    check($sformatf("8: the demux took all %0d frames to port 1 (took %0d), %0d out so far, no drop",
                    N_QUEUE, sent, p1_whole - whole0),
          sent == N_QUEUE && p1_whole - whole0 <= 2 && drops[0] == d0);
    drop2_0 = p1_drop2;
    fork
      begin
        @(negedge clk125);
        p1_rx_1g = 1'b1;  // TXC still runs
      end
      begin
        // frames to port 1 from the TX FIFO's write side entering the reset
        // on: dropped as they come in, a drop every 4 clocks while the FIFO
        // pulses its wiped frames (one a clock)
        @(posedge g_eth[0].u_eth.eth.tx_fifo.fifo_inst.s_rst_sync3_reg);
        sent = 0;
        for (int n = 0; n < N_IN_RST; n++) begin
          send(DPE_ADDR_ETH_1, 8'(n), ok);
          if (!ok) break;
          sent++;
        end
      end
    join
    #30us;
    check($sformatf("8: link at 1000 Mb/s (speed %0d), TX clock running (%0d), the demux took all %0d frames in the reset (took %0d)",
                    speed[0], tx_clk_ok[0], N_IN_RST, sent),
          speed[0] == 2'b10 && tx_clk_ok[0] && sent == N_IN_RST);
    check($sformatf("8: port 1: of %0d, %0d whole on the pins, %0d counted dropped (%0d broken on the pins)",
                    N_QUEUE + N_IN_RST, p1_whole - whole0, drops[0] - d0, p1_broken - broken0),
          p1_whole - whole0 + drops[0] - d0 == N_QUEUE + N_IN_RST &&
          drops[0] - d0 >= N_QUEUE + N_IN_RST - 2 && p1_broken - broken0 <= 1);
    check($sformatf("8: a wiped frame and a frame dropped in the reset on one clock (tx_drop 2, %0d clocks)",
                    p1_drop2 - drop2_0), p1_drop2 - drop2_0 >= 1);

    // 9. a re-link (to 10 Mb/s) in a long frame to port 1 that comes in
    // slowly: the switch's reset comes and goes in the frame. Nothing of the
    // frame goes out (its start left in the reset, its rest dropped after it),
    // and it is counted once. Then two frames whole at 10 Mb/s
    d0       = drops[0];
    whole0   = p1_whole;
    broken0  = p1_broken;
    out0     = frames_out[0];
    max_wait = 0;
    t_first  = $time;
    fork
      send(DPE_ADDR_ETH_1, 8'd99, ok, LONG_BEATS, SLOW_GAP);
      begin
        repeat (10 * (SLOW_GAP + 1)) @(posedge clk);  // 10 beats into it
        @(negedge clk2m5);
        p1_rx_1g = 1'b0;  // the link at 10 Mb/s, TXC running
      end
    join
    t_last = $time;
    #20us;
    check($sformatf("9: port 1 at 10 Mb/s (speed %0d); the switch's reset (%0t to %0t) in the long frame (%0t to %0t)",
                    speed[0], p1_sw_rise, p1_sw_fall, t_first, t_last),
          ok && speed[0] == 2'b00 && p1_sw_rise > t_first && p1_sw_fall > p1_sw_rise &&
          p1_sw_fall + 5us < t_last);
    check($sformatf("9: the long frame counted once (%0d), nothing of it on the pins (%0d), no beat waited over 4 clocks (%0d)",
                    drops[0] - d0, frames_out[0] - out0, max_wait),
          drops[0] - d0 == 1 && frames_out[0] == out0 && max_wait <= 4);
    for (int n = 0; n < 2; n++) begin
      send(DPE_ADDR_ETH_1, 8'(n), ok);
      check("9: the demux took a frame to port 1", ok);
    end
    #200us;
    check($sformatf("9: port 1 sent both whole at 10 Mb/s (%0d whole, %0d broken), no other drop",
                    p1_whole - whole0, p1_broken - broken0),
          p1_whole - whole0 == 2 && p1_broken == broken0 && drops[0] - d0 == 1);

    // 9b. The same up to 1000 Mb/s, the frame still from the switch's reset
    // on to after the TX FIFO's write side left it: no beat in the reset, so
    // only the frame in progress (s_frame_reg) marks it dropped
    d0       = drops[0];
    whole0   = p1_whole;
    broken0  = p1_broken;
    out0     = frames_out[0];
    max_wait = 0;
    p1_hold  = 1'b1;
    fork
      send(DPE_ADDR_ETH_1, 8'd98, ok, LONG_BEATS, 0, 10);
      begin
        repeat (20) @(posedge clk);  // 10 beats in, then still
        @(negedge clk125);
        p1_rx_1g = 1'b1;  // the link at 1000 Mb/s
        @(posedge g_eth[0].u_eth.eth.tx_fifo.fifo_inst.s_rst_sync3_reg);
        @(negedge g_eth[0].u_eth.eth.tx_fifo.fifo_inst.s_rst_sync3_reg);
        #1us;
        p1_hold = 1'b0;
      end
    join
    #20us;
    check($sformatf("9b: port 1 at 1000 Mb/s (speed %0d); the frame counted once (%0d), nothing of it on the pins (%0d), no beat waited over 4 clocks (%0d)",
                    speed[0], drops[0] - d0, frames_out[0] - out0, max_wait),
          ok && speed[0] == 2'b10 && drops[0] - d0 == 1 && frames_out[0] == out0 &&
          max_wait <= 4);
    for (int n = 0; n < 2; n++) begin
      send(DPE_ADDR_ETH_1, 8'(n), ok);
      check("9b: the demux took a frame to port 1", ok);
      repeat (76) @(posedge clk);
    end
    #20us;
    check($sformatf("9b: port 1 sent both whole at 1000 Mb/s (%0d whole, %0d broken), no other drop",
                    p1_whole - whole0, p1_broken - broken0),
          p1_whole - whole0 == 2 && p1_broken == broken0 && drops[0] - d0 == 1);

    // 10. broadcast frames, one each 2 us, across four speed changes of port
    // 1: down to 10 Mb/s, up to 1000, down to 10, and up to 1000 after the
    // last. The demux takes each at once, ports 2 to 4 send them all; each
    // frame to port 1 is whole on its pins or counted as dropped, once; at
    // most one broken frame a switch
    d0       = drops[0];
    whole0   = p1_whole;
    broken0  = p1_broken;
    base     = frames_out;
    max_wait = 0;
    sent     = 0;
    for (int n = 0; n < N_SWITCH; n++) begin
      if (n == 28) begin
        @(negedge clk125);
        p1_rx_1g = 1'b1;
      end
      if (n == 8 || n == 44) begin
        @(negedge clk2m5);
        p1_rx_1g = 1'b0;
      end
      send(DPE_ADDR_BCAST, 8'(n), ok);
      if (!ok) break;
      sent++;
      repeat (160) @(posedge clk);
    end
    @(negedge clk125);
    p1_rx_1g = 1'b1;  // the frames still queued at 10 Mb/s: wiped, counted
    #30us;
    check($sformatf("10: the demux took all %0d broadcast frames (took %0d), no beat waited over 4 clocks (%0d); port 1 at 1000 Mb/s (speed %0d)",
                    N_SWITCH, sent, max_wait, speed[0]),
          sent == N_SWITCH && max_wait <= 4 && speed[0] == 2'b10);
    check($sformatf("10: ports 2 to 4 sent all of them (%0d %0d %0d), dropped none (%0d %0d %0d)",
                    frames_out[1] - base[1], frames_out[2] - base[2], frames_out[3] - base[3],
                    drops[1], drops[2], drops[3]),
          frames_out[1] - base[1] == N_SWITCH && frames_out[2] - base[2] == N_SWITCH &&
          frames_out[3] - base[3] == N_SWITCH && drops[1] == 0 && drops[2] == 0 && drops[3] == 0);
    check($sformatf("10: port 1: of %0d, %0d whole on the pins, %0d counted dropped (%0d broken on the pins)",
                    N_SWITCH, p1_whole - whole0, drops[0] - d0, p1_broken - broken0),
          p1_whole - whole0 + drops[0] - d0 == N_SWITCH && drops[0] - d0 >= 4 &&
          p1_broken - broken0 <= 4);
    check("10: the demux is empty (drained)", demux_empty());

    // 11. down to 10 Mb/s, two frames to port 1, its TXC stopped on the
    // first one's last nibble (the MAC holds the frame's end, its done not
    // yet counted), then a link at 1000 Mb/s: the reset ends the frame short
    // of that nibble, and both are counted dropped, none whole
    @(negedge clk2m5);
    p1_rx_1g = 1'b0;
    #30us;
    check($sformatf("11: down to 10 Mb/s (speed %0d), TX clock running (%0d)", speed[0],
                    tx_clk_ok[0]), speed[0] == 2'b00 && tx_clk_ok[0]);
    d0      = drops[0];
    whole0  = p1_whole;
    broken0 = p1_broken;
    for (int n = 0; n < 2; n++) begin
      send(DPE_ADDR_ETH_1, 8'(n), ok);
      check("11: the demux took a frame to port 1", ok);
    end
    @(posedge p1_frame_done);  // the first frame's last nibble on the pin flop's input
    @(negedge clk2m5);  // in that TX clock, its low phase
    p1_txc_on = 1'b0;
    mid_frame = p1_frame_done;
    #5us;
    @(negedge clk125);
    p1_rx_1g = 1'b1;  // TXC stays stopped
    #30us;
    check($sformatf("11: TXC stopped on a frame's end (done %0d); link at 1000 Mb/s (speed %0d), TX clock running (%0d)",
                    mid_frame, speed[0], tx_clk_ok[0]),
          mid_frame && speed[0] == 2'b10 && tx_clk_ok[0]);
    check($sformatf("11: port 1: of 2, %0d whole on the pins, %0d counted dropped (%0d broken on the pins)",
                    p1_whole - whole0, drops[0] - d0, p1_broken - broken0),
          p1_whole == whole0 && drops[0] - d0 == 2 && p1_broken - broken0 == 1);
    d0     = drops[0];
    whole0 = p1_whole;
    for (int n = 0; n < 2; n++) begin
      send(DPE_ADDR_ETH_1, 8'(n), ok);
      check("11: the demux took a frame to port 1", ok);
      repeat (76) @(posedge clk);
    end
    #20us;
    check($sformatf("11: port 1 sent both whole at 1000 Mb/s (%0d), no drop", p1_whole - whole0),
          p1_whole - whole0 == 2 && drops[0] == d0);
    check("11: the demux is empty (drained)", demux_empty());

    // 12. frames queued at 1000 Mb/s, then down to 10 Mb/s: the GTX clock
    // runs on into the reset, so the done count sees TX clock edges before
    // the flush reads it; each frame whole on the pins or counted, once
    @(negedge clk2m5);
    p1_txc_on = 1'b1;  // the PHY drives TXC again (the mux is on the GTX clock)
    #5us;
    d0      = drops[0];
    whole0  = p1_whole;
    broken0 = p1_broken;
    flush0  = p1_flush;
    sent    = 0;
    for (int n = 0; n < N_BURST; n++) begin
      send(DPE_ADDR_ETH_1, 8'(n), ok);
      if (!ok) break;
      sent++;
    end
    @(negedge clk2m5);
    p1_rx_1g = 1'b0;  // down to 10 Mb/s, frames still queued
    #30us;
    check($sformatf("12: the demux took all %0d frames to port 1 (took %0d); down to 10 Mb/s (speed %0d), TX clock running (%0d)",
                    N_BURST, sent, speed[0], tx_clk_ok[0]),
          sent == N_BURST && speed[0] == 2'b00 && tx_clk_ok[0]);
    check($sformatf("12: port 1: of %0d, %0d whole on the pins, %0d counted dropped (%0d broken on the pins)",
                    N_BURST, p1_whole - whole0, drops[0] - d0, p1_broken - broken0),
          p1_whole - whole0 + drops[0] - d0 == N_BURST && drops[0] - d0 >= 1 &&
          p1_broken - broken0 <= 1);
    check($sformatf("12: the TX reset wiped most of them from the TX FIFO (%0d of %0d drops)",
                    p1_flush - flush0, drops[0] - d0),
          p1_flush - flush0 >= N_BURST / 2);
    check("12: the demux is empty (drained)", demux_empty());

    check($sformatf("port 1: %0d frames whole on its pins, %0d cut by a TX reset, %0d broken otherwise",
                    p1_whole, p1_broken - p1_broken_bad, p1_broken_bad), p1_broken_bad == 0);
    check($sformatf("port 1's TX clock: %0d short phases (under 4 ns), %0d out of reset",
                    p1_short, p1_short_bad), p1_short_bad == 0);
    check($sformatf("port 1's TX clock: %0d switches, %0d before the TX side saw the reset",
                    p1_sw, p1_sw_bad), p1_sw_bad == 0);
    check($sformatf("port 1's TX reset: %0d TX clock edges in it, %0d with tx_en or a frame done",
                    p1_rst_edges, p1_rst_bad), p1_rst_edges > 0 && p1_rst_bad == 0);

    $display("RESULT: %s (%0d failed)", fails == 0 ? "PASS" : "FAIL", fails);
    $finish;
  end

  // a run that hangs ends here
  initial begin
    #5ms;
    $display("RESULT: FAIL (timeout)");
    $finish;
  end
endmodule

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
