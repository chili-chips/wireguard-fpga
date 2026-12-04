// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// Wireguard-1GE FPGA * NLnet-sponsored open-source implementation
//--------------------------------------------------------------------------
// Description:
//   UART bus master (BUSW, BUSR) bench: uart + soc_fabric + DMEM (soc_ram)
//   + a CSR model, a host on uart_rx/uart_tx, and a CPU model on the
//   fabric's CPU port. Every BUSW must land exactly once with its data and
//   answer its checksum, or answer C_TOUT and write nothing; never a
//   checksum for a write that did not land. A BUSR reads a CSR once.
//   1. CPU idle: writes to DMEM and the CSR model.
//   2. CPU busy: random loads and stores, 0 to 3 idle clocks between them.
//   3. CPU stuck: a CPU request nobody answers holds vld from before SOP
//      until RELEASE_CLKS after the write's last byte, so the fabric does
//      not grant the UART in time.
//   4. CPU stuck past the UART's timeout: C_TOUT, nothing written; then a
//      new session writes.
//   5. An address neither DMEM nor CSR, write and read: C_TOUT at once.
//   6. BUSR of a CSR and of DMEM; of a CSR with the CPU stuck past the
//      address: one read (no early one in the grant's gap clock).
//==========================================================================

module tb;
  import soc_pkg::*;
  import csr_pkg::*;

  localparam int TO_LOG2 = 10;  // the UART's timeout: 1024 ticks, a tick a clock
  localparam realtime BIT = 86.8ns;  // TICK_CLKS 0: a bit in 8.68 clocks of 10 ns
  localparam int RELEASE_CLKS = 300;  // 3: the stuck CPU lets go this long after the WE byte
  localparam logic [7:0] C_SOP = 8'h12, C_EOP = 8'h14, C_BUSW = 8'h0E, C_BUSR = 8'h0F;
  localparam logic [7:0] C_TOUT = 8'h07;
  localparam logic [31:0] CSR_T = 32'h2000_0084;  // a CSR model address
  localparam logic [31:0] CPU_DMEM = 32'h1000_0800;  // the CPU's own DMEM words (512 up)
  localparam logic [31:0] NOWHERE = 32'h4000_0000;  // neither DMEM nor CSR: never ready

  logic clk = 1'b0, arst_n = 1'b0;
  always #5ns clk = ~clk;
  int fails = 0;

  soc_if cpu_bus (
      .arst_n (arst_n),
      .clk    (clk)
  );
  soc_if uart_bus (
      .arst_n (arst_n),
      .clk    (clk)
  );
  soc_if dmem_bus (
      .arst_n (arst_n),
      .clk    (clk)
  );
  soc_if csr_bus (
      .arst_n (arst_n),
      .clk    (clk)
  );

  logic uart_rx = 1'b1, uart_tx;
  csr__out_t from_csr;
  // the console side idle: no CPU byte to send, none read
  assign from_csr.uart.rx.data.swacc        = 1'b0;
  assign from_csr.uart.tx.data.value        = '0;
  assign from_csr.uart.tx_trigger.write.value = 1'b0;

  uart #(
      .TIMEOUT_LOG2 (TO_LOG2),
      .TICK_CLKS    (0)
  ) dut (
      .arst_n         (arst_n),
      .clk            (clk),
      .uart_rx        (uart_rx),
      .uart_tx        (uart_tx),
      .from_csr       (from_csr),
      .to_csr         (),
      .imem_cpu_rst_n (),
      .imem_wr        (),
      .bus            (uart_bus)
  );

  soc_fabric u_fabric (
      .cpu  (cpu_bus),
      .uart (uart_bus),
      .dmem (dmem_bus),
      .csr  (csr_bus)
  );

  soc_ram #(.NUM_WORDS (1024)) u_dmem (.bus (dmem_bus));

  // the CSR model: a plain register file, answered in the request's clock
  // (PeakRDL's own registers); every write counted
  logic [31:0] csr_mem[64];
  assign csr_bus.rdy  = csr_bus.vld;
  assign csr_bus.rdat = csr_mem[csr_bus.addr[7:2]];
  always_ff @(posedge clk) begin
    if (csr_bus.vld && csr_bus.we != '0) csr_mem[csr_bus.addr[7:2]] <= csr_bus.wdat;
  end

  // the writes to the BUSW target, at the slaves
  logic [31:0] target = '0;
  int          lands_all = 0;
  always_ff @(posedge clk) begin
    if ((dmem_bus.vld && dmem_bus.we != '0 && dmem_bus.addr == target[31:2]) ||
        (csr_bus.vld && csr_bus.we != '0 && csr_bus.addr == target[31:2])) begin
      lands_all <= lands_all + 1;
    end
  end

  // the CSR model's reads of the BUSR target (a read may have side effects)
  int csr_reads_all = 0;
  always_ff @(posedge clk) begin
    if (csr_bus.vld && csr_bus.we == '0 && csr_bus.addr == target[31:2]) begin
      csr_reads_all <= csr_reads_all + 1;
    end
  end

  //---------------------------------------------------------------
  // the host
  //---------------------------------------------------------------
  task automatic send (input logic [7:0] b);
    uart_rx = 1'b0;
    #(BIT);
    for (int i = 0; i < 8; i++) begin
      uart_rx = b[i];
      #(BIT);
    end
    uart_rx = 1'b1;
    #(2 * BIT);
  endtask

  logic [7:0] rx_q[$];
  initial begin
    forever begin
      logic [7:0] b;
      @(negedge uart_tx);
      #(1.5 * BIT);
      for (int i = 0; i < 8; i++) begin
        b[i] = uart_tx;
        #(BIT);
      end
      rx_q.push_back(b);
    end
  end

  //---------------------------------------------------------------
  // the CPU: one request at a time, held until rdy (eduBOS5 with
  // STORE_WAITS_RDY); cpu_mode 0 idle, 1 random traffic, 2 a request to
  // NOWHERE held until cpu_release
  //---------------------------------------------------------------
  int cpu_mode = 0;
  bit cpu_release = 1'b0;
  int cpu_errors = 0;
  logic [31:0] cpu_shadow[512];
  bit          cpu_known [512];  // written once: before, DMEM can hold anything

  initial begin
    cpu_bus.vld  = 1'b0;
    cpu_bus.we   = '0;
    cpu_bus.addr = '0;
    cpu_bus.wdat = '0;
  end

  task automatic cpu_req (input logic [31:0] a, input logic [3:0] we, input logic [31:0] d,
                          output logic [31:0] q);
    @(posedge clk);
    cpu_bus.vld  <= 1'b1;
    cpu_bus.addr <= a[31:2];
    cpu_bus.we   <= we;
    cpu_bus.wdat <= d;
    // sampled mid-clock: the clock ending at the next edge
    forever begin
      @(negedge clk);
      if (cpu_bus.rdy) break;
    end
    q = cpu_bus.rdat;
    @(posedge clk);
    cpu_bus.vld <= 1'b0;
    cpu_bus.we  <= '0;
  endtask

  initial begin
    logic [31:0] q;
    int          w;
    forever begin
      if (cpu_mode == 1) begin
        repeat ($urandom_range(0, 3)) @(posedge clk);
        w = $urandom_range(0, 511);
        if ($urandom_range(0, 1) == 1) begin
          cpu_shadow[w] = $urandom;
          cpu_known[w]  = 1'b1;
          cpu_req(CPU_DMEM + 32'(4 * w), 4'hF, cpu_shadow[w], q);
        end
        else begin
          cpu_req(CPU_DMEM + 32'(4 * w), 4'h0, '0, q);
          if (cpu_known[w] && q !== cpu_shadow[w]) cpu_errors++;
        end
      end
      else if (cpu_mode == 2) begin
        @(posedge clk);
        cpu_bus.vld  <= 1'b1;
        cpu_bus.addr <= NOWHERE[31:2];
        cpu_bus.we   <= '0;
        wait (cpu_release);
        @(posedge clk);
        cpu_bus.vld <= 1'b0;
        cpu_mode = 0;
      end
      else begin
        @(posedge clk);
      end
    end
  end

  //---------------------------------------------------------------
  // one BUSW session: SOP, BUSW, address, data, WE, the answer, EOP.
  // stuck_clks: the CPU (mode 2) lets go that many clocks after the WE
  // byte; want_tout: the answer must be C_TOUT and nothing written
  //---------------------------------------------------------------
  task automatic busw (input string what, input logic [31:0] a, input logic [31:0] d,
                       input int stuck_clks = 0, input bit want_tout = 1'b0,
                       input int max_clks = 4000);
    logic [7:0] sum;
    int         n;
    bit         ok;
    logic [31:0] got;
    int          l0, lands;
    target = a;
    l0     = lands_all;
    rx_q.delete();
    sum = '0;
    send(C_SOP);
    send(C_BUSW);
    for (int i = 0; i < 4; i++) begin
      send(a[8*i+:8]);
      sum += a[8*i+:8];
    end
    for (int i = 0; i < 4; i++) begin
      send(d[8*i+:8]);
      sum += d[8*i+:8];
    end
    send(8'h0F);
    sum += 8'h0F;
    if (stuck_clks > 0) begin
      repeat (stuck_clks) @(posedge clk);
      cpu_release = 1'b1;
    end
    for (n = 0; n < 4000 && rx_q.size() == 0; n++) @(posedge clk);
    if (!want_tout) send(C_EOP);
    repeat (300) @(posedge clk);
    cpu_release = 1'b0;
    lands = lands_all - l0;
    got = a[31:28] == 4'h1 ? u_dmem.mem[a[11:2]] : csr_mem[a[7:2]];
    if (want_tout) ok = rx_q.size() == 1 && rx_q[0] == C_TOUT && lands == 0;
    else ok = rx_q.size() == 1 && rx_q[0] == sum && lands == 1 && got == d;
    ok = ok && n <= max_clks;
    if (!ok) fails++;
    $display("%t %s: %s: answer %s after %0d clocks, %0d write(s) at the slave, %h there (want %s, %h)",
             $time, ok ? "PASS" : "FAIL", what,
             rx_q.size() == 0 ? "none" : $sformatf("%h", rx_q[0]), n, lands, got,
             want_tout ? "C_TOUT, no write" : $sformatf("checksum %h, 1 write", sum), d);
  endtask

  //---------------------------------------------------------------
  // one BUSR session: SOP, BUSR, address, the answer (4 data bytes and the
  // checksum, or C_TOUT), EOP. A CSR target must be read exactly once
  //---------------------------------------------------------------
  task automatic busr (input string what, input logic [31:0] a, input int stuck_clks = 0,
                       input bit want_tout = 1'b0, input int max_clks = 4000);
    logic [7:0]  sum;
    logic [31:0] d, want;
    int          n, r0, reads, nb;
    bit          ok;
    target = a;
    r0     = csr_reads_all;
    want   = a[31:28] == 4'h1 ? u_dmem.mem[a[11:2]] : csr_mem[a[7:2]];
    rx_q.delete();
    sum = '0;
    send(C_SOP);
    send(C_BUSR);
    for (int i = 0; i < 4; i++) begin
      send(a[8*i+:8]);
      sum += a[8*i+:8];
    end
    if (stuck_clks > 0) begin
      repeat (stuck_clks) @(posedge clk);
      cpu_release = 1'b1;
    end
    nb = want_tout ? 1 : 5;
    for (n = 0; n < 4000 && rx_q.size() < nb; n++) @(posedge clk);
    if (!want_tout) send(C_EOP);
    repeat (300) @(posedge clk);
    cpu_release = 1'b0;
    reads = csr_reads_all - r0;
    if (want_tout) ok = rx_q.size() == 1 && rx_q[0] == C_TOUT && reads == 0;
    else begin
      for (int i = 0; i < 4; i++) begin
        d[8*i+:8] = rx_q[i];
        sum += rx_q[i];
      end
      ok = rx_q.size() == 5 && d == want && rx_q[4] == sum &&
           (a[31:28] == 4'h1 || reads == 1);
    end
    ok = ok && n <= max_clks;
    if (!ok) fails++;
    $display("%t %s: %s: %0d answer byte(s) (first %h) after %0d clocks, %0d CSR read(s) (want %s)",
             $time, ok ? "PASS" : "FAIL", what, rx_q.size(), rx_q.size() ? rx_q[0] : 8'h0, n, reads,
             want_tout ? "C_TOUT, no read" : $sformatf("%h, checksum, 1 read", want));
  endtask

  initial begin
    repeat (5) @(posedge clk);
    arst_n = 1'b1;
    repeat (20) @(posedge clk);

    // 1. CPU idle
    busw("idle, DMEM", 32'h1000_0010, 32'hA5A5_0001);
    busw("idle, CSR", CSR_T, 32'h5A5A_0002);

    // 2. CPU busy
    cpu_mode = 1;
    for (int k = 0; k < 20; k++) begin
      busw($sformatf("busy CPU %0d, %s", k, k[0] ? "CSR" : "DMEM"),
           k[0] ? CSR_T + 32'(4 * k) : 32'h1000_0020 + 32'(4 * k), $urandom);
    end
    cpu_mode = 0;
    repeat (50) @(posedge clk);

    // 3. CPU stuck until after the WE byte, within the timeout
    cpu_mode = 2;
    busw("stuck CPU, DMEM", 32'h1000_0100, 32'hC0DE_0003, RELEASE_CLKS);
    cpu_mode = 2;
    busw("stuck CPU, CSR", CSR_T + 32'h40, 32'hC0DE_0004, RELEASE_CLKS);

    // 4. CPU stuck past the timeout: C_TOUT, nothing written; then a new session
    cpu_mode = 2;
    busw("stuck CPU past the timeout", 32'h1000_0104, 32'hDEAD_0005, 2000, 1'b1);
    busw("after the timeout", 32'h1000_0108, 32'hC0DE_0006);

    // 5. an address that is neither DMEM nor CSR: C_TOUT at once (no wait for
    //    the timeout), nothing written; then a new session works
    busw("unmapped address", NOWHERE + 32'h10, 32'hDEAD_0007, 0, 1'b1, 300);
    busr("unmapped address, read", NOWHERE + 32'h14, 0, 1'b1, 300);
    busw("after the unmapped ones", 32'h1000_010C, 32'hC0DE_0008);

    // 6. reads: one CSR read each, also with the CPU stuck past the address
    busr("idle, CSR read", CSR_T);
    busr("idle, DMEM read", 32'h1000_010C);
    cpu_mode = 2;
    busr("stuck CPU, CSR read", CSR_T + 32'h40, RELEASE_CLKS);

    if (cpu_errors != 0) begin
      fails++;
      $display("FAIL: %0d CPU read-back errors", cpu_errors);
    end
    $display("RESULT: %s (%0d failed)", fails == 0 ? "PASS" : "FAIL", fails);
    $finish;
  end
endmodule : tb

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
