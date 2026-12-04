// SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba
//
// SPDX-License-Identifier: BSD-3-Clause
//
// BUFGMUX.sv switched 4000 times at random times between 125 MHz and about
// 25 MHz: no pulse of the output shorter than the shortest of an input, and the
// right clock out after each switch

`timescale 1ns / 1ps
module tb;
  logic a = 1'b0, b = 1'b0, s = 1'b0, o;
  realtime t_rise = 0, t_fall = 0;
  int errors = 0, switches = 0;

  always #4 a = ~a;
  always #20.3 b = ~b;

  BUFGMUX dut (
      .I0 (a),
      .I1 (b),
      .S  (s),
      .O  (o)
  );

  always @(posedge o) begin
    if ($realtime - t_fall < 3.99) begin
      errors++;
      $display("short low at %0t", $realtime);
    end
    t_rise = $realtime;
  end

  always @(negedge o) begin
    if (t_rise > 0 && $realtime - t_rise < 3.99) begin
      errors++;
      $display("short high at %0t", $realtime);
    end
    t_fall = $realtime;
  end

  initial begin
    repeat (4000) begin
      #(300 + $urandom_range(0, 100000) / 1000.0) s = ~s;
      switches++;
      #250;
      if (o !== (s ? b : a)) begin
        errors++;
        $display("wrong clock at %0t, s = %b", $realtime, s);
      end
    end
    $display("%0d switches, %0d errors", switches, errors);
    $finish;
  end
endmodule

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
