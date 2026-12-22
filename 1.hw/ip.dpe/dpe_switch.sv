// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// Wireguard-1GE FPGA * NLnet-sponsored open-source implementation
//--------------------------------------------------------------------------
//                   Copyright (C) 2026 Chili.CHIPS
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
//
// 1. Redistributions of source code must retain the above copyright
// notice, this list of conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright
// notice, this list of conditions and the following disclaimer in the
// documentation and/or other materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its
// contributors may be used to endorse or promote products derived
// from this software without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
// IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
// TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
// PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
// HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
// LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
// DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
// THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
// (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
// OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
//
//              https://opensource.org/license/bsd-3-clause
//--------------------------------------------------------------------------
// Description:
//   DPE switch: the WireGuard data path. Pin-compatible with the fixed
//   crossbar of dpe_switch.DUMMY.sv; top.filelist picks one.
//
//   inp --> disassembler --> decryptor --> egress lookup --> encryptor --> out
//               |  ^             |  ^         (routing      |  ^
//       rcv_lkup|  |              dec_lkup     table, CSR)  enc_lkup
//               v  |             v  |                       v  |
//            +-------------------------------------------------------+
//            |   peer table (cryptokey table, CSR): lkup_peer_table   |
//            +-------------------------------------------------------+
//
//   - the disassembler finds WireGuard data packets of a known receiver
//     index and gives them their peer; others pass the decryptor
//     (bypass_stage); handshakes, and keepalives (the tag alone, tid = the
//     entry, #92), go to the CPU (bypass_all);
//   - the decryptor decrypts them with the peer's decrypt_key, dropping
//     replays (the peer's replay window, recv_cnt and recv_win, #79);
//   - the egress lookup routes every packet by its IPv4 destination: port,
//     peer, and whether it goes through the tunnel (the route's encrypt
//     flag, as bypass_stage clear for the encryptor);
//   - the encryptor encrypts those for their peer (encrypt_key, send_cnt).
//   idle: no stage holds a packet (the pause/drain handshake, fcr.idle)
//
//   The decryptor and the encryptor share one ChaCha20-Poly1305 core
//   (chacha20poly1305_encrypt_decrypt_shared, 3.build/pypeline_build
//   build.py --shared --soc): one ChaCha20 and one Poly1305 serve both
//   directions, so the design fits the xc7a200t (two standalone cores: about
//   134%, #40). Both directions run at once; they share the core's throughput.
//   A register slice (axis_register, skid) sits on each of the core's four
//   streams, so no path runs from the block FSMs into the core's logic or
//   back (#67): one cycle more each way. The core takes key and nonce with
//   each packet's first beat (#32), so several packets of a direction can be
//   in it at once (the blocks' OVERLAP). They follow that beat through the
//   slice: a register per direction takes them as a first beat goes into
//   the slice and holds them until the next first beat does. Every packet
//   into the core has at least 2 beats (a block and a tag, or 2 blocks) and
//   the slice holds 2, so a packet's first beat has left the slice before
//   the next packet's goes in. The decrypt output's decrypt_m_verified
//   (valid with every beat) rides its slice in tuser.
//==========================================================================

module dpe_switch
  import dpe_pkg::*;
  import net_pkg::*;
  import lkup_pkg::*;
#(
    // the encryptor's and the decryptor's: 1, a bypass frame may leave before
    // packets still in the core (frames of one flow keep their order); 0, it
    // waits. Default: DPE_PASS_AHEAD in dpe_pkg (dpe_wg_encryptor has the pros
    // and cons)
    parameter bit PASS_AHEAD     = DPE_PASS_AHEAD,
    // streaming decrypt (top_pkg STREAM_DECRYPT, its pros and cons): the
    // decryptor sends plaintext before the tag check, a bad tag marks the
    // frame (tuser.bad), the encryptor carries the mark. Needs the core
    // built with build.py --decrypt-stream (top.filelist). 0: off
    parameter bit STREAM_DECRYPT = 1'b0
) (
    axis_if.s_axis       inp,
    axis_if.m_axis       outp,
    output logic         idle,
    input  ipv4_addr_t   wg_ip,     // this device's WireGuard address (csr.dpe.wg_ip)
    input  udp_port_t    wg_port,   // the WireGuard listen port (csr.dpe.wg_port)

    // the CSR routing_table, neighbor_table and cryptokey_table regfiles
    // (csr.rdl), and the Ethernet ports' MACs (csr.ethernet)
    input  rt_cfg_t      rt_cfg,
    output rt_sta_t      rt_sta,
    input  nb_cfg_t      nb_cfg,
    output nb_sta_t      nb_sta,
    input  ck_cfg_t      ck_cfg,
    output ck_sta_t      ck_sta,
    input  port_mac_t    port_mac,
    input  port_ip_t     port_ip,   // and their IPv4 addresses (csr.eth_ip)
    output switch_drop_t drop       // a frame dropped, and why (csr.dpe_drops)
);

  axis_if #(
      .DATA_W (DPE_DATA_W),
      .ID_W   (DPE_ID_W),
      .user_t (dpe_tuser_t)
  ) disassembled (
      .clk   (inp.clk),
      .rst_n (inp.rst_n)
  );
  axis_if #(
      .DATA_W (DPE_DATA_W),
      .ID_W   (DPE_ID_W),
      .user_t (dpe_tuser_t)
  ) decrypted (
      .clk   (inp.clk),
      .rst_n (inp.rst_n)
  );
  axis_if #(
      .DATA_W (DPE_DATA_W),
      .ID_W   (DPE_ID_W),
      .user_t (dpe_tuser_t)
  ) routed (
      .clk   (inp.clk),
      .rst_n (inp.rst_n)
  );

  // the shared core's two sides
  axis_if #(
      .DATA_W (DPE_DATA_W),
      .ID_W   (DPE_ID_W),
      .user_t (dpe_tuser_t)
  ) to_decrypt (
      .clk   (inp.clk),
      .rst_n (inp.rst_n)
  );
  axis_if #(
      .DATA_W (DPE_DATA_W),
      .ID_W   (DPE_ID_W),
      .user_t (dpe_tuser_t)
  ) from_decrypt (
      .clk   (inp.clk),
      .rst_n (inp.rst_n)
  );
  axis_if #(
      .DATA_W (DPE_DATA_W),
      .ID_W   (DPE_ID_W),
      .user_t (dpe_tuser_t)
  ) to_encrypt (
      .clk   (inp.clk),
      .rst_n (inp.rst_n)
  );
  axis_if #(
      .DATA_W (DPE_DATA_W),
      .ID_W   (DPE_ID_W),
      .user_t (dpe_tuser_t)
  ) from_encrypt (
      .clk   (inp.clk),
      .rst_n (inp.rst_n)
  );
  // the same four streams at the core's ports, behind the register slices
  axis_if #(
      .DATA_W (DPE_DATA_W),
      .ID_W   (DPE_ID_W),
      .user_t (dpe_tuser_t)
  ) core_dec_in (
      .clk   (inp.clk),
      .rst_n (inp.rst_n)
  );
  axis_if #(
      .DATA_W (DPE_DATA_W),
      .ID_W   (DPE_ID_W),
      .user_t (dpe_tuser_t)
  ) core_dec_out (
      .clk   (inp.clk),
      .rst_n (inp.rst_n)
  );
  axis_if #(
      .DATA_W (DPE_DATA_W),
      .ID_W   (DPE_ID_W),
      .user_t (dpe_tuser_t)
  ) core_enc_in (
      .clk   (inp.clk),
      .rst_n (inp.rst_n)
  );
  axis_if #(
      .DATA_W (DPE_DATA_W),
      .ID_W   (DPE_ID_W),
      .user_t (dpe_tuser_t)
  ) core_enc_out (
      .clk   (inp.clk),
      .rst_n (inp.rst_n)
  );
  logic [255:0] dec_key, enc_key;
  logic [95:0] dec_nonce, enc_nonce;
  logic dec_verified, core_verified;

  // the peer table's readers (lkup_if): the disassembler, the decryptor, the
  // encryptor
  lkup_if #(
      .req_t (wg_receiver_t),
      .rsp_t (rcv_rsp_t)
  ) rcv_lkup ();
  lkup_if #(
      .req_t (wg_dec_req_t),
      .rsp_t (wg_dec_peer_t)
  ) dec_lkup ();
  lkup_if #(
      .req_t (peer_req_t),
      .rsp_t (wg_peer_cfg_t)
  ) enc_lkup ();
  logic dis_idle, dec_idle, lkup_idle, enc_idle;
  drop_t lkup_drop;  // the egress lookup dropped a frame, and why
  logic enc_nosession, dec_nosession;  // the encryptor, the decryptor: no session

  dpe_wg_disassembler u_disassembler (
      .idle      (dis_idle),
      .peer_lkup (rcv_lkup),
      .wg_ip     (wg_ip),
      .wg_port   (wg_port),
      .inp       (inp),
      .outp      (disassembled)
  );

  dpe_wg_decryptor #(
      .PASS_AHEAD (PASS_AHEAD),
      .STREAM     (STREAM_DECRYPT)
  ) u_decryptor (
      .inp            (disassembled),
      .outp           (decrypted),
      .idle           (dec_idle),
      .drop_nosession (dec_nosession),
      .peer_lkup      (dec_lkup),
      .core_key       (dec_key),
      .core_nonce     (dec_nonce),
      .to_decrypt     (to_decrypt),
      .from_decrypt   (from_decrypt),
      .core_verified  (dec_verified)
  );

  lkup_egress #(
      .ENTRY_COUNT (RT_ENTRIES)
  ) u_egress (
      .inp      (decrypted),
      .outp     (routed),
      .idle     (lkup_idle),
      .csr_cfg  (rt_cfg),
      .csr_sta  (rt_sta),
      .nb_cfg   (nb_cfg),
      .nb_sta   (nb_sta),
      .port_mac (port_mac),
      .port_ip  (port_ip),
      .drop     (lkup_drop)
  );

  dpe_wg_encryptor #(
      .PASS_AHEAD (PASS_AHEAD),
      .STREAM     (STREAM_DECRYPT)
  ) u_encryptor (
      .inp            (routed),
      .outp           (outp),
      .idle           (enc_idle),
      .drop_nosession (enc_nosession),
      .peer_lkup      (enc_lkup),
      .core_key       (enc_key),
      .core_nonce     (enc_nonce),
      .to_encrypt     (to_encrypt),
      .from_encrypt   (from_encrypt)
  );

  // register slices on the core's streams; tuser and tid carry nothing,
  // but the decrypt output's tuser.bypass_stage: the tag did not check out
  axis_register #(
      .ID_ENABLE   (0),
      .USER_ENABLE (0)
  ) u_enc_in_reg (
      .s_axis (to_encrypt),
      .m_axis (core_enc_in)
  );
  axis_register #(
      .ID_ENABLE   (0),
      .USER_ENABLE (0)
  ) u_enc_out_reg (
      .s_axis (core_enc_out),
      .m_axis (from_encrypt)
  );
  axis_register #(
      .ID_ENABLE   (0),
      .USER_ENABLE (0)
  ) u_dec_in_reg (
      .s_axis (to_decrypt),
      .m_axis (core_dec_in)
  );
  axis_register #(
      .ID_ENABLE   (0),
      .USER_ENABLE (1)
  ) u_dec_out_reg (
      .s_axis (core_dec_out),
      .m_axis (from_decrypt)
  );

  assign core_enc_out.tuser = '0;
  assign core_enc_out.tid = '0;
  assign core_dec_out.tuser = '{
          bad: 1'b0,
          bypass_all: 1'b0,
          bypass_stage: ~core_verified,
          src: DPE_ADDR_CPU,
          dst: DPE_ADDR_CPU
      };
  assign core_dec_out.tid = '0;
  assign dec_verified = ~from_decrypt.tuser.bypass_stage;

  // key and nonce with the first beat, through the slice (see above)
  logic [255:0] core_enc_key, core_dec_key;
  logic [95:0] core_enc_nonce, core_dec_nonce;
  logic enc_sop, dec_sop;  // the next beat into the slice is a packet's first
  always_ff @(negedge inp.rst_n or posedge inp.clk) begin
    if (inp.rst_n == 1'b0) begin
      enc_sop <= 1'b1;
      dec_sop <= 1'b1;
    end
    else begin
      if (to_encrypt.tvalid && to_encrypt.tready) begin
        enc_sop <= to_encrypt.tlast;
      end
      if (to_decrypt.tvalid && to_decrypt.tready) begin
        dec_sop <= to_decrypt.tlast;
      end
    end
  end
  // data: no reset
  always_ff @(posedge inp.clk) begin
    if (to_encrypt.tvalid && to_encrypt.tready && enc_sop) begin
      core_enc_key   <= enc_key;
      core_enc_nonce <= enc_nonce;
    end
    if (to_decrypt.tvalid && to_decrypt.tready && dec_sop) begin
      core_dec_key   <= dec_key;
      core_dec_nonce <= dec_nonce;
    end
  end

`ifdef SIM_ONLY
  // what the slice argument above needs: no packet of one beat into the core
  always_ff @(negedge inp.rst_n or posedge inp.clk) begin
    if (inp.rst_n == 1'b1) begin
      assert (!(to_encrypt.tvalid && to_encrypt.tready && enc_sop && to_encrypt.tlast))
      else begin
        $error("dpe_switch: a one-beat packet into the core (encrypt)");
      end
      assert (!(to_decrypt.tvalid && to_decrypt.tready && dec_sop && to_decrypt.tlast))
      else begin
        $error("dpe_switch: a one-beat packet into the core (decrypt)");
      end
    end
  end
`endif

  // the shared ChaCha20-Poly1305 core (AAD: none, today)
  chacha20poly1305_encrypt_decrypt_shared u_aead (
      .clk_80p0              (inp.clk),
      .rst                   (inp.rst),              // the generated core: synchronous, active high
      .encrypt_key           (core_enc_key),
      .encrypt_nonce         (core_enc_nonce),
      .encrypt_aad           (256'd0),
      .encrypt_aad_len       (8'd0),
      .encrypt_s_axis_tdata  (core_enc_in.tdata),
      .encrypt_s_axis_tkeep  (core_enc_in.tkeep),
      .encrypt_s_axis_tlast  (core_enc_in.tlast),
      .encrypt_s_axis_tvalid (core_enc_in.tvalid),
      .encrypt_s_axis_tready (core_enc_in.tready),
      .encrypt_m_axis_tdata  (core_enc_out.tdata),
      .encrypt_m_axis_tkeep  (core_enc_out.tkeep),
      .encrypt_m_axis_tlast  (core_enc_out.tlast),
      .encrypt_m_axis_tvalid (core_enc_out.tvalid),
      .encrypt_m_axis_tready (core_enc_out.tready),
      .decrypt_key           (core_dec_key),
      .decrypt_nonce         (core_dec_nonce),
      .decrypt_aad           (256'd0),
      .decrypt_aad_len       (8'd0),
      .decrypt_s_axis_tdata  (core_dec_in.tdata),
      .decrypt_s_axis_tkeep  (core_dec_in.tkeep),
      .decrypt_s_axis_tlast  (core_dec_in.tlast),
      .decrypt_s_axis_tvalid (core_dec_in.tvalid),
      .decrypt_s_axis_tready (core_dec_in.tready),
      .decrypt_m_axis_tdata  (core_dec_out.tdata),
      .decrypt_m_axis_tkeep  (core_dec_out.tkeep),
      .decrypt_m_axis_tlast  (core_dec_out.tlast),
      .decrypt_m_axis_tvalid (core_dec_out.tvalid),
      .decrypt_m_axis_tready (core_dec_out.tready),
      .decrypt_m_verified    (core_verified)
  );

  lkup_peer_table u_peers (
      .clk      (inp.clk),
      .rst_n    (inp.rst_n),
      .csr_cfg  (ck_cfg),
      .csr_sta  (ck_sta),
      .enc_lkup (enc_lkup),
      .dec_lkup (dec_lkup),
      .rcv_lkup (rcv_lkup)
  );

  assign idle = dis_idle & dec_idle & lkup_idle & enc_idle;
  assign drop = '{tx_nosession: enc_nosession, rx_nosession: dec_nosession, lkup: lkup_drop};
endmodule

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
