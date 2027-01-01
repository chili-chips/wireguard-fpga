// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// Wireguard-1GE FPGA * NLnet-sponsored open-source implementation
//--------------------------------------------------------------------------
// Description: the peer table, the data plane's side of the CSR
//  cryptokey_table (1.hw/README.md: "Receiver Index: From a WireGuard
//  Packet to Its Peer"). 64 entries of 32 words; each word is a 64-entry
//  distributed RAM (LUTRAM), stored once and read where it is used:
//   - the encryptor: addresses, remote_id, encrypt_key, send_cnt; its entry
//     (wg_peer_cfg_t) is valid from the 2nd clock after enc_lkup.req.idx,
//     and it writes send_cnt back (enc_lkup.req.update_send_cnt, for entry
//     enc_lkup.req.idx)
//   - the decryptor: decrypt_key, the replay window (recv_cnt and
//     recv_win) and the peer tag (local_port's upper bits, on a read port
//     of its own: the encryptor reads that word for the port)
//     (wg_dec_peer_t), valid from the 2nd clock after dec_lkup.req.idx;
//     it writes the window back (dec_lkup.req.update_recv, for entry
//     dec_lkup.req.idx)
//   - the disassembler: local_id, combinationally: rcv_lkup.rsp.idx is the
//     receiver index's low 6 bits (the entry), rcv_lkup.rsp.match whether
//     that entry is valid and its local_id is the whole receiver index
//     (never for index 0)
//  The valid bit (lkup_pkg CK_VALID_BIT, #105) is a bit of word 0's byte 3
//  RAM, read for all three: wg_peer_cfg_t.valid, wg_dec_peer_t.valid (in
//  the same registered read as the keys) and rcv_lkup.rsp.match. The table
//  starts zero (the RAMs' initial value: FPGA configuration, and
//  simulation), so every entry starts invalid; a reset keeps it, the firmware clears it at
//  boot. The firmware clears valid before it writes a key word and sets it
//  last, so a packet that sees valid set sees a whole key, with or without
//  a drain (a SIM_ONLY assertion checks that order).
//  The CPU writes every word, byte by byte (byte enables), and reads it back
//  one clock after its request. The write-backs (send_cnt; recv_cnt and
//  recv_win) go in at once; a CPU write to one of their words in the
//  write-back's clock is posted to the next (and wins on the same entry).
//  CPU requests are clocks apart, so a posted write never meets the next
//  one.
//  The posted write orders only the same clock. A packet in flight on an
//  entry read it at its peer table answer and writes its window (words 28
//  to 31) back after its tag check, clocks later (send_cnt: in the clock
//  after the answer):
//  that write-back overwrites a CPU write made between the two. So the CPU
//  installs or rewrites an entry only under the pause/drain handshake
//  (CLAUDE.md: csr.dpe.fcr.pause, wait for csr.dpe.fcr.idle, write, clear
//  pause), when no packet is in flight.
//  MAC, IP and port are natural values in the CSR (byte 0 of the address
//  in the top bits) and in bus byte order in wg_peer_cfg_t (byte 0 in
//  [7:0]); the key is {key_255_224, ..., key_31_0}.
//==========================================================================

module lkup_peer_table
  import dpe_pkg::*;
  import net_pkg::*;
  import lkup_pkg::*;
(
    input  logic    clk,
    input  logic    rst_n,

    // the CSR cryptokey_table regfile (csr.rdl)
    input  ck_cfg_t csr_cfg,
    output ck_sta_t csr_sta,

    // the readers (lkup_if): the encryptor (peer_req_t, wg_peer_cfg_t) and the
    // decryptor (wg_dec_req_t, wg_dec_peer_t), their entry from the 2nd clock
    // after the request; the disassembler (wg_receiver_t, rcv_rsp_t),
    // combinationally
    lkup_if.s_lkup  enc_lkup,
    lkup_if.s_lkup  dec_lkup,
    lkup_if.s_lkup  rcv_lkup
);

  typedef logic [CK_ENTRY_W-1:0] entry_t;

  typedef logic [31:0] word_t;

  // the CPU's request: {entry, word, 2'b00}
  entry_t                 csr_entry;
  logic [CK_WORD_W-1:0] csr_word;
  logic                 csr_wr, csr_rd;
  assign                csr_entry = csr_cfg.addr[CK_ENTRY_W+CK_WORD_W+1:CK_WORD_W+2];
  assign                csr_word  = csr_cfg.addr[CK_WORD_W+1:2];
  assign                csr_wr    = csr_cfg.req & csr_cfg.req_is_wr;
  assign                csr_rd    = csr_cfg.req & ~csr_cfg.req_is_wr;

  // the data-plane readers' entries (a peer index, tid, is an entry)
  entry_t enc_e, dec_e, rcv_e;
  assign enc_e = enc_lkup.req.idx;
  assign dec_e = dec_lkup.req.idx;
  assign rcv_e = rcv_lkup.req[CK_ENTRY_W-1:0];

  word_t dp_rd [CK_WORDS];  // each word at its reader's entry
  word_t cpu_rd[CK_WORDS];  // each word at the CPU's entry

  // Each word has one write port. The encryptor's send_cnt write-back and
  // the decryptor's recv_cnt/recv_win one always go in at once, so the next
  // packet of that peer reads the new value (a stale or lost count would
  // reuse a nonce, a stale window let a replay through). A CPU write to one
  // of their words in the same clock as its write-back is posted:
  // acknowledged at once, written in the next clock (each write-back pulses
  // once a packet), so it lands after the write-back and wins on the same
  // entry.
  logic cpu_send_wr, cpu_recv_wr;  // the CPU writes a send_cnt word; a recv_cnt or recv_win one
  assign cpu_send_wr = csr_wr &
      ((csr_word == CK_WORD_W'(CK_SEND_CNT_HI)) | (csr_word == CK_WORD_W'(CK_SEND_CNT_LO)));
  assign cpu_recv_wr = csr_wr & (csr_word >= CK_WORD_W'(CK_RECV_CNT_HI));  // words 28 to 31

  logic                   pw_valid;  // a posted CPU write
  entry_t                 pw_e;
  logic   [CK_WORD_W-1:0] pw_word;
  word_t                  pw_data;
  logic   [          3:0] pw_be;  // its byte enables (wr_biten bit 8b: byte b)
  always_ff @(negedge rst_n or posedge clk) begin
    if (rst_n == 1'b0) begin
      pw_valid <= 1'b0;
      pw_e     <= '0;
      pw_word  <= '0;
      pw_data  <= '0;
      pw_be    <= '0;
    end
    else begin
      pw_valid <= (cpu_send_wr & enc_lkup.req.update_send_cnt)
               | (cpu_recv_wr & dec_lkup.req.update_recv);
      pw_e <= csr_entry;
      pw_word <= csr_word;
      pw_data <= csr_cfg.wr_data;
      pw_be <= {
        csr_cfg.wr_biten[24], csr_cfg.wr_biten[16], csr_cfg.wr_biten[8], csr_cfg.wr_biten[0]
      };
    end
  end

`ifdef SIM_ONLY
  // the posted write assumes CPU requests are clocks apart (eduBOS5,
  // PicoRV32 and the UART path give that); one in its clock would be lost
  always_ff @(negedge rst_n or posedge clk) begin
    if (rst_n == 1'b1) begin
      assert (!(pw_valid & csr_cfg.req))
      else begin
        $error("lkup_peer_table: a CSR request in a posted write's clock");
      end
      // the firmware's order (#105): a key word is written only while its
      // entry's valid bit is clear, so no packet sees half a key
      assert (!(csr_wr & (csr_word >= CK_WORD_W'(CK_ENC_KEY_0)) &
                (csr_word < CK_WORD_W'(CK_SEND_CNT_HI)) &
                cpu_rd[CK_LOCAL_MAC_HI][CK_VALID_BIT]))
      else begin
        $error("lkup_peer_table: key word %0d of entry %0d written while it is valid", csr_word,
               csr_entry);
      end
    end
  end
`endif

  // the peer tag: local_port's byte CK_TAG_LSB / 8 at the decryptor's entry
  logic [7:0] tag_rd;
  logic [1:0] NC_tag_hi;  // reserved bits 23:22
  assign      NC_tag_hi = tag_rd[7:CK_ENTRY_W];

  // the valid bit's byte (word CK_LOCAL_MAC_HI, byte CK_VALID_BIT / 8) at the
  // decryptor's and the disassembler's entries (the encryptor reads it in
  // dp_rd); its other bits are reserved
  logic [7:0] valid_dec_rd, valid_rcv_rd;
  logic [2*(7-CK_VALID_BIT%8)-1:0] NC_valid_hi;
  assign NC_valid_hi = {valid_dec_rd[7:CK_VALID_BIT%8+1], valid_rcv_rd[7:CK_VALID_BIT%8+1]};

  for (genvar w = 0; w < CK_WORDS; w++) begin : g_word
    entry_t rd_e;  // its data-plane reader's entry
    logic   dp_we;  // its write-back: the encryptor's send_cnt, the decryptor's window
    entry_t wb_e;  // the write-back's entry
    word_t  dp_wdata;

    if (w == int'(CK_LOCAL_ID)) begin : g_rcv
      assign rd_e = rcv_e;
    end
    else if (((w >= int'(CK_DEC_KEY_0)) && (w < int'(CK_DEC_KEY_0) + 8)) ||
             (w >= int'(CK_RECV_CNT_HI))) begin : g_dec
      assign rd_e = dec_e;
    end
    else begin : g_enc
      assign rd_e = enc_e;
    end

    if (w == int'(CK_SEND_CNT_HI)) begin : g_cnt_hi
      assign dp_we    = enc_lkup.req.update_send_cnt;
      assign wb_e     = enc_e;
      assign dp_wdata = enc_lkup.req.new_send_cnt[63:32];
    end
    else if (w == int'(CK_SEND_CNT_LO)) begin : g_cnt_lo
      assign dp_we    = enc_lkup.req.update_send_cnt;
      assign wb_e     = enc_e;
      assign dp_wdata = enc_lkup.req.new_send_cnt[31:0];
    end
    else if (w == int'(CK_RECV_CNT_HI)) begin : g_recv_cnt_hi
      assign dp_we    = dec_lkup.req.update_recv;
      assign wb_e     = dec_e;
      assign dp_wdata = dec_lkup.req.new_recv_cnt[63:32];
    end
    else if (w == int'(CK_RECV_CNT_LO)) begin : g_recv_cnt_lo
      assign dp_we    = dec_lkup.req.update_recv;
      assign wb_e     = dec_e;
      assign dp_wdata = dec_lkup.req.new_recv_cnt[31:0];
    end
    else if (w == int'(CK_RECV_WIN_HI)) begin : g_recv_win_hi
      assign dp_we    = dec_lkup.req.update_recv;
      assign wb_e     = dec_e;
      assign dp_wdata = dec_lkup.req.new_recv_win[63:32];
    end
    else if (w == int'(CK_RECV_WIN_LO)) begin : g_recv_win_lo
      assign dp_we    = dec_lkup.req.update_recv;
      assign wb_e     = dec_e;
      assign dp_wdata = dec_lkup.req.new_recv_win[31:0];
    end
    else begin : g_no_wb
      assign dp_we    = 1'b0;
      assign wb_e     = '0;
      assign dp_wdata = '0;
    end

    // a RAM per byte, written when its byte enable is set (the CPU writes
    // bytes, halves and words: bit 8b of wr_biten stands for byte b). Its
    // initial value, zero (the LUTRAM's INIT), makes every entry start
    // invalid (CK_VALID_BIT), in the FPGA as in simulation
    for (genvar b = 0; b < 4; b++) begin : g_byte
      logic [7:0] mem[CK_ENTRIES] = '{default: 8'h00};
      always_ff @(posedge clk) begin
        if (dp_we) begin
          mem[wb_e] <= dp_wdata[8*b+:8];
        end
        else if (pw_valid & (pw_word == CK_WORD_W'(w))) begin
          if (pw_be[b]) begin
            mem[pw_e] <= pw_data[8*b+:8];
          end
        end
        else if (csr_wr & (csr_word == CK_WORD_W'(w)) & csr_cfg.wr_biten[8*b]) begin
          mem[csr_entry] <= csr_cfg.wr_data[8*b+:8];
        end
      end
      assign dp_rd[w][8*b+:8]  = mem[rd_e];
      assign cpu_rd[w][8*b+:8] = mem[csr_entry];
      if ((w == int'(CK_LOCAL_PORT)) && (b == CK_TAG_LSB / 8)) begin : g_tag
        assign tag_rd = mem[dec_e];
      end
      if ((w == int'(CK_LOCAL_MAC_HI)) && (b == CK_VALID_BIT / 8)) begin : g_valid
        assign valid_dec_rd = mem[dec_e];
        assign valid_rcv_rd = mem[rcv_e];
      end
    end
  end

  // CPU: write acknowledged at once, read data one clock after the request
  logic  rd_ack;
  word_t rd_data;
  always_ff @(negedge rst_n or posedge clk) begin
    if (rst_n == 1'b0) begin
      rd_ack  <= 1'b0;
      rd_data <= '0;
    end
    else begin
      rd_ack  <= csr_rd;
      rd_data <= cpu_rd[csr_word];  // CK_WORDS: every word is used
    end
  end
  assign csr_sta.rd_ack  = rd_ack;
  assign csr_sta.rd_data = rd_data;
  assign csr_sta.wr_ack  = csr_wr;

  // the keys: word CK_*_KEY_0 holds bits 255:224
  wg_key_t enc_key, dec_key;
  always_comb begin
    for (int k = 0; k < 8; k++) begin
      enc_key[255-32*k-:32] = dp_rd[int'(CK_ENC_KEY_0)+k];
      dec_key[255-32*k-:32] = dp_rd[int'(CK_DEC_KEY_0)+k];
    end
  end

  // the encryptor's and the decryptor's entry, a clock after their index
  always_ff @(posedge clk) begin
    enc_lkup.rsp <= '{
        valid: dp_rd[CK_LOCAL_MAC_HI][CK_VALID_BIT],
        local_mac: bswap48({dp_rd[CK_LOCAL_MAC_HI][15:0], dp_rd[CK_LOCAL_MAC_LO]}),
        local_ip: bswap32(dp_rd[CK_LOCAL_IP]),
        local_port: bswap16(dp_rd[CK_LOCAL_PORT][15:0]),
        remote_mac: bswap48({dp_rd[CK_REMOTE_MAC_HI][15:0], dp_rd[CK_REMOTE_MAC_LO]}),
        remote_ip: bswap32(dp_rd[CK_REMOTE_IP]),
        remote_port: bswap16(dp_rd[CK_REMOTE_PORT][15:0]),
        remote_id: dp_rd[CK_REMOTE_ID],
        key: enc_key,
        send_cnt: {dp_rd[CK_SEND_CNT_HI], dp_rd[CK_SEND_CNT_LO]}
    };
    dec_lkup.rsp <= '{
        valid: valid_dec_rd[CK_VALID_BIT%8],
        peer: dpe_peer_idx_t'(tag_rd[CK_ENTRY_W-1:0]),
        key: dec_key,
        recv_cnt: {dp_rd[CK_RECV_CNT_HI], dp_rd[CK_RECV_CNT_LO]},
        recv_win: {dp_rd[CK_RECV_WIN_HI], dp_rd[CK_RECV_WIN_LO]}
    };
  end

  // the disassembler: the entry from the receiver index, checked in full,
  // and valid. An unwritten or cleared entry holds local_id 0 (and an
  // all-zero key, valid clear). Entry 0 is never a peer (#97: tid 0 means
  // none), whatever it holds: an index of entry 0 (also index 0) never
  // matches, so nothing decrypts under it. The firmware's indices carry
  // their entry (1 to 63) in the low bits
  assign rcv_lkup.rsp = '{
          idx: dpe_peer_idx_t'(rcv_e),
          match:
          valid_rcv_rd[CK_VALID_BIT%8]
          & (
          dp_rd[CK_LOCAL_ID] == rcv_lkup.req
          ) & (
          rcv_e != '0
          )
      };

endmodule

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
