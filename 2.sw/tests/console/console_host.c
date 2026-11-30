// SPDX-FileCopyrightText: 2026 Chili.CHIPS
//
// SPDX-License-Identifier: BSD-3-Clause

//==========================================================================
// Host test of the console's line editor in 2.sw/app/uart.c (#102),
// compiled in here to see its state: uart_recv() never waits, the line
// builds over many calls; backspace, CR, LF and CR LF, the line's limit,
// SOP, other control bytes and ESC sequences dropped, a lost byte (oflow:
// "input lost", the line dropped, then all input until it is quiet for about
// 100 ms, also a paste in chunks, the prompt again on a line of its own),
// the line wiped once handed over or dropped, what was sent wiped at its line
// end and the prompt once answered, the prompt's whole line shown again after
// another's output (also at an empty line), and uart_ask() running the
// caller's work while it waits. The RX FIFO is uart.sv's: DEPTH bytes
// (csr.hw_cfg), a byte into a full FIFO lost and oflow set; a read pops a
// byte and clears oflow. The clock (cycles) moves only when a test moves it
//==========================================================================

#include <stdio.h>
#include <string.h>
#include "../../app/uart.c"

static int fails, checks;
static void check(const char *what, int ok) {
    checks++;
    if (!ok) {
        fails++;
        printf("FAIL %s\n", what);
    }
}

// ---- the UART and the clock ---------------------------------------------------------
#define AWIDTH 6
#define DEPTH  (1 << AWIDTH)
#define TICK   0  // csr.hw_cfg.uart_tick_clks: the benches' fast UART
#define QUIET  ((TICK + 1) * 87 * UART_QUIET_BYTES)

static char     fifo[DEPTH];
static int      f_head, f_n, oflow, reads;
static char     out[4096];  // what the firmware sent
static int      out_n;
static uint32_t now;

uint32_t fake_get(int f) {
    return f == CSR__HW_CFG__UART_RX_AWIDTH ? AWIDTH : f == CSR__HW_CFG__UART_TICK_CLKS ? TICK : 0;
}

uint32_t cycles(void) { return now; }

uint32_t fake_rx_read(void) {
    uint32_t v = oflow ? UART_RX_OFLOW : 0;
    reads++;
    oflow = 0;
    if (f_n > 0) {
        v |= UART_RX_VALID | (uint8_t)fifo[f_head];
        f_head = (f_head + 1) % DEPTH;
        f_n--;
    }
    return v;
}

void fake_tx(char c) {
    if (out_n < (int)sizeof(out) - 1) out[out_n++] = c;
    out[out_n] = '\0';
}

// bytes arriving
static void rx(const char *s, int n) {
    for (int i = 0; i < n; i++) {
        if (f_n == DEPTH) {
            oflow = 1;
        } else {
            fifo[(f_head + f_n) % DEPTH] = s[i];
            f_n++;
        }
    }
}
static void rxs(const char *s) { rx(s, (int)strlen(s)); }

static void out_clear(void) {
    out_n  = 0;
    out[0] = '\0';
}

static int wiped(void) {
    for (size_t i = 0; i < sizeof(con.buf); i++) {
        if (con.buf[i]) return 0;
    }
    return 1;
}

static int zero(const char *p, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (p[i]) return 0;
    }
    return 1;
}

static char line[UART_RXBUF_SIZE];

// ---- uart_ask: the caller's work runs while it waits -------------------------------
static const char *ask_feed;  // bytes the work hands the UART, one every third call
static int         work_calls, work_partial;
static void work(void) {
    work_calls++;
    now += 100;
    if (con.len > 0) work_partial++;
    if (*ask_feed && work_calls % 3 == 0) rx(ask_feed++, 1);
}

int main(void) {
    char buf[200];

    uart_prompt("# ");
    check("prompt: sent", strcmp(out, "# ") == 0);

    // ---- a line over many calls: each returns at once ----
    out_clear();
    check("nothing in: no line", uart_recv(line) == 0);
    rxs("sho");
    check("half a line: no line yet", uart_recv(line) == 0 && con.len == 3 && !uart_idle());
    check("half a line: echoed", strcmp(out, "sho") == 0);
    check("an empty FIFO: no line", uart_recv(line) == 0 && con.len == 3);
    rxs("w x\r");
    check("CR: the line, its LF kept", uart_recv(line) == 7 && strcmp(line, "show x\n") == 0);
    check("CR: CR LF echoed", strcmp(out, "show x\r\n") == 0 && uart_idle());
    check("a line handed over: wiped from the editor", wiped());

    // ---- backspace and DEL ----
    uart_prompt("# ");
    out_clear();
    rxs("\b");
    check("BS on an empty line: nothing", uart_recv(line) == 0 && out_n == 0);
    rxs("ab\b\x7f" "c\r");
    check("BS, DEL: characters taken back", uart_recv(line) == 2 && strcmp(line, "c\n") == 0);
    check("BS, DEL: echoed as BS SPACE BS", strcmp(out, "ab\b \b\b \bc\r\n") == 0);

    // ---- CR, LF, CR LF ----
    rxs("a\r\nb\n");
    check("CR LF: one line", uart_recv(line) == 2 && strcmp(line, "a\n") == 0);
    check("CR LF: its LF ends nothing", uart_recv(line) == 2 && strcmp(line, "b\n") == 0);
    check("CR LF: no line more", uart_recv(line) == 0);
    rxs("c\r");
    check("CR, then LF in a later call: one line", uart_recv(line) == 2 && strcmp(line, "c\n") == 0);
    rxs("\n");
    check("CR, then LF in a later call: the LF ends nothing", uart_recv(line) == 0);
    out_clear();
    rxs("\r\r");
    check("CR CR: two empty lines", uart_recv(line) == 1 && strcmp(line, "\n") == 0 &&
                                    uart_recv(line) == 1 && strcmp(out, "\r\n\r\n") == 0);
    rxs("\n\n");
    check("LF LF after CR: the first ends nothing, the second an empty line",
          uart_recv(line) == 1 && uart_recv(line) == 0);

    // ---- one line per call: the next stays in the FIFO ----
    uart_prompt("# ");
    out_clear();
    rxs("d\re");
    check("a line ended: returned, the rest waits", uart_recv(line) == 2 && f_n == 1 &&
                                                    strcmp(out, "d\r\n") == 0);
    uart_prompt("# ");
    check("the rest: in the next call", uart_recv(line) == 0 && con.len == 1);
    rxs("\r");
    uart_recv(line);

    // ---- the line's limit: UART_RXBUF_SIZE - 2 characters, the rest dropped ----
    uart_prompt("# ");
    out_clear();
    memset(buf, 'k', 60);
    rx(buf, 30);
    uart_recv(line);
    rx(buf, 30);
    rxs("\r");
    int n = uart_recv(line);
    check("a long line: cut at UART_RXBUF_SIZE - 2 characters",
          n == UART_RXBUF_SIZE - 1 && line[n - 1] == '\n' && line[n] == '\0' &&
          out_n == UART_RXBUF_SIZE - 2 + 2);

    // ---- SOP (a UART bus session): not console input ----
    uart_prompt("# ");
    out_clear();
    rxs("\x12" "f\x12g\r");
    check("SOP: ignored", uart_recv(line) == 3 && strcmp(line, "fg\n") == 0 &&
                          strcmp(out, "fg\r\n") == 0);

    // ---- a lost byte: the line dropped and wiped, "input lost"; the input
    // dropped until it is quiet (the rest of a paste), then the prompt ----
    uart_prompt("# ");
    rxs("abc");
    uart_recv(line);
    memset(buf, 'x', sizeof(buf));
    rx(buf, DEPTH + 6);  // the firmware busy: 6 lost
    check("overflow: oflow set", oflow == 1);
    out_clear();
    reads = 0;
    check("overflow: no line", uart_recv(line) == 0);
    check("overflow: \"input lost\" at once, no prompt yet", strcmp(out, "\r\ninput lost\r\n") == 0);
    check("overflow: the line dropped and wiped", con.len == 0 && wiped() && !uart_idle());
    for (int k = 0; k < 4; k++) {  // the paste goes on: a byte every byte time
        now += 87;
        uart_recv(line);
        rx(buf, 10);
    }
    uart_recv(line);
    check("overflow: what follows dropped, still no prompt", f_n == 0 && strcmp(out, "\r\ninput lost\r\n") == 0);
    check("overflow: each call reads at most the FIFO's depth", reads <= 6 * (DEPTH + 1));
    now += QUIET - 1;
    uart_recv(line);
    check("overflow: not quiet long enough: no prompt", strcmp(out, "\r\ninput lost\r\n") == 0);
    now += 1;
    uart_recv(line);
    check("overflow: quiet: the prompt again", strcmp(out, "\r\ninput lost\r\n# ") == 0 && uart_idle());
    rxs("ok\r");
    check("overflow: the next line works", uart_recv(line) == 3 && strcmp(line, "ok\n") == 0);
    rx(buf, DEPTH + 1);
    uart_recv(line);  // the loss
    uart_recv(line);  // the FIFO dropped
    now += QUIET;
    uart_recv(line);  // quiet: the prompt
    rxs("\n");
    check("overflow: a CR before it pairs no LF", uart_recv(line) == 1 && strcmp(line, "\n") == 0);

    // ---- another's output: the prompt's whole line and the line again ----
    uart_send("  Key [");  // a field's name, then its prompt (edit_fields, read_key)
    uart_prompt("]: ");
    rxs("sh");
    uart_recv(line);
    out_clear();
    uart_send("<< NET_PROTO_ARP: 60\r\n");  // a debug line
    uart_recv(line);
    check("another's line inside ours: the prompt's whole line and ours below it",
          strcmp(out, "<< NET_PROTO_ARP: 60\r\n  Key []: sh") == 0);
    out_clear();
    uart_send("x");
    uart_recv(line);
    check("another's output, no line end: a new line first", strcmp(out, "x\r\n  Key []: sh") == 0);
    out_clear();
    uart_recv(line);
    check("shown again once", out_n == 0);
    rxs("\r");
    uart_recv(line);
    uart_prompt("# ");
    out_clear();
    uart_send("\r\nClock: boot record written\r\n");
    uart_recv(line);
    check("another's output at an empty line: the prompt again",
          strcmp(out, "\r\nClock: boot record written\r\n# ") == 0);

    // ---- uart_ask: the work runs while it waits, and while the line is half in ----
    out_clear();
    ask_feed = "yes\r";
    work_calls = work_partial = 0;
    n = uart_ask("? ", line, work);
    check("ask: the answer", n == 4 && strcmp(line, "yes\n") == 0);
    check("ask: its prompt, the echo", strcmp(out, "? yes\r\n") == 0);
    check("ask: the work ran while it waited", work_calls >= 12);
    check("ask: the work ran while the line was half in", work_partial >= 6);
    // a lost byte while it waits: once quiet, its own prompt line again
    out_clear();
    uart_send("  Reset counters");
    memset(buf, 'z', sizeof(buf));
    rx(buf, DEPTH + 1);
    ask_feed = "";
    work_calls = 0;
    uint8_t got = 0;
    uart_prompt("? (y/n) [n]: ");
    for (int k = 0; k < QUIET / 100 + 1000 && !got; k++) {
        got = uart_recv(line);
        work();  // 100 clocks
        if (k == QUIET / 100 + 10) rxs("n\r");  // after the prompt came again
    }
    check("ask: a lost byte, its whole prompt line again once quiet, then the answer",
          got == 2 && strcmp(line, "n\n") == 0 &&
          strcmp(out, "  Reset counters? (y/n) [n]: \r\ninput lost\r\n  Reset counters? (y/n) [n]: n\r\n") == 0);

    // ---- a paste in chunks (a terminal's per-line delay, USB-serial
    // buffering): a loss drops it all, the quiet wait about 100 ms ----
    check("quiet: about 100 ms at 115200 (a byte 87 us)", UART_QUIET_BYTES * 87 >= 100000);
    uart_prompt("# ");
    rx(buf, DEPTH + 1);
    uart_recv(line);  // the loss
    uart_recv(line);  // the FIFO dropped
    out_clear();
    for (int k = 0; k < 5; k++) {  // a chunk every 600 byte times (52 ms at 115200)
        now += 600 * 87 * (TICK + 1);
        uart_recv(line);  // nothing came meanwhile
        rx(buf, 10);
        uart_recv(line);
    }
    check("chunked paste: all dropped, no prompt between the chunks", f_n == 0 && out_n == 0 && !uart_idle());
    now += QUIET;
    uart_recv(line);
    check("chunked paste: quiet, the prompt again", strcmp(out, "# ") == 0 && uart_idle());

    // ---- output during the quiet wait, no line end: the prompt on a new line ----
    rx(buf, DEPTH + 1);
    uart_recv(line);  // the loss
    uart_recv(line);  // the FIFO dropped
    out_clear();
    uart_send("note");
    now += QUIET;
    uart_recv(line);
    check("quiet after output with no line end: a new line, then the prompt", strcmp(out, "note\r\n# ") == 0);

    // ---- what was sent is wiped: a key read back, a key's words in a prompt ----
    uart_send("  Private key: SECRETKEY0123");
    check("a line sent: kept until its end", memcmp(tx_line + tx_line_len - 28, "  Private key: SECRETKEY0123", 28) == 0);
    uart_send("\r\n");
    check("a line sent: wiped at its end", zero(tx_line, sizeof(tx_line)));
    uart_send("  Encryption key (1st 8 hex digits) [");
    uart_send_hex(0xDEADBEEF, 8);
    uart_prompt("]: ");
    check("a key word prompt: recorded", con.prompt_len == 48 && memcmp(con.prompt + 37, "DEADBEEF", 8) == 0);
    rxs("\r");
    check("a key word prompt: answered", uart_recv(line) == 1);
    check("a key word prompt: answered, the prompt and the line sent wiped",
          zero(con.prompt, sizeof(con.prompt)) && con.prompt_len == 0 && zero(tx_line, sizeof(tx_line)));

    // ---- control bytes and ESC sequences: dropped, not echoed ----
    uart_prompt("# ");
    out_clear();
    rxs("a\x01\t\x1b[A\x1b[1;5C\x1bOP\x1bx" "b\x1b[\x7f" "c\r");
    check("control bytes, ESC sequences (arrows, F1, Alt-x): dropped",
          uart_recv(line) == 4 && strcmp(line, "abc\n") == 0 && strcmp(out, "abc\r\n") == 0);
    uart_prompt("# ");
    out_clear();
    rxs("d\x1b\r");
    check("ESC, then Enter: the Enter counts", uart_recv(line) == 2 && strcmp(line, "d\n") == 0);
    rxs("e\x1b[1\b\r");
    check("an ESC sequence cut by BS: the BS counts", uart_recv(line) == 1 && strcmp(line, "\n") == 0);
    rx("f\r\0\n", 4);
    check("CR NUL LF: one line end", uart_recv(line) == 2 && strcmp(line, "f\n") == 0 && uart_recv(line) == 0);

    printf("%s console: %d checks, %d failed\n", fails ? "FAIL" : "PASS", checks, fails);
    return fails != 0;
}

// -----------------------------------------------------------------------------
// Project:     WireGuard-FPGA
// Description: NLnet-funded open-source implementation
// Funding:     https://nlnet.nl/project/KlusterLab-Wireguard (2023-12 to 2025-12)
// -----------------------------------------------------------------------------
