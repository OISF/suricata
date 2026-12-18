/* Copyright (C) 2026 Open Information Security Foundation
 *
 * You can copy, redistribute or modify this Program under the terms of
 * the GNU General Public License version 2 as published by the Free
 * Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * version 2 along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 * 02110-1301, USA.
 */

/**
 * \file
 *
 * \author Victor Julien <victor@inliniac.net>
 *
 * Registration and unit tests for the Rust telnet parser.
 *
 */

#include "suricata-common.h"
#include "suricata.h"
#include "util-debug.h"

#include "app-layer-telnet.h"
#include "rust.h"
#include "rust-bindings.h"

void TelnetParserRegisterTests(void);

#ifdef UNITTESTS

#include "app-layer-parser.h"
#include "app-layer-protos.h"
#include "decode.h"
#include "flow.h"
#include "flow-util.h"
#include "stream-tcp.h"
#include "stream-tcp-util.h"
#include "util-unittest-helper.h"

/** tx progress values (firewall states), must match the Rust parser:
 *  one phase table per tx type and direction. The phase a tx is created
 *  in (login_prompt, command) is left out: the unit that opens it
 *  completes in the call that creates the tx, so it is never read. */
#define TELNET_PROGRESS_LOGIN_TS_LOGIN           0
#define TELNET_PROGRESS_LOGIN_TS_PASSWORD        1
#define TELNET_PROGRESS_LOGIN_TS_COMPLETE        2
#define TELNET_PROGRESS_LOGIN_TC_PASSWORD_PROMPT 1
#define TELNET_PROGRESS_LOGIN_TC_RESULT          2
#define TELNET_PROGRESS_LOGIN_TC_COMPLETE        3
#define TELNET_PROGRESS_COMMAND_TS_COMPLETE      1
#define TELNET_PROGRESS_COMMAND_TC_RESPONSE      0
#define TELNET_PROGRESS_COMMAND_TC_COMPLETE      1

/** decoder event ids, must match the Rust TelnetEvent enum */
#define TELNET_EVENT_TOO_MANY_TRANSACTIONS 0

static void TelnetParserTestUtilInit(Flow *f, TcpSession *ssn)
{
    memset(f, 0, sizeof(*f));
    memset(ssn, 0, sizeof(*ssn));
    FLOW_INITIALIZE(f);
    f->protoctx = (void *)ssn;
    f->proto = IPPROTO_TCP;
    f->alproto = ALPROTO_TELNET;
    StreamTcpInitConfig(true);
}

static void TelnetParserTestUtilCleanup(Flow *f, AppLayerParserThreadCtx *alp_tctx)
{
    FLOW_DESTROY(f);
    AppLayerParserThreadCtxFree(alp_tctx);
    StreamTcpFreeConfig(true);
}

/** \test Realistic login success: the server prompts without a line
 *  end, the client answers before the line end arrives. The stream
 *  engine re-presents the unconsumed prompt, emulated here by passing
 *  the cumulative buffer; the parser consumes the prompt itself, so
 *  both presentations work. */
static int TelnetParserTest01(void)
{
    Flow f;
    TcpSession ssn;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    TelnetParserTestUtilInit(&f, &ssn);

    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"login: ", strlen("login: ")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"root\r\n", strlen("root\r\n")));
    /* the server re-presents the prompt with the echo */
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"login: root\r\n", strlen("login: root\r\n")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"Password: ", strlen("Password: ")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"secret\r\n", strlen("secret\r\n")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"Password: \r\n", strlen("Password: \r\n")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"Last login: Mon Nov 17 10:00:00 2026\r\n",
            strlen("Last login: Mon Nov 17 10:00:00 2026\r\n")));
    /* the exchange stays open for the post-login banner lines; the
     * first command line completes it */
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"ls\r\n", strlen("ls\r\n")));

    void *state = f.alstate;
    FAIL_IF_NULL(state);
    FAIL_IF(AppLayerParserGetTxCnt(&f, state) != 2);

    void *tx = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_TELNET, state, 0);
    FAIL_IF_NULL(tx);
    FAIL_IF(SCTelnetTxGetAuthResult(tx) != TELNET_AUTH_SUCCESS);
    FAIL_IF(AppLayerParserGetStateProgress(IPPROTO_TCP, ALPROTO_TELNET, tx, STREAM_TOSERVER) !=
            TELNET_PROGRESS_LOGIN_TS_COMPLETE);
    FAIL_IF(AppLayerParserGetStateProgress(IPPROTO_TCP, ALPROTO_TELNET, tx, STREAM_TOCLIENT) !=
            TELNET_PROGRESS_LOGIN_TC_COMPLETE);

    TelnetParserTestUtilCleanup(&f, alp_tctx);
    PASS;
}

/** \test A successful login stays a success: shell output after the
 *  login, including failure markers, does not flip the result. */
static int TelnetParserTest02(void)
{
    Flow f;
    TcpSession ssn;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    TelnetParserTestUtilInit(&f, &ssn);

    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"login: ", strlen("login: ")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"root\r\n", strlen("root\r\n")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"login: root\r\n", strlen("login: root\r\n")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"Password: ", strlen("Password: ")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"secret\r\n", strlen("secret\r\n")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"Password: \r\n", strlen("Password: \r\n")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"Last login: Mon Nov 17 10:00:00 2026\r\n",
            strlen("Last login: Mon Nov 17 10:00:00 2026\r\n")));
    /* post-auth shell: one tx per command line */
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"cat /etc/shadow\r\n", strlen("cat /etc/shadow\r\n")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"cat: /etc/shadow: Permission denied\r\n",
            strlen("cat: /etc/shadow: Permission denied\r\n")));

    void *state = f.alstate;
    FAIL_IF_NULL(state);
    FAIL_IF(AppLayerParserGetTxCnt(&f, state) != 2);

    void *tx = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_TELNET, state, 0);
    FAIL_IF_NULL(tx);
    FAIL_IF(SCTelnetTxGetAuthResult(tx) != TELNET_AUTH_SUCCESS);
    FAIL_IF(SCTelnetTxIsCommand(tx) != 0);

    void *tx2 = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_TELNET, state, 1);
    FAIL_IF_NULL(tx2);
    FAIL_IF(SCTelnetTxIsCommand(tx2) != 1);

    TelnetParserTestUtilCleanup(&f, alp_tctx);
    PASS;
}

/** \test Realistic login failure: the auth result is failure, and the
 *  re-login prompt starts a new exchange. */
static int TelnetParserTest03(void)
{
    Flow f;
    TcpSession ssn;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    TelnetParserTestUtilInit(&f, &ssn);

    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"login: ", strlen("login: ")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"victor\r\n", strlen("victor\r\n")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"Password: ", strlen("Password: ")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"wrong\r\n", strlen("wrong\r\n")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"Login incorrect\r\n", strlen("Login incorrect\r\n")));

    void *state = f.alstate;
    FAIL_IF_NULL(state);
    FAIL_IF(AppLayerParserGetTxCnt(&f, state) != 1);

    void *tx1 = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_TELNET, state, 0);
    FAIL_IF_NULL(tx1);
    FAIL_IF(SCTelnetTxGetAuthResult(tx1) != TELNET_AUTH_FAILURE);

    /* the server re-prompts: a new exchange starts */
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"login: ", strlen("login: ")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"bob\r\n", strlen("bob\r\n")));

    FAIL_IF(AppLayerParserGetTxCnt(&f, state) != 2);
    void *tx2 = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_TELNET, state, 1);
    FAIL_IF_NULL(tx2);
    FAIL_IF(SCTelnetTxGetAuthResult(tx2) != TELNET_AUTH_PENDING);
    FAIL_IF(AppLayerParserGetStateProgress(IPPROTO_TCP, ALPROTO_TELNET, tx2, STREAM_TOSERVER) !=
            TELNET_PROGRESS_LOGIN_TS_PASSWORD);

    TelnetParserTestUtilCleanup(&f, alp_tctx);
    PASS;
}

/** \test IAC commands in the client stream: the line after the IAC EL
 *  is still parsed and starts the tx. */
static int TelnetParserTest04(void)
{
    Flow f;
    TcpSession ssn;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    TelnetParserTestUtilInit(&f, &ssn);

    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"\xff\xf8root\r\n", strlen("\xff\xf8root\r\n")));

    void *state = f.alstate;
    FAIL_IF_NULL(state);
    FAIL_IF(AppLayerParserGetTxCnt(&f, state) != 1);

    void *tx = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_TELNET, state, 0);
    FAIL_IF_NULL(tx);
    FAIL_IF(AppLayerParserGetStateProgress(IPPROTO_TCP, ALPROTO_TELNET, tx, STREAM_TOSERVER) !=
            TELNET_PROGRESS_LOGIN_TS_LOGIN);

    TelnetParserTestUtilCleanup(&f, alp_tctx);
    PASS;
}

/** \test Login abandoned at flow end: the open tx is finalized, left
 *  pending, at the completion progress. */
static int TelnetParserTest05(void)
{
    Flow f;
    TcpSession ssn;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    TelnetParserTestUtilInit(&f, &ssn);

    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"login: ", strlen("login: ")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"victor\r\n", strlen("victor\r\n")));
    /* flow ends mid-login */
    uint8_t eof = 0;
    FAIL_IF(AppLayerParserParse(
                    NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT | STREAM_EOF, &eof, 0) < 0);

    void *state = f.alstate;
    FAIL_IF_NULL(state);
    FAIL_IF(AppLayerParserGetTxCnt(&f, state) != 1);

    void *tx = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_TELNET, state, 0);
    FAIL_IF_NULL(tx);
    FAIL_IF(AppLayerParserGetStateProgress(IPPROTO_TCP, ALPROTO_TELNET, tx, STREAM_TOSERVER) !=
            TELNET_PROGRESS_LOGIN_TS_COMPLETE);
    FAIL_IF(AppLayerParserGetStateProgress(IPPROTO_TCP, ALPROTO_TELNET, tx, STREAM_TOCLIENT) !=
            TELNET_PROGRESS_LOGIN_TC_COMPLETE);
    FAIL_IF(SCTelnetTxGetAuthResult(tx) != TELNET_AUTH_PENDING);

    TelnetParserTestUtilCleanup(&f, alp_tctx);
    PASS;
}

/** \test The final auth line arrives with EOF: the data is parsed
 *  before the open tx is finalized, so the result is failure,
 *  not pending. */
static int TelnetParserTest06(void)
{
    Flow f;
    TcpSession ssn;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    TelnetParserTestUtilInit(&f, &ssn);

    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"login: ", strlen("login: ")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"victor\r\n", strlen("victor\r\n")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"Password: ", strlen("Password: ")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"wrong\r\n", strlen("wrong\r\n")));
    /* the result line is the last data: delivered with the EOF flag */
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT | STREAM_EOF,
            (uint8_t *)"Login incorrect\r\n", strlen("Login incorrect\r\n")));

    void *state = f.alstate;
    FAIL_IF_NULL(state);
    FAIL_IF(AppLayerParserGetTxCnt(&f, state) != 1);

    void *tx = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_TELNET, state, 0);
    FAIL_IF_NULL(tx);
    FAIL_IF(SCTelnetTxGetAuthResult(tx) != TELNET_AUTH_FAILURE);

    TelnetParserTestUtilCleanup(&f, alp_tctx);
    PASS;
}

/** \test max-tx overflow: a re-login exchange over the limit is
 *  dropped, and the too-many-transactions event is carried by the
 *  retained tx so the rule can still report it; further drops do not
 *  stack the same event. */
static int TelnetParserTest07(void)
{
    Flow f;
    TcpSession ssn;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    TelnetParserTestUtilInit(&f, &ssn);

    /* max-tx counts open transactions: a completed exchange does not
       consume the limit, so a burst of commands allocates them all
       and raises no event. With max-tx=1 the old code overflowed on
       the second line; a pasted block of commands must not alert. */
    SCTelnetMaxTxSet(1);

    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"login: ", strlen("login: ")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"root\r\n", strlen("root\r\n")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"Password: ", strlen("Password: ")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"secret\r\n", strlen("secret\r\n")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"Last login: Mon Nov 17 10:00:00 2026\r\n",
            strlen("Last login: Mon Nov 17 10:00:00 2026\r\n")));

    void *state = f.alstate;
    FAIL_IF_NULL(state);
    FAIL_IF(AppLayerParserGetTxCnt(&f, state) != 1);

    /* the command burst: every line gets its transaction, no event,
       only the last is open at any time */
    for (int i = 0; i < 64; i++) {
        FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
                (uint8_t *)"ls\r\n", strlen("ls\r\n")));
    }
    SCTelnetMaxTxSet(32);
    FAIL_IF(AppLayerParserGetTxCnt(&f, state) != 65);
    for (uint64_t i = 0; i < AppLayerParserGetTxCnt(&f, state); i++) {
        void *tx = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_TELNET, state, i);
        FAIL_IF_NULL(tx);
        FAIL_IF_NOT_NULL(AppLayerParserGetEventsByTx(IPPROTO_TCP, ALPROTO_TELNET, tx));
    }

    /* the retained ceiling: transactions awaiting detection are kept
       up to TELNET_RETAINED_MAX (4096); past it the exchange drops
       and the overflow is surfaced on the last tx, set once */
    for (int i = 0; i < 4200; i++) {
        FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
                (uint8_t *)"id\r\n", strlen("id\r\n")));
    }
    uint64_t txcnt = AppLayerParserGetTxCnt(&f, state);
    FAIL_IF(txcnt != 4096);
    void *tx = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_TELNET, state, txcnt - 1);
    FAIL_IF_NULL(tx);
    AppLayerDecoderEvents *devents = AppLayerParserGetEventsByTx(IPPROTO_TCP, ALPROTO_TELNET, tx);
    FAIL_IF_NULL(devents);
    FAIL_IF(devents->cnt != 1);
    FAIL_IF(devents->events[0] != TELNET_EVENT_TOO_MANY_TRANSACTIONS);

    TelnetParserTestUtilCleanup(&f, alp_tctx);
    PASS;
}

/** \test RFC 854 line ends: a login exchange whose data lines end
 *  with CR NUL (not CR LF) completes the same way. The CR NUL bytes
 *  can't be in a C string, so the lines are explicit arrays. */
static int TelnetParserTest08(void)
{
    Flow f;
    TcpSession ssn;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    const uint8_t line_root[] = { 'r', 'o', 'o', 't', '\r', '\0' };
    const uint8_t line_secret[] = { 's', 'e', 'c', 'r', 'e', 't', '\r', '\0' };
    TelnetParserTestUtilInit(&f, &ssn);

    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"login: ", strlen("login: ")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)line_root, sizeof(line_root)));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"Password: ", strlen("Password: ")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)line_secret, sizeof(line_secret)));
    /* the C string terminator doubles as the telnet NUL */
    uint8_t line_last[64];
    const char *last = "Last login: Mon Nov 17 10:00:00 2026\r";
    memcpy(line_last, last, strlen(last) + 1);
    FAIL_IF(AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT, line_last, strlen(last) + 1));

    void *state = f.alstate;
    FAIL_IF_NULL(state);
    FAIL_IF(AppLayerParserGetTxCnt(&f, state) != 1);

    void *tx = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_TELNET, state, 0);
    FAIL_IF_NULL(tx);
    FAIL_IF(SCTelnetTxGetAuthResult(tx) != TELNET_AUTH_SUCCESS);

    TelnetParserTestUtilCleanup(&f, alp_tctx);
    PASS;
}

/** \test max-line-length: a data line over the limit is clipped, the
 *  tail is discarded up to the next line end, and the exchange still
 *  completes. */
static int TelnetParserTest09(void)
{
    Flow f;
    TcpSession ssn;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    uint8_t big[5000];
    memset(big, 'A', sizeof(big));
    TelnetParserTestUtilInit(&f, &ssn);

    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"login: ", strlen("login: ")));
    /* 5000 bytes without a line end: clipped at the limit, the tail
       (including the line end of the next line) is discarded */
    FAIL_IF(AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER, big, sizeof(big)));
    FAIL_IF(AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER, (uint8_t *)"\r\n", 2));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"Password: ", strlen("Password: ")));
    /* parsing resumed after the tail: this line completes the exchange */
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"secret\r\n", strlen("secret\r\n")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"Last login: Mon Nov 17 10:00:00 2026\r\n",
            strlen("Last login: Mon Nov 17 10:00:00 2026\r\n")));

    void *state = f.alstate;
    FAIL_IF_NULL(state);
    FAIL_IF(AppLayerParserGetTxCnt(&f, state) != 1);

    void *tx = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_TELNET, state, 0);
    FAIL_IF_NULL(tx);
    FAIL_IF(SCTelnetTxGetAuthResult(tx) != TELNET_AUTH_SUCCESS);

    TelnetParserTestUtilCleanup(&f, alp_tctx);
    PASS;
}

/** \test max-line-length with a CR NUL line end split across the clip:
 *  the clip consumes the trailing CR and remembers it, the NUL alone
 *  ends the tail, and the exchange completes. */
static int TelnetParserTest10(void)
{
    Flow f;
    TcpSession ssn;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    uint8_t line[4096];
    memset(line, 'A', 4095);
    line[4095] = '\r';
    const uint8_t nul[1] = { 0 };
    TelnetParserTestUtilInit(&f, &ssn);

    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"login: ", strlen("login: ")));
    /* the clip ends on a bare CR: consumed and remembered, the
     * NUL arrives alone and ends the tail */
    FAIL_IF(AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER, line, sizeof(line)));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER, nul, 1));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"Password: ", strlen("Password: ")));
    /* the password line is not swallowed by the tail */
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"secret\r\n", strlen("secret\r\n")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"Last login: Mon Nov 17 10:00:00 2026\r\n",
            strlen("Last login: Mon Nov 17 10:00:00 2026\r\n")));

    void *state = f.alstate;
    FAIL_IF_NULL(state);
    FAIL_IF(AppLayerParserGetTxCnt(&f, state) != 1);

    void *tx = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_TELNET, state, 0);
    FAIL_IF_NULL(tx);
    FAIL_IF(SCTelnetTxGetAuthResult(tx) != TELNET_AUTH_SUCCESS);

    TelnetParserTestUtilCleanup(&f, alp_tctx);
    PASS;
}

static int TelnetParserTest11(void)
{
    Flow f;
    TcpSession ssn;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    TelnetParserTestUtilInit(&f, &ssn);

    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"login: ", strlen("login: ")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"root\r\n", strlen("root\r\n")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"Password: ", strlen("Password: ")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"secret\r\n", strlen("secret\r\n")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"Last login: Mon Nov 17 10:00:00 2026\r\n",
            strlen("Last login: Mon Nov 17 10:00:00 2026\r\n")));

    /* post-auth shell: one tx per command line */
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"id\r\n", strlen("id\r\n")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"uid=0(root) gid=0(root)\r\n", strlen("uid=0(root) gid=0(root)\r\n")));
    /* ECHO off: the next client line is a password */
    uint8_t will_echo[3] = { 255, 251, 1 };
    uint8_t wont_echo[3] = { 255, 252, 1 };
    FAIL_IF(AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT, will_echo, sizeof(will_echo)));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"secret\r\n", strlen("secret\r\n")));
    FAIL_IF(AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT, wont_echo, sizeof(wont_echo)));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"done\r\n", strlen("done\r\n")));
    /* the next command line finalises the previous command tx */
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"ls\r\n", strlen("ls\r\n")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"a b c\r\n", strlen("a b c\r\n")));

    void *state = f.alstate;
    FAIL_IF_NULL(state);
    FAIL_IF(AppLayerParserGetTxCnt(&f, state) != 4);

    void *tx1 = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_TELNET, state, 0);
    FAIL_IF_NULL(tx1);
    FAIL_IF(SCTelnetTxGetAuthResult(tx1) != TELNET_AUTH_SUCCESS);
    FAIL_IF(SCTelnetTxIsCommand(tx1) != 0);

    void *tx2 = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_TELNET, state, 1);
    FAIL_IF_NULL(tx2);
    FAIL_IF(SCTelnetTxIsCommand(tx2) != 1);
    /* the span runs to the next command line: it includes the
     * WILL ECHO negotiation bytes */
    FAIL_IF(SCTelnetTxGetResponseLen(tx2) != 28);

    /* the ECHO-redacted password command */
    void *tx3 = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_TELNET, state, 2);
    FAIL_IF_NULL(tx3);
    FAIL_IF(SCTelnetTxIsCommand(tx3) != 1);
    /* the response span includes the WONT ECHO ctl bytes */
    FAIL_IF(SCTelnetTxGetResponseLen(tx3) != 9);

    /* still open: no command line has closed it */
    void *tx4 = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_TELNET, state, 3);
    FAIL_IF_NULL(tx4);
    FAIL_IF(SCTelnetTxIsCommand(tx4) != 1);
    FAIL_IF(SCTelnetTxGetResponseLen(tx4) != 7);

    TelnetParserTestUtilCleanup(&f, alp_tctx);
    PASS;
}

/** \test The firewall progress values of both tx types, walked in
 *  order. Pins the C side of the state table: the numbers the hook
 *  engine registers must match the phases the parser reports. */
static int TelnetParserTest12(void)
{
    Flow f;
    TcpSession ssn;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    TelnetParserTestUtilInit(&f, &ssn);
    uint8_t tc[9], ts[9];
    int n = 0;

#define MARK(TX, TC, TS)                                                                           \
    do {                                                                                           \
        tc[n] = (uint8_t)AppLayerParserGetStateProgress(IPPROTO_TCP, ALPROTO_TELNET, TX, TC);      \
        ts[n] = (uint8_t)AppLayerParserGetStateProgress(IPPROTO_TCP, ALPROTO_TELNET, TX, TS);      \
        n++;                                                                                       \
    } while (0)

    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"login: ", strlen("login: ")));
    FAIL_IF_NULL(f.alstate);
    /* a prompt without line end is held: the exchange opens when
     * the client answers it, not when the prompt half-arrives */
    FAIL_IF(AppLayerParserGetTxCnt(&f, f.alstate) != 0);

    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"root\r\n", strlen("root\r\n")));
    void *login = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_TELNET, f.alstate, 0);
    FAIL_IF_NULL(login);
    MARK(login, STREAM_TOCLIENT, STREAM_TOSERVER);

    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"Password: ", strlen("Password: ")));
    MARK(login, STREAM_TOCLIENT, STREAM_TOSERVER);

    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"secret\r\n", strlen("secret\r\n")));
    MARK(login, STREAM_TOCLIENT, STREAM_TOSERVER);

    /* the result line, not the prompt, opens the result phase */
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"Last login: Mon Nov 17 10:00:00 2026\r\n",
            strlen("Last login: Mon Nov 17 10:00:00 2026\r\n")));
    MARK(login, STREAM_TOCLIENT, STREAM_TOSERVER);

    /* the first command line completes the login tx and opens one */
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"id\r\n", strlen("id\r\n")));
    MARK(login, STREAM_TOCLIENT, STREAM_TOSERVER);
    void *cmd = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_TELNET, f.alstate, 1);
    FAIL_IF_NULL(cmd);
    MARK(cmd, STREAM_TOCLIENT, STREAM_TOSERVER);

    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"uid=0(root)\r\n", strlen("uid=0(root)\r\n")));
    MARK(cmd, STREAM_TOCLIENT, STREAM_TOSERVER);

    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"ls\r\n", strlen("ls\r\n")));
    MARK(cmd, STREAM_TOCLIENT, STREAM_TOSERVER);
    FAIL_IF(n != 8);
#undef MARK

    const uint8_t want_tc[8] = { TELNET_PROGRESS_LOGIN_TC_PASSWORD_PROMPT,
        TELNET_PROGRESS_LOGIN_TC_PASSWORD_PROMPT, TELNET_PROGRESS_LOGIN_TC_PASSWORD_PROMPT,
        TELNET_PROGRESS_LOGIN_TC_RESULT, TELNET_PROGRESS_LOGIN_TC_COMPLETE,
        TELNET_PROGRESS_COMMAND_TC_RESPONSE, TELNET_PROGRESS_COMMAND_TC_RESPONSE,
        TELNET_PROGRESS_COMMAND_TC_COMPLETE };
    const uint8_t want_ts[8] = { TELNET_PROGRESS_LOGIN_TS_PASSWORD,
        TELNET_PROGRESS_LOGIN_TS_PASSWORD, TELNET_PROGRESS_LOGIN_TS_COMPLETE,
        TELNET_PROGRESS_LOGIN_TS_COMPLETE, TELNET_PROGRESS_LOGIN_TS_COMPLETE,
        TELNET_PROGRESS_COMMAND_TS_COMPLETE, TELNET_PROGRESS_COMMAND_TS_COMPLETE,
        TELNET_PROGRESS_COMMAND_TS_COMPLETE };
    for (int a = 0; a < n; a++) {
        FAIL_IF(tc[a] != want_tc[a]);
        FAIL_IF(ts[a] != want_ts[a]);
    }

    TelnetParserTestUtilCleanup(&f, alp_tctx);
    PASS;
}

/** \test Midstream pickup: with no prompt behind the name line, the
 *  to_client side waits for a prompt of its own. */
static int TelnetParserTest13(void)
{
    Flow f;
    TcpSession ssn;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    TelnetParserTestUtilInit(&f, &ssn);

    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"root\r\n", strlen("root\r\n")));
    FAIL_IF_NULL(f.alstate);
    void *tx = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_TELNET, f.alstate, 0);
    FAIL_IF_NULL(tx);
    FAIL_IF(AppLayerParserGetStateProgress(IPPROTO_TCP, ALPROTO_TELNET, tx, STREAM_TOCLIENT) !=
            TELNET_PROGRESS_LOGIN_TC_PASSWORD_PROMPT);
    FAIL_IF(AppLayerParserGetStateProgress(IPPROTO_TCP, ALPROTO_TELNET, tx, STREAM_TOSERVER) !=
            TELNET_PROGRESS_LOGIN_TS_LOGIN);

    TelnetParserTestUtilCleanup(&f, alp_tctx);
    PASS;
}

/** \test A capped suboption swallows data, but its terminator is
 *  still seen when the IAC and the SE split across segments, and the
 *  hard stop is a byte boundary inside one big slice. */
static int TelnetParserTest14(void)
{
    Flow f;
    TcpSession ssn;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    TelnetParserTestUtilInit(&f, &ssn);

    /* login in, the session is a shell: client lines are commands */
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"login: ", strlen("login: ")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"root\r\n", strlen("root\r\n")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"Password: ", strlen("Password: ")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"secret\r\n", strlen("secret\r\n")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"Last login: Mon Nov 17 10:00:00 2026\r\n",
            strlen("Last login: Mon Nov 17 10:00:00 2026\r\n")));

    /* one command opens the command tx counter: login is tx 0 */
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"ls\r\n", strlen("ls\r\n")));
    FAIL_IF(AppLayerParserGetTxCnt(&f, f.alstate) != 2);

    /* a suboption past the hold cap, ending on the lone IAC of its
     * terminator: the payload is discarded ... */
    uint8_t sb[4 + 1100];
    sb[0] = 0xff;
    sb[1] = 0xfa;
    sb[2] = 0x18;
    sb[3] = 0x00;
    memset(&sb[4], 'A', 1100);
    sb[sizeof(sb) - 1] = 0xff;
    FAIL_IF(AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER, sb, sizeof(sb)));
    /* ... and the SE that follows closes it: the line after the
     * terminator is the next command, not discarded payload */
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"\xf0uname -a\r\n", strlen("\xf0uname -a\r\n")));
    void *tx = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_TELNET, f.alstate, 2);
    FAIL_IF_NULL(tx);
    FAIL_IF(!SCTelnetTxIsCommand(tx));

    /* a big open slice: the discard stops at its byte budget inside
     * the slice, the bytes past the cap are parsed where they are */
    /* a big suboption delivered in one slice: it passes the option
     * cap without a terminator in sight, the payload is discarded as
     * it arrives, and the IAC SE closes it wherever it lies: the
     * command behind the terminator is the next tx, in every
     * delivery */
    static uint8_t big[4 + 4300 + 2 + 5000 + 2];
    static int big_init = 0;
    if (!big_init) {
        big[0] = 0xff;
        big[1] = 0xfa;
        big[2] = 0x18;
        big[3] = 0x00;
        memset(&big[4], 'Z', 4300);
        memcpy(&big[4 + 4300], "\r\n", 2);
        memset(&big[4 + 4300 + 2], 'Q', 5000);
        big[sizeof(big) - 2] = 0xff;
        big[sizeof(big) - 1] = 0xf0;
        big_init = 1;
    }
    FAIL_IF(AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER, big, sizeof(big)));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"ping\r\n", strlen("ping\r\n")));
    tx = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_TELNET, f.alstate, 3);
    FAIL_IF_NULL(tx);
    FAIL_IF(!SCTelnetTxIsCommand(tx));
    /* the suboption is payload to its terminator and nothing else:
     * the release costs no line and the stream behind is clean */
    FAIL_IF(AppLayerParserGetTxCnt(&f, f.alstate) != 4);

    TelnetParserTestUtilCleanup(&f, alp_tctx);
    PASS;
}

static int TelnetParserTest15(void)
{
    Flow f;
    TcpSession ssn;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    TelnetParserTestUtilInit(&f, &ssn);

    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"login: ", strlen("login: ")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"bob\r\n", strlen("bob\r\n")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
            (uint8_t *)"Password: ", strlen("Password: ")));
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"pw\r\n", strlen("pw\r\n")));
    /* the failure window runs out with no marker at all */
    for (int i = 0; i < 14; i++) {
        FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOCLIENT,
                (uint8_t *)"mOTD line 42\r\n", strlen("mOTD line 42\r\n")));
    }
    /* the client types: no success is inferred */
    FAIL_IF(AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_TELNET, STREAM_TOSERVER,
            (uint8_t *)"ls\r\n", strlen("ls\r\n")));
    FAIL_IF(AppLayerParserGetTxCnt(&f, f.alstate) != 1);
    void *tx = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_TELNET, f.alstate, 0);
    FAIL_IF_NULL(tx);
    FAIL_IF(SCTelnetTxGetAuthResult(tx) != TELNET_AUTH_PENDING);
    FAIL_IF(SCTelnetTxIsCommand(tx));

    TelnetParserTestUtilCleanup(&f, alp_tctx);
    PASS;
}

void TelnetParserRegisterTests(void)
{
    UtRegisterTest("TelnetParserTest01 - realistic login success", TelnetParserTest01);
    UtRegisterTest("TelnetParserTest02 - shell lines after success", TelnetParserTest02);
    UtRegisterTest("TelnetParserTest03 - realistic login failure", TelnetParserTest03);
    UtRegisterTest("TelnetParserTest04 - IAC commands in the client stream", TelnetParserTest04);
    UtRegisterTest("TelnetParserTest05 - abandoned login at flow end", TelnetParserTest05);
    UtRegisterTest("TelnetParserTest06 - auth result line delivered with EOF", TelnetParserTest06);
    UtRegisterTest("TelnetParserTest07 - max-tx overflow event", TelnetParserTest07);
    UtRegisterTest("TelnetParserTest08 - CR NUL line ends", TelnetParserTest08);
    UtRegisterTest("TelnetParserTest09 - max-line-length tail discard", TelnetParserTest09);
    UtRegisterTest("TelnetParserTest10 - max-line-length split CR NUL clip", TelnetParserTest10);
    UtRegisterTest("TelnetParserTest11 - post-auth command transactions", TelnetParserTest11);
    UtRegisterTest("TelnetParserTest12 - firewall progress values", TelnetParserTest12);
    UtRegisterTest("TelnetParserTest13 - midstream pickup progress", TelnetParserTest13);
    UtRegisterTest("TelnetParserTest14 - suboption discard continuation", TelnetParserTest14);
    UtRegisterTest("TelnetParserTest15 - typing invents no outcome", TelnetParserTest15);
}

#endif /* UNITTESTS */

void TelnetParserRegister(void)
{
    SCRegisterTelnetParser();
#ifdef UNITTESTS
    AppLayerParserRegisterProtocolUnittests(IPPROTO_TCP, ALPROTO_TELNET, TelnetParserRegisterTests);
#endif
    return;
}
