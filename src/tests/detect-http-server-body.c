/* Copyright (C) 2017 Open Information Security Foundation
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
 * \author Giuseppe Longo <giuseppe@glongo.it>
 *
 * Tests for the hsbd
 */

#include "../suricata-common.h"
#include "../conf-yaml-loader.h"
#include "../decode.h"
#include "../flow.h"
#include "../detect.h"
#include "../detect-engine-build.h"
#include "../detect-engine-alert.h"

/**
 * \test Test parser accepting valid rules and rejecting invalid rules
 */
static int DetectHttpServerBodyParserTest01(void)
{
    FAIL_IF_NOT(UTHParseSignature("alert http any any -> any any (flow:to_client; content:\"abc\"; http_server_body; sid:1;)", true));
    FAIL_IF_NOT(UTHParseSignature("alert http any any -> any any (flow:to_client; content:\"abc\"; nocase; http_server_body; sid:1;)", true));
    FAIL_IF_NOT(UTHParseSignature("alert http any any -> any any (flow:to_client; content:\"abc\"; endswith; http_server_body; sid:1;)", true));
    FAIL_IF_NOT(UTHParseSignature("alert http any any -> any any (flow:to_client; content:\"abc\"; startswith; http_server_body; sid:1;)", true));
    FAIL_IF_NOT(UTHParseSignature("alert http any any -> any any (flow:to_client; content:\"abc\"; startswith; endswith; http_server_body; sid:1;)", true));

    FAIL_IF_NOT(UTHParseSignature("alert http any any -> any any (flow:to_client; content:\"abc\"; rawbytes; http_server_body; sid:1;)", false));
    FAIL_IF_NOT(UTHParseSignature("alert tcp any any -> any any (flow:to_client; http_server_body; sid:1;)", false));
    FAIL_IF_NOT(UTHParseSignature("alert tls any any -> any any (flow:to_client; content:\"abc\"; http_server_body; sid:1;)", false));
    PASS;
}

/**
 * \test Test parser accepting valid rules and rejecting invalid rules
 */
static int DetectHttpServerBodyParserTest02(void)
{
    FAIL_IF_NOT(UTHParseSignature("alert http any any -> any any (flow:to_client; http.response_body; content:\"abc\"; sid:1;)", true));
    FAIL_IF_NOT(UTHParseSignature("alert http any any -> any any (flow:to_client; http.response_body; content:\"abc\"; nocase; sid:1;)", true));
    FAIL_IF_NOT(UTHParseSignature("alert http any any -> any any (flow:to_client; http.response_body; content:\"abc\"; endswith; sid:1;)", true));
    FAIL_IF_NOT(UTHParseSignature("alert http any any -> any any (flow:to_client; http.response_body; content:\"abc\"; startswith; sid:1;)", true));
    FAIL_IF_NOT(UTHParseSignature("alert http any any -> any any (flow:to_client; http.response_body; content:\"abc\"; startswith; endswith; sid:1;)", true));
    FAIL_IF_NOT(UTHParseSignature("alert http any any -> any any (flow:to_client; http.response_body; bsize:10; sid:1;)", true));

    FAIL_IF_NOT(UTHParseSignature("alert http any any -> any any (flow:to_client; http.response_body; content:\"abc\"; rawbytes; sid:1;)", false));
    FAIL_IF_NOT(UTHParseSignature("alert tcp any any -> any any (flow:to_client; http.response_body; sid:1;)", false));
    FAIL_IF_NOT(UTHParseSignature("alert tls any any -> any any (flow:to_client; http.response_body; content:\"abc\"; sid:1;)", false));
    PASS;
}
struct TestSteps {
    const uint8_t *input;
    size_t input_size;      /**< if 0 strlen will be used */
    int direction;          /**< STREAM_TOSERVER, STREAM_TOCLIENT */
    int expect;
};

static int RunTest(struct TestSteps *steps, const char *sig, const char *yaml)
{
    TcpSession ssn;
    Flow f;
    ThreadVars th_v;
    DetectEngineThreadCtx *det_ctx = NULL;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    FAIL_IF_NULL(alp_tctx);

    memset(&th_v, 0, sizeof(th_v));
    StatsThreadInit(&th_v.stats);
    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    if (yaml) {
        SCConfCreateContextBackup();
        SCConfInit();
        HtpConfigCreateBackup();

        SCConfYamlLoadString(yaml, strlen(yaml));
        HTPConfigure();
        EngineModeSetIPS(ENGINE_HOST_IS_ROUTER);
    }

    StreamTcpInitConfig(true);

    DetectEngineCtx *de_ctx = DetectEngineCtxInit();
    FAIL_IF_NULL(de_ctx);
    de_ctx->flags |= DE_QUIET;

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.flags |= FLOW_IPV4;
    f.alproto = ALPROTO_HTTP1;

    SCLogDebug("sig %s", sig);
    Signature *s = DetectEngineAppendSig(de_ctx, (char *)sig);
    FAIL_IF_NULL(s);

    SigGroupBuild(de_ctx);
    DetectEngineThreadCtxInit(&th_v, (void *)de_ctx, (void *)&det_ctx);
    FAIL_IF_NULL(det_ctx);

    struct TestSteps *b = steps;
    int i = 0;
    while (b->input != NULL) {
        SCLogDebug("chunk %p %d", b, i);
        (void)i;
        Packet *p = UTHBuildPacket(NULL, 0, IPPROTO_TCP);
        FAIL_IF_NULL(p);
        p->flow = &f;
        p->flowflags = (b->direction == STREAM_TOSERVER) ? FLOW_PKT_TOSERVER : FLOW_PKT_TOCLIENT;
        p->flowflags |= FLOW_PKT_ESTABLISHED;
        p->flags |= PKT_HAS_FLOW|PKT_STREAM_EST;

        int r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_HTTP1, b->direction,
                (uint8_t *)b->input,
                b->input_size ? b->input_size : strlen((const char *)b->input));
        FAIL_IF_NOT(r == 0);

        /* do detect */
        SigMatchSignatures(&th_v, de_ctx, det_ctx, p);

        int match = PacketAlertCheck(p, 1);
        FAIL_IF_NOT(b->expect == match);

        UTHFreePackets(&p, 1);
        b++;
        i++;
    }

    DetectEngineThreadCtxDeinit(&th_v, (void *)det_ctx);
    AppLayerParserThreadCtxFree(alp_tctx);
    DetectEngineCtxFree(de_ctx);

    StreamTcpFreeConfig(true);
    FLOW_DESTROY(&f);

    if (yaml) {
        HTPFreeConfig();
        SCConfDeInit();
        HtpConfigRestoreBackup();
        SCConfRestoreContextBackup();
        EngineModeSetIDS();
    }
    StatsThreadCleanup(&th_v.stats);
    PASS;
}

static int DetectEngineHttpServerBodyTest01(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 7\r\n"
                          "\r\n"
                          "message";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };

    const char *sig = "alert http any any -> any any "
                      "(msg:\"http server body test\"; "
                      "content:\"message\"; http_server_body; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

static int DetectEngineHttpServerBodyTest02(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 7\r\n"
                          "\r\n"
                          "xxxxABC";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };

    const char *sig = "alert http any any -> any any "
                      "(msg:\"http server body test\"; "
                      "content:\"ABC\"; http_server_body; offset:4; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

static int DetectEngineHttpServerBodyTest03(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 17\r\n"
                          "\r\n"
                          "1234567";
    uint8_t http_buf3[] = "8901234ABC";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)http_buf3, sizeof(http_buf3) - 1, STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };

    const char *sig = "alert http any any -> any any "
                      "(msg:\"http server body test\"; "
                      "content:\"ABC\"; http_server_body; offset:14; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

static int DetectEngineHttpServerBodyTest04(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 6\r\n"
                          "\r\n"
                          "abcdef";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http server body test\"; "
                      "content:!\"abc\"; http_server_body; offset:3; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

static int DetectEngineHttpServerBodyTest05(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 6\r\n"
                          "\r\n"
                          "abcdef";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http server body test\"; "
                      "content:\"abc\"; http_server_body; depth:3; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

static int DetectEngineHttpServerBodyTest06(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 6\r\n"
                          "\r\n"
                          "abcdef";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http server body test\"; "
                      "content:!\"def\"; http_server_body; depth:3; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

static int DetectEngineHttpServerBodyTest07(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 6\r\n"
                          "\r\n"
                          "abcdef";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 0 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http server body test\"; "
                      "content:!\"def\"; http_server_body; offset:3; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

static int DetectEngineHttpServerBodyTest08(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 6\r\n"
                          "\r\n"
                          "abcdef";

    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 0 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http server body test\"; "
                      "content:!\"abc\"; http_server_body; depth:3; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

static int DetectEngineHttpServerBodyTest09(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 6\r\n"
                          "\r\n"
                          "abcdef";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http server body test\"; "
                      "content:\"abc\"; http_server_body; depth:3; "
                      "content:\"def\"; http_server_body; within:3; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

static int DetectEngineHttpServerBodyTest10(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 6\r\n"
                          "\r\n"
                          "abcdef";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http server body test\"; "
                      "content:\"abc\"; http_server_body; depth:3; "
                      "content:!\"xyz\"; http_server_body; within:3; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

static int DetectEngineHttpServerBodyTest11(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 6\r\n"
                          "\r\n"
                          "abcdef";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 0 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http server body test\"; "
                      "content:\"abc\"; http_server_body; depth:3; "
                      "content:\"xyz\"; http_server_body; within:3; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

static int DetectEngineHttpServerBodyTest12(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 6\r\n"
                          "\r\n"
                          "abcdef";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http server body test\"; "
                      "content:\"ab\"; http_server_body; depth:2; "
                      "content:\"ef\"; http_server_body; distance:2; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

static int DetectEngineHttpServerBodyTest13(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 6\r\n"
                          "\r\n"
                          "abcdef";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http server body test\"; "
                      "content:\"ab\"; http_server_body; depth:3; "
                      "content:!\"yz\"; http_server_body; distance:2; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

static int DetectEngineHttpServerBodyTest14(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 6\r\n"
                          "\r\n"
                          "abcdef";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http server body test\"; "
                      "pcre:/ab/Q; "
                      "content:\"ef\"; http_server_body; distance:2; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

static int DetectEngineHttpServerBodyTest15(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 6\r\n"
                          "\r\n"
                          "abcdef";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http server body test\"; "
                      "pcre:/abc/Q; "
                      "content:!\"xyz\"; http_server_body; distance:0; within:3; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

static int DetectEngineHttpServerBodyTest16(void)
{
    char input[] = "\
%YAML 1.1\n\
---\n\
libhtp:\n\
\n\
  default-config:\n\
    personality: IDS\n\
    request-body-limit: 0\n\
    response-body-limit: 0\n\
\n\
    request-body-inspect-window: 0\n\
    response-body-inspect-window: 0\n\
    request-body-minimal-inspect-size: 0\n\
    response-body-minimal-inspect-size: 0\n\
";
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 17\r\n"
                          "\r\n"
                          "1234567";
    uint8_t http_buf3[] = "8901234ABC";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)http_buf3, sizeof(http_buf3) - 1, STREAM_TOCLIENT, 0 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any ("
                      "content:\"890\"; within:3; http_server_body; "
                      "sid:1;)";
    return RunTest(steps, sig, input);
}

static int DetectEngineHttpServerBodyTest17(void)
{
    char input[] = "\
%YAML 1.1\n\
---\n\
libhtp:\n\
\n\
  default-config:\n\
    personality: IDS\n\
    request-body-limit: 0\n\
    response-body-limit: 0\n\
\n\
    request-body-inspect-window: 0\n\
    response-body-inspect-window: 0\n\
    request-body-minimal-inspect-size: 0\n\
    response-body-minimal-inspect-size: 0\n\
";
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 17\r\n"
                          "\r\n"
                          "1234567";
    uint8_t http_buf3[] = "8901234ABC";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)http_buf3, sizeof(http_buf3) - 1, STREAM_TOCLIENT, 0 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any ("
                      "content:\"890\"; depth:3; http_server_body; "
                      "sid:1;)";
    return RunTest(steps, sig, input);
}

/*
 * gzip stream
 */
static int DetectEngineHttpServerBodyTest18(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    // clang-format off
    uint8_t http_buf2[] = {
        'H', 'T', 'T', 'P', '/', '1', '.', '1', ' ', '2', '0', '0', 'o', 'k', 0x0d, 0x0a,
        'C', 'o', 'n', 't', 'e', 'n', 't', '-', 'L', 'e', 'n', 'g', 't', 'h', ':', ' ', '5', '1', 0x0d, 0x0a,
        'C', 'o', 'n', 't', 'e', 'n', 't', '-', 'E', 'n', 'c', 'o', 'd', 'i', 'n', 'g', ':', ' ',
        'g', 'z', 'i', 'p', 0x0d, 0x0a,
        0x0d, 0x0a,
        0x1f, 0x8b, 0x08, 0x08, 0x27, 0x1e, 0xe5, 0x51, 0x00, 0x03, 0x74, 0x65, 0x73, 0x74, 0x2e, 0x74,
        0x78, 0x74, 0x00, 0x2b, 0xc9, 0xc8, 0x2c, 0x56, 0x00, 0xa2, 0x44, 0x85, 0xb4, 0xcc, 0x9c, 0x54,
        0x85, 0xcc, 0x3c, 0x20, 0x2b, 0x29, 0xbf, 0x42, 0x8f, 0x0b, 0x00, 0xb2, 0x7d, 0xac, 0x9b, 0x19,
        0x00, 0x00, 0x00,
    };
    // clang-format on
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2), STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http server body test\"; "
                      "content:\"file\"; http_server_body; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

/*
 * deflate stream
 */
static int DetectEngineHttpServerBodyTest19(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    // clang-format off
    uint8_t http_buf2[] = {
        'H', 'T', 'T', 'P', '/', '1', '.', '1', ' ', '2', '0', '0', 'o', 'k', 0x0d, 0x0a,
        'C', 'o', 'n', 't', 'e', 'n', 't', '-', 'L', 'e', 'n', 'g', 't', 'h', ':', ' ', '2', '4', 0x0d, 0x0a,
        'C', 'o', 'n', 't', 'e', 'n', 't', '-', 'E', 'n', 'c', 'o', 'd', 'i', 'n', 'g', ':', ' ',
        'd', 'e', 'f', 'l', 'a', 't', 'e', 0x0d, 0x0a,
        0x0d, 0x0a,
        0x2b, 0xc9, 0xc8, 0x2c, 0x56, 0x00, 0xa2, 0x44, 0x85, 0xb4, 0xcc, 0x9c, 0x54, 0x85, 0xcc, 0x3c,
        0x20, 0x2b, 0x29, 0xbf, 0x42, 0x8f, 0x0b, 0x00,
    };
    // clang-format on
    // 0xb2, 0x7d, 0xac, 0x9b, 0x19, 0x00, 0x00, 0x00,
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2), STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http server body test\"; "
                      "content:\"file\"; http_server_body; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

/*
 * deflate stream with gzip set as content-encoding
 */
static int DetectEngineHttpServerBodyTest20(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    // clang-format off
    uint8_t http_buf2[] = {
        'H', 'T', 'T', 'P', '/', '1', '.', '1', ' ', '2', '0', '0', 'o', 'k', 0x0d, 0x0a,
        'C', 'o', 'n', 't', 'e', 'n', 't', '-', 'L', 'e', 'n', 'g', 't', 'h', ':', ' ', '2', '4', 0x0d, 0x0a,
        'C', 'o', 'n', 't', 'e', 'n', 't', '-', 'E', 'n', 'c', 'o', 'd', 'i', 'n', 'g', ':', ' ',
        'g', 'z', 'i', 'p', 0x0d, 0x0a,
        0x0d, 0x0a,
        0x2b, 0xc9, 0xc8, 0x2c, 0x56, 0x00, 0xa2, 0x44, 0x85, 0xb4, 0xcc, 0x9c, 0x54, 0x85, 0xcc, 0x3c,
        0x20, 0x2b, 0x29, 0xbf, 0x42, 0x8f, 0x0b, 0x00,
    };
    // clang-format on
    // 0xb2, 0x7d, 0xac, 0x9b, 0x19, 0x00, 0x00, 0x00,
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2), STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http server body test\"; "
                      "content:\"file\"; http_server_body; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

/*
 * gzip stream with deflate set as content-encoding.
 */
static int DetectEngineHttpServerBodyTest21(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    // clang-format off
    uint8_t http_buf2[] = {
        'H', 'T', 'T', 'P', '/', '1', '.', '1', ' ', '2', '0', '0', 'o', 'k', 0x0d, 0x0a,
        'C', 'o', 'n', 't', 'e', 'n', 't', '-', 'L', 'e', 'n', 'g', 't', 'h', ':', ' ', '5', '1', 0x0d, 0x0a,
        'C', 'o', 'n', 't', 'e', 'n', 't', '-', 'E', 'n', 'c', 'o', 'd', 'i', 'n', 'g', ':', ' ',
        'd', 'e', 'f', 'l', 'a', 't', 'e', 0x0d, 0x0a,
        0x0d, 0x0a,
        0x1f, 0x8b, 0x08, 0x08, 0x27, 0x1e, 0xe5, 0x51, 0x00, 0x03, 0x74, 0x65, 0x73, 0x74, 0x2e, 0x74,
        0x78, 0x74, 0x00, 0x2b, 0xc9, 0xc8, 0x2c, 0x56, 0x00, 0xa2, 0x44, 0x85, 0xb4, 0xcc, 0x9c, 0x54,
        0x85, 0xcc, 0x3c, 0x20, 0x2b, 0x29, 0xbf, 0x42, 0x8f, 0x0b, 0x00, 0xb2, 0x7d, 0xac, 0x9b, 0x19,
        0x00, 0x00, 0x00,
    };
    // clang-format on
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2), STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http server body test\"; "
                      "content:\"file\"; http_server_body; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

/*
 * gzip stream.
 * We have 2 content-encoding headers.  First gzip and second deflate.
 */
static int DetectEngineHttpServerBodyTest22(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    // clang-format off
    uint8_t http_buf2[] = {
        'H', 'T', 'T', 'P', '/', '1', '.', '1', ' ', '2', '0', '0', 'o', 'k', 0x0d, 0x0a,
        'C', 'o', 'n', 't', 'e', 'n', 't', '-', 'L', 'e', 'n', 'g', 't', 'h', ':', ' ', '5', '1', 0x0d, 0x0a,
        'C', 'o', 'n', 't', 'e', 'n', 't', '-', 'E', 'n', 'c', 'o', 'd', 'i', 'n', 'g', ':', ' ',
        'g', 'z', 'i', 'p', 0x0d, 0x0a,
        'C', 'o', 'n', 't', 'e', 'n', 't', '-', 'E', 'n', 'c', 'o', 'd', 'i', 'n', 'g', ':', ' ',
        'd', 'e', 'f', 'l', 'a', 't', 'e', 0x0d, 0x0a,
        0x0d, 0x0a,
        0x1f, 0x8b, 0x08, 0x08, 0x27, 0x1e, 0xe5, 0x51, 0x00, 0x03, 0x74, 0x65, 0x73, 0x74, 0x2e, 0x74,
        0x78, 0x74, 0x00, 0x2b, 0xc9, 0xc8, 0x2c, 0x56, 0x00, 0xa2, 0x44, 0x85, 0xb4, 0xcc, 0x9c, 0x54,
        0x85, 0xcc, 0x3c, 0x20, 0x2b, 0x29, 0xbf, 0x42, 0x8f, 0x0b, 0x00, 0xb2, 0x7d, 0xac, 0x9b, 0x19,
        0x00, 0x00, 0x00,
    };
    // clang-format on
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2), STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http server body test\"; "
                      "content:\"file\"; http_server_body; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

static int DetectEngineHttpServerBodyFileDataTest01(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 6\r\n"
                          "\r\n"
                          "abcdef";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http server body test\"; "
                      "file_data; pcre:/ab/; "
                      "content:\"ef\"; distance:2; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

static int DetectEngineHttpServerBodyFileDataTest02(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 6\r\n"
                          "\r\n"
                          "abcdef";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http server body test\"; "
                      "file_data; pcre:/abc/; "
                      "content:!\"xyz\"; distance:0; within:3; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

/* \test recursive relative byte test */
static int DetectEngineHttpServerBodyFileDataTest03(void)
{
    TcpSession ssn;
    Packet *p1 = NULL;
    Packet *p2 = NULL;
    ThreadVars th_v;
    DetectEngineThreadCtx *det_ctx = NULL;
    HtpState *http_state = NULL;
    Flow f;
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    uint32_t http_len1 = sizeof(http_buf1) - 1;
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 33\r\n"
                          "\r\n"
                          "XYZ_klm_1234abcd_XYZ_klm_5678abcd";
    uint32_t http_len2 = sizeof(http_buf2) - 1;
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();

    memset(&th_v, 0, sizeof(th_v));
    StatsThreadInit(&th_v.stats);
    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    p1 = UTHBuildPacket(NULL, 0, IPPROTO_TCP);
    p2 = UTHBuildPacket(NULL, 0, IPPROTO_TCP);

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.flags |= FLOW_IPV4;

    p1->flow = &f;
    p1->flowflags |= FLOW_PKT_TOSERVER;
    p1->flowflags |= FLOW_PKT_ESTABLISHED;
    p1->flags |= PKT_HAS_FLOW|PKT_STREAM_EST;
    p2->flow = &f;
    p2->flowflags |= FLOW_PKT_TOCLIENT;
    p2->flowflags |= FLOW_PKT_ESTABLISHED;
    p2->flags |= PKT_HAS_FLOW|PKT_STREAM_EST;
    f.alproto = ALPROTO_HTTP1;

    StreamTcpInitConfig(true);

    DetectEngineCtx *de_ctx = DetectEngineCtxInit();
    FAIL_IF_NULL(de_ctx);
    de_ctx->flags |= DE_QUIET;

    Signature *s = DetectEngineAppendSig(de_ctx,
            "alert http any any -> any any "
            "(msg:\"match on 1st\"; "
            "file_data; content:\"XYZ\"; content:\"_klm_\"; distance:0; content:\"abcd\"; "
            "distance:4; byte_test:4,=,1234,-8,relative,string;"
            "sid:1;)");
    FAIL_IF_NULL(s);
    s = DetectEngineAppendSig(de_ctx,
            "alert http any any -> any any "
            "(msg:\"match on 2nd\"; "
            "file_data; content:\"XYZ\"; content:\"_klm_\"; distance:0; content:\"abcd\"; "
            "distance:4; byte_test:4,=,5678,-8,relative,string;"
            "sid:2;)");
    FAIL_IF_NULL(s);

    SigGroupBuild(de_ctx);
    DetectEngineThreadCtxInit(&th_v, (void *)de_ctx, (void *)&det_ctx);

    int r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_HTTP1, STREAM_TOSERVER, http_buf1, http_len1);
    FAIL_IF(r != 0);
    http_state = f.alstate;
    FAIL_IF_NULL(http_state);

    /* do detect */
    SigMatchSignatures(&th_v, de_ctx, det_ctx, p1);
    FAIL_IF(PacketAlertCheck(p1, 1));

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_HTTP1, STREAM_TOCLIENT, http_buf2, http_len2);
    FAIL_IF(r != 0);

    /* do detect */
    SigMatchSignatures(&th_v, de_ctx, det_ctx, p2);

    FAIL_IF_NOT(PacketAlertCheck(p2, 1));
    FAIL_IF_NOT(PacketAlertCheck(p2, 2));

    AppLayerParserThreadCtxFree(alp_tctx);
    DetectEngineThreadCtxDeinit(&th_v, (void *)det_ctx);
    DetectEngineCtxFree(de_ctx);
    StreamTcpFreeConfig(true);
    FLOW_DESTROY(&f);
    UTHFreePackets(&p1, 1);
    UTHFreePackets(&p2, 1);
    StatsThreadCleanup(&th_v.stats);
    PASS;
}

static int DetectEngineHttpServerBodyFileDataTest04(void)
{

    const char yaml[] = "\
%YAML 1.1\n\
---\n\
libhtp:\n\
\n\
  default-config:\n\
\n\
    http-body-inline: yes\n\
    response-body-minimal-inspect-size: 6\n\
    response-body-inspect-window: 3\n\
";

    struct TestSteps steps[] = {
        { (const uint8_t *)"GET /index.html HTTP/1.0\r\n"
                           "Host: www.openinfosecfoundation.org\r\n"
                           "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                           "Gecko/20091221 Firefox/3.5.7\r\n"
                           "\r\n",
                0, STREAM_TOSERVER, 0 },
        { (const uint8_t *)"HTTP/1.0 200 ok\r\n"
                           "Content-Type: text/html\r\n"
                           "Content-Length: 6\r\n"
                           "\r\n"
                           "ab",
                0, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)"cd", 0, STREAM_TOCLIENT, 1 },
        { (const uint8_t *)"ef", 0, STREAM_TOCLIENT, 0 },
        { NULL, 0, 0, 0 },
    };

    const char *sig = "alert http any any -> any any (file_data; content:\"abcd\"; sid:1;)";
    return RunTest(steps, sig, yaml);
}

static int DetectEngineHttpServerBodyFileDataTest05(void)
{

    const char yaml[] = "\
%YAML 1.1\n\
---\n\
libhtp:\n\
\n\
  default-config:\n\
\n\
    http-body-inline: yes\n\
    response-body-minimal-inspect-size: 6\n\
    response-body-inspect-window: 3\n\
";

    struct TestSteps steps[] = {
        { (const uint8_t *)"GET /index.html HTTP/1.0\r\n"
                           "Host: www.openinfosecfoundation.org\r\n"
                           "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                           "Gecko/20091221 Firefox/3.5.7\r\n"
                           "\r\n",
                0, STREAM_TOSERVER, 0 },
        { (const uint8_t *)"HTTP/1.0 200 ok\r\n"
                           "Content-Type: text/html\r\n"
                           "Content-Length: 6\r\n"
                           "\r\n"
                           "ab",
                0, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)"cd", 0, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)"ef", 0, STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };

    const char *sig = "alert http any any -> any any (file_data; content:\"abcdef\"; sid:1;)";
    return RunTest(steps, sig, yaml);
}

static int DetectEngineHttpServerBodyFileDataTest06(void)
{

    const char yaml[] = "\
%YAML 1.1\n\
---\n\
libhtp:\n\
\n\
  default-config:\n\
\n\
    http-body-inline: yes\n\
    response-body-minimal-inspect-size: 6\n\
    response-body-inspect-window: 3\n\
";

    struct TestSteps steps[] = {
        { (const uint8_t *)"GET /index.html HTTP/1.0\r\n"
                           "Host: www.openinfosecfoundation.org\r\n"
                           "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                           "Gecko/20091221 Firefox/3.5.7\r\n"
                           "\r\n",
                0, STREAM_TOSERVER, 0 },
        { (const uint8_t *)"HTTP/1.0 200 ok\r\n"
                           "Content-Type: text/html\r\n"
                           "Content-Length: 6\r\n"
                           "\r\n"
                           "ab",
                0, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)"cd", 0, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)"ef", 0, STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };

    const char *sig =
            "alert http any any -> any any (file_data; content:\"bcdef\"; offset:1; sid:1;)";
    return RunTest(steps, sig, yaml);
}

static int DetectEngineHttpServerBodyFileDataTest07(void)
{

    const char yaml[] = "\
%YAML 1.1\n\
---\n\
libhtp:\n\
\n\
  default-config:\n\
\n\
    http-body-inline: yes\n\
    response-body-minimal-inspect-size: 6\n\
    response-body-inspect-window: 3\n\
";

    struct TestSteps steps[] = {
        { (const uint8_t *)"GET /index.html HTTP/1.0\r\n"
                           "Host: www.openinfosecfoundation.org\r\n"
                           "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                           "Gecko/20091221 Firefox/3.5.7\r\n"
                           "\r\n",
                0, STREAM_TOSERVER, 0 },
        { (const uint8_t *)"HTTP/1.0 200 ok\r\n"
                           "Content-Type: text/html\r\n"
                           "Content-Length: 13\r\n"
                           "\r\n"
                           "ab",
                0, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)"cd", 0, STREAM_TOCLIENT, 1 },
        { (const uint8_t *)"123456789", 0, STREAM_TOCLIENT, 0 },
        { NULL, 0, 0, 0 },
    };

    const char *sig =
            "alert http any any -> any any (file_data; content:\"bc\"; offset:1; depth:2; sid:1;)";
    return RunTest(steps, sig, yaml);
}

static int DetectEngineHttpServerBodyFileDataTest08(void)
{

    const char yaml[] = "\
%YAML 1.1\n\
---\n\
libhtp:\n\
\n\
  default-config:\n\
\n\
    http-body-inline: yes\n\
    response-body-minimal-inspect-size: 6\n\
    response-body-inspect-window: 3\n\
";

    struct TestSteps steps[] = {
        { (const uint8_t *)"GET /index.html HTTP/1.0\r\n"
                           "Host: www.openinfosecfoundation.org\r\n"
                           "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                           "Gecko/20091221 Firefox/3.5.7\r\n"
                           "\r\n",
                0, STREAM_TOSERVER, 0 },
        { (const uint8_t *)"HTTP/1.0 200 ok\r\n"
                           "Content-Type: text/html\r\n"
                           "Content-Length: 14\r\n"
                           "\r\n"
                           "ab",
                0, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)"cd", 0, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)"1234567890", 0, STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };

    const char *sig =
            "alert http any any -> any any (file_data; content:\"d123456789\"; offset:3; sid:1;)";
    return RunTest(steps, sig, yaml);
}

static int DetectEngineHttpServerBodyFileDataTest09(void)
{

    const char yaml[] = "\
%YAML 1.1\n\
---\n\
libhtp:\n\
\n\
  default-config:\n\
\n\
    http-body-inline: yes\n\
    response-body-minimal-inspect-size: 6\n\
    response-body-inspect-window: 3\n\
";

    struct TestSteps steps[] = {
        { (const uint8_t *)"GET /index.html HTTP/1.0\r\n"
                           "Host: www.openinfosecfoundation.org\r\n"
                           "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                           "Gecko/20091221 Firefox/3.5.7\r\n"
                           "\r\n",
                0, STREAM_TOSERVER, 0 },
        { (const uint8_t *)"HTTP/1.0 200 ok\r\n"
                           "Content-Type: text/html\r\n"
                           "Content-Length: 13\r\n"
                           "\r\n"
                           "ab",
                0, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)"cd", 0, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)"123456789", 0, STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };

    const char *sig =
            "alert http any any -> any any (file_data; content:\"abcd12\"; depth:6; sid:1;)";
    return RunTest(steps, sig, yaml);
}

static int DetectEngineHttpServerBodyFileDataTest10(void)
{

    const char yaml[] = "\
%YAML 1.1\n\
---\n\
libhtp:\n\
\n\
  default-config:\n\
\n\
    http-body-inline: yes\n\
    response-body-minimal-inspect-size: 6\n\
    response-body-inspect-window: 3\n\
";

    struct TestSteps steps[] = {
        { (const uint8_t *)"GET /index.html HTTP/1.0\r\n"
                           "Host: www.openinfosecfoundation.org\r\n"
                           "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                           "Gecko/20091221 Firefox/3.5.7\r\n"
                           "\r\n",
                0, STREAM_TOSERVER, 0 },
        { (const uint8_t *)"HTTP/1.0 200 ok\r\n"
                           "Content-Type: text/html\r\n"
                           "Content-Length: 5\r\n"
                           "\r\n"
                           "ab",
                0, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)"c", 0, STREAM_TOCLIENT, 1 },
        { (const uint8_t *)"de", 0, STREAM_TOCLIENT, 0 },
        { NULL, 0, 0, 0 },
    };

    const char *sig = "alert http any any -> any any (file_data; content:\"abc\"; depth:3; sid:1;)";
    return RunTest(steps, sig, yaml);
}

static int DetectEngineHttpServerBodyFileDataTest11(void)
{

    const char yaml[] = "\
%YAML 1.1\n\
---\n\
libhtp:\n\
\n\
  default-config:\n\
\n\
    http-body-inline: yes\n\
    response-body-minimal-inspect-size: 6\n\
    response-body-inspect-window: 3\n\
";

    struct TestSteps steps[] = {
        { (const uint8_t *)"GET /index.html HTTP/1.0\r\n"
                           "Host: www.openinfosecfoundation.org\r\n"
                           "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                           "Gecko/20091221 Firefox/3.5.7\r\n"
                           "\r\n",
                0, STREAM_TOSERVER, 0 },
        { (const uint8_t *)"HTTP/1.0 200 ok\r\n"
                           "Content-Type: text/html\r\n"
                           "Content-Length: 5\r\n"
                           "\r\n"
                           "ab",
                0, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)"c", 0, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)"de", 0, STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };

    const char *sig = "alert http any any -> any any (file_data; content:\"bcde\"; offset:1; "
                      "depth:4; sid:1;)";
    return RunTest(steps, sig, yaml);
}

static int DetectEngineHttpServerBodyFileDataTest12(void)
{

    const char yaml[] = "\
%YAML 1.1\n\
---\n\
libhtp:\n\
\n\
  default-config:\n\
\n\
    http-body-inline: yes\n\
    response-body-minimal-inspect-size: 6\n\
    response-body-inspect-window: 3\n\
";

    struct TestSteps steps[] = {
        { (const uint8_t *)"GET /index.html HTTP/1.0\r\n"
                           "Host: www.openinfosecfoundation.org\r\n"
                           "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                           "Gecko/20091221 Firefox/3.5.7\r\n"
                           "\r\n",
                0, STREAM_TOSERVER, 0 },
        { (const uint8_t *)"HTTP/1.0 200 ok\r\n"
                           "Content-Type: text/html\r\n"
                           "Content-Length: 13\r\n"
                           "\r\n"
                           "a",
                0, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)"b", 0, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)"c", 0, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)"d", 0, STREAM_TOCLIENT, 1 },
        { (const uint8_t *)"efghijklm", 0, STREAM_TOCLIENT, 0 },
        { NULL, 0, 0, 0 },
    };

    const char *sig = "alert http any any -> any any (file_data; content:\"abcd\"; sid:1;)";
    return RunTest(steps, sig, yaml);
}

static int DetectEngineHttpServerBodyFileDataTest13(void)
{

    const char yaml[] = "\
%YAML 1.1\n\
---\n\
libhtp:\n\
\n\
  default-config:\n\
\n\
    http-body-inline: yes\n\
    response-body-minimal-inspect-size: 9\n\
    response-body-inspect-window: 12\n\
";

    struct TestSteps steps[] = {
        { (const uint8_t *)"GET /index.html HTTP/1.0\r\n"
                           "Host: www.openinfosecfoundation.org\r\n"
                           "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                           "Gecko/20091221 Firefox/3.5.7\r\n"
                           "\r\n",
                0, STREAM_TOSERVER, 0 },
        { (const uint8_t *)"HTTP/1.0 200 ok\r\n"
                           "Content-Type: text/html\r\n"
                           "Content-Length: 13\r\n"
                           "\r\n"
                           "a",
                0, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)"b", 0, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)"c", 0, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)"d", 0, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)"efghijklm", 0, STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };

    const char *sig =
            "alert http any any -> any any (file_data; content:\"abcdefghijklm\"; sid:1;)";
    return RunTest(steps, sig, yaml);
}

static int DetectEngineHttpServerBodyFileDataTest14(void)
{

    const char yaml[] = "\
%YAML 1.1\n\
---\n\
libhtp:\n\
\n\
  default-config:\n\
\n\
    http-body-inline: yes\n\
    response-body-minimal-inspect-size: 9\n\
    response-body-inspect-window: 12\n\
";

    struct TestSteps steps[] = {
        { (const uint8_t *)"GET /index.html HTTP/1.0\r\n"
                           "Host: www.openinfosecfoundation.org\r\n"
                           "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                           "Gecko/20091221 Firefox/3.5.7\r\n"
                           "\r\n",
                0, STREAM_TOSERVER, 0 },
        { (const uint8_t *)"HTTP/1.0 200 ok\r\n"
                           "Content-Type: text/html\r\n"
                           "Content-Length: 20\r\n"
                           "\r\n"
                           "1234567890",
                0, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)"abcdefghi", 0, STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };

    const char *sig = "alert http any any -> any any (file_data; content:\"890abcdefghi\"; sid:1;)";
    return RunTest(steps, sig, yaml);
}

static int DetectEngineHttpServerBodyFileDataTest15(void)
{

    const char yaml[] = "\
%YAML 1.1\n\
---\n\
libhtp:\n\
\n\
  default-config:\n\
\n\
    http-body-inline: yes\n\
    response-body-minimal-inspect-size: 9\n\
    response-body-inspect-window: 12\n\
";

    struct TestSteps steps[] = {
        { (const uint8_t *)"GET /index.html HTTP/1.0\r\n"
                           "Host: www.openinfosecfoundation.org\r\n"
                           "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                           "Gecko/20091221 Firefox/3.5.7\r\n"
                           "\r\n",
                0, STREAM_TOSERVER, 0 },
        { (const uint8_t *)"HTTP/1.0 200 ok\r\n"
                           "Content-Type: text/html\r\n"
                           "Content-Length: 20\r\n"
                           "\r\n"
                           "1234567890",
                0, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)"abcdefghi", 0, STREAM_TOCLIENT, 0 },
        { NULL, 0, 0, 0 },
    };

    const char *sig =
            "alert http any any -> any any (file_data; content:\"7890ab\"; depth:6; sid:1;)";
    return RunTest(steps, sig, yaml);
}

static int DetectEngineHttpServerBodyFileDataTest16(void)
{

    const char yaml[] = "\
%YAML 1.1\n\
---\n\
libhtp:\n\
\n\
  default-config:\n\
\n\
    http-body-inline: yes\n\
    response-body-minimal-inspect-size: 9\n\
    response-body-inspect-window: 12\n\
";

    struct TestSteps steps[] = {
        { (const uint8_t *)"GET /index.html HTTP/1.0\r\n"
                           "Host: www.openinfosecfoundation.org\r\n"
                           "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                           "Gecko/20091221 Firefox/3.5.7\r\n"
                           "\r\n",
                0, STREAM_TOSERVER, 0 },
        { (const uint8_t *)"HTTP/1.0 200 ok\r\n"
                           "Content-Type: text/html\r\n"
                           "Content-Length: 20\r\n"
                           "\r\n"
                           "aaaab",
                0, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)"bbbbc", 0, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)"ccccd", 0, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)"dddde", 0, STREAM_TOCLIENT, 0 },
        { NULL, 0, 0, 0 },
    };

    const char *sig =
            "alert http any any -> any any (file_data; content:\"aabb\"; depth:4; sid:1;)";
    return RunTest(steps, sig, yaml);
}

static int DetectEngineHttpServerBodyFileDataTest17(void)
{

    const char yaml[] = "\
%YAML 1.1\n\
---\n\
libhtp:\n\
\n\
  default-config:\n\
\n\
    http-body-inline: yes\n\
    response-body-minimal-inspect-size: 8\n\
    response-body-inspect-window: 4\n\
";

    struct TestSteps steps[] = {
        { (const uint8_t *)"GET /index.html HTTP/1.0\r\n"
                           "Host: www.openinfosecfoundation.org\r\n"
                           "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                           "Gecko/20091221 Firefox/3.5.7\r\n"
                           "\r\n",
                0, STREAM_TOSERVER, 0 },
        { (const uint8_t *)"HTTP/1.0 200 ok\r\n"
                           "Content-Type: text/html\r\n"
                           "Content-Length: 20\r\n"
                           "\r\n"
                           "aaaab",
                0, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)"bbbbc", 0, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)"ccccd", 0, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)"dddde", 0, STREAM_TOCLIENT, 0 },
        { NULL, 0, 0, 0 },
    };

    const char *sig =
            "alert http any any -> any any (file_data; content:\"bbbc\"; depth:4; sid:1;)";
    return RunTest(steps, sig, yaml);
}

static int DetectEngineHttpServerBodyFileDataTest18(void)
{

    const char yaml[] = "\
%YAML 1.1\n\
---\n\
libhtp:\n\
\n\
  default-config:\n\
\n\
    http-body-inline: yes\n\
    response-body-minimal-inspect-size: 8\n\
    response-body-inspect-window: 4\n\
";

    struct TestSteps steps[] = {
        { (const uint8_t *)"GET /index.html HTTP/1.0\r\n"
                           "Host: www.openinfosecfoundation.org\r\n"
                           "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                           "Gecko/20091221 Firefox/3.5.7\r\n"
                           "\r\n",
                0, STREAM_TOSERVER, 0 },
        { (const uint8_t *)"HTTP/1.0 200 ok\r\n"
                           "Content-Type: text/html\r\n"
                           "Content-Length: 20\r\n"
                           "\r\n"
                           "aaaab",
                0, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)"bbbbc", 0, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)"ccccd", 0, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)"dddde", 0, STREAM_TOCLIENT, 0 },
        { NULL, 0, 0, 0 },
    };

    const char *sig =
            "alert http any any -> any any (file_data; content:\"bccd\"; depth:4; sid:1;)";
    return RunTest(steps, sig, yaml);
}

/**
 *\test Test that the http_server_body content matches against a http request
 *      which holds the content.
 */
static int DetectHttpServerBodyTest06(void)
{
    uint8_t http_buf[] = "GET /index.html HTTP/1.0\r\n"
                         "Host: www.openinfosecfoundation.org\r\n"
                         "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                         "Gecko/20091221 Firefox/3.5.7\r\n"
                         "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 7\r\n"
                          "\r\n"
                          "message";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf, sizeof(http_buf) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http server body test\"; "
                      "content:\"message\"; http_server_body; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

/**
 *\test Test that the http_server_body content matches against a http request
 *      which holds the content.
 */
static int DetectHttpServerBodyTest07(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 14\r\n"
                          "\r\n";
    uint8_t http_buf3[] = "message";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)http_buf3, sizeof(http_buf3) - 1, STREAM_TOCLIENT | STREAM_EOF, 1 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http server body test\"; "
                      "content:\"message\"; http_server_body; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

/**
 *\test Test that the http_server_body content matches against a http request
 *      which holds the content.
 */
static int DetectHttpServerBodyTest08(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 14\r\n"
                          "\r\n"
                          "bigmes";
    uint8_t http_buf3[] = "sage4u!!";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)http_buf3, sizeof(http_buf3) - 1, STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http client body test\"; "
                      "content:\"message\"; http_server_body; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

/**
 *\test Test that the http_server_body content matches against a http request
 *      which holds the content.
 */
static int DetectHttpServerBodyTest09(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 14\r\n"
                          "\r\n"
                          "bigmes";
    uint8_t http_buf3[] = "sag";
    uint8_t http_buf4[] = "e4u!!";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)http_buf3, sizeof(http_buf3) - 1, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)http_buf4, sizeof(http_buf4) - 1, STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http client body test\"; "
                      "content:\"message\"; http_server_body; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

/**
 *\test Test that the http_server_body content matches against a http request
 *      which holds the content. Case insensitive.
 */
static int DetectHttpServerBodyTest10(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 14\r\n"
                          "\r\n"
                          "bigmes";
    uint8_t http_buf3[] = "sag";
    uint8_t http_buf4[] =
        "e4u!!";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)http_buf3, sizeof(http_buf3) - 1, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)http_buf4, sizeof(http_buf4) - 1, STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http client body test\"; "
                      "content:\"MeSSaGE\"; http_server_body; nocase; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

/**
 *\test Test that the http_server_body content matches against a http request
 *      which holds the content. Negated match.
 */
static int DetectHttpServerBodyTest11(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 14\r\n"
                          "\r\n";
    uint8_t http_buf3[] = "bigmessage4u!!";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)http_buf3, sizeof(http_buf3) - 1, STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http client body test\"; "
                      "content:!\"MaSSaGE\"; http_server_body; nocase; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

/**
 *\test Test that the http_server_body content matches against a http request
 *      which holds the content. Negated match.
 */
static int DetectHttpServerBodyTest12(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 14\r\n"
                          "\r\n";
    uint8_t http_buf3[] = "bigmessage4u!!";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)http_buf3, sizeof(http_buf3) - 1, STREAM_TOCLIENT, 0 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http client body test\"; "
                      "content:!\"MeSSaGE\"; http_server_body; nocase; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

static int DetectHttpServerBodyTest13(void)
{
    uint8_t http_buf[] = "GET /index.html HTTP/1.0\r\n"
                         "Host: www.openinfosecfoundation.org\r\n"
                         "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                         "Gecko/20091221 Firefox/3.5.7\r\n"
                         "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 55\r\n"
                          "\r\n"
                          "longbufferabcdefghijklmnopqrstuvwxyz0123456789bufferend";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf, sizeof(http_buf) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http server body test\"; "
                      "content:\"longbufferabcdefghijklmnopqrstuvwxyz0123456789bufferend\"; "
                      "http_server_body; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

/** \test multiple http transactions and body chunks of request handling */
static int DetectHttpServerBodyTest14(void)
{
    DetectEngineThreadCtx *det_ctx = NULL;
    ThreadVars th_v;
    Flow f;
    TcpSession ssn;
    uint8_t httpbuf1[] = "GET /index1.html HTTP/1.1\r\n"
                         "User-Agent: Mozilla/1.0\r\n"
                         "Host: www.openinfosecfoundation.org\r\n"
                         "Connection: keep-alive\r\n"
                         "Cookie: dummy1\r\n\r\n";
    uint32_t httplen1 = sizeof(httpbuf1) - 1; /* minus the \0 */
    uint8_t httpbuf2[] = "HTTP/1.1 200 ok\r\n"
                         "Content-Type: text/html\r\n"
                         "Content-Length: 3\r\n"
                         "\r\n"
                         "one";
    uint32_t httplen2 = sizeof(httpbuf2) - 1; /* minus the \0 */
    uint8_t httpbuf3[] = "GET /index2.html HTTP/1.1\r\n"
                         "User-Agent: Firefox/1.0\r\n"
                         "Host: www.openinfosecfoundation.org\r\n"
                         "Connection: keep-alive\r\n"
                         "Cookie: dummy2\r\n\r\n";
    uint32_t httplen3 = sizeof(httpbuf3) - 1; /* minus the \0 */
    uint8_t httpbuf4[] = "HTTP/1.1 200 ok\r\n"
                         "Content-Type: text/html\r\n"
                         "Content-Length: 3\r\n"
                         "\r\n"
                         "two";
    uint32_t httplen4 = sizeof(httpbuf4) - 1; /* minus the \0 */

    memset(&th_v, 0, sizeof(th_v));
    StatsThreadInit(&th_v.stats);
    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    Packet *p = UTHBuildPacket(NULL, 0, IPPROTO_TCP);

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.flags |= FLOW_IPV4;

    p->flow = &f;
    p->flowflags |= FLOW_PKT_TOCLIENT;
    p->flowflags |= FLOW_PKT_ESTABLISHED;
    p->flags |= PKT_HAS_FLOW | PKT_STREAM_EST;
    f.alproto = ALPROTO_HTTP1;

    StreamTcpInitConfig(true);

    DetectEngineCtx *de_ctx = DetectEngineCtxInit();
    FAIL_IF_NULL(de_ctx);
    de_ctx->flags |= DE_QUIET;

    Signature *s = DetectEngineAppendSig(de_ctx,
            "alert tcp any any -> any any (flow:established,to_client; "
            "content:\"one\"; http_server_body; sid:1; rev:1;)");
    FAIL_IF_NULL(s);
    s = DetectEngineAppendSig(de_ctx, "alert tcp any any -> any any (flow:established,to_client; "
                                      "content:\"two\"; http_server_body; sid:2; rev:1;)");
    FAIL_IF_NULL(s);

    SigGroupBuild(de_ctx);
    DetectEngineThreadCtxInit(&th_v, (void *)de_ctx, (void *)&det_ctx);

    SCLogDebug("add chunk 1");
    int r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_HTTP1, STREAM_TOSERVER | STREAM_START, httpbuf1, httplen1);
    FAIL_IF(r != 0);

    SCLogDebug("add chunk 2");

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_HTTP1, STREAM_TOCLIENT, httpbuf2, httplen2);
    FAIL_IF(r != 0);

    SCLogDebug("inspect chunk 1");

    /* do detect */
    SigMatchSignatures(&th_v, de_ctx, det_ctx, p);
    FAIL_IF(!(PacketAlertCheck(p, 1)));
    p->alerts.cnt = 0;

    SCLogDebug("add chunk 3");

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_HTTP1, STREAM_TOSERVER, httpbuf3, httplen3);
    FAIL_IF(r != 0);

    SCLogDebug("add chunk 4");

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_HTTP1, STREAM_TOCLIENT | STREAM_EOF, httpbuf4, httplen4);
    FAIL_IF(r != 0);

    SCLogDebug("inspect chunk 4");

    /* do detect */
    SigMatchSignatures(&th_v, de_ctx, det_ctx, p);
    FAIL_IF((PacketAlertCheck(p, 1)));
    FAIL_IF(!(PacketAlertCheck(p, 2)));
    p->alerts.cnt = 0;

    HtpState *htp_state = f.alstate;
    FAIL_IF_NULL(htp_state);
    FAIL_IF(AppLayerParserGetTxCnt(&f, htp_state) != 2);

    UTHFreePacket(p);
    FLOW_DESTROY(&f);

    AppLayerParserThreadCtxFree(alp_tctx);
    DetectEngineThreadCtxDeinit(&th_v, (void *)det_ctx);
    DetectEngineCtxFree(de_ctx);
    StreamTcpFreeConfig(true);
    StatsThreadCleanup(&th_v.stats);
    PASS;
}

static int DetectHttpServerBodyTest15(void)
{
    DetectEngineThreadCtx *det_ctx = NULL;
    ThreadVars th_v;
    Flow f;
    TcpSession ssn;
    uint8_t httpbuf1[] = "GET /index1.html HTTP/1.1\r\n"
                         "User-Agent: Mozilla/1.0\r\n"
                         "Host: www.openinfosecfoundation.org\r\n"
                         "Connection: keep-alive\r\n"
                         "Cookie: dummy1\r\n\r\n";
    uint32_t httplen1 = sizeof(httpbuf1) - 1; /* minus the \0 */
    uint8_t httpbuf2[] = "HTTP/1.1 200 ok\r\n"
                         "Content-Type: text/html\r\n"
                         "Content-Length: 3\r\n"
                         "\r\n"
                         "one";
    uint32_t httplen2 = sizeof(httpbuf2) - 1; /* minus the \0 */
    uint8_t httpbuf3[] = "GET /index2.html HTTP/1.1\r\n"
                         "User-Agent: Firefox/1.0\r\n"
                         "Host: www.openinfosecfoundation.org\r\n"
                         "Connection: keep-alive\r\n"
                         "Cookie: dummy2\r\n\r\n";
    uint32_t httplen3 = sizeof(httpbuf3) - 1; /* minus the \0 */
    uint8_t httpbuf4[] = "HTTP/1.1 200 ok\r\n"
                         "Content-Type: text/html\r\n"
                         "Content-Length: 3\r\n"
                         "\r\n"
                         "two";
    uint32_t httplen4 = sizeof(httpbuf4) - 1; /* minus the \0 */

    memset(&th_v, 0, sizeof(th_v));
    StatsThreadInit(&th_v.stats);
    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    Packet *p = UTHBuildPacket(NULL, 0, IPPROTO_TCP);

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.flags |= FLOW_IPV4;

    p->flow = &f;
    p->flowflags |= FLOW_PKT_TOCLIENT;
    p->flowflags |= FLOW_PKT_ESTABLISHED;
    p->flags |= PKT_HAS_FLOW|PKT_STREAM_EST;
    f.alproto = ALPROTO_HTTP1;

    StreamTcpInitConfig(true);

    DetectEngineCtx *de_ctx = DetectEngineCtxInit();
    FAIL_IF_NULL(de_ctx);
    de_ctx->flags |= DE_QUIET;

    Signature *s = DetectEngineAppendSig(de_ctx,
            "alert tcp any any -> any any (flow:established,to_client; "
            "content:\"one\"; http_server_body; sid:1; rev:1;)");
    FAIL_IF_NULL(s);
    s = DetectEngineAppendSig(de_ctx, "alert tcp any any -> any any (flow:established,to_client; "
                                      "content:\"two\"; http_server_body; sid:2; rev:1;)");
    FAIL_IF_NULL(s);

    SigGroupBuild(de_ctx);
    DetectEngineThreadCtxInit(&th_v, (void *)de_ctx, (void *)&det_ctx);

    int r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_HTTP1, STREAM_TOSERVER | STREAM_START, httpbuf1, httplen1);
    FAIL_IF(r != 0);

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_HTTP1, STREAM_TOCLIENT, httpbuf2, httplen2);
    FAIL_IF(r != 0);

    /* do detect */
    SigMatchSignatures(&th_v, de_ctx, det_ctx, p);
    FAIL_IF(!(PacketAlertCheck(p, 1)));
    FAIL_IF(PacketAlertCheck(p, 2));
    p->alerts.cnt = 0;

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_HTTP1, STREAM_TOSERVER, httpbuf3, httplen3);
    FAIL_IF(r != 0);

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_HTTP1, STREAM_TOCLIENT | STREAM_EOF, httpbuf4, httplen4);
    FAIL_IF(r != 0);

    /* do detect */
    SigMatchSignatures(&th_v, de_ctx, det_ctx, p);
    FAIL_IF((PacketAlertCheck(p, 1)));
    FAIL_IF(!(PacketAlertCheck(p, 2)));
    p->alerts.cnt = 0;

    HtpState *htp_state = f.alstate;
    FAIL_IF_NULL(htp_state);
    FAIL_IF(AppLayerParserGetTxCnt(&f, htp_state) != 2);

    UTHFreePacket(p);
    FLOW_DESTROY(&f);

    AppLayerParserThreadCtxFree(alp_tctx);
    DetectEngineThreadCtxDeinit(&th_v, (void *)det_ctx);
    DetectEngineCtxFree(de_ctx);
    StreamTcpFreeConfig(true);
    StatsThreadCleanup(&th_v.stats);
    PASS;
}

/**
 *\test Test that the http_server_body content matches against a http request
 *      which holds the content.
 */
static int DetectHttpServerBodyFileDataTest01(void)
{
    uint8_t http_buf[] = "GET /index.html HTTP/1.0\r\n"
                         "Host: www.openinfosecfoundation.org\r\n"
                         "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                         "Gecko/20091221 Firefox/3.5.7\r\n"
                         "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 7\r\n"
                          "\r\n"
                          "message";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf, sizeof(http_buf) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http server body test\"; "
                      "file_data; content:\"message\"; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

/**
 *\test Test that the http_server_body content matches against a http request
 *      which holds the content.
 */
static int DetectHttpServerBodyFileDataTest02(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 14\r\n"
                          "\r\n";
    uint8_t http_buf3[] = "message";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)http_buf3, sizeof(http_buf3) - 1, STREAM_TOCLIENT | STREAM_EOF, 1 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http server body test\"; "
                      "file_data; content:\"message\"; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

/**
 *\test Test that the http_server_body content matches against a http request
 *      which holds the content.
 */
static int DetectHttpServerBodyFileDataTest03(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 14\r\n"
                          "\r\n"
                          "bigmes";
    uint8_t http_buf3[] = "sage4u!!";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)http_buf3, sizeof(http_buf3) - 1, STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http server body test\"; "
                      "file_data; content:\"message\"; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

/**
 *\test Test that the http_server_body content matches against a http request
 *      which holds the content.
 */
static int DetectHttpServerBodyFileDataTest04(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 14\r\n"
                          "\r\n"
                          "bigmes";
    uint8_t http_buf3[] = "sag";
    uint8_t http_buf4[] = "e4u!!";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)http_buf3, sizeof(http_buf3) - 1, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)http_buf4, sizeof(http_buf4) - 1, STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http server body test\"; "
                      "file_data; content:\"message\"; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

/**
 *\test Test that the http_server_body content matches against a http request
 *      which holds the content. Case insensitive.
 */
static int DetectHttpServerBodyFileDataTest05(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 14\r\n"
                          "\r\n"
                          "bigmes";
    uint8_t http_buf3[] = "sag";
    uint8_t http_buf4[] = "e4u!!";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)http_buf3, sizeof(http_buf3) - 1, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)http_buf4, sizeof(http_buf4) - 1, STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http client body test\"; "
                      "file_data; content:\"MeSSaGE\"; nocase; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

/**
 *\test Test that the http_server_body content matches against a http request
 *      which holds the content. Negated match.
 */
static int DetectHttpServerBodyFileDataTest06(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 14\r\n"
                          "\r\n";
    uint8_t http_buf3[] = "bigmessage4u!!";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)http_buf3, sizeof(http_buf3) - 1, STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http file_data test\"; "
                      "file_data; content:!\"MaSSaGE\"; nocase; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

/**
 *\test Test that the http_server_body content matches against a http request
 *      which holds the content. Negated match.
 */
static int DetectHttpServerBodyFileDataTest07(void)
{
    uint8_t http_buf1[] = "GET /index.html HTTP/1.0\r\n"
                          "Host: www.openinfosecfoundation.org\r\n"
                          "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                          "Gecko/20091221 Firefox/3.5.7\r\n"
                          "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 14\r\n"
                          "\r\n";
    uint8_t http_buf3[] = "bigmessage4u!!";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf1, sizeof(http_buf1) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 0 },
        { (const uint8_t *)http_buf3, sizeof(http_buf3) - 1, STREAM_TOCLIENT, 0 },
        { NULL, 0, 0, 0 },
    };
    const char *sig = "alert http any any -> any any "
                      "(msg:\"http file_data test\"; "
                      "file_data; content:!\"MeSSaGE\"; nocase; "
                      "sid:1;)";
    return RunTest(steps, sig, NULL);
}

static int DetectHttpServerBodyFileDataTest08(void)
{
    uint8_t http_buf[] = "GET /index.html HTTP/1.0\r\n"
                         "Host: www.openinfosecfoundation.org\r\n"
                         "User-Agent: Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.9.1.7) "
                         "Gecko/20091221 Firefox/3.5.7\r\n"
                         "\r\n";
    uint8_t http_buf2[] = "HTTP/1.0 200 ok\r\n"
                          "Content-Type: text/html\r\n"
                          "Content-Length: 55\r\n"
                          "\r\n"
                          "longbufferabcdefghijklmnopqrstuvwxyz0123456789bufferend";
    struct TestSteps steps[] = {
        { (const uint8_t *)http_buf, sizeof(http_buf) - 1, STREAM_TOSERVER, 0 },
        { (const uint8_t *)http_buf2, sizeof(http_buf2) - 1, STREAM_TOCLIENT, 1 },
        { NULL, 0, 0, 0 },
    };
    const char *sig =
            "alert http any any -> any any "
            "(msg:\"http server body test\"; "
            "file_data; content:\"longbufferabcdefghijklmnopqrstuvwxyz0123456789bufferend\"; "
            "sid:1;)";
    return RunTest(steps, sig, NULL);
}

/** \test multiple http transactions and body chunks of request handling */
static int DetectHttpServerBodyFileDataTest09(void)
{
    DetectEngineThreadCtx *det_ctx = NULL;
    ThreadVars th_v;
    Flow f;
    TcpSession ssn;
    uint8_t httpbuf1[] = "GET /index1.html HTTP/1.1\r\n"
        "User-Agent: Mozilla/1.0\r\n"
        "Host: www.openinfosecfoundation.org\r\n"
        "Connection: keep-alive\r\n"
        "Cookie: dummy1\r\n\r\n";
    uint32_t httplen1 = sizeof(httpbuf1) - 1; /* minus the \0 */
    uint8_t httpbuf2[] = "HTTP/1.1 200 ok\r\n"
        "Content-Type: text/html\r\n"
        "Content-Length: 3\r\n"
        "\r\n"
        "one";
    uint32_t httplen2 = sizeof(httpbuf2) - 1; /* minus the \0 */
    uint8_t httpbuf3[] = "GET /index2.html HTTP/1.1\r\n"
        "User-Agent: Firefox/1.0\r\n"
        "Host: www.openinfosecfoundation.org\r\n"
        "Connection: keep-alive\r\n"
        "Cookie: dummy2\r\n\r\n";
    uint32_t httplen3 = sizeof(httpbuf3) - 1; /* minus the \0 */
    uint8_t httpbuf4[] = "HTTP/1.1 200 ok\r\n"
        "Content-Type: text/html\r\n"
        "Content-Length: 3\r\n"
        "\r\n"
        "two";
    uint32_t httplen4 = sizeof(httpbuf4) - 1; /* minus the \0 */

    memset(&th_v, 0, sizeof(th_v));
    StatsThreadInit(&th_v.stats);
    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    Packet *p = UTHBuildPacket(NULL, 0, IPPROTO_TCP);

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.flags |= FLOW_IPV4;

    p->flow = &f;
    p->flowflags |= FLOW_PKT_TOCLIENT;
    p->flowflags |= FLOW_PKT_ESTABLISHED;
    p->flags |= PKT_HAS_FLOW|PKT_STREAM_EST;
    f.alproto = ALPROTO_HTTP1;

    StreamTcpInitConfig(true);

    DetectEngineCtx *de_ctx = DetectEngineCtxInit();
    FAIL_IF_NULL(de_ctx);
    de_ctx->flags |= DE_QUIET;

    Signature *s = DetectEngineAppendSig(de_ctx,
            "alert tcp any any -> any any (flow:established,to_client; file_data; "
            "content:\"one\"; sid:1; rev:1;)");
    FAIL_IF_NULL(s);
    s = DetectEngineAppendSig(de_ctx, "alert tcp any any -> any any (flow:established,to_client; file_data; content:\"two\"; sid:2; rev:1;)");
    FAIL_IF_NULL(s);

    SigGroupBuild(de_ctx);
    DetectEngineThreadCtxInit(&th_v, (void *)de_ctx, (void *)&det_ctx);

    int r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_HTTP1, STREAM_TOSERVER | STREAM_START, httpbuf1, httplen1);
    FAIL_IF(r != 0);

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_HTTP1, STREAM_TOCLIENT, httpbuf2, httplen2);
    FAIL_IF(r != 0);

    /* do detect */
    SigMatchSignatures(&th_v, de_ctx, det_ctx, p);
    FAIL_IF(!(PacketAlertCheck(p, 1)));
    p->alerts.cnt = 0;

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_HTTP1, STREAM_TOSERVER, httpbuf3, httplen3);
    FAIL_IF(r != 0);

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_HTTP1, STREAM_TOCLIENT | STREAM_EOF, httpbuf4, httplen4);
    FAIL_IF(r != 0);

    /* do detect */
    SigMatchSignatures(&th_v, de_ctx, det_ctx, p);
    FAIL_IF((PacketAlertCheck(p, 1)));
    FAIL_IF(!(PacketAlertCheck(p, 2)));

    HtpState *htp_state = f.alstate;
    FAIL_IF_NULL(htp_state);
    FAIL_IF(AppLayerParserGetTxCnt(&f, htp_state) != 2);

    UTHFreePacket(p);
    FLOW_DESTROY(&f);

    AppLayerParserThreadCtxFree(alp_tctx);
    DetectEngineThreadCtxDeinit(&th_v, (void *)det_ctx);
    DetectEngineCtxFree(de_ctx);
    StreamTcpFreeConfig(true);
    StatsThreadCleanup(&th_v.stats);
    PASS;
}

static int DetectHttpServerBodyFileDataTest10(void)
{
    DetectEngineThreadCtx *det_ctx = NULL;
    ThreadVars th_v;
    Flow f;
    TcpSession ssn;
    uint8_t httpbuf1[] = "GET /index1.html HTTP/1.1\r\n"
        "User-Agent: Mozilla/1.0\r\n"
        "Host: www.openinfosecfoundation.org\r\n"
        "Connection: keep-alive\r\n"
        "Cookie: dummy1\r\n\r\n";
    uint32_t httplen1 = sizeof(httpbuf1) - 1; /* minus the \0 */
    uint8_t httpbuf2[] = "HTTP/1.1 200 ok\r\n"
        "Content-Type: text/html\r\n"
        "Content-Length: 3\r\n"
        "\r\n"
        "one";
    uint32_t httplen2 = sizeof(httpbuf2) - 1; /* minus the \0 */
    uint8_t httpbuf3[] = "GET /index2.html HTTP/1.1\r\n"
        "User-Agent: Firefox/1.0\r\n"
        "Host: www.openinfosecfoundation.org\r\n"
        "Connection: keep-alive\r\n"
        "Cookie: dummy2\r\n\r\n";
    uint32_t httplen3 = sizeof(httpbuf3) - 1; /* minus the \0 */
    uint8_t httpbuf4[] = "HTTP/1.1 200 ok\r\n"
        "Content-Type: text/html\r\n"
        "Content-Length: 3\r\n"
        "\r\n"
        "two";
    uint32_t httplen4 = sizeof(httpbuf4) - 1; /* minus the \0 */

    memset(&th_v, 0, sizeof(th_v));
    StatsThreadInit(&th_v.stats);
    memset(&f, 0, sizeof(f));
    memset(&ssn, 0, sizeof(ssn));

    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();
    Packet *p = UTHBuildPacket(NULL, 0, IPPROTO_TCP);

    FLOW_INITIALIZE(&f);
    f.protoctx = (void *)&ssn;
    f.proto = IPPROTO_TCP;
    f.flags |= FLOW_IPV4;

    p->flow = &f;
    p->flowflags |= FLOW_PKT_TOCLIENT;
    p->flowflags |= FLOW_PKT_ESTABLISHED;
    p->flags |= PKT_HAS_FLOW|PKT_STREAM_EST;
    f.alproto = ALPROTO_HTTP1;

    StreamTcpInitConfig(true);

    DetectEngineCtx *de_ctx = DetectEngineCtxInit();
    FAIL_IF_NULL(de_ctx);
    de_ctx->flags |= DE_QUIET;

    Signature *s = DetectEngineAppendSig(de_ctx,
            "alert tcp any any -> any any (flow:established,to_client; file_data; "
            "content:\"one\";  sid:1; rev:1;)");
    FAIL_IF_NULL(s);
    s = DetectEngineAppendSig(de_ctx, "alert tcp any any -> any any (flow:established,to_client; file_data; content:\"two\"; sid:2; rev:1;)");
    FAIL_IF_NULL(s);

    SigGroupBuild(de_ctx);
    DetectEngineThreadCtxInit(&th_v, (void *)de_ctx, (void *)&det_ctx);

    int r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_HTTP1, STREAM_TOSERVER | STREAM_START, httpbuf1, httplen1);
    FAIL_IF(r != 0);

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_HTTP1, STREAM_TOCLIENT, httpbuf2, httplen2);
    FAIL_IF(r != 0);

    /* do detect */
    SigMatchSignatures(&th_v, de_ctx, det_ctx, p);
    FAIL_IF(!(PacketAlertCheck(p, 1)));
    p->alerts.cnt = 0;

    r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_HTTP1, STREAM_TOSERVER, httpbuf3, httplen3);
    FAIL_IF(r != 0);

    r = AppLayerParserParse(
            NULL, alp_tctx, &f, ALPROTO_HTTP1, STREAM_TOCLIENT | STREAM_EOF, httpbuf4, httplen4);
    FAIL_IF(r != 0);

    /* do detect */
    SigMatchSignatures(&th_v, de_ctx, det_ctx, p);
    FAIL_IF((PacketAlertCheck(p, 1)));
    FAIL_IF(!(PacketAlertCheck(p, 2)));

    HtpState *htp_state = f.alstate;
    FAIL_IF_NULL(htp_state);
    FAIL_IF(AppLayerParserGetTxCnt(&f, htp_state) != 2);

    UTHFreePacket(p);
    FLOW_DESTROY(&f);

    AppLayerParserThreadCtxFree(alp_tctx);
    DetectEngineThreadCtxDeinit(&th_v, (void *)det_ctx);
    DetectEngineCtxFree(de_ctx);
    StreamTcpFreeConfig(true);
    StatsThreadCleanup(&th_v.stats);
    PASS;
}

void DetectHttpServerBodyRegisterTests(void)
{
    UtRegisterTest("DetectHttpServerBodyParserTest01", DetectHttpServerBodyParserTest01);
    UtRegisterTest("DetectHttpServerBodyParserTest02", DetectHttpServerBodyParserTest02);

    UtRegisterTest("DetectHttpServerBodyTest06", DetectHttpServerBodyTest06);
    UtRegisterTest("DetectHttpServerBodyTest07", DetectHttpServerBodyTest07);
    UtRegisterTest("DetectHttpServerBodyTest08", DetectHttpServerBodyTest08);
    UtRegisterTest("DetectHttpServerBodyTest09", DetectHttpServerBodyTest09);
    UtRegisterTest("DetectHttpServerBodyTest10", DetectHttpServerBodyTest10);
    UtRegisterTest("DetectHttpServerBodyTest11", DetectHttpServerBodyTest11);
    UtRegisterTest("DetectHttpServerBodyTest12", DetectHttpServerBodyTest12);
    UtRegisterTest("DetectHttpServerBodyTest13", DetectHttpServerBodyTest13);
    UtRegisterTest("DetectHttpServerBodyTest14", DetectHttpServerBodyTest14);
    UtRegisterTest("DetectHttpServerBodyTest15", DetectHttpServerBodyTest15);

    UtRegisterTest("DetectHttpServerBodyFileDataTest01",
                   DetectHttpServerBodyFileDataTest01);
    UtRegisterTest("DetectHttpServerBodyFileDataTest02",
                   DetectHttpServerBodyFileDataTest02);
    UtRegisterTest("DetectHttpServerBodyFileDataTest03",
                   DetectHttpServerBodyFileDataTest03);
    UtRegisterTest("DetectHttpServerBodyFileDataTest04",
                   DetectHttpServerBodyFileDataTest04);
    UtRegisterTest("DetectHttpServerBodyFileDataTest05",
                   DetectHttpServerBodyFileDataTest05);
    UtRegisterTest("DetectHttpServerBodyFileDataTest06",
                   DetectHttpServerBodyFileDataTest06);
    UtRegisterTest("DetectHttpServerBodyFileDataTest07",
                   DetectHttpServerBodyFileDataTest07);
    UtRegisterTest("DetectHttpServerBodyFileDataTest08",
                   DetectHttpServerBodyFileDataTest08);
    UtRegisterTest("DetectHttpServerBodyFileDataTest09",
                   DetectHttpServerBodyFileDataTest09);
    UtRegisterTest("DetectHttpServerBodyFileDataTest10",
                   DetectHttpServerBodyFileDataTest10);

    UtRegisterTest("DetectEngineHttpServerBodyTest01",
                   DetectEngineHttpServerBodyTest01);
    UtRegisterTest("DetectEngineHttpServerBodyTest02",
                   DetectEngineHttpServerBodyTest02);
    UtRegisterTest("DetectEngineHttpServerBodyTest03",
                   DetectEngineHttpServerBodyTest03);
    UtRegisterTest("DetectEngineHttpServerBodyTest04",
                   DetectEngineHttpServerBodyTest04);
    UtRegisterTest("DetectEngineHttpServerBodyTest05",
                   DetectEngineHttpServerBodyTest05);
    UtRegisterTest("DetectEngineHttpServerBodyTest06",
                   DetectEngineHttpServerBodyTest06);
    UtRegisterTest("DetectEngineHttpServerBodyTest07",
                   DetectEngineHttpServerBodyTest07);
    UtRegisterTest("DetectEngineHttpServerBodyTest08",
                   DetectEngineHttpServerBodyTest08);
    UtRegisterTest("DetectEngineHttpServerBodyTest09",
                   DetectEngineHttpServerBodyTest09);
    UtRegisterTest("DetectEngineHttpServerBodyTest10",
                   DetectEngineHttpServerBodyTest10);
    UtRegisterTest("DetectEngineHttpServerBodyTest11",
                   DetectEngineHttpServerBodyTest11);
    UtRegisterTest("DetectEngineHttpServerBodyTest12",
                   DetectEngineHttpServerBodyTest12);
    UtRegisterTest("DetectEngineHttpServerBodyTest13",
                   DetectEngineHttpServerBodyTest13);
    UtRegisterTest("DetectEngineHttpServerBodyTest14",
                   DetectEngineHttpServerBodyTest14);
    UtRegisterTest("DetectEngineHttpServerBodyTest15",
                   DetectEngineHttpServerBodyTest15);
    UtRegisterTest("DetectEngineHttpServerBodyTest16",
                   DetectEngineHttpServerBodyTest16);
    UtRegisterTest("DetectEngineHttpServerBodyTest17",
                   DetectEngineHttpServerBodyTest17);
    UtRegisterTest("DetectEngineHttpServerBodyTest18",
                   DetectEngineHttpServerBodyTest18);
    UtRegisterTest("DetectEngineHttpServerBodyTest19",
                   DetectEngineHttpServerBodyTest19);
    UtRegisterTest("DetectEngineHttpServerBodyTest20",
                   DetectEngineHttpServerBodyTest20);
    UtRegisterTest("DetectEngineHttpServerBodyTest21",
                   DetectEngineHttpServerBodyTest21);
    UtRegisterTest("DetectEngineHttpServerBodyTest22",
                   DetectEngineHttpServerBodyTest22);

    UtRegisterTest("DetectEngineHttpServerBodyFileDataTest01",
                   DetectEngineHttpServerBodyFileDataTest01);
    UtRegisterTest("DetectEngineHttpServerBodyFileDataTest02",
                   DetectEngineHttpServerBodyFileDataTest02);
    UtRegisterTest("DetectEngineHttpServerBodyFileDataTest03",
                   DetectEngineHttpServerBodyFileDataTest03);
    UtRegisterTest("DetectEngineHttpServerBodyFileDataTest04",
                   DetectEngineHttpServerBodyFileDataTest04);
    UtRegisterTest("DetectEngineHttpServerBodyFileDataTest05",
                   DetectEngineHttpServerBodyFileDataTest05);
    UtRegisterTest("DetectEngineHttpServerBodyFileDataTest06",
                   DetectEngineHttpServerBodyFileDataTest06);
    UtRegisterTest("DetectEngineHttpServerBodyFileDataTest07",
                   DetectEngineHttpServerBodyFileDataTest07);
    UtRegisterTest("DetectEngineHttpServerBodyFileDataTest08",
                   DetectEngineHttpServerBodyFileDataTest08);
    UtRegisterTest("DetectEngineHttpServerBodyFileDataTest09",
                   DetectEngineHttpServerBodyFileDataTest09);
    UtRegisterTest("DetectEngineHttpServerBodyFileDataTest10",
                   DetectEngineHttpServerBodyFileDataTest10);
    UtRegisterTest("DetectEngineHttpServerBodyFileDataTest11",
                   DetectEngineHttpServerBodyFileDataTest11);
    UtRegisterTest("DetectEngineHttpServerBodyFileDataTest12",
                   DetectEngineHttpServerBodyFileDataTest12);
    UtRegisterTest("DetectEngineHttpServerBodyFileDataTest13",
                   DetectEngineHttpServerBodyFileDataTest13);
    UtRegisterTest("DetectEngineHttpServerBodyFileDataTest14",
                   DetectEngineHttpServerBodyFileDataTest14);
    UtRegisterTest("DetectEngineHttpServerBodyFileDataTest15",
                   DetectEngineHttpServerBodyFileDataTest15);
    UtRegisterTest("DetectEngineHttpServerBodyFileDataTest16",
                   DetectEngineHttpServerBodyFileDataTest16);
    UtRegisterTest("DetectEngineHttpServerBodyFileDataTest17",
                   DetectEngineHttpServerBodyFileDataTest17);
    UtRegisterTest("DetectEngineHttpServerBodyFileDataTest18",
                   DetectEngineHttpServerBodyFileDataTest18);
}
