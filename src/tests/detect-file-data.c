/* Copyright (C) 2007-2022 Open Information Security Foundation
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
 * \author Giuseppe Longo <giuseppelng@gmail.com>
 * \author Victor Julien <victor@inliniac.net>
 *
 */

#ifdef UNITTESTS

#include "../stream-tcp.h"
#include "../detect.h"
#include "../conf-yaml-loader.h"
#include "../detect-engine-alert.h"
#include "../detect-engine-build.h"
#include "../detect-isdataat.h"
#include "../detect-engine-inspect-buffer.h"
#include "../app-layer-events.h"
#include "../app-layer-htp.h"

#include <zlib.h>


/* libhtp config for the HTTP file_data tests: keep the files far below the
 * minimal inspect size, so that the deferral logic alone decides when a file
 * is handed to the inspect engines. */
static const char http_filedata_yaml[] = "\
%YAML 1.1\n\
---\n\
libhtp:\n\
\n\
  default-config:\n\
\n\
    http-body-inline: no\n\
    request-body-minimal-inspect-size: 1 mb\n";

struct HttpFiledataStep {
    const char *input;
    size_t input_len; /**< if 0, strlen is used */
    int direction;    /**< STREAM_TOSERVER or STREAM_TOCLIENT */
    int expect1;      /**< alert expected for sid 1, -1: not checked */
    int expect2;      /**< alert expected for sid 2, -1: not checked */
};

/** \internal
 *  \brief frame "data" as one chunked-transfer chunk in "out"
 *  \retval number of bytes written, 0 if "out" is too small
 */
static size_t HttpChunkFrame(char *out, size_t outsize, const char *data, size_t data_len)
{
    int n = snprintf(out, outsize, "%zx\r\n", data_len);
    if (n < 0 || (size_t)n + data_len + 2 >= outsize) {
        return 0;
    }
    memcpy(out + n, data, data_len);
    n += (int)data_len;
    out[n++] = '\r';
    out[n++] = '\n';
    return (size_t)n;
}

/** \internal
 *  \brief run the steps through the parser and the detection engine
 *  \param sigs newline separated list of rules to append
 */
static int HttpFiledataRunTest(struct HttpFiledataStep *steps, const char *sigs, const char *yaml)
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

    if (yaml != NULL) {
        SCConfCreateContextBackup();
        SCConfInit();
        HtpConfigCreateBackup();

        SCConfYamlLoadString(yaml, strlen(yaml));
        HTPConfigure();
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

    char sig[512];
    const char *line = sigs;
    while (*line != '\0') {
        const char *eol = strchr(line, '\n');
        size_t len = (eol != NULL) ? (size_t)(eol - line) : strlen(line);
        FAIL_IF(len >= sizeof(sig));
        memcpy(sig, line, len);
        sig[len] = '\0';
        FAIL_IF_NULL(DetectEngineAppendSig(de_ctx, sig));
        if (eol == NULL) {
            break;
        }
        line = eol + 1;
    }

    SigGroupBuild(de_ctx);
    DetectEngineThreadCtxInit(&th_v, (void *)de_ctx, (void *)&det_ctx);
    FAIL_IF_NULL(det_ctx);

    struct HttpFiledataStep *b = steps;
    while (b->input != NULL) {
        const size_t len = b->input_len ? b->input_len : strlen(b->input);
        Packet *p = UTHBuildPacket(NULL, 0, IPPROTO_TCP);
        FAIL_IF_NULL(p);
        p->flow = &f;
        p->flowflags = (b->direction == STREAM_TOSERVER) ? FLOW_PKT_TOSERVER : FLOW_PKT_TOCLIENT;
        p->flowflags |= FLOW_PKT_ESTABLISHED;
        p->flags |= PKT_HAS_FLOW | PKT_STREAM_EST;

        int r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_HTTP1, b->direction,
                (uint8_t *)b->input, (uint32_t)len);
        FAIL_IF(r != 0);

        /* do detect */
        SigMatchSignatures(&th_v, de_ctx, det_ctx, p);

        if (b->expect1 != -1) {
            FAIL_IF(PacketAlertCheck(p, 1) != b->expect1);
        }
        if (b->expect2 != -1) {
            FAIL_IF(PacketAlertCheck(p, 2) != b->expect2);
        }

        UTHFreePackets(&p, 1);
        b++;
    }

    DetectEngineThreadCtxDeinit(&th_v, (void *)det_ctx);
    AppLayerParserThreadCtxFree(alp_tctx);
    DetectEngineCtxFree(de_ctx);

    StreamTcpFreeConfig(true);
    FLOW_DESTROY(&f);

    if (yaml != NULL) {
        HTPFreeConfig();
        SCConfDeInit();
        HtpConfigRestoreBackup();
        SCConfRestoreContextBackup();
    }
    StatsThreadCleanup(&th_v.stats);
    PASS;
}

/**
 * \test file_data inspects a multipart part that closes while the request body
 *       is still running: a.bin alerts with the chunk that closes it, while a
 *       file that is still open stays deferred until it closes.
 */
static int DetectFiledataHttpClosedFileTest01(void)
{
    /* a.bin: 60 bytes opening with the PE magic; b.bin: 200 bytes of 'B' */
    char afile[60];
    memset(afile, 'a', sizeof(afile));
    afile[0] = 'M';
    afile[1] = 'Z';
    char bfile[200];
    memset(bfile, 'B', sizeof(bfile));

    /* chunk 1: the whole of part a plus the delimiter that closes it */
    char parta[768];
    int n = snprintf(parta, sizeof(parta),
            "--AaB03x\r\n"
            "Content-Disposition: form-data; name=\"a\"; filename=\"a.bin\"\r\n"
            "Content-Type: application/octet-stream\r\n"
            "\r\n");
    FAIL_IF(n < 0 || (size_t)n + sizeof(afile) + 16 >= sizeof(parta));
    memcpy(parta + n, afile, sizeof(afile));
    n += (int)sizeof(afile);
    n += snprintf(parta + n, sizeof(parta) - n, "\r\n--AaB03x\r\n");
    FAIL_IF(n < 0 || (size_t)n >= sizeof(parta));
    const size_t parta_len = (size_t)n;

    /* chunk 2: part b's headers and the first half of its data: the body is
     * still running and b.bin is still open */
    char partb1[768];
    n = snprintf(partb1, sizeof(partb1),
            "Content-Disposition: form-data; name=\"b\"; filename=\"b.bin\"\r\n"
            "Content-Type: application/octet-stream\r\n"
            "\r\n");
    FAIL_IF(n < 0 || (size_t)n + sizeof(bfile) / 2 + 16 >= sizeof(partb1));
    memcpy(partb1 + n, bfile, sizeof(bfile) / 2);
    const size_t partb1_len = (size_t)n + sizeof(bfile) / 2;

    /* chunk 3: the rest of b.bin plus the delimiter closing the body */
    char partb2[768];
    n = (int)sizeof(bfile) / 2;
    memcpy(partb2, bfile + n, (size_t)n);
    n += snprintf(partb2 + n, sizeof(partb2) - n, "\r\n--AaB03x--\r\n");
    FAIL_IF(n < 0 || (size_t)n >= sizeof(partb2));
    const size_t partb2_len = (size_t)n;

    char chunka[1024], chunkb1[1024], chunkb2[1024], chunklast[16];
    const size_t la = HttpChunkFrame(chunka, sizeof(chunka), parta, parta_len);
    const size_t lb1 = HttpChunkFrame(chunkb1, sizeof(chunkb1), partb1, partb1_len);
    const size_t lb2 = HttpChunkFrame(chunkb2, sizeof(chunkb2), partb2, partb2_len);
    const size_t llast = HttpChunkFrame(chunklast, sizeof(chunklast), "", 0);
    FAIL_IF(la == 0 || lb1 == 0 || lb2 == 0 || llast == 0);

    struct HttpFiledataStep steps[] = {
        { "POST /upload HTTP/1.1\r\n"
          "Host: www.example.com\r\n"
          "Content-Type: multipart/form-data; boundary=AaB03x\r\n"
          "Transfer-Encoding: chunked\r\n"
          "\r\n",
                0, STREAM_TOSERVER, 0, 0 },
        /* a.bin is complete and closed with this chunk */
        { chunka, la, STREAM_TOSERVER, 1, 0 },
        /* b.bin has data but is still open: it stays deferred */
        { chunkb1, lb1, STREAM_TOSERVER, -1, 0 },
        /* b.bin closes with this chunk */
        { chunkb2, lb2, STREAM_TOSERVER, -1, 1 },
        /* the body ends here: both files were inspected when they closed */
        { chunklast, llast, STREAM_TOSERVER, 0, 0 },
        { "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK", 0, STREAM_TOCLIENT, 0, 0 },
        { NULL, 0, 0, -1, -1 },
    };

    const char sigs[] = "alert http any any -> any any (msg:\"file closed early\"; file.data; "
                        "content:\"MZ\"; startswith; filesize:<1000; sid:1; rev:1;)\n"
                        "alert http any any -> any any (msg:\"second file\"; file.data; "
                        "content:\"BBBB\"; startswith; filesize:<1000; sid:2; rev:1;)\n";

    return HttpFiledataRunTest(steps, sigs, http_filedata_yaml);
}

static int DetectEngineSMTPFiledataTest02(void)
{
    DetectEngineCtx *de_ctx = DetectEngineCtxInit();
    FAIL_IF_NOT(de_ctx);
    de_ctx->flags |= DE_QUIET;

    Signature *s = DetectEngineAppendSig(de_ctx, "alert smtp any any -> any any "
                                                 "(msg:\"file_data smtp test\"; "
                                                 "file_data; content:\"message\"; sid:1;)");
    FAIL_IF_NULL(s);

    FAIL_IF_NOT(s->flags & SIG_FLAG_TOSERVER);
    DetectEngineCtxFree(de_ctx);
    PASS;
}

/**
 * \test Test the file_data fails with flow:to_server.
 */
static int DetectFiledataParseTest04(void)
{
    DetectEngineCtx *de_ctx = DetectEngineCtxInit();
    FAIL_IF_NULL(de_ctx);
    de_ctx->flags |= DE_QUIET;
    Signature *s = DetectEngineAppendSig(de_ctx,
            "alert smtp any any -> any any "
            "(msg:\"test\"; flow:to_client,established; file_data; content:\"abc\"; sid:1;)");
    FAIL_IF_NOT_NULL(s);
    DetectEngineCtxFree(de_ctx);
    PASS;
}

void DetectFiledataRegisterTests(void)
{
    UtRegisterTest("DetectEngineSMTPFiledataTest02", DetectEngineSMTPFiledataTest02);
    UtRegisterTest("DetectFiledataParseTest04", DetectFiledataParseTest04);
    UtRegisterTest("DetectFiledataHttpClosedFileTest01", DetectFiledataHttpClosedFileTest01);
}
#endif
