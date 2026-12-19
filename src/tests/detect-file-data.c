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
#include "../util-file-decompression.h"
#include "../util-file-swf-decompression.h"
#include "../app-layer-events.h"
#include "../app-layer-htp.h"

#include <zlib.h>

static uint8_t *DetectFiledataSwfCreateCws(const uint8_t *plain, uint32_t plain_len,
        uint32_t file_len, int compression_level, uint32_t *cws_len)
{
    uLongf compressed_len = compressBound(plain_len);
    uint8_t *cws = SCMalloc(SWF_HEADER_LEN + compressed_len);
    if (cws == NULL)
        return NULL;

    cws[0] = 'C';
    cws[1] = 'W';
    cws[2] = 'S';
    cws[3] = 0x06;
    cws[4] = (uint8_t)file_len;
    cws[5] = (uint8_t)(file_len >> 8);
    cws[6] = (uint8_t)(file_len >> 16);
    cws[7] = (uint8_t)(file_len >> 24);

    int r = compress2(cws + SWF_HEADER_LEN, &compressed_len, plain, plain_len, compression_level);
    if (r != Z_OK || compressed_len > UINT32_MAX - SWF_HEADER_LEN) {
        SCFree(cws);
        return NULL;
    }
    *cws_len = SWF_HEADER_LEN + (uint32_t)compressed_len;
    return cws;
}

// clang-format off
static const uint8_t swf_lzma_fixture[] = {
    0x5a, 0x57, 0x53, 0x17, 0x5c, 0x24, 0x00, 0x00, 0xb7, 0x21, 0x00, 0x00, 0x5d, 0x00, 0x00, 0x20,
    0x00, 0x00, 0x3b, 0xff, 0xfc, 0x8e, 0x19, 0xfa, 0xdf, 0xe7, 0x66, 0x08, 0xa0, 0x3d, 0x3e, 0x85,
    0xf5, 0x75, 0x6f, 0xd0, 0x7e, 0x61, 0x35, 0x1b, 0x1a, 0x8b, 0x16, 0x4d, 0xdf, 0x05, 0x32, 0xfe,
    0xa4, 0x4c, 0x46, 0x49, 0xb7, 0x7b, 0x6b, 0x75, 0xf9, 0x2b, 0x5c, 0x37, 0x29, 0x0b, 0x91, 0x37,
    0x01, 0x37, 0x0e, 0xe9, 0xf2, 0xe1, 0xfc, 0x9e, 0x64, 0xda, 0x6c, 0x11, 0x21, 0x33, 0xed, 0xa0,
    0x0e, 0x76, 0x70, 0xa0, 0xcd, 0x98, 0x2e, 0x76, 0x80, 0xf0, 0xe0, 0x59, 0x56, 0x06, 0x08, 0xe9,
    0xca, 0xeb, 0xa2, 0xc6, 0xdb, 0x5a, 0x86,
};
// clang-format on

/**
 * \test A malicious SWF whose header claims a huge decompressed size but
 *       carries only a few bytes of body must not drive a large allocation
 *       of the inspection buffer.
 */
static int DetectFiledataSwfDecompressAllocTest01(void)
{
    uint8_t buffer[] = { 'C', 'W', 'S', 0x06, 0x80, 0xF0, 0xFA, 0x02, 0x00, 0x01, 0x02, 0x03, 0x04,
        0x05, 0x06, 0x07 };

    DetectEngineThreadCtx *det_ctx = SCCalloc(1, sizeof(*det_ctx));
    FAIL_IF_NULL(det_ctx);

    InspectionBuffer out_buffer;
    memset(&out_buffer, 0, sizeof(out_buffer));

    int r = FileSwfDecompression(buffer, (uint32_t)sizeof(buffer), det_ctx, &out_buffer,
            HTTP_SWF_COMPRESSION_ZLIB, 0, 0);

    FAIL_IF(r != 0);
    FAIL_IF(out_buffer.size > SWF_DECOMPRESS_INITIAL_BUFFER_LEN);

    InspectionBufferFree(&out_buffer);
    SCAppLayerDecoderEventsFreeEvents(&det_ctx->decoder_events);
    SCFree(det_ctx);
    PASS;
}

/**
 * \test A valid, small CWS with a forged large FileLength must only retain the
 *       buffer needed for its actual output.
 */
static int DetectFiledataSwfDecompressAllocTest02(void)
{
    const uint8_t plain[] = "small compressed SWF body";
    const uint32_t file_len = MAX_SWF_DECOMPRESSED_LEN;
    uint32_t cws_len = 0;
    uint8_t *cws = DetectFiledataSwfCreateCws(
            plain, sizeof(plain), file_len, Z_BEST_COMPRESSION, &cws_len);
    FAIL_IF_NULL(cws);

    DetectEngineThreadCtx *det_ctx = SCCalloc(1, sizeof(*det_ctx));
    FAIL_IF_NULL(det_ctx);
    InspectionBuffer out_buffer = { 0 };

    int r = FileSwfDecompression(
            cws, cws_len, det_ctx, &out_buffer, HTTP_SWF_COMPRESSION_ZLIB, 0, 0);

    FAIL_IF(r != 1);
    FAIL_IF(out_buffer.size > SWF_DECOMPRESS_INITIAL_BUFFER_LEN);
    FAIL_IF(out_buffer.len != SWF_HEADER_LEN + sizeof(plain));
    FAIL_IF(memcmp(out_buffer.buf + 4, cws + 4, 4) != 0);
    FAIL_IF(memcmp(out_buffer.buf + SWF_HEADER_LEN, plain, sizeof(plain)) != 0);

    InspectionBufferFree(&out_buffer);
    SCAppLayerDecoderEventsFreeEvents(&det_ctx->decoder_events);
    SCFree(det_ctx);
    SCFree(cws);
    PASS;
}

/**
 * \test A weakly compressed CWS must not reserve the maximum possible zlib
 *       expansion in the per-thread inspection buffer.
 */
static int DetectFiledataSwfDecompressAllocTest03(void)
{
    const uint32_t plain_len = 48 * 1024;
    uint8_t *plain = SCMalloc(plain_len);
    FAIL_IF_NULL(plain);
    for (uint32_t i = 0; i < plain_len; i++)
        plain[i] = (uint8_t)i;

    uint32_t cws_len = 0;
    uint8_t *cws = DetectFiledataSwfCreateCws(
            plain, plain_len, plain_len + SWF_HEADER_LEN, Z_NO_COMPRESSION, &cws_len);
    FAIL_IF_NULL(cws);

    DetectEngineThreadCtx *det_ctx = SCCalloc(1, sizeof(*det_ctx));
    FAIL_IF_NULL(det_ctx);
    InspectionBuffer out_buffer = { 0 };

    int r = FileSwfDecompression(
            cws, cws_len, det_ctx, &out_buffer, HTTP_SWF_COMPRESSION_ZLIB, 0, 0);

    FAIL_IF(r != 1);
    FAIL_IF(out_buffer.size > 64 * 1024);
    FAIL_IF(out_buffer.len != SWF_HEADER_LEN + plain_len);
    FAIL_IF(memcmp(out_buffer.buf + SWF_HEADER_LEN, plain, plain_len) != 0);

    InspectionBufferFree(&out_buffer);
    SCAppLayerDecoderEventsFreeEvents(&det_ctx->decoder_events);
    SCFree(det_ctx);
    SCFree(cws);
    SCFree(plain);
    PASS;
}

/**
 * \test A ZWS with a forged large FileLength and invalid LZMA properties must
 *       fail without growing the inspection buffer.
 */
static int DetectFiledataSwfDecompressAllocTest04(void)
{
    uint8_t buffer[] = { 'Z', 'W', 'S', 0x0D, 0x80, 0xF0, 0xFA, 0x02, 0x01, 0x00, 0x00, 0x00, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0x00 };

    DetectEngineThreadCtx *det_ctx = SCCalloc(1, sizeof(*det_ctx));
    FAIL_IF_NULL(det_ctx);
    InspectionBuffer out_buffer = { 0 };

    int r = FileSwfDecompression(buffer, (uint32_t)sizeof(buffer), det_ctx, &out_buffer,
            HTTP_SWF_COMPRESSION_LZMA, 0, 0);

    FAIL_IF(r != 0);
    FAIL_IF(out_buffer.size > SWF_DECOMPRESS_INITIAL_BUFFER_LEN);

    InspectionBufferFree(&out_buffer);
    SCAppLayerDecoderEventsFreeEvents(&det_ctx->decoder_events);
    SCFree(det_ctx);
    PASS;
}

/**
 * \test A CWS FileLength value of one must not truncate decompression or
 *       discard content beyond the first output byte.
 */
static int DetectFiledataSwfDecompressFileLengthTest01(void)
{
    const uint32_t plain_len = 16 * 1024;
    uint8_t *plain = SCMalloc(plain_len);
    FAIL_IF_NULL(plain);
    memset(plain, 'A', plain_len);
    plain[plain_len - 1] = 'B';

    uint32_t cws_len = 0;
    uint8_t *cws = DetectFiledataSwfCreateCws(plain, plain_len, 1, Z_BEST_COMPRESSION, &cws_len);
    FAIL_IF_NULL(cws);

    DetectEngineThreadCtx *det_ctx = SCCalloc(1, sizeof(*det_ctx));
    FAIL_IF_NULL(det_ctx);
    InspectionBuffer out_buffer = { 0 };

    int r = FileSwfDecompression(
            cws, cws_len, det_ctx, &out_buffer, HTTP_SWF_COMPRESSION_ZLIB, 0, 0);

    FAIL_IF(r != 1);
    FAIL_IF(out_buffer.len != SWF_HEADER_LEN + plain_len);
    FAIL_IF(out_buffer.buf[out_buffer.len - 1] != 'B');
    FAIL_IF(memcmp(out_buffer.buf + 4, cws + 4, 4) != 0);

    InspectionBufferFree(&out_buffer);
    SCAppLayerDecoderEventsFreeEvents(&det_ctx->decoder_events);
    SCFree(det_ctx);
    SCFree(cws);
    SCFree(plain);
    PASS;
}

/**
 * \test A ZWS FileLength value of one must not truncate decompression.
 */
static int DetectFiledataSwfDecompressFileLengthTest02(void)
{
    uint8_t zws[sizeof(swf_lzma_fixture)];
    memcpy(zws, swf_lzma_fixture, sizeof(zws));
    zws[4] = 1;
    zws[5] = 0;
    zws[6] = 0;
    zws[7] = 0;

    DetectEngineThreadCtx *det_ctx = SCCalloc(1, sizeof(*det_ctx));
    FAIL_IF_NULL(det_ctx);
    InspectionBuffer out_buffer = { 0 };

    int r = FileSwfDecompression(
            zws, (uint32_t)sizeof(zws), det_ctx, &out_buffer, HTTP_SWF_COMPRESSION_LZMA, 0, 0);

    FAIL_IF(r != 1);
    FAIL_IF(out_buffer.len <= SWF_HEADER_LEN + 1);
    FAIL_IF(memcmp(out_buffer.buf + 4, zws + 4, 4) != 0);

    InspectionBufferFree(&out_buffer);
    SCAppLayerDecoderEventsFreeEvents(&det_ctx->decoder_events);
    SCFree(det_ctx);
    PASS;
}

/**
 * \test A valid small FileLength is preserved in the synthesized FWS header.
 */
static int DetectFiledataSwfDecompressHeaderTest01(void)
{
    const uint8_t plain[] = "small body";
    const uint32_t file_len = SWF_HEADER_LEN + sizeof(plain);
    uint32_t cws_len = 0;
    uint8_t *cws = DetectFiledataSwfCreateCws(
            plain, sizeof(plain), file_len, Z_BEST_COMPRESSION, &cws_len);
    FAIL_IF_NULL(cws);

    DetectEngineThreadCtx *det_ctx = SCCalloc(1, sizeof(*det_ctx));
    FAIL_IF_NULL(det_ctx);
    InspectionBuffer out_buffer = { 0 };

    int r = FileSwfDecompression(
            cws, cws_len, det_ctx, &out_buffer, HTTP_SWF_COMPRESSION_ZLIB, 0, 0);

    FAIL_IF(r != 1);
    FAIL_IF(memcmp(out_buffer.buf + 4, cws + 4, 4) != 0);

    InspectionBufferFree(&out_buffer);
    SCAppLayerDecoderEventsFreeEvents(&det_ctx->decoder_events);
    SCFree(det_ctx);
    SCFree(cws);
    PASS;
}

/**
 * \test The configured decompression depth remains the CWS output limit.
 */
static int DetectFiledataSwfDecompressDepthTest01(void)
{
    const uint32_t plain_len = 16 * 1024;
    const uint32_t decompress_depth = 5000;
    uint8_t *plain = SCMalloc(plain_len);
    FAIL_IF_NULL(plain);
    memset(plain, 'A', plain_len);
    plain[plain_len - 1] = 'B';

    uint32_t cws_len = 0;
    uint8_t *cws = DetectFiledataSwfCreateCws(
            plain, plain_len, plain_len + SWF_HEADER_LEN, Z_BEST_COMPRESSION, &cws_len);
    FAIL_IF_NULL(cws);

    DetectEngineThreadCtx *det_ctx = SCCalloc(1, sizeof(*det_ctx));
    FAIL_IF_NULL(det_ctx);
    InspectionBuffer out_buffer = { 0 };

    int r = FileSwfDecompression(
            cws, cws_len, det_ctx, &out_buffer, HTTP_SWF_COMPRESSION_ZLIB, decompress_depth, 0);

    FAIL_IF(r != 1);
    FAIL_IF(out_buffer.len != SWF_HEADER_LEN + decompress_depth);
    FAIL_IF(memcmp(out_buffer.buf + SWF_HEADER_LEN, plain, decompress_depth) != 0);

    InspectionBufferFree(&out_buffer);
    SCAppLayerDecoderEventsFreeEvents(&det_ctx->decoder_events);
    SCFree(det_ctx);
    SCFree(cws);
    SCFree(plain);
    PASS;
}

/**
 * \test The configured decompression depth remains the ZWS output limit.
 */
static int DetectFiledataSwfDecompressDepthTest02(void)
{
    const uint32_t decompress_depth = 1;
    DetectEngineThreadCtx *det_ctx = SCCalloc(1, sizeof(*det_ctx));
    FAIL_IF_NULL(det_ctx);
    InspectionBuffer out_buffer = { 0 };

    int r = FileSwfDecompression(swf_lzma_fixture, (uint32_t)sizeof(swf_lzma_fixture), det_ctx,
            &out_buffer, HTTP_SWF_COMPRESSION_LZMA, decompress_depth, 0);

    FAIL_IF(r != 1);
    FAIL_IF(out_buffer.len != SWF_HEADER_LEN + decompress_depth);

    InspectionBufferFree(&out_buffer);
    SCAppLayerDecoderEventsFreeEvents(&det_ctx->decoder_events);
    SCFree(det_ctx);
    PASS;
}

/**
 * \test SWF decompression rejects depth values above the supported limits.
 */
static int DetectFiledataSwfDecompressDepthTest03(void)
{
    DetectEngineThreadCtx *det_ctx = SCCalloc(1, sizeof(*det_ctx));
    FAIL_IF_NULL(det_ctx);
    InspectionBuffer out_buffer = { 0 };

    int r = FileSwfDecompression(swf_lzma_fixture, (uint32_t)sizeof(swf_lzma_fixture), det_ctx,
            &out_buffer, HTTP_SWF_COMPRESSION_LZMA, MAX_SWF_DECOMPRESS_DEPTH + 1, 0);
    FAIL_IF(r != 0);
    FAIL_IF_NOT_NULL(out_buffer.buf);

    r = FileSwfDecompression(swf_lzma_fixture, (uint32_t)sizeof(swf_lzma_fixture), det_ctx,
            &out_buffer, HTTP_SWF_COMPRESSION_LZMA, 0, MAX_SWF_COMPRESS_DEPTH + 1);
    FAIL_IF(r != 0);
    FAIL_IF_NOT_NULL(out_buffer.buf);

    SCAppLayerDecoderEventsFreeEvents(&det_ctx->decoder_events);
    SCFree(det_ctx);
    PASS;
}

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

#if defined(BUILD_HYPERSCAN)
/* The streaming MPM internals under test are static in detect-file-data.c,
 * which includes this file at the end. */

static int FiledataMpmStreamTestReplay(void)
{
    FileMpmStreamState state = { 0 };

    PatternDatabase pd = { 0 };
    SCHSPattern pat = { 0 };
    SigIntId sids[2] = { 100, 101 };
    SCHSPattern *parray[1] = { &pat };
    pd.parray = parray;
    pd.pattern_cnt = 1;
    pat.sids = sids;
    pat.sids_size = 2;
    state.pd = &pd;

    PrefilterRuleStore pmq;
    FAIL_IF(PmqSetup(&pmq) != 0);

    FiledataMpmStreamAddMatch(&state, 0, 100);
    FiledataMpmStreamAddMatch(&state, 0, 200);
    FileMpmStreamReplay(&state, 150, &pmq);
    FAIL_IF(pmq.rule_id_array_cnt != 2);
    FAIL_IF(pmq.rule_id_array[0] != 100 || pmq.rule_id_array[1] != 101);

    PMQ_RESET(&pmq);
    FileMpmStreamReplay(&state, 200, &pmq);
    FAIL_IF(pmq.rule_id_array_cnt != 0);
    FAIL_IF(state.match_cnt != 0);

    FiledataMpmStreamMatchesFree(&state);
    PmqFree(&pmq);
    return 1;
}

static int FiledataMpmStreamTestExpirePattern(void)
{
    FileMpmStreamState state = { 0 };

    PatternDatabase pd = { 0 };
    SCHSPattern pat[2] = { { 0 }, { 0 } };
    SigIntId sids0[1] = { 10 };
    SigIntId sids1[1] = { 20 };
    SCHSPattern *parray[2] = { &pat[0], &pat[1] };
    pd.parray = parray;
    pd.pattern_cnt = 2;
    pat[0].sids = sids0;
    pat[0].sids_size = 1;
    pat[1].sids = sids1;
    pat[1].sids_size = 1;
    state.pd = &pd;

    PrefilterRuleStore pmq;
    FAIL_IF(PmqSetup(&pmq) != 0);

    FiledataMpmStreamAddMatch(&state, 0, 50);
    FiledataMpmStreamAddMatch(&state, 1, 300);
    FileMpmStreamReplay(&state, 100, &pmq);
    FAIL_IF(pmq.rule_id_array_cnt != 1);
    FAIL_IF(pmq.rule_id_array[0] != 20);
    FAIL_IF(state.match_cnt != 1);

    FiledataMpmStreamMatchesFree(&state);
    PmqFree(&pmq);
    return 1;
}

/* A match must survive until the window has fully moved past it: a match
 * ending exactly at win_start is outside the window and must be dropped. */
static int FiledataMpmStreamTestReplayBoundary(void)
{
    FileMpmStreamState state = { 0 };

    PatternDatabase pd = { 0 };
    SCHSPattern pat = { 0 };
    SigIntId sids[1] = { 42 };
    SCHSPattern *parray[1] = { &pat };
    pd.parray = parray;
    pd.pattern_cnt = 1;
    pat.sids = sids;
    pat.sids_size = 1;
    state.pd = &pd;

    PrefilterRuleStore pmq;
    FAIL_IF(PmqSetup(&pmq) != 0);

    FiledataMpmStreamAddMatch(&state, 0, 100);
    FileMpmStreamReplay(&state, 99, &pmq);
    FAIL_IF(pmq.rule_id_array_cnt != 1);

    PMQ_RESET(&pmq);
    FileMpmStreamReplay(&state, 100, &pmq);
    FAIL_IF(pmq.rule_id_array_cnt != 0);
    FAIL_IF(state.match_cnt != 0);

    FiledataMpmStreamMatchesFree(&state);
    PmqFree(&pmq);
    return 1;
}

static int FiledataMpmStreamTestFeedBudget(void)
{
    FileMpmStreamState state = { 0 };
    FileMpmFeedCtx fc = { &state, 0 };

    for (uint32_t i = 0; i < FILEDATA_MPM_STREAM_MAX_FEED_MATCHES; i++)
        FAIL_IF(FileMpmStreamMatchEvent(0, 0, &fc) != 0);
    FAIL_IF(FileMpmStreamMatchEvent(0, 0, &fc) != 1);
    FAIL_IF(!state.broken);
    FiledataMpmStreamMatchesFree(&state);
    return 1;
}

static int FiledataMpmStreamTestSaturatedAdd(void)
{
    FileMpmStreamState state = { 0 };

    for (uint32_t i = 0; i < FILEDATA_MPM_STREAM_MAX_MATCHES + 8; i++) {
        FiledataMpmStreamAddMatch(&state, i, i + 1);
        if (state.broken)
            break;
    }
    FAIL_IF(!state.broken);
    FAIL_IF(state.match_cnt >= state.match_size);
    FAIL_IF(state.match_cnt != state.match_size - 1);

    while (state.match_cnt > 0) {
        uint32_t idx = 0;
        while (idx < state.match_size && !state.matches[idx].used)
            idx++;
        FAIL_IF(idx == state.match_size);
        FiledataMpmStreamMatchRemove(&state, idx);
    }
    FiledataMpmStreamMatchesFree(&state);
    FAIL_IF(state.match_size != 0);
    return 1;
}

static int FiledataMpmStreamTestFullTableRemove(void)
{
    FileMpmStreamState state = { 0 };
    state.match_size = 8;
    state.match_cnt = 8;
    state.matches = SCCalloc(state.match_size, sizeof(*state.matches));
    FAIL_IF(state.matches == NULL);
    for (uint32_t i = 0; i < state.match_size; i++) {
        state.matches[i].used = 1;
        state.matches[i].pat_id = i;
        state.matches[i].match_end = i;
    }

    /* A full table has no hole for the backward-shift walk. */
    FiledataMpmStreamMatchRemove(&state, 0);
    FAIL_IF(state.match_cnt != 7);
    FiledataMpmStreamMatchesFree(&state);
    return 1;
}

/* After a removal, a later entry that probed past the hole must still be
 * found: re-adding its pattern must update in place, not duplicate. */
static int FiledataMpmStreamTestRemoveThenAddSame(void)
{
    FileMpmStreamState state = { 0 };

    PatternDatabase pd = { 0 };
    SCHSPattern pat[2] = { { 0 }, { 0 } };
    SigIntId sids0[1] = { 1 };
    SigIntId sids1[1] = { 2 };
    SCHSPattern *parray[2] = { &pat[0], &pat[1] };
    pd.parray = parray;
    pd.pattern_cnt = 2;
    pat[0].sids = sids0;
    pat[0].sids_size = 1;
    pat[1].sids = sids1;
    pat[1].sids_size = 1;
    state.pd = &pd;

    PrefilterRuleStore pmq;
    FAIL_IF(PmqSetup(&pmq) != 0);

    /* small table to force probing; grow is disabled by matching MAX size */
    FiledataMpmStreamAddMatch(&state, 0, 10);
    FiledataMpmStreamAddMatch(&state, 1, 200);
    FAIL_IF(state.match_cnt != 2);

    /* expire pattern 0, keep pattern 1 */
    FileMpmStreamReplay(&state, 100, &pmq);
    FAIL_IF(state.match_cnt != 1);

    /* re-add pattern 0: must not leave a stale duplicate for pattern 1 */
    FiledataMpmStreamAddMatch(&state, 1, 300);
    FAIL_IF(state.match_cnt != 1);
    PMQ_RESET(&pmq);
    FileMpmStreamReplay(&state, 0, &pmq);
    FAIL_IF(pmq.rule_id_array_cnt != 1);
    FAIL_IF(pmq.rule_id_array[0] != 2);

    FiledataMpmStreamMatchesFree(&state);
    PmqFree(&pmq);
    return 1;
}

/* The memory charge must be fully released when the state is freed. */
static int FiledataMpmStreamTestMemAccounting(void)
{
    const uint64_t before = SC_ATOMIC_GET(g_filedata_stream.memuse);
    File file = { 0 };
    MpmCtx mpm_ctx = { 0 };

    FileMpmStreamState *state = FileMpmStreamStateGet(&file, &mpm_ctx, 1, false);
    FAIL_IF(state == NULL);
    FAIL_IF(file.stream_ctx != state);
    FAIL_IF(state->broken);

    FiledataMpmStreamAddMatch(state, 0, 10);
    FiledataMpmStreamAddMatch(state, 1, 20);
    FAIL_IF(SC_ATOMIC_GET(g_filedata_stream.memuse) <= before);

    FileMpmStreamCtxFree(file.stream_ctx);
    file.stream_ctx = NULL;
    FAIL_IF(SC_ATOMIC_GET(g_filedata_stream.memuse) != before);
    return 1;
}

/* Ruleset or list changes must drop the stream and mark the file broken so
 * the block path takes over without double counting. */
static int FiledataMpmStreamTestStateReset(void)
{
    File file = { 0 };
    MpmCtx mpm_ctx = { 0 };

    FileMpmStreamState *state = FileMpmStreamStateGet(&file, &mpm_ctx, 1, false);
    FAIL_IF(state == NULL);
    FAIL_IF(state->sm_list != 1);
    FAIL_IF(state->broken);

    /* same list, no change: state is kept */
    FileMpmStreamState *again = FileMpmStreamStateGet(&file, &mpm_ctx, 1, false);
    FAIL_IF(again != state);

    /* different MPM list: old state is dropped and a fresh one takes its
     * place, marked broken so the block path covers the rest of the file.
     * Do not compare against the freed pointer: the allocator commonly
     * hands back the same address. */
    state->fed = 1234;
    FileMpmStreamState *other = FileMpmStreamStateGet(&file, &mpm_ctx, 2, false);
    FAIL_IF(other == NULL);
    FAIL_IF(file.stream_ctx != other);
    FAIL_IF(!other->broken);
    FAIL_IF(other->sm_list != 2);
    FAIL_IF(other->fed != 0);
    FAIL_IF(other->closed);

    FileMpmStreamCtxFree(file.stream_ctx);
    file.stream_ctx = NULL;
    return 1;
}

/* Streaming needs the Hyperscan matcher. With mpm-algo set to ac or ac-ks the
 * context behind an MpmCtx is an Aho-Corasick one, and reading it as a SCHSCtx
 * crashed the worker on the first file that reached the prefilter. The predicate
 * that gates the streaming path has to answer no for such a context. */
static int FiledataMpmStreamTestNonHsMatcher(void)
{
    MpmCtx mpm_ctx = { 0 };
    MpmInitCtx(&mpm_ctx, MPM_AC);

    FAIL_IF_NOT(SCHSHasStreamDb(&mpm_ctx) == false);

    mpm_table[MPM_AC].DestroyCtx(&mpm_ctx);
    return 1;
}

#endif /* BUILD_HYPERSCAN */

void DetectFiledataRegisterTests(void)
{
    UtRegisterTest(
            "DetectFiledataSwfDecompressAllocTest01", DetectFiledataSwfDecompressAllocTest01);
    UtRegisterTest(
            "DetectFiledataSwfDecompressAllocTest02", DetectFiledataSwfDecompressAllocTest02);
    UtRegisterTest(
            "DetectFiledataSwfDecompressAllocTest03", DetectFiledataSwfDecompressAllocTest03);
    UtRegisterTest(
            "DetectFiledataSwfDecompressAllocTest04", DetectFiledataSwfDecompressAllocTest04);
    UtRegisterTest("DetectFiledataSwfDecompressFileLengthTest01",
            DetectFiledataSwfDecompressFileLengthTest01);
    UtRegisterTest("DetectFiledataSwfDecompressFileLengthTest02",
            DetectFiledataSwfDecompressFileLengthTest02);
    UtRegisterTest(
            "DetectFiledataSwfDecompressHeaderTest01", DetectFiledataSwfDecompressHeaderTest01);
    UtRegisterTest(
            "DetectFiledataSwfDecompressDepthTest01", DetectFiledataSwfDecompressDepthTest01);
    UtRegisterTest(
            "DetectFiledataSwfDecompressDepthTest02", DetectFiledataSwfDecompressDepthTest02);
    UtRegisterTest(
            "DetectFiledataSwfDecompressDepthTest03", DetectFiledataSwfDecompressDepthTest03);
    UtRegisterTest("DetectEngineSMTPFiledataTest02", DetectEngineSMTPFiledataTest02);
    UtRegisterTest("DetectFiledataParseTest04", DetectFiledataParseTest04);
    UtRegisterTest("DetectFiledataHttpClosedFileTest01", DetectFiledataHttpClosedFileTest01);
#ifdef BUILD_HYPERSCAN
    UtRegisterTest("FiledataMpmStreamTestReplay", FiledataMpmStreamTestReplay);
    UtRegisterTest("FiledataMpmStreamTestExpirePattern", FiledataMpmStreamTestExpirePattern);
    UtRegisterTest("FiledataMpmStreamTestReplayBoundary", FiledataMpmStreamTestReplayBoundary);
    UtRegisterTest("FiledataMpmStreamTestFeedBudget", FiledataMpmStreamTestFeedBudget);
    UtRegisterTest("FiledataMpmStreamTestSaturatedAdd", FiledataMpmStreamTestSaturatedAdd);
    UtRegisterTest("FiledataMpmStreamTestFullTableRemove", FiledataMpmStreamTestFullTableRemove);
    UtRegisterTest(
            "FiledataMpmStreamTestRemoveThenAddSame", FiledataMpmStreamTestRemoveThenAddSame);
    UtRegisterTest("FiledataMpmStreamTestMemAccounting", FiledataMpmStreamTestMemAccounting);
    UtRegisterTest("FiledataMpmStreamTestStateReset", FiledataMpmStreamTestStateReset);
    UtRegisterTest("FiledataMpmStreamTestNonHsMatcher", FiledataMpmStreamTestNonHsMatcher);
#endif
}
#endif
