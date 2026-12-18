/* Copyright (C) 2021-2022 Open Information Security Foundation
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
 */

#include "suricata-common.h"
#include "threads.h"
#include "decode.h"
#include "detect.h"

#include "rust.h"
#include "app-layer-frames.h"
#include "app-layer-parser.h"

#include "detect-parse.h"
#include "detect-engine.h"
#include "detect-engine-buffer.h"
#include "detect-engine-build.h"
#include "detect-engine-mpm.h"
#include "detect-engine-prefilter.h"
#include "detect-content.h"
#include "detect-engine-content-inspection.h"
#include "detect-frame.h"

#include "flow.h"
#include "flow-util.h"
#include "flow-var.h"

#include "conf.h"
#include "conf-yaml-loader.h"

#include "util-debug.h"
#include "util-unittest-helper.h"
#include "util-spm.h"
#include "util-print.h"

static int DetectFrameSetup(DetectEngineCtx *, Signature *, const char *);

/**
 * \brief this function setup the sticky buffer used in the rule
 *
 * \param de_ctx Pointer to the Detection Engine Context
 * \param s      Pointer to the Signature to which the current keyword belongs
 * \param str    The frame name. Can be short name 'pdu' or full name 'sip.pdu'
 *
 * \retval 0  On success
 * \retval -1 On failure
 */
static int DetectFrameSetup(DetectEngineCtx *de_ctx, Signature *s, const char *str)
{
    char value[256] = "";
    strlcpy(value, str, sizeof(value));
    char buffer_name[512] = ""; // for registering in detect API we always need <proto>.<frame>.

    const bool is_tcp = DetectProtoContainsProto(&s->init_data->proto, IPPROTO_TCP);
    const bool is_udp = DetectProtoContainsProto(&s->init_data->proto, IPPROTO_UDP);
    if (!(is_tcp || is_udp)) {
        SCLogError("'frame' keyword only supported for TCP and UDP");
        return -1;
    }

    char *dot = strchr(value, '.');
    if (dot != NULL)
        *dot++ = '\0';
    const char *val = dot ? dot : value;
    const char *proto = dot ? value : NULL;

    bool is_short = false;
    AppProto keyword_alproto = ALPROTO_UNKNOWN;
    AppProto rule_alproto = s->alproto;

    if (proto != NULL) {
        keyword_alproto = StringToAppProto(proto);
        if (!AppProtoIsValid(keyword_alproto)) {
            is_short = true;
            keyword_alproto = rule_alproto;
        }
    } else {
        is_short = true;
        keyword_alproto = rule_alproto;
    }

    if (is_short && rule_alproto == ALPROTO_UNKNOWN) {
        SCLogError("rule protocol unknown, can't use shorthand notation for frame '%s'", str);
        return -1;
    } else if (rule_alproto == ALPROTO_UNKNOWN) {
        if (SCDetectSignatureSetAppProto(s, keyword_alproto) < 0)
            return -1;
    } else if (!AppProtoEquals(rule_alproto, keyword_alproto)) {
        SCLogError("frame '%s' protocol '%s' mismatch with rule protocol '%s'", str,
                AppProtoToString(keyword_alproto), AppProtoToString(s->alproto));
        return -1;
    }

    const char *frame_str = is_short ? str : val;
    int raw_frame_type = -1;
    if (is_tcp) {
        if (strcmp(frame_str, "stream") == 0) {
            raw_frame_type = FRAME_STREAM_TYPE;
        } else {
            raw_frame_type =
                    AppLayerParserGetFrameIdByName(IPPROTO_TCP, keyword_alproto, frame_str);
        }
    }
    if (is_udp && raw_frame_type < 0)
        raw_frame_type = AppLayerParserGetFrameIdByName(IPPROTO_UDP, keyword_alproto, frame_str);
    if (raw_frame_type < 0) {
        SCLogError("unknown frame '%s' for protocol '%s'", frame_str, proto);
        return -1;
    }
    BUG_ON(raw_frame_type > UINT8_MAX);

    if (is_short) {
        snprintf(buffer_name, sizeof(buffer_name), "%s.%s", AppProtoToString(s->alproto), str);
        SCLogDebug("short name: %s", buffer_name);
    } else {
        strlcpy(buffer_name, str, sizeof(buffer_name));
        SCLogDebug("long name: %s", buffer_name);
    }
    // make sure the buffer name is lowercase
    // even if the protocol accepted case-insensitive frame name
    for (size_t i = 0; i < sizeof(buffer_name) && buffer_name[i]; i++) {
        buffer_name[i] = u8_tolower(buffer_name[i]);
    }

    uint8_t frame_type = (uint8_t)raw_frame_type;
    /* TODO we can have TS and TC specific frames */
    const int buffer_id = DetectEngineBufferTypeRegisterWithFrameEngines(de_ctx, buffer_name,
            SIG_FLAG_TOSERVER | SIG_FLAG_TOCLIENT, keyword_alproto, frame_type);
    if (buffer_id < 0)
        return -1;

    if (SCDetectBufferSetActiveList(de_ctx, s, buffer_id) < 0)
        return -1;

    FrameConfigEnable(keyword_alproto, frame_type);
    s->init_data->init_flags |= SIG_FLAG_INIT_FRAME;
    return 0;
}
/**
 * POC tx-child frame model: the frame buffers whose frames the parsers
 * currently create in the transaction's frames container (tx-child frame
 * model), by registered buffer name. When a parser migrates a frame type
 * to the tx container, add the frame buffer name here.
 * The SMB3 transform path still creates its PDU frames in the flow-level
 * container (no tx attribution), so "smb.smb3.pdu" is not listed: a mixed
 * rule on it gets the load-time warning instead of silently matching
 * nothing. The ENIP tx-flood path (over enip.max-tx messages) keeps its
 * frames in the flow container as there is no tx to own them, so a mixed
 * rule does not see those few frames; the frame pass still does.
 * Note the registered names: a frame name the parser reports as
 * multi-part (e.g. "smb1.pdu") is not itself a valid protocol name, so
 * the buffer is registered with the rule's protocol prefixed
 * ("smb.smb1.pdu"); single-part names register as
 * "<proto>.<name>" ("http1.request", "tls.pdu").
 */
const char *const DetectFrameTxFramesBuffers[] = {
    "dns.pdu",
    "http1.request",
    "http1.response",
    "smtp.command_line",
    "smtp.data",
    "smtp.response_line",
    "tls.pdu",
    "tls.ssl2.pdu",
    "tls.hdr",
    "tls.data",
    "tls.alert",
    "tls.heartbeat",
    "tls.ssl2.hdr",
    "smb.smb1.pdu",
    "smb.smb2.pdu",
    "sip.pdu",
    "sip.request.line",
    "sip.response.line",
    "sip.request.headers",
    "sip.response.headers",
    "sip.request.body",
    "sip.response.body",
    /* the tx-known class: ENIP, SSH and WEBSOCKET */
    "enip.hdr",
    "enip.data",
    "enip.pdu",
    "enip.cip",
    "enip.enip.item",
    "ssh.record.hdr",
    "ssh.record.data",
    "ssh.record.pdu",
    "websocket.header",
    "websocket.pdu",
    "websocket.data",
    /* RFB: tx-known, one transaction for the whole connection and the frame of
     * the first message cut after that transaction is made */
    "rfb.pdu",
    /* the frame-first class, moved to the tx with deferred attach: LDAP */
    "ldap.pdu",
    /* DCERPC: same class, the tx is resolved from the header of the frame */
    "dcerpc.pdu",
    "dcerpc.hdr",
    "dcerpc.data",
    /* MQTT: frames are cut before the message is dispatched to a tx */
    "mqtt.pdu",
    "mqtt.header",
    "mqtt.data",
    /* HTTP/2: one set of frames per header, moved to the tx the stream id
     * resolves to (a global tx for the connection-level ones) */
    "http2.pdu",
    "http2.hdr",
    "http2.data",
    NULL,
};

bool DetectFrameBufferIsTxFrames(const char *buffer_name)
{
    for (const char *const *n = DetectFrameTxFramesBuffers; *n; n++) {
        if (strcmp(buffer_name, *n) == 0)
            return true;
    }
    return false;
}

#ifdef UNITTESTS

static int DetectFrameTestBadRules(void)
{
    DetectEngineCtx *de_ctx = DetectEngineCtxInit();
    FAIL_IF_NULL(de_ctx);

    const char *sigs[] = {
        "alert tcp-pkt any any -> any any (frame:tls.pdu; content:\"a\"; sid:1;)",
        "alert udp any any -> any any (frame:tls.pdu; content:\"a\"; sid:2;)",
        "alert smb any any -> any any (frame:tls.pdu; content:\"a\"; sid:3;)",
        "alert tcp any any -> any any (frame:tls; content:\"a\"; sid:4;)",
        "alert tls any any -> any any (frame:smb1.pdu; content:\"a\"; sid:7;)",
        NULL,
    };

    const char **sig = sigs;
    while (*sig) {
        SCLogDebug("sig %s", *sig);
        Signature *s = DetectEngineAppendSig(de_ctx, *sig);
        FAIL_IF_NOT_NULL(s);
        sig++;
    }

    DetectEngineCtxFree(de_ctx);
    PASS;
}

static int DetectFrameTestTxChild(void)
{
    /* tx-child frame model: a frame owned by a tx is stored in the tx's
     * frames container and can be looked up through the tx. */
    uint8_t buf[] = { 0x38, 0x35, 0x6d, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x6d, 0x00, 0x01, 0x00 };
    Flow f;
    AppLayerParserState *parser = AppLayerParserStateAlloc();
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();

    memset(&f, 0, sizeof(Flow));
    FLOW_INITIALIZE(&f);
    f.alparser = parser;
    f.flags |= FLOW_IPV4;
    f.proto = IPPROTO_UDP;
    f.protomap = FlowGetProtoMapping(f.proto);
    f.alproto = ALPROTO_DNS;

    /* parse a DNS query, this creates the DNS state and a tx */
    int r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_DNS, STREAM_TOSERVER, buf, sizeof(buf));
    FAIL_IF(r != 0);
    FAIL_IF_NULL(f.alstate);

    uint64_t tx_cnt = AppLayerParserGetTxCnt(&f, f.alstate);
    FAIL_IF(tx_cnt < 1);

    /* make sure the frame type is enabled for creation */
    FrameConfigEnableAll();

    StreamSlice ss = {
        .input = buf,
        .input_len = sizeof(buf),
        .offset = 0,
        .flags = STREAM_TOSERVER,
    };

    /* the DNS parser may already have created its own PDU frame in the
     * tx's container (when the frame type is enabled): baseline the counts
     * so the test is independent of frame-type enablement order. */
    void *tx = AppLayerParserGetTx(IPPROTO_UDP, ALPROTO_DNS, f.alstate, 0);
    FAIL_IF_NULL(tx);
    AppLayerTxData *txd = AppLayerParserGetTxData(IPPROTO_UDP, ALPROTO_DNS, tx);
    FAIL_IF_NULL(txd);
    /* the container is lazily allocated; it may not exist yet if the DNS
     * parse created no frame (frame type not enabled at parse time). */
    const uint16_t base_ts = (txd->frames != NULL) ? txd->frames->toserver.cnt : 0;
    const uint16_t base_tc = (txd->frames != NULL) ? txd->frames->toclient.cnt : 0;

    /* create a frame owned by tx 0 */
    Frame *frame = AppLayerFrameNewInTxByAbsoluteOffset(&f, f.alstate, 0, &ss, 0, 8, 0, 42);
    FAIL_IF_NULL(frame);
    FAIL_IF(frame->offset != 0);
    FAIL_IF(frame->len != 8);
    FAIL_IF(frame->type != 42);
    FAIL_IF(frame->id < 1);
    FAIL_IF(frame->tx_id != 0);
    FAIL_IF((frame->flags & FRAME_FLAG_TX_ID_SET) == 0);

    /* look the frame up through the tx */
    Frame *found = AppLayerFrameGetByIdInTx(&f, f.alstate, 0, 0, frame->id);
    FAIL_IF_NULL(found);
    FAIL_IF(found != frame);

    /* the tx owns the frames container: the manual frame added one */
    FAIL_IF_NULL(txd->frames);
    FAIL_IF(txd->frames->toserver.cnt != (base_ts + 1));
    FAIL_IF(txd->frames->toclient.cnt != base_tc);

    AppLayerParserThreadCtxFree(alp_tctx);
    FLOW_DESTROY(&f);
    PASS;
}

static int DetectFrameTestDetachToFlow(void)
{
    /* tx-child frame model: detaching a tx's frames to the flow container
     * moves them: the source containers are cleared, so the frames are not
     * reachable from both containers. */
    /* DNS query over TCP: 2-byte length prefix + the query */
    uint8_t buf[] = { 0x00, 0x12, 0x38, 0x35, 0x6d, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x6d, 0x00, 0x01, 0x00 };
    Flow f;
    TcpSession ssn = { 0 }; /* dummy stream state */
    AppLayerParserState *parser = AppLayerParserStateAlloc();
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();

    memset(&f, 0, sizeof(Flow));
    FLOW_INITIALIZE(&f);
    f.alparser = parser;
    f.flags |= FLOW_IPV4;
    f.proto = IPPROTO_TCP;
    f.protomap = FlowGetProtoMapping(f.proto);
    f.alproto = ALPROTO_DNS;
    f.protoctx = &ssn;

    /* parse a DNS query over TCP, this creates the DNS state and a tx */
    int r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_DNS, STREAM_TOSERVER, buf, sizeof(buf));
    FAIL_IF(r != 0);
    FAIL_IF_NULL(f.alstate);

    uint64_t tx_cnt = AppLayerParserGetTxCnt(&f, f.alstate);
    FAIL_IF(tx_cnt < 1);

    /* make sure the frame type is enabled for creation */
    FrameConfigEnableAll();

    /* the DNS-over-TCP parser may already have created its own PDU frame in
     * the tx's container (tx-child, when the frame type is enabled): baseline
     * the tx count so the test is independent of enablement order. */
    void *tx = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_DNS, f.alstate, 0);
    FAIL_IF_NULL(tx);
    AppLayerTxData *txd = AppLayerParserGetTxData(IPPROTO_TCP, ALPROTO_DNS, tx);
    FAIL_IF_NULL(txd);
    /* the container is lazily allocated; it may not exist yet if the DNS
     * parse created no frame (frame type not enabled at parse time). */
    const uint16_t tx_base_ts = (txd->frames != NULL) ? txd->frames->toserver.cnt : 0;

    /* baseline the flow container too, in case of legacy frames */
    FramesContainer *fc0 = AppLayerFramesGetContainer(&f);
    const uint16_t base_ts = fc0 ? fc0->toserver.cnt : 0;

    StreamSlice ss = {
        .input = buf,
        .input_len = sizeof(buf),
        .offset = 0,
        .flags = STREAM_TOSERVER,
    };

    /* create a frame owned by tx 0 */
    Frame *frame = AppLayerFrameNewInTxByAbsoluteOffset(&f, f.alstate, 0, &ss, 0, 8, 0, 42);
    FAIL_IF_NULL(frame);

    /* the detach clears the source frame: remember its id */
    const FrameId fid = frame->id;

    /* the manual frame added one to the tx container */
    FAIL_IF(txd->frames->toserver.cnt != (tx_base_ts + 1));

    /* detach: all tx frames move to the flow container, the source is cleared */
    AppLayerTxFramesDetachToFlow(&f, txd);

    FAIL_IF(txd->frames->toserver.cnt != 0);
    FAIL_IF(txd->frames->toclient.cnt != 0);
    FramesContainer *fc = AppLayerFramesGetContainer(&f);
    FAIL_IF_NULL(fc);
    FAIL_IF(fc->toserver.cnt != (base_ts + tx_base_ts + 1));
    FAIL_IF(fc->toclient.cnt != 0);

    /* the moved frame keeps its id, type and tx_id association */
    Frame *moved = AppLayerFrameGetById(&f, 0, fid);
    FAIL_IF_NULL(moved);
    FAIL_IF(moved->type != 42);
    FAIL_IF((moved->flags & FRAME_FLAG_TX_ID_SET) == 0);
    FAIL_IF(moved->tx_id != 0);

    AppLayerParserThreadCtxFree(alp_tctx);
    FLOW_DESTROY(&f);
    PASS;
}

static int DetectFrameTestAttachToTx(void)
{
    /* tx-child frame model (deferred-attach): attaching a flow-created
     * frame to a tx moves it: the frame is removed from the flow container
     * and added to the tx's container, so it is not reachable from both. */
    /* DNS query over TCP: 2-byte length prefix + the query */
    uint8_t buf[] = { 0x00, 0x12, 0x38, 0x35, 0x6d, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x6d, 0x00, 0x01, 0x00 };
    Flow f;
    TcpSession ssn = { 0 }; /* dummy stream state */
    AppLayerParserState *parser = AppLayerParserStateAlloc();
    AppLayerParserThreadCtx *alp_tctx = AppLayerParserThreadCtxAlloc();

    memset(&f, 0, sizeof(Flow));
    FLOW_INITIALIZE(&f);
    f.alparser = parser;
    f.flags |= FLOW_IPV4;
    f.proto = IPPROTO_TCP;
    f.protomap = FlowGetProtoMapping(f.proto);
    f.alproto = ALPROTO_DNS;
    f.protoctx = &ssn;

    /* parse a DNS query over TCP, this creates the DNS state and a tx */
    int r = AppLayerParserParse(NULL, alp_tctx, &f, ALPROTO_DNS, STREAM_TOSERVER, buf, sizeof(buf));
    FAIL_IF(r != 0);
    FAIL_IF_NULL(f.alstate);

    uint64_t tx_cnt = AppLayerParserGetTxCnt(&f, f.alstate);
    FAIL_IF(tx_cnt < 1);

    /* make sure the frame type is enabled for creation */
    FrameConfigEnableAll();

    void *tx = AppLayerParserGetTx(IPPROTO_TCP, ALPROTO_DNS, f.alstate, 0);
    FAIL_IF_NULL(tx);
    AppLayerTxData *txd = AppLayerParserGetTxData(IPPROTO_TCP, ALPROTO_DNS, tx);
    FAIL_IF_NULL(txd);

    /* baseline the flow container and the tx container */
    FramesContainer *fc0 = AppLayerFramesGetContainer(&f);
    const uint16_t base_ts = fc0 ? fc0->toserver.cnt : 0;
    const uint16_t tx_base_ts = (txd->frames != NULL) ? txd->frames->toserver.cnt : 0;

    StreamSlice ss = {
        .input = buf,
        .input_len = sizeof(buf),
        .offset = 0,
        .flags = STREAM_TOSERVER,
    };

    /* create a frame in the flow container (frame-first, like a SIP Pdu) */
    Frame *frame = AppLayerFrameNewByAbsoluteOffset(&f, &ss, 0, 8, 0, 42);
    FAIL_IF_NULL(frame);
    const FrameId fid = frame->id;

    /* the manual frame added one to the flow container */
    FramesContainer *fc = AppLayerFramesGetContainer(&f);
    FAIL_IF_NULL(fc);
    FAIL_IF(fc->toserver.cnt != (base_ts + 1));

    /* attach: the frame moves from the flow container to the tx container */
    int ar = AppLayerFrameAttachToTx(&f, f.alstate, 0, 0, fid);
    FAIL_IF(ar != 0);

    /* the flow container lost the frame, the tx container gained it */
    fc = AppLayerFramesGetContainer(&f);
    FAIL_IF_NULL(fc);
    FAIL_IF(fc->toserver.cnt != base_ts);
    FAIL_IF_NULL(txd->frames);
    FAIL_IF(txd->frames->toserver.cnt != (tx_base_ts + 1));

    /* the moved frame keeps its id and type, and gains the tx_id association */
    Frame *moved = AppLayerFrameGetByIdInTx(&f, f.alstate, 0, 0, fid);
    FAIL_IF_NULL(moved);
    FAIL_IF(moved->type != 42);
    FAIL_IF((moved->flags & FRAME_FLAG_TX_ID_SET) == 0);
    FAIL_IF(moved->tx_id != 0);

    AppLayerParserThreadCtxFree(alp_tctx);
    FLOW_DESTROY(&f);
    PASS;
}

static int DetectFrameTestMixedRules(void)
{
    /* POC tx-child frame model: rules mixing frame keywords with
     * app-layer keywords are accepted, and get both a frame inspection
     * chain and a regular (app) inspection chain. */
    DetectEngineCtx *de_ctx = DetectEngineCtxInit();
    FAIL_IF_NULL(de_ctx);

    const char *sigs[] = {
        "alert http any any -> any any (http.uri; content:\"/1\"; frame:http1.response; "
        "content:\"AAA\"; sid:1;)",
        "alert http any any -> any any (frame:http1.response; content:\"AAA\"; http.uri; "
        "content:\"/1\"; sid:2;)",
        "alert http any any -> any any (frame:http1.response; content:\"AAA\"; content:\"BBB\"; "
        "http.host; content:\"example.com\"; sid:3;)",
        NULL,
    };

    for (int i = 0; sigs[i]; i++) {
        Signature *s = DetectEngineAppendSig(de_ctx, sigs[i]);
        FAIL_IF_NULL(s);
    }

    /* the inspection chains (frame and app) are built at build time */
    FAIL_IF(SigGroupBuild(de_ctx) != 0);

    for (uint32_t i = 0; i < de_ctx->sig_array_len; i++) {
        const Signature *s = de_ctx->sig_array[i];
        if (s == NULL)
            continue;
        FAIL_IF_NULL(s->frame_inspect);
        FAIL_IF_NULL(s->app_inspect);
    }

    DetectEngineCtxFree(de_ctx);
    PASS;
}

static int DetectFrameTestMixedRulesFrameMpm(void)
{
    /* POC tx-child frame model: a mixed rule whose MPM fast pattern lands
     * in a frame buffer would only become a candidate of the frame pass
     * (which skips mixed rules) and would never be inspected - reject it
     * at load time. A mixed rule with its fast pattern in a regular
     * buffer, or without an MPM at all (tx non-prefilter candidate),
     * loads. */
    DetectEngineCtx *de_ctx = DetectEngineCtxInit();
    FAIL_IF_NULL(de_ctx);

    /* dead shapes: the only fast pattern is in the frame buffer and the
     * rule has a non-frame part that leaves it no way to be inspected: an
     * app-layer buffer (the frame pass skips rules with an inspection
     * chain), or an app-layer hook over a frame buffer the transaction
     * owns (the frame pass only walks the flow container). */
    const char *const bad[] = {
        "alert http1 any any -> any any (app-layer-state:request_line; "
        "frame:http1.response; content:\"AAA\"; sid:100;)",
        "alert http1 any any -> any any (app-layer-state:<request_line; "
        "frame:http1.response; content:\"AAA\"; sid:101;)",
        "alert http1 any any -> any any (app-layer-state:request_line; "
        "frame:http1.response; content:\"AAA\"; fast_pattern; sid:102;)",
        /* an app keyword with no content term is the other way to get a
         * non-frame part that carries no content: rejected whichever
         * container the frame buffer lives in. */
        "alert http any any -> any any (http.host; "
        "frame:http1.stream; content:\"AAA\"; sid:106;)",
        NULL,
    };

    for (int i = 0; bad[i]; i++) {
        SCLogDebug("bad sig %s", bad[i]);
        Signature *s = DetectEngineAppendSig(de_ctx, bad[i]);
        FAIL_IF_NOT_NULL(s);
    }

    /* safe shapes: fast pattern in a regular buffer (auto or explicit),
     * or no MPM at all (regular-buffer content negated: the rule is a tx
     * non-prefilter candidate, inspected on every tx visit). */
    const char *const good[] = {
        "alert http any any -> any any (http.content_type; content:\"text/html\"; "
        "frame:http1.response; content:\"POCEND1\"; sid:103;)",
        "alert http any any -> any any (http.content_type; content:\"text/html\"; "
        "fast_pattern; frame:http1.response; content:\"AAA\"; sid:104;)",
        "alert http any any -> any any (http.uri; content:! \"AAA\"; "
        "frame:http1.response; content:\"BBB\"; sid:105;)",
        /* A hook rule with no app-layer buffer is still inspected by the
         * frame pass, so it is only dead over a tx-child frame buffer: over
         * one the parser still creates in the flow container it matches the
         * way it did before the model, and must load (main's
         * tests/firewall/ruletype-firewall-imap-fetch-streaming). */
        "alert http1 any any -> any any (app-layer-state:request_line; "
        "frame:http1.stream; content:\"AAA\"; sid:107;)",
        NULL,
    };

    for (int i = 0; good[i]; i++) {
        SCLogDebug("good sig %s", good[i]);
        Signature *s = DetectEngineAppendSig(de_ctx, good[i]);
        FAIL_IF_NULL(s);
    }

    FAIL_IF(SigGroupBuild(de_ctx) != 0);

    DetectEngineCtxFree(de_ctx);
    PASS;
}
/**
 * \brief register the frame buffer of the given registered buffer name
 *        through the frame: keyword (the real registration path) and check
 *        that the name is a registered frame buffer - a typo or a stale
 *        (removed/renamed) entry fails here.
 */
static int DetectFrameTestCheckBufferName(DetectEngineCtx *de_ctx, const char *name, int *sid)
{
    const char *dot = strchr(name, '.');
    FAIL_IF_NOT(dot != NULL);
    char proto[16] = { 0 };
    strlcpy(proto, name, MIN((size_t)(dot - name) + 1, sizeof(proto)));
    char sigstr[160] = { 0 };
    /* the full registered name as the frame keyword (long form): this is
     * what registers the "<proto>.<name>" buffer the whitelist uses (the
     * short form would register under the rule proto's group name instead).
     */
    snprintf(sigstr, sizeof(sigstr),
            "alert %s any any -> any any (frame:%s; content:\"a\"; sid:%d;)", proto, name,
            (*sid)++);
    SCLogDebug("registering %s via: %s", name, sigstr);
    Signature *s = DetectEngineAppendSig(de_ctx, sigstr);
    FAIL_IF_NULL(s);
    const DetectBufferType *bt = DetectEngineBufferTypeLookupByName(de_ctx, name);
    FAIL_IF_NULL(bt);
    FAIL_IF(!bt->frame);
    return 1;
}

static int DetectFrameTestTxFramesBuffers(void)
{
    /* POC tx-child frame model: the tx-child frame buffer whitelist
     * (DetectFrameTxFramesBuffers) is what the load-time warning exempts
     * (the frame part of a mixed rule can only match frames owned by the
     * tx). Every whitelist entry is checked against the buffer registry so
     * a typo or a stale (removed/renamed) entry fails. The known-legacy
     * frame buffers are checked the other way: they must resolve and must
     * not be in the whitelist. "smb.smb3.pdu" is on the legacy side: the
     * SMB3 transform path still creates its PDU frames in the flow-level
     * container. */
    DetectEngineCtx *de_ctx = DetectEngineCtxInit();
    FAIL_IF_NULL(de_ctx);

    const char *const legacy[] = {
        "http1.stream",
        "smb.smb1.hdr",
        "smb.smb1.data",
        "smb.smb2.hdr",
        "smb.smb2.data",
        "smb.smb3.hdr",
        "smb.smb3.data",
        "smb.smb3.pdu",
        "smb.nbss.pdu",
        "smb.nbss.hdr",
        "smb.nbss.data",
    };

    int sid = 1000;
    for (const char *const *name = DetectFrameTxFramesBuffers; *name; name++) {
        SCLogDebug("tx-child: %s", *name);
        FAIL_IF_NOT(DetectFrameTestCheckBufferName(de_ctx, *name, &sid));
        FAIL_IF(!DetectFrameBufferIsTxFrames(*name));
    }
    for (size_t i = 0; i < sizeof(legacy) / sizeof(legacy[0]); i++) {
        SCLogDebug("legacy: %s", legacy[i]);
        FAIL_IF_NOT(DetectFrameTestCheckBufferName(de_ctx, legacy[i], &sid));
        FAIL_IF(DetectFrameBufferIsTxFrames(legacy[i]));
    }
    DetectEngineCtxFree(de_ctx);
    PASS;
}

static int DetectFrameTestMixedRulesLegacyWarn(void)
{
    /* POC tx-child frame model: a rule mixing frame and app-layer keywords
     * that targets a frame type still living in the flow-level container
     * loads (it is accepted, with a load-time warning) and gets both
     * inspection chains. The warning condition itself is pinned by
     * SigValidateMixedFrameLegacyWarn: one warned buffer per rule for the
     * legacy frame types, none for a tx-child frame type. (tls.data is
     * tx-child since the TLS sub-frame migration, so it no longer warns.) */
    DetectEngineCtx *de_ctx = DetectEngineCtxInit();
    FAIL_IF_NULL(de_ctx);

    const char *const sigs[] = {
        "alert tls any any -> any any (frame:tls.data; content:\"AAA\"; tls.sni; "
        "content:\"example.com\"; sid:1;)",
        "alert smb any any -> any any (frame:smb1.hdr; content:\"AAA\"; smb_named_pipe; "
        "content:\"IPC$\"; sid:2;)",
        "alert http any any -> any any (frame:http1.stream; content:\"AAA\"; http.uri; "
        "content:\"/1\"; sid:3;)",
        "alert http any any -> any any (frame:http1.response; content:\"AAA\"; "
        "http.content_type; content:\"text/html\"; sid:4;)",
        NULL,
    };

    const int expected_warn[] = { 0, 1, 1, 0 };

    for (int i = 0; sigs[i]; i++) {
        Signature *s = DetectEngineAppendSig(de_ctx, sigs[i]);
        FAIL_IF_NULL(s);
        FAIL_IF(SigValidateMixedFrameLegacyWarn(de_ctx, s) != expected_warn[i]);
    }

    /* the inspection chains (frame and app) are built at build time */
    FAIL_IF(SigGroupBuild(de_ctx) != 0);

    for (uint32_t i = 0; i < de_ctx->sig_array_len; i++) {
        const Signature *s = de_ctx->sig_array[i];
        if (s == NULL)
            continue;
        FAIL_IF_NULL(s->frame_inspect);
        FAIL_IF_NULL(s->app_inspect);
    }

    DetectEngineCtxFree(de_ctx);
    PASS;
}

static void DetectFrameRegisterTests(void)
{
    UtRegisterTest("DetectFrameTestBadRules", DetectFrameTestBadRules);
    UtRegisterTest("DetectFrameTestTxChild", DetectFrameTestTxChild);
    UtRegisterTest("DetectFrameTestDetachToFlow", DetectFrameTestDetachToFlow);
    UtRegisterTest("DetectFrameTestAttachToTx", DetectFrameTestAttachToTx);
    UtRegisterTest("DetectFrameTestTxFramesBuffers", DetectFrameTestTxFramesBuffers);
    UtRegisterTest("DetectFrameTestMixedRulesLegacyWarn", DetectFrameTestMixedRulesLegacyWarn);
    UtRegisterTest("DetectFrameTestMixedRules", DetectFrameTestMixedRules);
    UtRegisterTest("DetectFrameTestMixedRulesFrameMpm", DetectFrameTestMixedRulesFrameMpm);
}
#endif

/**
 * \brief Registration function for keyword: ja3_hash
 */
void DetectFrameRegister(void)
{
    sigmatch_table[DETECT_FRAME].name = "frame";
    sigmatch_table[DETECT_FRAME].desc = "sticky buffer for inspecting app-layer frames";
    sigmatch_table[DETECT_FRAME].Setup = DetectFrameSetup;
    sigmatch_table[DETECT_FRAME].flags = SIGMATCH_INFO_STICKY_BUFFER;
#ifdef UNITTESTS
    sigmatch_table[DETECT_FRAME].RegisterTests = DetectFrameRegisterTests;
#endif
}
