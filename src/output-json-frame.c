/* Copyright (C) 2013-2021 Open Information Security Foundation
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
 * Logs frames in JSON format.
 *
 */

#include "suricata-common.h"
#include "detect.h"
#include "flow.h"
#include "conf.h"

#include "threads.h"
#include "tm-threads.h"
#include "threadvars.h"
#include "util-debug.h"

#include "util-logopenfile.h"
#include "util-misc.h"
#include "util-unittest-helper.h"

#include "detect-parse.h"
#include "detect-engine.h"
#include "detect-engine-mpm.h"
#include "detect-reference.h"
#include "detect-metadata.h"
#include "app-layer-parser.h"
#include "app-layer-frames.h"
#include "app-layer-dnp3.h"
#include "app-layer-htp.h"
#include "app-layer-htp-xff.h"
#include "app-layer-ftp.h"
#include "util-classification-config.h"
#include "stream-tcp.h"

#include "output.h"
#include "output-json.h"
#include "output-json-frame.h"

#include "util-byte.h"
#include "util-privs.h"
#include "util-print.h"
#include "util-proto-name.h"
#include "util-buffer.h"
#include "util-validate.h"

#define MODULE_NAME "JsonFrameLog"

typedef struct FrameJsonOutputCtx_ {
    LogFileCtx *file_ctx;
    uint16_t flags;
    uint32_t payload_buffer_size;
    OutputJsonCtx *eve_ctx;
} FrameJsonOutputCtx;

typedef struct JsonFrameLogThread_ {
    MemBuffer *payload_buffer;
    FrameJsonOutputCtx *json_output_ctx;
    OutputJsonThreadCtx *ctx;
} JsonFrameLogThread;

#if 0 // TODO see if this is useful in some way
static inline bool NeedsAsHex(uint8_t c)
{
    if (!isprint(c))
        return true;

    switch (c) {
        case '/':
        case ';':
        case ':':
        case '\\':
        case ' ':
        case '|':
        case '"':
        case '`':
        case '\'':
            return true;
    }
    return false;
}

static void PayloadAsHex(const uint8_t *data, uint32_t data_len, char *str, size_t str_len)
{
    bool hex = false;
    for (uint32_t i = 0; i < data_len; i++) {
        if (NeedsAsHex(data[i])) {
            char hex_str[4];
            snprintf(hex_str, sizeof(hex_str), "%s%02X", !hex ? "|" : " ", data[i]);
            strlcat(str, hex_str, str_len);
            hex = true;
        } else {
            char p_str[3];
            snprintf(p_str, sizeof(p_str), "%s%c", hex ? "|" : "", data[i]);
            strlcat(str, p_str, str_len);
            hex = false;
        }
    }
    if (hex) {
        strlcat(str, "|", str_len);
    }
}
#endif

struct FrameJsonStreamDataCallbackData {
    MemBuffer *payload;
    const Frame *frame;
    uint64_t last_re; /**< used to detect gaps */
};

static int FrameJsonStreamDataCallback(
        void *cb_data, const uint8_t *input, const uint32_t input_len, const uint64_t input_offset)
{
    struct FrameJsonStreamDataCallbackData *cbd = cb_data;
    const Frame *frame = cbd->frame;

    uint32_t write_size = input_len;
    int done = 0;

    if (frame->len >= 0) {
        const uint64_t data_re = input_offset + input_len;
        const uint64_t frame_re = frame->offset + (uint64_t)frame->len;

        /* data entirely after frame, we're done */
        if (input_offset >= frame_re) {
            return 1;
        }
        /* make sure to only log data belonging to the frame */
        if (data_re >= frame_re) {
            const uint64_t to_write = frame_re - input_offset;
            if (to_write < (uint64_t)write_size) {
                write_size = (uint32_t)to_write;
            }
            done = 1;
        }
    }
    if (input_offset > cbd->last_re) {
        MemBufferWriteString(
                cbd->payload, "[%" PRIu64 " bytes missing]", input_offset - cbd->last_re);
    }

    if (write_size > 0) {
        uint32_t written = MemBufferWriteRaw(cbd->payload, input, write_size);
        if (written < write_size)
            done = 1;
    }
    cbd->last_re = input_offset + write_size;
    return done;
}

/** \internal
 *  \brief try to log frame's stream data into payload/payload_printable
 */
static void FrameAddPayloadTCP(Flow *f, const TcpSession *ssn, const TcpStream *stream,
        const Frame *frame, SCJsonBuilder *jb, MemBuffer *buffer)
{
    MemBufferReset(buffer);

    /* consider all data, ACK'd and non-ACK'd */
    const uint64_t stream_data_re = StreamDataRightEdge(stream, true);
    bool complete = false;
    if (frame->len >= 0 && frame->offset + (uint64_t)frame->len <= stream_data_re) {
        complete = true;
    }

    struct FrameJsonStreamDataCallbackData cbd = {
        .payload = buffer, .frame = frame, .last_re = frame->offset
    };
    uint64_t unused = 0;
    StreamReassembleLog(
            ssn, stream, FrameJsonStreamDataCallback, &cbd, frame->offset, &unused, false);
    /* if we have all data, but didn't log until the end of the frame, we have a gap at the
     * end of the frame
     * TODO what about not logging due to buffer full? */
    if (complete && frame->len >= 0 && cbd.last_re < frame->offset + (uint64_t)frame->len) {
        MemBufferWriteString(cbd.payload, "[%" PRIu64 " bytes missing]",
                (frame->offset + (uint64_t)frame->len) - cbd.last_re);
    }

    if (cbd.payload->offset) {
        SCJbSetBase64(jb, "payload", cbd.payload->buffer, cbd.payload->offset);
        SCJbSetPrintAsciiString(jb, "payload_printable", cbd.payload->buffer, cbd.payload->offset);
        SCJbSetBool(jb, "complete", complete);
    }
}

static void FrameAddPayloadUDP(SCJsonBuilder *js, const Packet *p, const Frame *frame)
{
    DEBUG_VALIDATE_BUG_ON(frame->offset >= p->payload_len);
    if (frame->offset >= p->payload_len)
        return;

    uint32_t frame_len;
    if (frame->len == -1) {
        frame_len = (uint32_t)(p->payload_len - frame->offset);
    } else {
        frame_len = (uint32_t)frame->len;
    }
    if (frame->offset + frame_len > p->payload_len) {
        frame_len = (uint32_t)(p->payload_len - frame->offset);
        JB_SET_FALSE(js, "complete");
    } else {
        JB_SET_TRUE(js, "complete");
    }
    const uint8_t *data = p->payload + frame->offset;
    const uint32_t data_len = frame_len;

    const uint32_t log_data_len = MIN(data_len, 256);
    SCJbSetBase64(js, "payload", data, log_data_len);

    SCJbSetPrintAsciiString(js, "payload_printable", data, log_data_len);
}

// TODO separate between stream_offset and frame_offset
/** \brief log a single frame
 *  \note ipproto argument is passed to assist static code analyzers
 */
void FrameJsonLogOneFrame(const uint8_t ipproto, const Frame *frame, const uint8_t dir, Flow *f,
        const TcpStream *stream, const Packet *p, SCJsonBuilder *jb, MemBuffer *buffer)
{
    DEBUG_VALIDATE_BUG_ON(ipproto != p->proto);
    DEBUG_VALIDATE_BUG_ON(ipproto != f->proto);

    SCJbOpenObject(jb, "frame");
    if (frame->type == FRAME_STREAM_TYPE) {
        SCJbSetString(jb, "type", "stream");
    } else {
        SCJbSetString(jb, "type", AppLayerParserGetFrameNameById(ipproto, f->alproto, frame->type));
    }
    SCJbSetUint(jb, "id", frame->id);
    /* the frame's container direction, not the packet's: a mixed rule's frame
     * part may have matched a frame in the other direction's container (the
     * frame id and stream are resolved there), so the packet's direction would
     * contradict them. The frame-log callers pass the packet's direction, which
     * always matches their container. */
    SCJbSetString(jb, "direction", dir == 0 ? "toserver" : "toclient");

    if (ipproto == IPPROTO_TCP) {
        DEBUG_VALIDATE_BUG_ON(stream == NULL);
        SCJbSetUint(jb, "stream_offset", frame->offset);

        if (frame->len < 0) {
            uint64_t usable = StreamTcpGetUsable(stream, true);
            uint64_t len = usable - frame->offset;
            SCJbSetUint(jb, "length", len);
        } else {
            SCJbSetUint(jb, "length", frame->len);
        }
        FrameAddPayloadTCP(f, f->protoctx, stream, frame, jb, buffer);
    } else {
        SCJbSetUint(jb, "length", frame->len);
        FrameAddPayloadUDP(jb, p, frame);
    }
    if (frame->flags & FRAME_FLAG_TX_ID_SET) {
        SCJbSetUint(jb, "tx_id", frame->tx_id);
    }
    SCJbClose(jb);
}

static void FrameJsonLogUdpFrames(
        ThreadVars *tv, JsonFrameLogThread *aft, const Packet *p, Flow *f, Frames *frames)
{
    FrameJsonOutputCtx *json_output_ctx = aft->json_output_ctx;

    /* Logs every unlogged frame in these containers with the current packet's
     * payload bytes. Safe because every UDP tx-child frame is logged by the
     * datagram that created it: FRAME_FLAG_LOGGED is set before any later
     * datagram's walk can reach it. A frame still unlogged at a later datagram
     * (e.g. frame logging enabled after it was created) would be logged with
     * the wrong payload - bound the walk to this packet's txes if that can
     * happen. */

    for (uint32_t idx = 0; idx < frames->cnt; idx++) {
        Frame *frame = FrameGetByIndex(frames, idx);
        if (frame == NULL || frame->flags & FRAME_FLAG_LOGGED)
            continue;

        /* First initialize the address info (5-tuple). */
        JsonAddrInfo addr = json_addr_info_zero;
        JsonAddrInfoInit(p, LOG_DIR_PACKET, &addr, &json_output_ctx->eve_ctx->cfg);

        SCJsonBuilder *jb =
                CreateEveHeader(p, LOG_DIR_PACKET, "frame", &addr, json_output_ctx->eve_ctx);
        if (unlikely(jb == NULL))
            return;

        SCJbSetString(jb, "app_proto", AppProtoToString(f->alproto));
        FrameJsonLogOneFrame(IPPROTO_UDP, frame, PKT_IS_TOSERVER(p) ? 0 : 1, p->flow, NULL, p, jb,
                aft->payload_buffer);
        OutputJsonBuilderBuffer(tv, p, p->flow, jb, aft->ctx);
        SCJbFree(jb);
        frame->flags |= FRAME_FLAG_LOGGED;
    }
}

static int FrameJsonUdp(ThreadVars *tv, JsonFrameLogThread *aft, const Packet *p, Flow *f,
        FramesContainer *frames_container)
{
    /* Legacy flow container (may be absent when only tx-owned frames exist). */
    if (frames_container != NULL) {
        Frames *frames;
        if (PKT_IS_TOSERVER(p)) {
            frames = &frames_container->toserver;
        } else {
            frames = &frames_container->toclient;
        }
        FrameJsonLogUdpFrames(tv, aft, p, f, frames);
    }

    /* tx-child frame model: frames owned by a tx (per datagram for UDP).
     * The legacy container is empty for tx-child parsers (DNS), so walk the
     * live tx containers as well. */
    if (f->alstate == NULL || f->alproto == ALPROTO_UNKNOWN)
        return TM_ECODE_OK;
    AppLayerGetTxIteratorFunc IterFunc = AppLayerGetTxIterator(f->proto, f->alproto);
    if (IterFunc == NULL)
        return TM_ECODE_OK;
    const uint64_t total_txs = AppLayerParserGetTxCnt(f, f->alstate);
    uint64_t tx_id_min = 0;
    AppLayerGetTxIterState state = { 0 };
    while (1) {
        AppLayerGetTxIterTuple ires =
                IterFunc(f->proto, f->alproto, f->alstate, tx_id_min, total_txs, &state);
        if (ires.tx_ptr == NULL)
            break;
        tx_id_min = ires.tx_id + 1;
        AppLayerTxData *txd = AppLayerParserGetTxData(f->proto, f->alproto, ires.tx_ptr);
        if (txd == NULL || txd->frames == NULL)
            continue;
        const Frames *txframes =
                PKT_IS_TOSERVER(p) ? &txd->frames->toserver : &txd->frames->toclient;
        FrameJsonLogUdpFrames(tv, aft, p, f, (Frames *)txframes);
    }
    return TM_ECODE_OK;
}

/**
 * \brief log all unlogged frames from a frames container.
 *  Used for both the legacy flow frames container and tx-owned frames
 *  containers (tx-child frame model).
 */
static void FrameJsonLogFrames(ThreadVars *tv, JsonFrameLogThread *aft, const Packet *p, Flow *f,
        const Frames *frames, const TcpStream *stream, const bool eof)
{
    for (uint32_t idx = 0; idx < frames->cnt; idx++) {
        Frame *frame = (Frame *)FrameGetByIndex((Frames *)frames, idx);
        if (frame == NULL || (frame->flags & FRAME_FLAG_LOGGED))
            continue;

        /* frame offsets are absolute since b43dc5a64, so the stream base
         * offset must not be added here: the window would come out short once
         * the stream released data, and frames would be pruned unlogged. */
        int64_t abs_offset = (int64_t)frame->offset;
        int64_t win = STREAM_APP_PROGRESS(stream) - abs_offset;

        /* skip frame if threshold not yet reached, esp if frame length is
         * still unknown. */
        if (!eof && ((frame->len == -1) || (win < frame->len)) && win < 2500) {
            SCLogDebug("frame id %" PRIi64 " len %" PRIi64 ", win %" PRIi64 ", skipping logging",
                    frame->id, frame->len, win);
            continue;
        }

        /* First initialize the address info (5-tuple). */
        JsonAddrInfo addr = json_addr_info_zero;
        JsonAddrInfoInit(p, LOG_DIR_PACKET, &addr, &aft->json_output_ctx->eve_ctx->cfg);

        SCJsonBuilder *jb =
                CreateEveHeader(p, LOG_DIR_PACKET, "frame", &addr, aft->json_output_ctx->eve_ctx);
        if (unlikely(jb == NULL))
            return;

        SCJbSetString(jb, "app_proto", AppProtoToString(f->alproto));
        FrameJsonLogOneFrame(IPPROTO_TCP, frame, PKT_IS_TOSERVER(p) ? 0 : 1, f, stream, p, jb,
                aft->payload_buffer);
        OutputJsonBuilderBuffer(tv, p, f, jb, aft->ctx);
        SCJbFree(jb);
        frame->flags |= FRAME_FLAG_LOGGED;
    }
}

static int FrameJson(ThreadVars *tv, JsonFrameLogThread *aft, const Packet *p)
{
    DEBUG_VALIDATE_BUG_ON(p->flow == NULL);

    FramesContainer *frames_container = AppLayerFramesGetContainer(p->flow);
    if (frames_container == NULL && p->flow->alstate == NULL)
        return TM_ECODE_OK;

    if (p->proto == IPPROTO_UDP) {
        /* Legacy container plus tx-owned frames (per datagram). The legacy
         * container is the source for UDP logging of legacy (flow-owned)
         * frames; tx-child parsers (DNS) log their PDU frames from the tx
         * containers. */
        if (frames_container == NULL && p->flow->alstate == NULL)
            return TM_ECODE_OK;
        return FrameJsonUdp(tv, aft, p, p->flow, frames_container);
    }

    DEBUG_VALIDATE_BUG_ON(p->proto != IPPROTO_TCP);
    /* Mirror the AlertAddFrame guard: a TCP flow with an alstate but no
     * TcpSession cannot log stream frames. */
    if (p->flow->protoctx == NULL)
        return TM_ECODE_OK;

    /* TODO can we set these EOF flags once per packet? We have them in detect, tx, file, filedata,
     * etc */
    const bool last_pseudo = (p->flowflags & FLOW_PKT_LAST_PSEUDO) != 0;
    TcpSession *ssn = p->flow->protoctx;
    bool eof = (ssn->flags & STREAMTCP_FLAG_APP_LAYER_DISABLED);
    TcpStream *stream;
    if (PKT_IS_TOSERVER(p)) {
        stream = &ssn->client;
        SCLogDebug("TOSERVER base %" PRIu64 ", app %" PRIu64, STREAM_BASE_OFFSET(stream),
                STREAM_APP_PROGRESS(stream));
        eof |= SCAppLayerParserStateIssetFlag(p->flow->alparser, APP_LAYER_PARSER_EOF_TS) != 0;
    } else {
        stream = &ssn->server;
        eof |= SCAppLayerParserStateIssetFlag(p->flow->alparser, APP_LAYER_PARSER_EOF_TC) != 0;
    }
    eof |= last_pseudo;
    SCLogDebug("eof %s", eof ? "true" : "false");

    if (frames_container != NULL) {
        const Frames *frames =
                PKT_IS_TOSERVER(p) ? &frames_container->toserver : &frames_container->toclient;
        FrameJsonLogFrames(tv, aft, p, p->flow, frames, stream, eof);
    }

    /* tx-child frame model: frames owned by a tx */
    if (p->flow->alstate == NULL || p->flow->alproto == ALPROTO_UNKNOWN)
        return TM_ECODE_OK;
    AppLayerGetTxIteratorFunc IterFunc = AppLayerGetTxIterator(p->flow->proto, p->flow->alproto);
    if (IterFunc == NULL)
        return TM_ECODE_OK;

    const uint64_t total_txs = AppLayerParserGetTxCnt(p->flow, p->flow->alstate);
    uint64_t tx_id_min = 0;
    AppLayerGetTxIterState state = { 0 };
    while (1) {
        AppLayerGetTxIterTuple ires = IterFunc(
                p->flow->proto, p->flow->alproto, p->flow->alstate, tx_id_min, total_txs, &state);
        if (ires.tx_ptr == NULL)
            break;
        tx_id_min = ires.tx_id + 1;

        AppLayerTxData *txd =
                AppLayerParserGetTxData(p->flow->proto, p->flow->alproto, ires.tx_ptr);
        if (txd == NULL || txd->frames == NULL)
            continue;
        const Frames *frames = PKT_IS_TOSERVER(p) ? &txd->frames->toserver : &txd->frames->toclient;
        FrameJsonLogFrames(tv, aft, p, p->flow, frames, stream, eof);
    }
    return TM_ECODE_OK;
}

static int JsonFrameLogger(ThreadVars *tv, void *thread_data, const Packet *p)
{
    JsonFrameLogThread *aft = thread_data;
    return FrameJson(tv, aft, p);
}

static bool JsonFrameLogCondition(ThreadVars *tv, void *thread_data, const Packet *p)
{
    if (p->flow == NULL || p->flow->alproto == ALPROTO_UNKNOWN)
        return false;

    if ((p->proto == IPPROTO_TCP || p->proto == IPPROTO_UDP) && p->flow->alparser != NULL) {
        if (p->proto == IPPROTO_TCP) {
            if ((PKT_IS_PSEUDOPKT(p) || (p->flow->flags & FLOW_TS_APP_UPDATED)) &&
                    PKT_IS_TOSERVER(p)) {
                // fallthrough
            } else if ((PKT_IS_PSEUDOPKT(p) || (p->flow->flags & FLOW_TC_APP_UPDATED)) &&
                       PKT_IS_TOCLIENT(p)) {
                // fallthrough
            } else {
                return false;
            }
        }

        FramesContainer *frames_container = AppLayerFramesGetContainer(p->flow);
        if (frames_container != NULL) {
            Frames *frames;
            if (PKT_IS_TOSERVER(p)) {
                frames = &frames_container->toserver;
            } else {
                frames = &frames_container->toclient;
            }
            if (frames->cnt != 0)
                return true;
        }

        /* tx-child frame model: frames owned by a tx (per datagram for UDP;
         * the legacy container is empty for tx-child parsers like DNS). */
        if (p->flow->alstate == NULL || p->flow->alproto == ALPROTO_UNKNOWN)
            return false;
        AppLayerGetTxIteratorFunc IterFunc =
                AppLayerGetTxIterator(p->flow->proto, p->flow->alproto);
        if (IterFunc == NULL)
            return false;
        const uint64_t total_txs = AppLayerParserGetTxCnt(p->flow, p->flow->alstate);
        uint64_t tx_id_min = 0;
        AppLayerGetTxIterState state = { 0 };
        while (1) {
            AppLayerGetTxIterTuple ires = IterFunc(p->flow->proto, p->flow->alproto,
                    p->flow->alstate, tx_id_min, total_txs, &state);
            if (ires.tx_ptr == NULL)
                break;
            tx_id_min = ires.tx_id + 1;
            AppLayerTxData *txd =
                    AppLayerParserGetTxData(p->flow->proto, p->flow->alproto, ires.tx_ptr);
            if (txd == NULL || txd->frames == NULL)
                continue;
            const Frames *txframes =
                    PKT_IS_TOSERVER(p) ? &txd->frames->toserver : &txd->frames->toclient;
            if (txframes->cnt != 0)
                return true;
        }
        return false;
    }
    return false;
}

static TmEcode JsonFrameLogThreadInit(ThreadVars *t, const void *initdata, void **data)
{
    JsonFrameLogThread *aft = SCCalloc(1, sizeof(JsonFrameLogThread));
    if (unlikely(aft == NULL))
        return TM_ECODE_FAILED;

    if (initdata == NULL) {
        SCLogDebug("Error getting context for EveLogFrame.  \"initdata\" argument NULL");
        goto error_exit;
    }

    /** Use the Output Context (file pointer and mutex) */
    FrameJsonOutputCtx *json_output_ctx = ((OutputCtx *)initdata)->data;

    aft->payload_buffer = MemBufferCreateNew(json_output_ctx->payload_buffer_size);
    if (aft->payload_buffer == NULL) {
        goto error_exit;
    }
    aft->ctx = CreateEveThreadCtx(t, json_output_ctx->eve_ctx);
    if (!aft->ctx) {
        goto error_exit;
    }

    aft->json_output_ctx = json_output_ctx;

    *data = (void *)aft;
    return TM_ECODE_OK;

error_exit:
    if (aft->payload_buffer != NULL) {
        MemBufferFree(aft->payload_buffer);
    }
    SCFree(aft);
    return TM_ECODE_FAILED;
}

static TmEcode JsonFrameLogThreadDeinit(ThreadVars *t, void *data)
{
    JsonFrameLogThread *aft = (JsonFrameLogThread *)data;
    if (aft == NULL) {
        return TM_ECODE_OK;
    }

    MemBufferFree(aft->payload_buffer);
    FreeEveThreadCtx(aft->ctx);

    /* clear memory */
    memset(aft, 0, sizeof(JsonFrameLogThread));

    SCFree(aft);
    return TM_ECODE_OK;
}

static void JsonFrameLogDeInitCtxSub(OutputCtx *output_ctx)
{
    SCLogDebug("cleaning up sub output_ctx %p", output_ctx);

    FrameJsonOutputCtx *json_output_ctx = (FrameJsonOutputCtx *)output_ctx->data;

    if (json_output_ctx != NULL) {
        SCFree(json_output_ctx);
    }
    SCFree(output_ctx);
}

/**
 * \brief Create a new LogFileCtx for "fast" output style.
 * \param conf The configuration node for this output.
 * \return A LogFileCtx pointer on success, NULL on failure.
 */
static OutputInitResult JsonFrameLogInitCtxSub(SCConfNode *conf, OutputCtx *parent_ctx)
{
    OutputInitResult result = { NULL, false };
    OutputJsonCtx *ajt = parent_ctx->data;
    FrameJsonOutputCtx *json_output_ctx = NULL;

    OutputCtx *output_ctx = SCCalloc(1, sizeof(OutputCtx));
    if (unlikely(output_ctx == NULL))
        return result;

    json_output_ctx = SCCalloc(1, sizeof(FrameJsonOutputCtx));
    if (unlikely(json_output_ctx == NULL)) {
        goto error;
    }

    uint32_t payload_buffer_size = 4096;
    if (conf != NULL) {
        const char *payload_buffer_value = SCConfNodeLookupChildValue(conf, "payload-buffer-size");
        if (payload_buffer_value != NULL) {
            uint32_t value;
            if (ParseSizeStringU32(payload_buffer_value, &value) < 0) {
                SCLogError("Error parsing payload-buffer-size \"%s\"", payload_buffer_value);
                goto error;
            } else if (value == 0) {
                // you should not ask for payload if you want 0 of it
                SCLogError("Error payload-buffer-size should not be 0");
                goto error;
            }
            payload_buffer_size = value;
        }
    }

    json_output_ctx->file_ctx = ajt->file_ctx;
    json_output_ctx->eve_ctx = ajt;
    json_output_ctx->payload_buffer_size = payload_buffer_size;

    output_ctx->data = json_output_ctx;
    output_ctx->DeInit = JsonFrameLogDeInitCtxSub;

    FrameConfigEnableAll();

    result.ctx = output_ctx;
    result.ok = true;
    return result;

error:
    if (json_output_ctx != NULL) {
        SCFree(json_output_ctx);
    }
    if (output_ctx != NULL) {
        SCFree(output_ctx);
    }

    return result;
}

void JsonFrameLogRegister(void)
{
    OutputPacketLoggerFunctions output_logger_functions = {
        .LogFunc = JsonFrameLogger,
        .ConditionFunc = JsonFrameLogCondition,
        .ThreadInitFunc = JsonFrameLogThreadInit,
        .ThreadDeinitFunc = JsonFrameLogThreadDeinit,
        .ThreadExitPrintStatsFunc = NULL,
    };
    OutputRegisterPacketSubModule(LOGGER_JSON_FRAME, "eve-log", MODULE_NAME, "eve-log.frame",
            JsonFrameLogInitCtxSub, &output_logger_functions);
}
