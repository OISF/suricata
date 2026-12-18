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
 * \author Victor Julien <victor@inliniac.net>
 *
 */

#include "suricata-common.h"
#include "threads.h"
#include "decode.h"

#include "detect.h"
#include "detect-parse.h"

#include "detect-engine.h"
#include "detect-engine-buffer.h"
#include "detect-engine-mpm.h"
#include "detect-engine-state.h"
#include "detect-engine-prefilter.h"
#include "detect-engine-content-inspection.h"
#include "detect-engine-file.h"
#include "detect-file-data.h"

#include "app-layer.h"
#include "app-layer-parser.h"
#include "app-layer-htp.h"
#include "app-layer-smtp.h"

#include "flow.h"
#include "flow-var.h"
#include "flow-util.h"

#include "util-debug.h"
#include "util-spm-bm.h"
#include "util-unittest-helper.h"
#include "util-file-decompression.h"
#include "util-profiling.h"
#include "util-prefilter.h"
#include "counters.h"
#include "conf.h"
#include "util-misc.h"
#ifdef BUILD_HYPERSCAN
#include "util-mpm-hs-core.h"
#endif

static int DetectFiledataSetup (DetectEngineCtx *, Signature *, const char *);
#ifdef UNITTESTS
static void DetectFiledataRegisterTests(void);
#endif
static void DetectFiledataSetupCallback(
        const DetectEngineCtx *de_ctx, Signature *s, const DetectBufferType *map);

/* file API */
int PrefilterMpmFiledataRegister(DetectEngineCtx *de_ctx, SigGroupHead *sgh, MpmCtx *mpm_ctx,
        const DetectBufferMpmRegistry *mpm_reg, int list_id);

// file protocols with common file handling
typedef struct {
    int direction;
    AppProto alproto;
    uint8_t progress_ts;
    uint8_t sub_state_ts;
    uint8_t progress_tc;
    uint8_t sub_state_tc;
} DetectFileHandlerProtocol;

/* Table with all filehandler registrations */
DetectFileHandlerTableElmt filehandler_table[DETECT_TBLSIZE_STATIC];

#define ALPROTO_WITHFILES_MAX 16

// file protocols with common file handling
DetectFileHandlerProtocol al_protocols[ALPROTO_WITHFILES_MAX] = {
    { .alproto = ALPROTO_NFS, .direction = SIG_FLAG_TOSERVER | SIG_FLAG_TOCLIENT },
    { .alproto = ALPROTO_SMB, .direction = SIG_FLAG_TOSERVER | SIG_FLAG_TOCLIENT },
    { .alproto = ALPROTO_FTP, .direction = SIG_FLAG_TOSERVER | SIG_FLAG_TOCLIENT },
    { .alproto = ALPROTO_FTPDATA, .direction = SIG_FLAG_TOSERVER | SIG_FLAG_TOCLIENT },
    { .alproto = ALPROTO_HTTP1,
            .direction = SIG_FLAG_TOSERVER | SIG_FLAG_TOCLIENT,
            .progress_tc = HTP_RESPONSE_PROGRESS_BODY,
            .progress_ts = HTP_REQUEST_PROGRESS_BODY },
    {
            .alproto = ALPROTO_HTTP2,
            .direction = SIG_FLAG_TOSERVER | SIG_FLAG_TOCLIENT,
            .progress_tc = HTTP2ProgData,
            .sub_state_tc = HTTP2TxTypeStream,
            .progress_ts = HTTP2ProgData,
            .sub_state_ts = HTTP2TxTypeStream,
    },
    { .alproto = ALPROTO_SMTP, .direction = SIG_FLAG_TOSERVER, .progress_ts = SMTP_REQUEST_DATA },
    { .alproto = ALPROTO_UNKNOWN }
};

void DetectFileRegisterProto(
        AppProto alproto, int direction, uint8_t progress_tc, uint8_t progress_ts)
{
    size_t i = 0;
    while (i < ALPROTO_WITHFILES_MAX && al_protocols[i].alproto != ALPROTO_UNKNOWN) {
        i++;
    }
    if (i == ALPROTO_WITHFILES_MAX) {
        return;
    }
    al_protocols[i].alproto = alproto;
    al_protocols[i].direction = direction;
    al_protocols[i].progress_tc = progress_tc;
    al_protocols[i].progress_ts = progress_ts;
    if (i + 1 < ALPROTO_WITHFILES_MAX) {
        al_protocols[i + 1].alproto = ALPROTO_UNKNOWN;
    }
}

void DetectFileRegisterFileProtocols(DetectFileHandlerTableElmt *reg)
{
    for (size_t i = 0; i < g_alproto_max; i++) {
        DetectFileHandlerProtocol *p = &al_protocols[i];
        if (p->alproto == ALPROTO_UNKNOWN) {
            break;
        }
        int direction =
                p->direction == 0 ? (int)(SIG_FLAG_TOSERVER | SIG_FLAG_TOCLIENT) : p->direction;

        if (direction & SIG_FLAG_TOCLIENT) {
            DetectAppLayerMpmRegisterSubState(reg->name, SIG_FLAG_TOCLIENT, reg->priority,
                    reg->PrefilterFn, NULL, p->alproto, p->sub_state_tc, p->progress_tc);
            DetectAppLayerInspectEngineRegisterSubState(reg->name, p->alproto, SIG_FLAG_TOCLIENT,
                    p->sub_state_tc, p->progress_tc, reg->Callback, NULL);
        }
        if (direction & SIG_FLAG_TOSERVER) {
            DetectAppLayerMpmRegisterSubState(reg->name, SIG_FLAG_TOSERVER, reg->priority,
                    reg->PrefilterFn, NULL, p->alproto, p->sub_state_ts, p->progress_ts);
            DetectAppLayerInspectEngineRegisterSubState(reg->name, p->alproto, SIG_FLAG_TOSERVER,
                    p->sub_state_ts, p->progress_ts, reg->Callback, NULL);
        }
    }
}

/**
 * \brief Registration function for keyword: file_data
 */
void DetectFiledataRegister(void)
{
    sigmatch_table[DETECT_FILE_DATA].name = "file.data";
    sigmatch_table[DETECT_FILE_DATA].alias = "file_data";
    sigmatch_table[DETECT_FILE_DATA].desc = "make content keywords match on file data";
    sigmatch_table[DETECT_FILE_DATA].url = "/rules/file-keywords.html#file-data";
    sigmatch_table[DETECT_FILE_DATA].Setup = DetectFiledataSetup;
#ifdef UNITTESTS
    sigmatch_table[DETECT_FILE_DATA].RegisterTests = DetectFiledataRegisterTests;
#endif
    sigmatch_table[DETECT_FILE_DATA].flags =
            SIGMATCH_OPTIONAL_OPT | SIGMATCH_SUPPORT_DIR | SIGMATCH_INFO_MULTI_BUFFER;

    filehandler_table[DETECT_FILE_DATA].name = "file_data";
    filehandler_table[DETECT_FILE_DATA].priority = 2;
    filehandler_table[DETECT_FILE_DATA].PrefilterFn = PrefilterMpmFiledataRegister;
    filehandler_table[DETECT_FILE_DATA].Callback = DetectEngineInspectFiledata;

    DetectBufferTypeRegisterSetupCallback("file_data", DetectFiledataSetupCallback);

    DetectBufferTypeSetDescriptionByName("file_data", "data from tracked files");
    DetectBufferTypeSupportsMultiInstance("file_data");
}

static void SetupDetectEngineConfig(DetectEngineCtx *de_ctx) {
    if (de_ctx->filedata_config)
        return;

    de_ctx->filedata_config = SCMalloc(g_alproto_max * sizeof(DetectFileDataCfg));
    if (unlikely(de_ctx->filedata_config == NULL))
        return;
    /* initialize default */
    for (AppProto i = 0; i < g_alproto_max; i++) {
        de_ctx->filedata_config[i].content_limit = FILEDATA_CONTENT_LIMIT;
        de_ctx->filedata_config[i].content_inspect_min_size = FILEDATA_CONTENT_INSPECT_MIN_SIZE;
    }

    /* add protocol specific settings here */

    /* help scan-build understand the protocol specific logic is within the array bounds. */
    DEBUG_VALIDATE_BUG_ON(ALPROTO_SMTP >= g_alproto_max);

    /* SMTP */
    de_ctx->filedata_config[ALPROTO_SMTP].content_limit = smtp_config.content_limit;
    de_ctx->filedata_config[ALPROTO_SMTP].content_inspect_min_size =
            smtp_config.content_inspect_min_size;
}

/**
 * \brief this function is used to parse filedata options
 * \brief into the current signature
 *
 * \param de_ctx pointer to the Detection Engine Context
 * \param s pointer to the Current Signature
 * \param str pointer to the user provided "filestore" option
 *
 * \retval 0 on Success
 * \retval -1 on Failure
 */
static int DetectFiledataSetup (DetectEngineCtx *de_ctx, Signature *s, const char *str)
{
    SCEnter();

    if (s->alproto != ALPROTO_UNKNOWN && !AppLayerParserSupportsFiles(IPPROTO_TCP, s->alproto) &&
            !AppLayerParserSupportsFiles(IPPROTO_UDP, s->alproto)) {
        SCLogError("The 'file_data' keyword cannot be used with protocol %s",
                AppLayerGetProtoName(s->alproto));
        return -1;
    }

    if (s->alproto == ALPROTO_SMTP && (s->init_data->init_flags & SIG_FLAG_INIT_FLOW) &&
        !(s->flags & SIG_FLAG_TOSERVER) && (s->flags & SIG_FLAG_TOCLIENT)) {
        SCLogError("The 'file-data' keyword cannot be used with SMTP flow:to_client or "
                   "flow:from_server.");
        return -1;
    }

    if (SCDetectBufferSetActiveList(de_ctx, s, DetectBufferTypeGetByName("file_data")) < 0)
        return -1;

    s->init_data->init_flags |= SIG_FLAG_INIT_FILEDATA;
    if ((s->init_data->init_flags & SIG_FLAG_INIT_FORCE_TOCLIENT) == 0) {
        // we cannot use a transactional rule with a fast pattern to client and this
        if (s->init_data->init_flags & SIG_FLAG_INIT_TXDIR_FAST_TOCLIENT) {
            SCLogError("fast_pattern cannot be used on to_client keyword for "
                       "transactional rule with a streaming buffer to server %u",
                    s->id);
            return -1;
        }
        s->init_data->init_flags |= SIG_FLAG_INIT_TXDIR_STREAMING_TOSERVER;
    }

    SetupDetectEngineConfig(de_ctx);
    return 0;
}

static void DetectFiledataSetupCallback(
        const DetectEngineCtx *de_ctx, Signature *s, const DetectBufferType *map)
{
    if (s->alproto == ALPROTO_HTTP1 || s->alproto == ALPROTO_UNKNOWN ||
            s->alproto == ALPROTO_HTTP) {
        AppLayerHtpEnableResponseBodyCallback();
    }

    /* server body needs to be inspected in sync with stream if possible */
    s->init_data->init_flags |= SIG_FLAG_INIT_NEED_FLUSH;

    SCLogDebug("callback invoked by %u", s->id);
}

/* common */

static void PrefilterMpmFiledataFree(void *ptr)
{
    SCFree(ptr);
}

/* file API based inspection */

static inline InspectionBuffer *FiledataWithXformsGetDataCallback(DetectEngineThreadCtx *det_ctx,
        const DetectEngineTransforms *transforms, const int list_id, int local_file_id,
        InspectionBuffer *base_buffer)
{
    InspectionBuffer *buffer = InspectionBufferMultipleForListGet(det_ctx, list_id, local_file_id);
    if (buffer == NULL) {
        SCLogDebug("list_id: %d: no buffer", list_id);
        return NULL;
    }
    if (buffer->initialized) {
        SCLogDebug("list_id: %d: returning %p", list_id, buffer);
        return buffer;
    }

    buffer->inspect_offset = base_buffer->inspect_offset;
    InspectionBufferSetupMulti(
            det_ctx, buffer, transforms, base_buffer->inspect, base_buffer->inspect_len);
    SCLogDebug("xformed buffer %p size %u", buffer, buffer->inspect_len);
    SCReturnPtr(buffer, "InspectionBuffer");
}

static InspectionBuffer *FiledataGetDataCallback(DetectEngineThreadCtx *det_ctx,
        const DetectEngineTransforms *transforms, Flow *f, uint8_t flow_flags, File *cur_file,
        const int list_id, const int base_id, int local_file_id, void *txv)
{
    SCEnter();
    SCLogDebug("starting: list_id %d base_id %d", list_id, base_id);

    InspectionBuffer *buffer = InspectionBufferMultipleForListGet(det_ctx, base_id, local_file_id);
    SCLogDebug("base: buffer %p", buffer);
    if (buffer == NULL)
        return NULL;
    if (base_id != list_id && buffer->inspect != NULL) {
        SCLogDebug("handle xform %s", (list_id != base_id) ? "true" : "false");
        return FiledataWithXformsGetDataCallback(
                det_ctx, transforms, list_id, local_file_id, buffer);
    }
    if (buffer->initialized) {
        SCLogDebug("base_id: %d, not first: use %p", base_id, buffer);
        return buffer;
    }

    const uint64_t file_size = FileDataSize(cur_file);
    const DetectEngineCtx *de_ctx = det_ctx->de_ctx;
    uint32_t content_limit = FILEDATA_CONTENT_LIMIT;
    uint32_t content_inspect_min_size = FILEDATA_CONTENT_INSPECT_MIN_SIZE;
    if (de_ctx->filedata_config) {
        content_limit = de_ctx->filedata_config[f->alproto].content_limit;
        content_inspect_min_size = de_ctx->filedata_config[f->alproto].content_inspect_min_size;
    }

    SCLogDebug("[list %d] content_limit %u, content_inspect_min_size %u", list_id, content_limit,
            content_inspect_min_size);

    SCLogDebug("[list %d] file %p size %" PRIu64 ", state %d", list_id, cur_file, file_size,
            cur_file->state);

    /* no new data */
    if (cur_file->content_inspected == file_size) {
        SCLogDebug("no new data");
        goto empty_return;
    }

    if (file_size == 0) {
        SCLogDebug("no data to inspect for this transaction");
        goto empty_return;
    }

    SCLogDebug("offset %" PRIu64, StreamingBufferGetOffset(cur_file->sb));
    SCLogDebug("size %" PRIu64, cur_file->size);
    SCLogDebug("content_inspected %" PRIu64, cur_file->content_inspected);
    SCLogDebug("inspect_window %" PRIu32, cur_file->inspect_window);
    SCLogDebug("inspect_min_size %" PRIu32, cur_file->inspect_min_size);

    bool ips = false;
    uint64_t offset = 0;
    if (f->alproto == ALPROTO_HTTP1) {

        htp_tx_t *tx = txv;
        HtpState *htp_state = f->alstate;
        ips = htp_state->cfg->http_body_inline;

        /* a file is carried by one body: a request file is deferred by the
         * request body, a response file by the response body. */
        const bool to_server = (flow_flags & STREAM_TOSERVER) != 0;
        const uint8_t body_progress =
                to_server ? HTP_REQUEST_PROGRESS_BODY : HTP_RESPONSE_PROGRESS_BODY;
        const uint32_t body_limit = to_server ? htp_state->cfg->request.body_limit
                                              : htp_state->cfg->response.body_limit;

        const bool body_done = AppLayerParserGetStateProgress(
                                       IPPROTO_TCP, ALPROTO_HTTP1, tx, flow_flags) > body_progress;

        SCLogDebug("%s.body_limit %u file_size %" PRIu64 ", cur_file->inspect_min_size %" PRIu32
                   ", EOF %s, progress > body? %s",
                to_server ? "request" : "response", body_limit, file_size,
                cur_file->inspect_min_size, flow_flags & STREAM_EOF ? "true" : "false",
                BOOL2STR(body_done));

        if (!htp_state->cfg->http_body_inline) {
            /* inspect the body if the transfer is complete or we have hit
             * our body size limit */
            if ((body_limit == 0 || file_size < body_limit) &&
                    file_size < cur_file->inspect_min_size && !body_done &&
                    !(flow_flags & STREAM_EOF) && !(cur_file->state > FILE_STATE_OPENED)) {
                SCLogDebug("we still haven't seen the entire %s body.  "
                           "Let's defer body inspection till we see the "
                           "entire body.",
                        to_server ? "request" : "response");
                goto empty_return;
            }
            SCLogDebug("inline and we're continuing");
        }

        bool force = (flow_flags & STREAM_EOF) || (cur_file->state > FILE_STATE_OPENED) ||
                     body_done || htp_state->cfg->http_body_inline;
        /* get the inspect buffer
         *
         * make sure that we have at least the configured inspect_win size.
         * If we have more, take at least 1/4 of the inspect win size before
         * the new data.
         */
        if (cur_file->content_inspected == 0) {
            if (!force && file_size < cur_file->inspect_min_size) {
                SCLogDebug("skip as file_size %" PRIu64 " < inspect_min_size %u", file_size,
                        cur_file->inspect_min_size);
                goto empty_return;
            }
        } else {
            uint64_t new_data = file_size - cur_file->content_inspected;
            DEBUG_VALIDATE_BUG_ON(new_data == 0);
            if (new_data < cur_file->inspect_window) {
                uint64_t inspect_short = cur_file->inspect_window - new_data;
                if (cur_file->content_inspected < inspect_short) {
                    offset = 0;
                    SCLogDebug("offset %" PRIu64, offset);
                } else {
                    offset = cur_file->content_inspected - inspect_short;
                    SCLogDebug("offset %" PRIu64, offset);
                }
            } else {
                BUG_ON(cur_file->content_inspected == 0);
                uint32_t margin = cur_file->inspect_window / 4;
                if ((uint64_t)margin <= cur_file->content_inspected) {
                    offset = cur_file->content_inspected - (cur_file->inspect_window / 4);
                } else {
                    offset = 0;
                }
                SCLogDebug("offset %" PRIu64 " (data from offset %" PRIu64 ")", offset,
                        file_size - offset);
            }
        }

    } else {
        if ((content_limit == 0 || file_size < content_limit) &&
                file_size < content_inspect_min_size && !(flow_flags & STREAM_EOF) &&
                !(cur_file->state > FILE_STATE_OPENED)) {
            SCLogDebug("we still haven't seen the entire content. "
                       "Let's defer content inspection till we see the "
                       "entire content. We've seen %ld and need at least %d",
                    file_size, content_inspect_min_size);
            goto empty_return;
        }
        offset = cur_file->content_inspected;
    }

    const uint8_t *data;
    uint32_t data_len;

    SCLogDebug("Fetching data at offset: %ld", offset);
    StreamingBufferGetDataAtOffset(cur_file->sb, &data, &data_len, offset);
    SCLogDebug("data_len %u", data_len);
    /* update inspected tracker */
    buffer->inspect_offset = offset;

    if (ips && file_size < cur_file->inspect_min_size) {
        // don't update content_inspected yet
    } else {
        SCLogDebug("content inspected: %" PRIu64, cur_file->content_inspected);
        cur_file->content_inspected = MAX(cur_file->content_inspected, offset + data_len);
        SCLogDebug("content inspected: %" PRIu64, cur_file->content_inspected);
    }

    InspectionBufferSetupMulti(det_ctx, buffer, NULL, data, data_len);
    SCLogDebug("[list %d] [before] buffer offset %" PRIu64 "; buffer len %" PRIu32
               "; data_len %" PRIu32 "; file_size %" PRIu64,
            list_id, buffer->inspect_offset, buffer->inspect_len, data_len, file_size);

    if (f->alproto == ALPROTO_HTTP1 && flow_flags & STREAM_TOCLIENT) {
        HtpState *htp_state = f->alstate;
        /* built-in 'transformation' */
        if (htp_state->cfg->swf_decompression_enabled) {
            int swf_file_type = FileIsSwfFile(data, data_len);
            if (swf_file_type == FILE_SWF_ZLIB_COMPRESSION ||
                    swf_file_type == FILE_SWF_LZMA_COMPRESSION) {
                SCLogDebug("decompressing ...");
                (void)FileSwfDecompression(data, data_len, det_ctx, buffer,
                        htp_state->cfg->swf_compression_type, htp_state->cfg->swf_decompress_depth,
                        htp_state->cfg->swf_compress_depth);
                SCLogDebug("uncompressed buffer %p size %u; buf: \"%s\"", buffer,
                        buffer->inspect_len, (char *)buffer->inspect);
            }
        }
    }

    SCLogDebug("content inspected: %" PRIu64, cur_file->content_inspected);

    /* get buffer for the list id if it is different from the base id */
    if (list_id != base_id) {
        SCLogDebug("regular %d has been set up: now handle xforms id %d", base_id, list_id);
        InspectionBuffer *tbuffer = FiledataWithXformsGetDataCallback(
                det_ctx, transforms, list_id, local_file_id, buffer);
        SCReturnPtr(tbuffer, "InspectionBuffer");
    }
    SCReturnPtr(buffer, "InspectionBuffer");

empty_return:
    InspectionBufferSetupMultiEmpty(buffer);
    return NULL;
}

uint8_t DetectEngineInspectFiledata(DetectEngineCtx *de_ctx, DetectEngineThreadCtx *det_ctx,
        const DetectEngineAppInspectionEngine *engine, const Signature *s, Flow *f, uint8_t flags,
        void *alstate, void *txv, uint64_t tx_id)
{
    const DetectEngineTransforms *transforms = NULL;
    if (!engine->mpm) {
        transforms = engine->v2.transforms;
    }

    AppLayerGetFileState files = AppLayerParserGetTxFiles(f, txv, flags);
    FileContainer *ffc = files.fc;
    if (ffc == NULL) {
        return DETECT_ENGINE_INSPECT_SIG_CANT_MATCH_FILES;
    }
    const bool eof =
            (AppLayerParserGetStateProgress(f->proto, f->alproto, txv, flags) > engine->progress);
    if (ffc->head == NULL) {
        if (eof && engine->match_on_null) {
            return DETECT_ENGINE_INSPECT_SIG_MATCH;
        }
        return eof ? DETECT_ENGINE_INSPECT_SIG_CANT_MATCH_FILES
                   : DETECT_ENGINE_INSPECT_SIG_NO_MATCH;
    }

    int local_file_id = 0;
    File *file = ffc->head;
    for (; file != NULL; file = file->next) {
        InspectionBuffer *buffer = FiledataGetDataCallback(det_ctx, transforms, f, flags, file,
                engine->sm_list, engine->sm_list_base, local_file_id, txv);
        if (buffer == NULL) {
            local_file_id++;
            continue;
        }

        bool file_done = (file->state == FILE_STATE_CLOSED);
        uint8_t ciflags = file_done ? DETECT_CI_FLAGS_END : 0;
        if (buffer->inspect_offset == 0)
            ciflags |= DETECT_CI_FLAGS_START;

        const bool match = DetectEngineContentInspection(de_ctx, det_ctx, s, engine->smd, NULL, f,
                buffer->inspect, buffer->inspect_len, buffer->inspect_offset, ciflags,
                DETECT_ENGINE_CONTENT_INSPECTION_MODE_STATE);
        if (match) {
            return DETECT_ENGINE_INSPECT_SIG_MATCH;
        }
        local_file_id++;
    }

    /* Only definitive once the tx moved past the engine's progress: a new file
     * may still be added to the tx while it is in progress. */
    if (eof) {
        return DETECT_ENGINE_INSPECT_SIG_CANT_MATCH_FILES;
    }
    return DETECT_ENGINE_INSPECT_SIG_NO_MATCH;
}

#ifdef BUILD_HYPERSCAN

/*
 * Streaming MPM prefilter for file.data.
 *
 * The legacy block prefilter re-runs the MPM over an overlapping window on
 * every file update, so a file is scanned many times as it grows. The
 * streaming path instead feeds each byte of the file to a Hyperscan stream
 * exactly once and keeps the latest match end per pattern in a small table.
 * On every prefilter pass the sids whose match end is still at or beyond the
 * start of the window the block MPM would have scanned are replayed into pmq;
 * expired entries are dropped. The rule inspector still runs on the legacy
 * block window, so alerts match the block path.
 *
 * This mirrors the frame:stream design (see detect-engine-frame.c); the
 * stream-DB primitives in util-mpm-hs.c are shared.
 */

#define FILEDATA_MPM_STREAM_MAX_MATCHES      2048
#define FILEDATA_MPM_STREAM_MAX_FEED_MATCHES 4096
#define FILEDATA_MPM_STREAM_MATCH_INIT       16

/* Shared across the detection threads: the stream states live in files that
 * are freed without a thread context, and the cap bounds the total rather than
 * a single workers share. One struct instead of a set of file scope variables. */
typedef struct FiledataMpmStreamGlobal_ {
    SC_ATOMIC_DECLARE(uint64_t, memuse);  /**< bytes charged to stream states */
    SC_ATOMIC_DECLARE(uint64_t, streams); /**< stream states open right now */
    uint64_t memcap; /**< 0 means unlimited, so it cannot double as the init flag */
    bool init;
    bool counters_registered;
} FiledataMpmStreamGlobal;
static FiledataMpmStreamGlobal g_filedata_stream;

/** One pattern's latest match end in the file stream. */
typedef struct FileMpmStreamMatch_ {
    uint32_t pat_id;    /**< index into the stream pattern database */
    uint32_t used;      /**< open-addressing slot state */
    uint64_t match_end; /**< stream offset one past the match */
} FileMpmStreamMatch;

/**
 * Per-file state for the file.data streaming MPM.
 *
 * Stored in File::stream_ctx and freed when the file is freed. The pattern
 * database reference keeps the stream database alive while the state lives.
 */
typedef struct FileMpmStreamState_ {
    uint16_t sm_list; /**< file.data MPM list this state was opened for */
    bool closed;      /**< file complete and stream closed */
    bool broken;      /**< fall back to the block MPM for this file */

    PatternDatabase *pd; /**< reference-held stream pattern database */
    hs_stream_t *hs;     /**< open stream, NULL before open and after close */
    uint64_t fed;        /**< bytes of file data fed so far */
    uint64_t mem;        /**< charged so far: state, stream state, match table */

    FileMpmStreamMatch *matches; /**< pattern -> latest match end hash table */
    uint32_t match_cnt;          /**< used slots */
    uint32_t match_size;         /**< table size, power of two */
} FileMpmStreamState;

static uint64_t FiledataMpmStreamMemuseGlobalCounter(void)
{
    return SC_ATOMIC_GET(g_filedata_stream.memuse);
}

static uint64_t FiledataMpmStreamsGlobalCounter(void)
{
    return SC_ATOMIC_GET(g_filedata_stream.streams);
}

void FiledataStreamInitCtx(void)
{
    if (g_filedata_stream.init)
        return;
    g_filedata_stream.init = true;

    SC_ATOMIC_INIT(g_filedata_stream.memuse);
    SC_ATOMIC_INIT(g_filedata_stream.streams);
    g_filedata_stream.memcap = 256ULL * 1024 * 1024;

    const char *val = NULL;
    if (SCConfGet("detect.mpm.filedata.streaming-memcap", &val) == 1 && val != NULL) {
        if (ParseSizeStringU64(val, &g_filedata_stream.memcap) < 0) {
            SCLogError("invalid detect.mpm.filedata.streaming-memcap: %s", val);
        }
    }
}

void FiledataStreamRegisterGlobalCounters(void)
{
    if (g_filedata_stream.counters_registered)
        return;
    g_filedata_stream.counters_registered = true;
    StatsRegisterGlobalCounter(
            "detect.filedata_stream.memuse", FiledataMpmStreamMemuseGlobalCounter);
    StatsRegisterGlobalCounter("detect.filedata_stream.streams", FiledataMpmStreamsGlobalCounter);
}

/* The state struct, the HS stream state and the match table are charged
 * against the global cap. Once the cap is hit the state is marked broken and
 * the file uses the block path, so traffic can only fill up to the configured
 * limit. Unlike the frame path there is no per-flow charge: files have no
 * natural per-direction counter, the global cap bounds the total. */
/** Advisory check; FiledataMpmStreamMemAdd() reserves globally with CAS. */
static bool FiledataMpmStreamMemCanAdd(uint64_t delta)
{
    const uint64_t global = SC_ATOMIC_GET(g_filedata_stream.memuse) + delta;
    return !(g_filedata_stream.memcap != 0 && global > g_filedata_stream.memcap);
}

/** Charge memory to the global stream cap.
 *
 * The global charge is reserved with CAS so concurrent detection workers
 * cannot all pass a check against the same value and then overshoot the cap.
 */
static bool FiledataMpmStreamMemAdd(FileMpmStreamState *state, uint64_t delta)
{
    if (delta == 0)
        return true;
    if (g_filedata_stream.memcap != 0) {
        uint64_t cur = SC_ATOMIC_GET(g_filedata_stream.memuse);
        while (cur <= g_filedata_stream.memcap && delta <= g_filedata_stream.memcap - cur) {
            if (SC_ATOMIC_CAS(&g_filedata_stream.memuse, cur, cur + delta)) {
                state->mem += delta;
                return true;
            }
            /* Re-read: the non-C11 CAS fallback does not update cur. */
            cur = SC_ATOMIC_GET(g_filedata_stream.memuse);
        }
        return false;
    }
    state->mem += delta;
    (void)SC_ATOMIC_ADD(g_filedata_stream.memuse, delta);
    return true;
}

/** Release memory charged by FiledataMpmStreamMemAdd(). */
static void FiledataMpmStreamMemSub(FileMpmStreamState *state, uint64_t delta)
{
    if (delta == 0)
        return;
    if (delta > state->mem)
        delta = state->mem;
    state->mem -= delta;
    (void)SC_ATOMIC_SUB(g_filedata_stream.memuse, delta);
}

static uint32_t FiledataMpmStreamMatchHash(uint32_t pat_id, uint32_t size)
{
    return (pat_id * 2654435761u) & (size - 1);
}

/** Free the match table and release its charge. */
static void FiledataMpmStreamMatchesFree(FileMpmStreamState *state)
{
    if (state->matches != NULL) {
        FiledataMpmStreamMemSub(state, (uint64_t)state->match_size * sizeof(*state->matches));
        SCFree(state->matches);
        state->matches = NULL;
    }
    state->match_cnt = 0;
    state->match_size = 0;
}

/** Grow and rehash the match table, respecting the memory cap. */
static bool FiledataMpmStreamMatchGrow(FileMpmStreamState *state)
{
    const uint32_t new_size =
            state->match_size == 0 ? FILEDATA_MPM_STREAM_MATCH_INIT : state->match_size * 2;
    if (new_size > FILEDATA_MPM_STREAM_MAX_MATCHES)
        return false;
    const uint64_t old_bytes = (uint64_t)state->match_size * sizeof(*state->matches);
    const uint64_t new_bytes = (uint64_t)new_size * sizeof(*state->matches);
    if (!FiledataMpmStreamMemAdd(state, new_bytes - old_bytes))
        return false;

    FileMpmStreamMatch *m = SCCalloc(new_size, sizeof(*m));
    if (m == NULL) {
        FiledataMpmStreamMemSub(state, new_bytes - old_bytes);
        return false;
    }
    for (uint32_t i = 0; i < state->match_size; i++) {
        if (!state->matches[i].used)
            continue;
        uint32_t idx = FiledataMpmStreamMatchHash(state->matches[i].pat_id, new_size);
        while (m[idx].used)
            idx = (idx + 1) & (new_size - 1);
        m[idx] = state->matches[i];
    }
    SCFree(state->matches);
    state->matches = m;
    state->match_size = new_size;
    return true;
}

/**
 * Record the latest match end for a pattern.
 *
 * The stream reports a match once, but the rule inspector still runs on the
 * legacy block window. A rule whose fast pattern matched in an earlier pass
 * must stay a candidate while that match is still inside the window. The match
 * end lets replay re-add the sids on those passes and expire them once the
 * window has moved past the match. Without the table the rule would only be
 * seen on the reporting pass and alerts would differ from the block path.
 *
 * The table is keyed by the stream pattern id, not by sid, so a match costs
 * one hash update regardless of how many sids the pattern expands to. If the
 * table or the memory cap is exhausted the state is marked broken so the file
 * falls back to the block MPM.
 */
static void FiledataMpmStreamAddMatch(
        FileMpmStreamState *state, uint32_t pat_id, uint64_t match_end)
{
    if (state->match_size == 0 || (state->match_size < FILEDATA_MPM_STREAM_MAX_MATCHES &&
                                          (state->match_cnt + 1) * 10 >= state->match_size * 7)) {
        if (!FiledataMpmStreamMatchGrow(state)) {
            state->broken = true;
            return;
        }
    }
    /* Keep one slot empty: the deletion walk needs an empty slot to stop. */
    if (state->match_cnt + 1 >= state->match_size) {
        state->broken = true;
        return;
    }

    uint32_t idx = FiledataMpmStreamMatchHash(pat_id, state->match_size);
    uint32_t probes = 0;
    while (state->matches[idx].used && state->matches[idx].pat_id != pat_id) {
        idx = (idx + 1) & (state->match_size - 1);
        if (++probes >= state->match_size) {
            state->broken = true;
            return;
        }
    }

    if (state->matches[idx].used) {
        state->matches[idx].match_end = MAX(state->matches[idx].match_end, match_end);
    } else {
        state->matches[idx].used = 1;
        state->matches[idx].pat_id = pat_id;
        state->matches[idx].match_end = match_end;
        state->match_cnt++;
    }
}

/**
 * Remove a slot from the linear-probing table, shifting later entries back
 * so a lookup does not stop at a hole and insert a duplicate.
 */
static void FiledataMpmStreamMatchRemove(FileMpmStreamState *state, uint32_t idx)
{
    const uint32_t mask = state->match_size - 1;
    uint32_t hole = idx;
    uint32_t next = (hole + 1) & mask;
    uint32_t probes = 0;
    while (state->matches[next].used && probes++ < state->match_size) {
        const uint32_t home =
                FiledataMpmStreamMatchHash(state->matches[next].pat_id, state->match_size);
        bool move;
        if (hole < next)
            move = home <= hole || home > next;
        else
            move = home <= hole && home > next;
        if (move) {
            state->matches[hole] = state->matches[next];
            hole = next;
        }
        next = (next + 1) & mask;
    }
    if (probes >= state->match_size) {
        /* Defensive: a full table has no hole. AddMatch() prevents this, but
         * do not let a corrupt table spin the worker. */
        state->matches[idx].used = 0;
        state->match_cnt--;
        return;
    }
    state->matches[hole].used = 0;
    state->match_cnt--;
}

static void FiledataMpmStreamCloseHs(FileMpmStreamState *state, MpmThreadCtx *mtc)
{
    if (state->hs != NULL) {
        SCHSStreamClose(state->hs, mtc, NULL, NULL);
        state->hs = NULL;
        (void)SC_ATOMIC_SUB(g_filedata_stream.streams, 1);
        /* the charge is the size the open took, so release the same number */
        if (state->pd != NULL) {
            FiledataMpmStreamMemSub(state, SCHSStreamSize(state->pd));
        }
    }
    state->closed = true;
}

void FileMpmStreamCtxFree(void *ptr)
{
    FileMpmStreamState *state = ptr;
    if (state == NULL)
        return;
    FiledataMpmStreamCloseHs(state, NULL);
    FiledataMpmStreamMatchesFree(state);
    if (state->pd != NULL) {
        SCHSStreamRelease(state->pd);
        state->pd = NULL;
    }
    FiledataMpmStreamMemSub(state, state->mem);
    SCFree(state);
}

static FileMpmStreamState *FileMpmStreamStateGet(
        File *file, const MpmCtx *mpm_ctx, const int list_id, const bool de_ctx_changed)
{
    FileMpmStreamState *state = file->stream_ctx;
    const PatternDatabase *pd = SCHSStreamGetPd(mpm_ctx);
    const bool had_state = state != NULL;
    if (state != NULL && (de_ctx_changed || state->sm_list != list_id ||
                                 (state->pd != NULL && state->pd != pd))) {
        /* ruleset / SGH change: drop the stream, let the block path handle
         * the rest of this file. */
        FileMpmStreamCtxFree(state);
        file->stream_ctx = NULL;
        state = NULL;
    }
    if (state == NULL) {
        state = SCCalloc(1, sizeof(*state));
        if (state == NULL)
            return NULL;
        state->sm_list = (uint16_t)list_id;
        state->fed = 0;
        state->broken = had_state;
        if (!FiledataMpmStreamMemAdd(state, sizeof(*state))) {
            SCFree(state);
            return NULL;
        }
        file->stream_ctx = state;
    }
    return state;
}

/** Feed data to the stream for the current pass. */
typedef struct FileMpmFeedCtx_ {
    FileMpmStreamState *state; /**< stream state being fed */
    uint32_t feed_matches;     /**< callback budget for this feed */
} FileMpmFeedCtx;

static int FileMpmStreamMatchEvent(unsigned int pat_id, unsigned long long to, void *cb_data)
{
    FileMpmFeedCtx *fc = cb_data;
    FileMpmStreamState *state = fc->state;
    /* stream offsets are file offsets: the stream starts at the file start */
    const uint64_t match_end = to;
    if (++fc->feed_matches > FILEDATA_MPM_STREAM_MAX_FEED_MATCHES) {
        state->broken = true;
        return 1;
    }
    FiledataMpmStreamAddMatch(state, pat_id, match_end);
    return state->broken ? 1 : 0;
}

static bool FileMpmStreamFeed(FileMpmStreamState *state, File *file, DetectEngineThreadCtx *det_ctx,
        const MpmCtx *mpm_ctx, bool file_done)
{
    if (state->broken)
        return false;
    if (state->closed)
        return true;

    if (state->hs == NULL) {
        /* The stream DB compiles offsets relative to the file, so the stream
         * must start at the file start. A state that is not at the file start
         * (e.g. after a drop) cannot be streamed. */
        if (state->fed != 0) {
            state->broken = true;
            return false;
        }
        const uint64_t size = SCHSStreamSize(SCHSStreamGetPd(mpm_ctx));
        if (!FiledataMpmStreamMemCanAdd(size)) {
            state->broken = true;
            return false;
        }
        PatternDatabase *pd = NULL;
        if (SCHSStreamOpen(mpm_ctx, &state->hs, &pd) != 0) {
            state->broken = true;
            return false;
        }
        if (!FiledataMpmStreamMemAdd(state, size)) {
            SCHSStreamClose(state->hs, &det_ctx->mtc, NULL, NULL);
            SCHSStreamRelease(pd);
            state->hs = NULL;
            state->broken = true;
            return false;
        }
        state->pd = pd;
        (void)SC_ATOMIC_ADD(g_filedata_stream.streams, 1);
    }

    const uint64_t file_size = FileDataSize(file);
    FileMpmFeedCtx fc = { state, 0 };
    while (state->fed < file_size) {
        const uint8_t *data;
        uint32_t data_len;
        if (file->sb == NULL ||
                StreamingBufferGetDataAtOffset(file->sb, &data, &data_len, state->fed) != 1 ||
                data_len == 0) {
            /* the file start slid out of the buffer or a reassembly gap: the
             * stream can no longer be fed contiguously from the start */
            state->broken = true;
            break;
        }
        uint32_t len = data_len;
        if (state->fed + len > file_size) {
            len = (uint32_t)(file_size - state->fed);
        }
        if (len == 0)
            break;
        const int r =
                SCHSStreamScan(state->hs, &det_ctx->mtc, data, len, FileMpmStreamMatchEvent, &fc);
        if (r < 0) {
            state->broken = true;
            break;
        }
        state->fed += len;
        if (r > 0 || state->broken) {
            break;
        }
    }

    if (state->broken) {
        FiledataMpmStreamCloseHs(state, &det_ctx->mtc);
        FiledataMpmStreamMatchesFree(state);
        if (state->pd != NULL) {
            SCHSStreamRelease(state->pd);
            state->pd = NULL;
        }
        return false;
    }

    /* the file is complete and fully fed: release the stream state */
    if (file_done && state->fed >= file_size) {
        FiledataMpmStreamCloseHs(state, &det_ctx->mtc);
    }
    return true;
}

/** Replay live pattern sids for the block window and drop expired entries. */
static void FileMpmStreamReplay(
        FileMpmStreamState *state, const uint64_t win_start, PrefilterRuleStore *pmq)
{
    if (state->pd == NULL || state->matches == NULL)
        return;
    uint32_t i = 0;
    while (i < state->match_size) {
        FileMpmStreamMatch *m = &state->matches[i];
        if (!m->used) {
            i++;
            continue;
        }
        if (m->match_end <= win_start) {
            FiledataMpmStreamMatchRemove(state, i);
            continue;
        }
        const SigIntId *sids = NULL;
        uint32_t sids_size = 0;
        if (SCHSStreamPatternSids(state->pd, m->pat_id, &sids, &sids_size))
            PrefilterAddSids(pmq, sids, sids_size);
        i++;
    }
    SCLogDebug("filedata stream replay: win_start %" PRIu64 " -> %u patterns", win_start,
            state->match_cnt);
}

/**
 * \brief true if the file_data buffer may hold data other than the raw file
 *
 * The stream database runs over the bytes as they are stored in the file
 * buffer, so it can only be used as a prefilter if the inspection buffer is
 * exactly that data. SWF decompression (HTTP/1 responses only, off by
 * default) replaces the buffer contents with decompressed data, so the
 * streaming path is skipped for those and the block MPM keeps running over
 * the decompressed window.
 */
static bool FiledataBufferIsRawData(const Flow *f, const uint8_t flags)
{
    if (f->alproto == ALPROTO_HTTP1 && (flags & STREAM_TOCLIENT) && f->alstate != NULL) {
        const HtpState *htp_state = f->alstate;
        if (htp_state->cfg != NULL && htp_state->cfg->swf_decompression_enabled)
            return false;
    }
    return true;
}

#else /* !BUILD_HYPERSCAN */

void FiledataStreamInitCtx(void)
{
}

void FiledataStreamRegisterGlobalCounters(void)
{
}

void FileMpmStreamCtxFree(void *ptr)
{
    (void)ptr;
}

#endif /* BUILD_HYPERSCAN */

typedef struct PrefilterMpmFiledata {
    int list_id;
    int base_list_id;
    const MpmCtx *mpm_ctx;
    const DetectEngineTransforms *transforms;
    bool streaming; /**< use the streaming MPM path when a stream DB is ready */
} PrefilterMpmFiledata;

/** \brief Filedata Filedata Mpm prefilter callback
 *
 *  \param det_ctx detection engine thread ctx
 *  \param pectx inspection context
 *  \param p packet to inspect
 *  \param f flow to inspect
 *  \param txv tx to inspect
 *  \param idx transaction id
 *  \param flags STREAM_* flags including direction
 */
static void PrefilterTxFiledata(DetectEngineThreadCtx *det_ctx, const void *pectx, Packet *p,
        Flow *f, void *txv, const uint64_t idx, const AppLayerTxData *txd, const uint8_t flags)
{
    SCEnter();

    if (!AppLayerParserHasFilesInDir(txd, flags))
        return;

    const PrefilterMpmFiledata *ctx = (const PrefilterMpmFiledata *)pectx;
    const MpmCtx *mpm_ctx = ctx->mpm_ctx;
    const int list_id = ctx->list_id;

    AppLayerGetFileState files = AppLayerParserGetTxFiles(f, txv, flags);
    FileContainer *ffc = files.fc;
    if (ffc != NULL) {
        int local_file_id = 0;
        for (File *file = ffc->head; file != NULL; file = file->next) {
            InspectionBuffer *buffer = FiledataGetDataCallback(det_ctx, ctx->transforms, f, flags,
                    file, list_id, ctx->base_list_id, local_file_id, txv);
            if (buffer == NULL) {
                local_file_id++;
                continue;
            }
            SCLogDebug("[%" PRIu64 "] buffer size %u", PcapPacketCntGet(p), buffer->inspect_len);

#ifdef BUILD_HYPERSCAN
            FileMpmStreamState *stream_state = NULL;
            if (ctx->streaming && FiledataBufferIsRawData(f, flags) && SCHSHasStreamDb(mpm_ctx)) {
                stream_state =
                        FileMpmStreamStateGet(file, mpm_ctx, list_id, det_ctx->de_ctx_changed);
                if (stream_state != NULL && !stream_state->broken) {
                    const bool file_done = (file->state > FILE_STATE_OPENED);
                    if (!FileMpmStreamFeed(stream_state, file, det_ctx, mpm_ctx, file_done)) {
                        stream_state = NULL;
                    }
                }
            }
#endif

            if (buffer->inspect_len >= mpm_ctx->minlen) {
#ifdef BUILD_HYPERSCAN
                if (stream_state != NULL && !stream_state->broken) {
                    FileMpmStreamReplay(stream_state, buffer->inspect_offset, &det_ctx->pmq);
                    SCLogDebug("det_ctx->pmq.rule_id_array_cnt %u", det_ctx->pmq.rule_id_array_cnt);
                } else
#endif
                {
                    uint32_t prev_rule_id_array_cnt = det_ctx->pmq.rule_id_array_cnt;
                    (void)mpm_table[mpm_ctx->mpm_type].Search(mpm_ctx, &det_ctx->mtc, &det_ctx->pmq,
                            buffer->inspect, buffer->inspect_len);
                    PREFILTER_PROFILING_ADD_BYTES(det_ctx, buffer->inspect_len);

                    if (det_ctx->pmq.rule_id_array_cnt > prev_rule_id_array_cnt) {
                        SCLogDebug("%u matches",
                                det_ctx->pmq.rule_id_array_cnt - prev_rule_id_array_cnt);
                    }
                }
            }
            local_file_id++;
        }
    }
}

int PrefilterMpmFiledataRegister(DetectEngineCtx *de_ctx, SigGroupHead *sgh, MpmCtx *mpm_ctx,
        const DetectBufferMpmRegistry *mpm_reg, int list_id)
{
    PrefilterMpmFiledata *pectx = SCCalloc(1, sizeof(*pectx));
    if (pectx == NULL)
        return -1;
    pectx->list_id = list_id;
    pectx->base_list_id = mpm_reg->sm_list_base;
    pectx->mpm_ctx = mpm_ctx;
    pectx->transforms = &mpm_reg->transforms;
#ifdef BUILD_HYPERSCAN
    /* Streaming is not a separate switch: with the Hyperscan matcher the
     * stream database is used, with any other matcher it is not. The flag says
     * which is which; the stream DB itself is compiled during MpmCtx prepare,
     * which for shared contexts happens after this registration, so the run
     * path also checks that the database is there. */
    pectx->streaming =
            mpm_reg->transforms.cnt == 0 && (mpm_ctx->flags & MPMCTX_FLAGS_MPM_STREAM) != 0;
#else
    pectx->streaming = false;
#endif

    return PrefilterAppendTxEngineSubState(de_ctx, sgh, PrefilterTxFiledata,
            mpm_reg->app_v2.alproto, mpm_reg->app_v2.sub_state, mpm_reg->app_v2.tx_min_progress,
            pectx, PrefilterMpmFiledataFree, mpm_reg->pname);
}

#ifdef UNITTESTS
#include "tests/detect-file-data.c"
#endif
