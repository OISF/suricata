/* Copyright (C) 2007-2024 Open Information Security Foundation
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

#include "flow.h"
#include "stream-tcp.h"
#include "rust.h"
#include "app-layer-frames.h"
#include "app-layer-parser.h"
#include "util-debug.h"
#include "util-validate.h"

struct FrameConfig {
    SC_ATOMIC_DECLARE(uint64_t, types);
};
/* This array should be allocated to contain g_alproto_max protocols. */
static struct FrameConfig *frame_config;

void FrameConfigInit(void)
{
    frame_config = SCCalloc(g_alproto_max, sizeof(struct FrameConfig));
    if (unlikely(frame_config == NULL)) {
        FatalError("Unable to alloc frame_config.");
    }
    for (AppProto p = 0; p < g_alproto_max; p++) {
        SC_ATOMIC_INIT(frame_config[p].types);
    }
}

void FrameConfigDeInit(void)
{
    SCFree(frame_config);
}

void FrameConfigEnableAll(void)
{
    const uint64_t bits = UINT64_MAX;
    for (AppProto p = 0; p < g_alproto_max; p++) {
        struct FrameConfig *fc = &frame_config[p];
        SC_ATOMIC_OR(fc->types, bits);
    }
}

void FrameConfigEnable(const AppProto p, const uint8_t type)
{
    const uint64_t bits = BIT_U64(type);
    struct FrameConfig *fc = &frame_config[p];
    SC_ATOMIC_OR(fc->types, bits);
}

static inline bool FrameConfigTypeIsEnabled(const AppProto p, const uint8_t type)
{
    struct FrameConfig *fc = &frame_config[p];
    const uint64_t bits = BIT_U64(type);
    const bool enabled = (SC_ATOMIC_GET(fc->types) & bits) != 0;
    return enabled;
}

/* true if any frame type is enabled for the protocol, i.e. frames will be
 * created for its traffic. Lets parsers skip frame bookkeeping (such as
 * snapshotting transactions) when frames are not in use. */
bool SCAppLayerFramesProtoEnabled(const AppProto p)
{
    return SC_ATOMIC_GET(frame_config[p].types) != 0;
}

#ifdef DEBUG
static void FrameDebug(const char *prefix, const Frames *frames, const Frame *frame)
{
    const char *type_name = "unknown";
    if (frame->type == FRAME_STREAM_TYPE) {
        type_name = "stream";
    } else if (frames != NULL) {
        type_name = AppLayerParserGetFrameNameById(frames->ipproto, frames->alproto, frame->type);
    }
    SCLogDebug("[%s] %p: frame:%p type:%u/%s id:%" PRIi64 " flags:%02x offset:%" PRIu64
               ", len:%" PRIi64 ", inspect_progress:%" PRIu64 ", events:%u %u/%u/%u/%u",
            prefix, frames, frame, frame->type, type_name, frame->id, frame->flags, frame->offset,
            frame->len, frame->inspect_progress, frame->event_cnt, frame->events[0],
            frame->events[1], frame->events[2], frame->events[3]);
}
#else
#define FrameDebug(prefix, frames, frame)
#endif

/**
 * \note "open" means a frame that has no length set (len == -1)
 * \todo perhaps we can search backwards */
Frame *FrameGetLastOpenByType(Frames *frames, const uint8_t frame_type)
{
    Frame *candidate = NULL;

    SCLogDebug(
            "frames %p cnt %u, looking for last of type %" PRIu8, frames, frames->cnt, frame_type);
    for (uint16_t i = 0; i < frames->cnt; i++) {
        if (i < FRAMES_STATIC_CNT) {
            Frame *frame = &frames->sframes[i];
            FrameDebug("get_by_id(static)", frames, frame);
            if (frame->type == frame_type && frame->len == -1)
                candidate = frame;
        } else {
            const uint16_t o = i - FRAMES_STATIC_CNT;
            Frame *frame = &frames->dframes[o];
            FrameDebug("get_by_id(dynamic)", frames, frame);
            if (frame->type == frame_type && frame->len == -1)
                candidate = frame;
        }
    }
    return candidate;
}

Frame *FrameGetById(Frames *frames, const int64_t id)
{
    SCLogDebug("frames %p cnt %u, looking for %" PRIi64, frames, frames->cnt, id);
    for (uint16_t i = 0; i < frames->cnt; i++) {
        if (i < FRAMES_STATIC_CNT) {
            Frame *frame = &frames->sframes[i];
            FrameDebug("get_by_id(static)", frames, frame);
            if (frame->id == id)
                return frame;
        } else {
            const uint16_t o = i - FRAMES_STATIC_CNT;
            Frame *frame = &frames->dframes[o];
            FrameDebug("get_by_id(dynamic)", frames, frame);
            if (frame->id == id)
                return frame;
        }
    }
    return NULL;
}

Frame *FrameGetByIndex(Frames *frames, const uint32_t idx)
{
    if (idx >= frames->cnt)
        return NULL;

    if (idx < FRAMES_STATIC_CNT) {
        Frame *frame = &frames->sframes[idx];
        FrameDebug("get_by_idx(s)", frames, frame);
        return frame;
    } else {
        const uint32_t o = idx - FRAMES_STATIC_CNT;
        Frame *frame = &frames->dframes[o];
        FrameDebug("get_by_idx(d)", frames, frame);
        return frame;
    }
}

/**
 * \brief allocate a frame in the given frames list with an explicit id.
 *  The id comes from the flow-level per-direction id sequence so that
 *  tx-owned frames and legacy-container frames share one sequence per
 *  flow and direction (frame.id compatibility for eve-log and alerts).
 */
static Frame *FrameNewWithId(Frames *frames, uint64_t offset, int64_t len, uint64_t id)
{
    DEBUG_VALIDATE_BUG_ON(frames == NULL);

    if (frames->cnt < FRAMES_STATIC_CNT) {
        Frame *frame = &frames->sframes[frames->cnt];
        frames->sframes[frames->cnt].offset = offset;
        frames->sframes[frames->cnt].len = len;
        frames->sframes[frames->cnt].id = id;
        frames->cnt++;
        return frame;
    } else if (frames->dframes == NULL) {
        DEBUG_VALIDATE_BUG_ON(frames->dyn_size != 0);
        DEBUG_VALIDATE_BUG_ON(frames->cnt != FRAMES_STATIC_CNT);

        frames->dframes = SCCalloc(8, sizeof(Frame));
        if (frames->dframes == NULL) {
            return NULL;
        }
        frames->cnt++;
        DEBUG_VALIDATE_BUG_ON(frames->cnt != FRAMES_STATIC_CNT + 1);

        frames->dyn_size = 8;
        frames->dframes[0].offset = offset;
        frames->dframes[0].len = len;
        frames->dframes[0].id = id;
        return &frames->dframes[0];
    } else {
        DEBUG_VALIDATE_BUG_ON(frames->cnt < FRAMES_STATIC_CNT);

        /* need to handle dynamic storage of frames now */
        const uint16_t dyn_cnt = frames->cnt - FRAMES_STATIC_CNT;
        if (dyn_cnt < frames->dyn_size) {
            DEBUG_VALIDATE_BUG_ON(frames->dframes == NULL);

            // fall through
        } else {
            if (frames->dyn_size == 256) {
                SCLogDebug("limit reached! 256 dynamic frames already");
                // limit reached
                // TODO figure out if this should lead to an event of sorts
                return NULL;
            }

            /* realloc time */
            uint16_t new_dyn_size = frames->dyn_size * 2;
            uint32_t new_alloc_size = new_dyn_size * sizeof(Frame);

            void *ptr = SCRealloc(frames->dframes, new_alloc_size);
            if (ptr == NULL) {
                return NULL;
            }

            memset((uint8_t *)ptr + (frames->dyn_size * sizeof(Frame)), 0x00,
                    (frames->dyn_size * sizeof(Frame)));
            frames->dframes = ptr;
            frames->dyn_size = new_dyn_size;
        }

        frames->cnt++;
        frames->dframes[dyn_cnt].offset = offset;
        frames->dframes[dyn_cnt].len = len;
        frames->dframes[dyn_cnt].id = id;
        return &frames->dframes[dyn_cnt];
    }
}

static Frame *FrameNew(Frames *frames, uint64_t offset, int64_t len)
{
    return FrameNewWithId(frames, offset, len, ++frames->base_id);
}

static void FrameClean(Frame *frame)
{
    memset(frame, 0, sizeof(*frame));
}

static void FrameCopy(Frame *dst, Frame *src)
{
    DEBUG_VALIDATE_BUG_ON(dst == src);
    memcpy(dst, src, sizeof(*dst));
}

#ifdef DEBUG
static void AppLayerFrameDumpForFrames(const char *prefix, const Frames *frames)
{
    SCLogDebug("prefix: %s", prefix);
    for (uint16_t i = 0; i < frames->cnt; i++) {
        if (i < FRAMES_STATIC_CNT) {
            const Frame *frame = &frames->sframes[i];
            FrameDebug(prefix, frames, frame);
        } else {
            const uint16_t o = i - FRAMES_STATIC_CNT;
            const Frame *frame = &frames->dframes[o];
            FrameDebug(prefix, frames, frame);
        }
    }
    SCLogDebug("prefix: %s", prefix);
}
#endif

static inline uint64_t FrameLeftEdge(const TcpStream *stream, const Frame *frame)
{
    const int64_t app_progress = STREAM_APP_PROGRESS(stream);

    const int64_t frame_offset = frame->offset;
    const int64_t frame_data = app_progress - frame_offset;

    SCLogDebug("frame_offset %" PRIi64 ", frame_data %" PRIi64 ", frame->len %" PRIi64,
            frame_offset, frame_data, frame->len);
    DEBUG_VALIDATE_BUG_ON(frame_offset > app_progress);

    /* length unknown, make sure to have at least 2500 */
    if (frame->len < 0) {
        if (frame_data <= 2500) {
            SCLogDebug("got <= 2500 bytes (%" PRIu64 "), returning offset %" PRIu64, frame_data,
                    frame_offset);
            return frame_offset;
        } else {
            SCLogDebug("got > 2500 bytes (%" PRIu64 "), returning offset %" PRIu64, frame_data,
                    (frame_offset + (frame_data - 2500)));
            return frame_offset + (frame_data - 2500);
        }

        /* length specified */
    } else {
        /* have all data for the frame, we can skip it */
        if (frame->len <= frame_data) {
            uint64_t x = frame_offset + frame_data;
            SCLogDebug("x %" PRIu64, x);
            return x;
            /*

                [ stream      <frame_data> ]
                             [ frame        .......]

             */
        } else if (frame_data < 2500) {
            uint64_t x = frame_offset;
            SCLogDebug("x %" PRIu64, x);
            return x;
        } else {
            uint64_t x = frame_offset + (frame_data - 2500);
            SCLogDebug("x %" PRIu64, x);
            return x;
        }
    }
}

/** Stream buffer slides forward, we need to update and age out
 *  frame offsets/frames. Aging out means we move existing frames
 *  into the slots we'd free up.
 *
 *  Start:
 *
 *  [ stream ]
 *    [ frame   ...........]
 *      offset: 2
 *      len: 19
 *
 *  Slide:
 *         [ stream ]
 *    [ frame ....          .]
 *      offset: 2
 *       len: 19
 *
 *  Slide:
 *                [ stream ]
 *    [ frame ...........    ]
 *      offset: 2
 *      len: 19
 */
static int FrameSlide(const char *ds, Frames *frames, const TcpStream *stream, const uint32_t slide)
{
    SCLogDebug("start: left edge %" PRIu64 ", left_edge_rel %u, stream base %" PRIu64
               ", next %" PRIu64,
            (uint64_t)frames->left_edge_rel + STREAM_BASE_OFFSET(stream), frames->left_edge_rel,
            STREAM_BASE_OFFSET(stream), STREAM_BASE_OFFSET(stream) + slide);
    DEBUG_VALIDATE_BUG_ON(frames == NULL);
    SCLogDebug("%s frames %p: sliding %u bytes", ds, frames, slide);
    uint64_t le = STREAM_APP_PROGRESS(stream);
    const uint64_t next_base = STREAM_BASE_OFFSET(stream) + slide;
#if defined(DEBUG) || defined(DEBUG_VALIDATION)
    const uint16_t start = frames->cnt;
    uint16_t removed = 0;
#endif
    uint16_t x = 0;
    for (uint16_t i = 0; i < frames->cnt; i++) {
        if (i < FRAMES_STATIC_CNT) {
            Frame *frame = &frames->sframes[i];
            FrameDebug("slide(s)", frames, frame);
            if (frame->len >= 0 && frame->offset + frame->len <= next_base) {
                // remove by not incrementing 'x'
                SCLogDebug("removing %p id %" PRIi64, frame, frame->id);
                FrameClean(frame);
#if defined(DEBUG) || defined(DEBUG_VALIDATION)
                removed++;
#endif
            } else {
                Frame *nframe = &frames->sframes[x];
                if (frame != nframe) {
                    FrameCopy(nframe, frame);
                    FrameClean(frame);
                }
                le = MIN(le, FrameLeftEdge(stream, nframe));
                x++;
            }
        } else {
            const uint16_t o = i - FRAMES_STATIC_CNT;
            Frame *frame = &frames->dframes[o];
            FrameDebug("slide(d)", frames, frame);
            if (frame->len >= 0 && frame->offset + frame->len <= next_base) {
                // remove by not incrementing 'x'
                SCLogDebug("removing %p id %" PRIi64, frame, frame->id);
                FrameClean(frame);
#if defined(DEBUG) || defined(DEBUG_VALIDATION)
                removed++;
#endif
            } else {
                Frame *nframe;
                if (x >= FRAMES_STATIC_CNT) {
                    nframe = &frames->dframes[x - FRAMES_STATIC_CNT];
                } else {
                    nframe = &frames->sframes[x];
                }
                if (frame != nframe) {
                    FrameCopy(nframe, frame);
                    FrameClean(frame);
                }
                le = MIN(le, FrameLeftEdge(stream, nframe));
                x++;
            }
        }
    }
    frames->cnt = x;
    uint64_t o = STREAM_BASE_OFFSET(stream) + slide;
    DEBUG_VALIDATE_BUG_ON(o > le);
    DEBUG_VALIDATE_BUG_ON(le - o > UINT32_MAX);
    frames->left_edge_rel = (uint32_t)(le - o);

#ifdef DEBUG
    SCLogDebug("end: left edge %" PRIu64 ", left_edge_rel %u, stream base %" PRIu64
               " (+slide), cnt %u, removed %u, start %u",
            (uint64_t)frames->left_edge_rel + STREAM_BASE_OFFSET(stream) + slide,
            frames->left_edge_rel, STREAM_BASE_OFFSET(stream) + slide, frames->cnt, removed, start);
    char pf[32] = "";
    snprintf(pf, sizeof(pf), "%s:post_slide", ds);
    AppLayerFrameDumpForFrames(pf, frames);
#endif
    DEBUG_VALIDATE_BUG_ON(x != start - removed);
    return 0;
}

void AppLayerFramesSlide(Flow *f, const uint32_t slide, const uint8_t direction)
{
    FramesContainer *frames_container = AppLayerFramesGetContainer(f);
    if (frames_container == NULL)
        return;
    Frames *frames;
    TcpSession *ssn = f->protoctx;
    TcpStream *stream;
    if (direction == STREAM_TOSERVER) {
        stream = &ssn->client;
        frames = &frames_container->toserver;
        FrameSlide("toserver", frames, stream, slide);
    } else {
        stream = &ssn->server;
        frames = &frames_container->toclient;
        FrameSlide("toclient", frames, stream, slide);
    }
}

/**
 * \brief tx-child frame model: call func for every frames container a tx
 *  owns (created, even if currently empty) for the given direction.
 *  \note TCP only: UDP frames are per datagram and die with the tx.
 */
typedef void (*TxFramesDirFunc)(void *user, Frames *frames);

static void TxFramesForEach(Flow *f, const uint8_t direction, TxFramesDirFunc func, void *user)
{
    if (f->proto != IPPROTO_TCP || f->protoctx == NULL || f->alstate == NULL ||
            f->alproto == ALPROTO_UNKNOWN)
        return;
    AppLayerGetTxIteratorFunc IterFunc = AppLayerGetTxIterator(f->proto, f->alproto);
    if (IterFunc == NULL)
        return;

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
        const Frames *frames =
                direction == STREAM_TOSERVER ? &txd->frames->toserver : &txd->frames->toclient;
        /* Empty containers are visited on purpose: their left_edge_rel must
         * track the stream (slide/prune below) so it is not stale when the
         * container is refilled. */
        func(user, (Frames *)frames);
    }
}

struct TxFramesSlideCtx {
    const char *ds;
    const TcpStream *stream;
    const uint32_t slide;
};
static void TxFramesSlideOne(void *user, Frames *frames)
{
    struct TxFramesSlideCtx *ctx = user;
    FrameSlide(ctx->ds, frames, ctx->stream, ctx->slide);
}

/** \brief tx-child frame model: slide all tx-owned frames containers.
 *  Called alongside AppLayerFramesSlide when the stream buffer slides. */
void AppLayerFramesSlideTx(Flow *f, const uint32_t slide, const uint8_t direction)
{
    if (f->proto != IPPROTO_TCP || f->protoctx == NULL)
        return;
    TcpSession *ssn = f->protoctx;
    struct TxFramesSlideCtx ctx = {
        .ds = direction == STREAM_TOSERVER ? "toserver" : "toclient",
        .stream = direction == STREAM_TOSERVER ? &ssn->client : &ssn->server,
        .slide = slide,
    };
    TxFramesForEach(f, direction, TxFramesSlideOne, &ctx);
}

struct TxFramesLeftEdgeCtx {
    uint32_t min_rel;
    bool have;
};
static void TxFramesLeftEdgeOne(void *user, Frames *frames)
{
    if (frames->cnt == 0)
        return; /* an empty container's edge says nothing about needed data */
    struct TxFramesLeftEdgeCtx *ctx = user;
    if (!ctx->have || frames->left_edge_rel < ctx->min_rel) {
        ctx->min_rel = frames->left_edge_rel;
        ctx->have = true;
    }
}

/** \brief compute the minimum left edge (absolute stream offset) needed by
 *  all frames of the flow: the legacy container plus all tx-owned frames
 *  containers (tx-child frame model).
 *  \note a left_edge_rel of 0 (before the first prune/slide update) is a
 *  valid value that means "no slide", like the pre-tx-child behavior.
 *  \note only meaningful when a frames container with frames exists in the
 *  direction (legacy or tx-owned); check AppLayerFlowHasTxFrames() when the
 *  legacy container may be absent. TCP only.
 */
uint64_t AppLayerFramesGetLeftEdge(const Flow *f, const uint8_t direction)
{
    if (f->proto != IPPROTO_TCP || f->protoctx == NULL)
        return 0;

    const TcpSession *ssn = f->protoctx;
    const TcpStream *stream = (direction == STREAM_TOSERVER) ? &ssn->client : &ssn->server;
    const uint64_t base = STREAM_BASE_OFFSET(stream);

    const FramesContainer *fc = AppLayerFramesGetContainer(f);
    const Frames *frames =
            fc == NULL ? NULL : ((direction == STREAM_TOSERVER) ? &fc->toserver : &fc->toclient);
    uint64_t left = frames != NULL ? (uint64_t)frames->left_edge_rel + base : base;

    struct TxFramesLeftEdgeCtx ctx = { .min_rel = 0, .have = false };
    TxFramesForEach((Flow *)f, direction, TxFramesLeftEdgeOne, &ctx);
    if (ctx.have && (uint64_t)ctx.min_rel + base < left)
        left = (uint64_t)ctx.min_rel + base;

    return left;
}

struct TxFramesAnyCtx {
    bool have;
};
static void TxFramesAnyOne(void *user, Frames *frames)
{
    struct TxFramesAnyCtx *ctx = user;
    if (frames->cnt > 0)
        ctx->have = true;
}

/** \brief true if any live tx of the flow owns frames in the given
 *  direction (tx-child frame model). TCP only.
 *  \retval true at least one tx container has frames in \p dir
 *  \retval false no tx-owned frames in that direction
 */
bool AppLayerFlowHasTxFrames(const Flow *f, const uint8_t direction)
{
    /* Fast path: every tx-frame creation path first sets up the flow-level
     * container (and the attach and detach paths need it), so a flow
     * without one can not own frames in a tx. Without this check the walk
     * below runs on every packet for flows that have no frame rules at all. */
    if (AppLayerFramesGetContainer(f) == NULL)
        return false;
    struct TxFramesAnyCtx ctx = { false };
    TxFramesForEach((Flow *)f, direction, TxFramesAnyOne, &ctx);
    return ctx.have;
}

static void FrameFreeSingleFrame(Frames *frames, Frame *r)
{
    FrameDebug("free", frames, r);
    FrameClean(r);
}

static void FramesClear(Frames *frames)
{
    DEBUG_VALIDATE_BUG_ON(frames == NULL);

    SCLogDebug("frames %u", frames->cnt);
    for (uint16_t i = 0; i < frames->cnt; i++) {
        if (i < FRAMES_STATIC_CNT) {
            Frame *r = &frames->sframes[i];
            SCLogDebug("removing frame %p", r);
            FrameFreeSingleFrame(frames, r);
        } else {
            const uint16_t o = i - FRAMES_STATIC_CNT;
            Frame *r = &frames->dframes[o];
            SCLogDebug("removing frame %p", r);
            FrameFreeSingleFrame(frames, r);
        }
    }
    frames->cnt = 0;
}

void FramesFree(Frames *frames)
{
    DEBUG_VALIDATE_BUG_ON(frames == NULL);
    FramesClear(frames);
    SCFree(frames->dframes);
    frames->dframes = NULL;
}

/** \brief create new frame using a pointer to start of the frame
 */
Frame *AppLayerFrameNewByPointer(Flow *f, const StreamSlice *stream_slice,
        const uint8_t *frame_start, const int64_t len, int dir, uint8_t frame_type)
{
    SCLogDebug("frame_start:%p stream_slice->input:%p stream_slice->offset:%" PRIu64, frame_start,
            stream_slice->input, stream_slice->offset);

    if (!(FrameConfigTypeIsEnabled(f->alproto, frame_type)))
        return NULL;

        /* workarounds for many (unit|fuzz)tests not handling TCP data properly */
#if defined(UNITTESTS) || defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
    if (f->proto == IPPROTO_TCP && f->protoctx == NULL)
        return NULL;
    if (frame_start < stream_slice->input ||
            frame_start > stream_slice->input + stream_slice->input_len)
        return NULL;
#endif
    DEBUG_VALIDATE_BUG_ON(frame_start < stream_slice->input);
    DEBUG_VALIDATE_BUG_ON(stream_slice->input == NULL);
    DEBUG_VALIDATE_BUG_ON(f->proto == IPPROTO_TCP && f->protoctx == NULL);

    ptrdiff_t ptr_offset = frame_start - stream_slice->input;
#ifdef DEBUG
    uint64_t offset = ptr_offset + stream_slice->offset;
    SCLogDebug("flow %p direction %s frame %p starting at %" PRIu64 " len %" PRIi64
               " (offset %" PRIu64 ")",
            f, dir == 0 ? "toserver" : "toclient", frame_start, offset, len, stream_slice->offset);
#endif
    DEBUG_VALIDATE_BUG_ON(f->alparser == NULL);

    FramesContainer *frames_container = AppLayerFramesSetupContainer(f);
    if (frames_container == NULL)
        return NULL;

    Frames *frames;
    if (dir == 0) {
        frames = &frames_container->toserver;
    } else {
        frames = &frames_container->toclient;
    }

    uint64_t abs_frame_offset = stream_slice->offset + ptr_offset;

    Frame *r = FrameNew(frames, abs_frame_offset, len);
    if (r != NULL) {
        r->type = frame_type;
        FrameDebug("new_by_ptr", frames, r);
    }
    return r;
}

static Frame *AppLayerFrameUdp(
        Flow *f, const uint32_t frame_start_rel, const int64_t len, int dir, uint8_t frame_type)
{
    DEBUG_VALIDATE_BUG_ON(f->proto != IPPROTO_UDP);

    if (!(FrameConfigTypeIsEnabled(f->alproto, frame_type)))
        return NULL;

    FramesContainer *frames_container = AppLayerFramesSetupContainer(f);
    if (frames_container == NULL)
        return NULL;

    Frames *frames;
    if (dir == 0) {
        frames = &frames_container->toserver;
    } else {
        frames = &frames_container->toclient;
    }

    Frame *r = FrameNew(frames, frame_start_rel, len);
    if (r != NULL) {
        r->type = frame_type;
    }
    return r;
}

/** \brief create new frame using a relative offset from the start of the stream slice
 */
Frame *SCAppLayerFrameNewByRelativeOffset(Flow *f, const void *ss, const uint32_t frame_start_rel,
        const int64_t len, int dir, uint8_t frame_type)
{
    // need to hide StreamSlice argument
    // as we cannot bindgen a C function with an argument whose type
    // is defined in rust (at least before a suricata_core crate)
    const StreamSlice *stream_slice = (const StreamSlice *)ss;
    if (!(FrameConfigTypeIsEnabled(f->alproto, frame_type)))
        return NULL;

        /* workarounds for many (unit|fuzz)tests not handling TCP data properly */
#if defined(UNITTESTS) || defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
    if (f->proto == IPPROTO_TCP && f->protoctx == NULL)
        return NULL;
    if (stream_slice->input == NULL)
        return NULL;
#else
    DEBUG_VALIDATE_BUG_ON(stream_slice->input == NULL);
#endif
    DEBUG_VALIDATE_BUG_ON(f->proto == IPPROTO_TCP && f->protoctx == NULL);
    DEBUG_VALIDATE_BUG_ON(f->alparser == NULL);

    if (f->proto == IPPROTO_UDP) {
        return AppLayerFrameUdp(f, frame_start_rel, len, dir, frame_type);
    }

    FramesContainer *frames_container = AppLayerFramesSetupContainer(f);
    if (frames_container == NULL)
        return NULL;

    Frames *frames;
    if (dir == 0) {
        frames = &frames_container->toserver;
    } else {
        frames = &frames_container->toclient;
    }

    const uint64_t frame_abs_offset = (uint64_t)frame_start_rel + stream_slice->offset;
#ifdef DEBUG_VALIDATION
    const TcpSession *ssn = f->protoctx;
    const TcpStream *stream = dir == 0 ? &ssn->client : &ssn->server;
    BUG_ON(stream_slice->offset != STREAM_APP_PROGRESS(stream));
    BUG_ON(frame_abs_offset > STREAM_APP_PROGRESS(stream) + stream_slice->input_len);
#endif
    Frame *r = FrameNew(frames, frame_abs_offset, len);
    if (r != NULL) {
        r->type = frame_type;
    }
    return r;
}

/** \brief tx-child frame model (FFI): create a frame owned by a tx, using a
 *  relative offset from the start of the stream slice.
 */
Frame *SCAppLayerFrameNewInTxByRelativeOffset(Flow *f, const uint64_t tx_id, const void *ss,
        const uint32_t frame_start_rel, const int64_t len, int dir, const uint8_t frame_type,
        const uint8_t close_progress)
{
    // need to hide StreamSlice argument
    // as we cannot bindgen a C function with an argument whose type
    // is defined in rust (at least before a suricata_core crate)
    const StreamSlice *stream_slice = (const StreamSlice *)ss;
    if (f->alstate == NULL)
        return NULL;

    const uint64_t frame_abs_offset = (uint64_t)frame_start_rel + stream_slice->offset;
    Frame *r = AppLayerFrameNewInTxByAbsoluteOffset(
            f, f->alstate, tx_id, stream_slice, frame_abs_offset, len, dir, frame_type);
    if (r != NULL) {
        r->close_progress = close_progress;
    }
    return r;
}

/** tx-child frame model (FFI): attach a frame created in the flow container
 *  to the given tx's frames container (deferred-attach). Uses the flow's
 *  app-layer state. See AppLayerFrameAttachToTx(). */
int SCAppLayerFrameAttachToTx(Flow *f, const uint64_t tx_id, const int dir, const FrameId id)
{
    return AppLayerFrameAttachToTx(f, f->alstate, tx_id, dir, id);
}

void AppLayerFrameDump(Flow *f)
{
#ifdef DEBUG
    if (f->proto == IPPROTO_TCP && f->protoctx && f->alparser) {
        FramesContainer *frames_container = AppLayerFramesGetContainer(f);
        if (frames_container != NULL) {
            AppLayerFrameDumpForFrames("toserver::dump", &frames_container->toserver);
            AppLayerFrameDumpForFrames("toclient::dump", &frames_container->toclient);
        }
    }
#endif
}

/** \brief create new frame using the absolute offset from the start of the stream
 */
Frame *AppLayerFrameNewByAbsoluteOffset(Flow *f, const StreamSlice *stream_slice,
        const uint64_t frame_start, const int64_t len, int dir, uint8_t frame_type)
{
    if (!(FrameConfigTypeIsEnabled(f->alproto, frame_type)))
        return NULL;

        /* workarounds for many (unit|fuzz)tests not handling TCP data properly */
#if defined(UNITTESTS) || defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
    if (f->proto == IPPROTO_TCP && f->protoctx == NULL)
        return NULL;
    if (stream_slice->input == NULL)
        return NULL;
#else
    DEBUG_VALIDATE_BUG_ON(stream_slice->input == NULL);
#endif
    DEBUG_VALIDATE_BUG_ON(f->proto == IPPROTO_TCP && f->protoctx == NULL);
    DEBUG_VALIDATE_BUG_ON(f->alparser == NULL);
    DEBUG_VALIDATE_BUG_ON(frame_start < stream_slice->offset);
    DEBUG_VALIDATE_BUG_ON(frame_start - stream_slice->offset >= (uint64_t)INT_MAX);

    FramesContainer *frames_container = AppLayerFramesSetupContainer(f);
    if (frames_container == NULL)
        return NULL;

    Frames *frames;
    if (dir == 0) {
        frames = &frames_container->toserver;
    } else {
        frames = &frames_container->toclient;
    }

    SCLogDebug("flow %p direction %s frame type %u offset %" PRIu64 " len %" PRIi64
               " (slice offset %" PRIu64 ")",
            f, dir == 0 ? "toserver" : "toclient", frame_type, frame_start, len,
            stream_slice->offset);
    Frame *r = FrameNew(frames, frame_start, len);
    if (r != NULL) {
        r->type = frame_type;
    }
    return r;
}

/** \brief tx-child frame model: get or create the frames container owned by
 *  a tx. The container is freed with the tx in SCAppLayerTxDataCleanup. */
static FramesContainer *TxFrameContainerGet(Flow *f, AppLayerTxData *txd)
{
    FramesContainer *fc = txd->frames;
    if (fc == NULL) {
        fc = SCCalloc(1, sizeof(FramesContainer));
        if (fc == NULL)
            return NULL;
#ifdef DEBUG
        fc->toserver.ipproto = f->proto;
        fc->toserver.alproto = f->alproto;
        fc->toclient.ipproto = f->proto;
        fc->toclient.alproto = f->alproto;
#endif
        txd->frames = fc;
    }
    return fc;
}

/** \brief tx-child frame model: reopen a tx direction that just gained a
 *  frame after detection was done with it: clear the done marks and pull
 *  the direction's tx inspect watermark back to this transaction. */
static void TxFramesGainedLate(Flow *f, AppLayerTxData *txd, const uint64_t tx_id, const int dir)
{
    if (dir == 0) {
        txd->updated_ts = true;
        txd->flags &= ~APP_LAYER_TX_INSPECTED_TS;
    } else {
        txd->updated_tc = true;
        txd->flags &= ~APP_LAYER_TX_INSPECTED_TC;
    }
    AppLayerParserTxGainedFrames(f, tx_id, dir);
}

/* Pull the tx container's left edge back to cover a frame that reaches below
 * it: the edge can have advanced to app progress while the container was
 * empty, before a deferred attach added an older frame. TCP only. */
static void TxFramesEdgeInclude(Flow *f, Frames *tx_frames, const int dir, const Frame *frame)
{
    if (f->proto != IPPROTO_TCP || f->protoctx == NULL)
        return;
    TcpSession *ssn = f->protoctx;
    const TcpStream *stream = dir == 0 ? &ssn->client : &ssn->server;
    /* the frame needs data from its start offset: that is its left edge,
     * conservatively also when the app layer has not reached it yet */
    const uint64_t fle = (uint64_t)frame->offset;
    const uint64_t base = STREAM_BASE_OFFSET(stream);
    const uint64_t cur = (uint64_t)tx_frames->left_edge_rel + base;
    if (fle < cur) {
        tx_frames->left_edge_rel = fle > base ? (uint32_t)(fle - base) : 0;
    }
}

/**
 * \brief tx-child frame model: create a new frame owned by a transaction.
 *
 *  The frame is stored in the frames container owned by the tx, so it lives
 *  and dies with the tx. The tx_id is recorded on the frame directly.
 */
Frame *AppLayerFrameNewInTxByAbsoluteOffset(Flow *f, void *alstate, const uint64_t tx_id,
        const StreamSlice *stream_slice, const uint64_t frame_start, const int64_t len, int dir,
        uint8_t frame_type)
{
    if (!(FrameConfigTypeIsEnabled(f->alproto, frame_type)))
        return NULL;

        /* workarounds for many (unit|fuzz)tests not handling TCP data properly */
#if defined(UNITTESTS) || defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
    if (f->proto == IPPROTO_TCP && f->protoctx == NULL)
        return NULL;
    if (stream_slice->input == NULL)
        return NULL;
#else
    DEBUG_VALIDATE_BUG_ON(stream_slice->input == NULL);
#endif
    DEBUG_VALIDATE_BUG_ON(f->proto == IPPROTO_TCP && f->protoctx == NULL);
    DEBUG_VALIDATE_BUG_ON(f->alparser == NULL);
    DEBUG_VALIDATE_BUG_ON(frame_start < stream_slice->offset);
    DEBUG_VALIDATE_BUG_ON(frame_start - stream_slice->offset >= (uint64_t)INT_MAX);

    void *tx = AppLayerParserGetTx(f->proto, f->alproto, alstate, tx_id);
    if (tx == NULL)
        return NULL;
    AppLayerTxData *txd = AppLayerParserGetTxData(f->proto, f->alproto, tx);
    if (txd == NULL)
        return NULL;

    /* NOTE (POC FFI contract, decided): resolving the tx re-enters the
     * parser state for Rust parsers (e.g. SMB: smb_state_get_tx ->
     * get_tx_by_id(&mut self)) while the parser's parse() still holds its
     * &mut self. Single-threaded and safe in practice today, but the
     * promoted API should pass the tx (or its AppLayerTxData) through the
     * FFI instead of re-resolving it (see frame-tx-prototype.md). */

    FramesContainer *fc = TxFrameContainerGet(f, txd);
    if (fc == NULL)
        return NULL;

    Frames *frames;
    if (dir == 0) {
        frames = &fc->toserver;
    } else {
        frames = &fc->toclient;
    }

    /* frame ids form one sequence per flow and direction: they advance the
     * flow-level container's id counter (created on demand here, like the
     * legacy creation APIs), so eve-log/alert frame ids stay compatible
     * whether or not the flow also has legacy frames. */
    FramesContainer *flow_fc = AppLayerFramesSetupContainer(f);
    if (flow_fc == NULL)
        return NULL;
    Frames *id_counter = (dir == 0) ? &flow_fc->toserver : &flow_fc->toclient;

    SCLogDebug("flow %p tx %" PRIu64 " direction %s frame type %u offset %" PRIu64 " len %" PRIi64,
            f, tx_id, dir == 0 ? "toserver" : "toclient", frame_type, frame_start, len);
    Frame *r = FrameNewWithId(frames, frame_start, len, ++id_counter->base_id);
    if (r != NULL) {
        r->type = frame_type;
        r->tx_id = tx_id;
        r->flags |= FRAME_FLAG_TX_ID_SET;
        TxFramesEdgeInclude(f, frames, dir, r);
        FrameDebug("new_in_tx", frames, r);
        TxFramesGainedLate(f, txd, tx_id, dir);
    }
    return r;
}

/**
 * \brief tx-child frame model: look up a frame owned by a transaction.
 */
Frame *AppLayerFrameGetByIdInTx(
        const Flow *f, void *alstate, const uint64_t tx_id, const int dir, const FrameId frame_id)
{
    if (f->alstate == NULL || f->alproto == ALPROTO_UNKNOWN)
        return NULL;
    void *tx = AppLayerParserGetTx(f->proto, f->alproto, alstate, tx_id);
    if (tx == NULL)
        return NULL;
    AppLayerTxData *txd = AppLayerParserGetTxData(f->proto, f->alproto, tx);
    if (txd == NULL || txd->frames == NULL)
        return NULL;

    const Frames *frames;
    if (dir == 0) {
        frames = &txd->frames->toserver;
    } else {
        frames = &txd->frames->toclient;
    }
    return FrameGetById((Frames *)frames, frame_id);
}

void AppLayerFrameAddEvent(Frame *r, uint8_t e)
{
    if (r != NULL) {
        if (r->event_cnt < 4) { // TODO
            r->events[r->event_cnt++] = e;
        }
        FrameDebug("add_event", NULL, r);
    }
}

void SCAppLayerFrameAddEventById(const Flow *f, const int dir, const FrameId id, uint8_t e)
{
    Frame *frame = AppLayerFrameGetById(f, dir, id);
    AppLayerFrameAddEvent(frame, e);
}

void AppLayerFrameSetLength(Frame *frame, int64_t len)
{
    if (frame != NULL) {
        frame->len = len;
        FrameDebug("set_length", NULL, frame);
    }
}

void SCAppLayerFrameSetLengthById(const Flow *f, const int dir, const FrameId id, int64_t len)
{
    Frame *frame = AppLayerFrameGetById(f, dir, id);
    AppLayerFrameSetLength(frame, len);
}

void AppLayerFrameSetTxId(Frame *r, uint64_t tx_id)
{
    if (r != NULL) {
        r->flags |= FRAME_FLAG_TX_ID_SET;
        r->tx_id = tx_id;
        FrameDebug("set_txid", NULL, r);
    }
}

void SCAppLayerFrameSetTxIdById(const Flow *f, const int dir, const FrameId id, uint64_t tx_id)
{
    Frame *frame = AppLayerFrameGetById(f, dir, id);
    AppLayerFrameSetTxId(frame, tx_id);
}

Frame *AppLayerFrameGetById(const Flow *f, const int dir, const FrameId frame_id)
{
    FramesContainer *frames_container = AppLayerFramesGetContainer(f);
    SCLogDebug("get frame_id %" PRIi64 " direction %u/%s frames_container %p", frame_id, dir,
            dir == 0 ? "toserver" : "toclient", frames_container);
    if (frames_container == NULL)
        return NULL;

    Frames *frames;
    if (dir == 0) {
        frames = &frames_container->toserver;
    } else {
        frames = &frames_container->toclient;
    }
    SCLogDebug("frames %p", frames);
    return FrameGetById(frames, frame_id);
}

Frame *AppLayerFrameGetLastOpenByType(Flow *f, const int dir, const uint8_t frame_type)
{
    if (!(FrameConfigTypeIsEnabled(f->alproto, frame_type)))
        return NULL;

    FramesContainer *frames_container = AppLayerFramesGetContainer(f);
    SCLogDebug("get frame_type %" PRIu8 " direction %u/%s frames_container %p", frame_type, dir,
            dir == 0 ? "toserver" : "toclient", frames_container);
    if (frames_container != NULL) {
        const Frames *frames = dir == 0 ? &frames_container->toserver : &frames_container->toclient;
        Frame *frame = FrameGetLastOpenByType((Frames *)frames, frame_type);
        if (frame != NULL)
            return frame;
    }

    /* tx-child frame model: the open frame may be owned by a tx (e.g. an
     * SMTP response or data frame whose line/body spans multiple packets).
     * The tx scan returns the first open frame in ascending tx-id order,
     * i.e. the oldest tx's frame: valid while at most one open frame per
     * (direction, type) exists across live txs (parsers complete a frame
     * before starting the next one). */
    if (f->alstate == NULL || f->alproto == ALPROTO_UNKNOWN)
        return NULL;
    AppLayerGetTxIteratorFunc IterFunc = AppLayerGetTxIterator(f->proto, f->alproto);
    if (IterFunc == NULL)
        return NULL;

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
        const Frames *frames = dir == 0 ? &txd->frames->toserver : &txd->frames->toclient;
        Frame *frame = FrameGetLastOpenByType((Frames *)frames, frame_type);
        if (frame != NULL)
            return frame;
    }
    return NULL;
}

FrameState FrameGetState(const Frame *frame, const uint8_t progress_state)
{
    /* A frame tied to a progress state (close_progress != 0) is CLOSED once
     * the tx progress has reached it. A frame not tied to a state (0) is
     * reported as not closed here; the caller decides its completion (e.g.
     * at the tx end state). */
    if (frame->close_progress != 0 && progress_state >= frame->close_progress)
        return FRAME_STATE_CLOSED;
    /* not (yet) closed: NEW when never inspected, IN_PROGRESS otherwise. */
    return frame->inspect_progress == 0 ? FRAME_STATE_NEW : FRAME_STATE_IN_PROGRESS;
}

bool FrameIsClosed(const Frame *frame, const uint8_t tx_progress, const uint8_t tx_end_state)
{
    if (frame->close_progress != 0)
        return FrameGetState(frame, tx_progress) == FRAME_STATE_CLOSED;
    /* not tied to a progress state: conservatively closed only when the
     * whole direction is complete. */
    return tx_progress >= tx_end_state;
}

static inline bool FrameIsDone(const Frame *frame, const uint64_t abs_right_edge)
{
    /* byte-level "done" used by the pruner to free pinned stream data: the
     * frame's end is known and all of its bytes have been delivered. This is
     * distinct from the logical completeness in FrameGetState(). */
    if (frame->len < 0)
        return false;

    const int64_t frame_abs_offset = frame->offset;
    const int64_t frame_right_edge = frame_abs_offset + frame->len;
    if ((uint64_t)frame_right_edge <= abs_right_edge) {
        SCLogDebug("frame %p id %" PRIi64 " is done", frame, frame->id);
        return true;
    }
    return false;
}

static void FramePrune(Frames *frames, const TcpStream *stream, const bool eof)
{
#ifdef DEBUG_VALIDATION
    const uint64_t frames_le_start = (uint64_t)frames->left_edge_rel + STREAM_BASE_OFFSET(stream);
#endif
    SCLogDebug("start: left edge %" PRIu64 ", left_edge_rel %u, stream base %" PRIu64,
            (uint64_t)frames->left_edge_rel + STREAM_BASE_OFFSET(stream), frames->left_edge_rel,
            STREAM_BASE_OFFSET(stream));
    const uint64_t acked = StreamTcpGetUsable(stream, eof);
    uint64_t le = STREAM_APP_PROGRESS(stream);

#if defined(DEBUG) || defined(DEBUG_VALIDATION)
    const uint16_t start = frames->cnt;
    uint16_t removed = 0;
#endif
    uint16_t x = 0;
    for (uint16_t i = 0; i < frames->cnt; i++) {
        if (i < FRAMES_STATIC_CNT) {
            Frame *frame = &frames->sframes[i];
            FrameDebug("prune(s)", frames, frame);
            if (eof || FrameIsDone(frame, acked)) {
                // remove by not incrementing 'x'
                SCLogDebug("removing %p id %" PRIi64, frame, frame->id);
                FrameDebug("remove(s)", frames, frame);
                FrameClean(frame);
#if defined(DEBUG) || defined(DEBUG_VALIDATION)
                removed++;
#endif
            } else {
                const uint64_t fle = FrameLeftEdge(stream, frame);
                le = MIN(le, fle);
                SCLogDebug("le %" PRIu64 ", frame fle %" PRIu64, le, fle);
                Frame *nframe = &frames->sframes[x];
                if (frame != nframe) {
                    FrameCopy(nframe, frame);
                    FrameClean(frame);
                }
                x++;
            }
        } else {
            const uint16_t o = i - FRAMES_STATIC_CNT;
            Frame *frame = &frames->dframes[o];
            FrameDebug("prune(d)", frames, frame);
            if (eof || FrameIsDone(frame, acked)) {
                // remove by not incrementing 'x'
                SCLogDebug("removing %p id %" PRIi64, frame, frame->id);
                FrameDebug("remove(d)", frames, frame);
                FrameClean(frame);
#if defined(DEBUG) || defined(DEBUG_VALIDATION)
                removed++;
#endif
            } else {
                const uint64_t fle = FrameLeftEdge(stream, frame);
                le = MIN(le, fle);
                SCLogDebug("le %" PRIu64 ", frame fle %" PRIu64, le, fle);
                Frame *nframe;
                if (x >= FRAMES_STATIC_CNT) {
                    nframe = &frames->dframes[x - FRAMES_STATIC_CNT];
                } else {
                    nframe = &frames->sframes[x];
                }
                if (frame != nframe) {
                    FrameCopy(nframe, frame);
                    FrameClean(frame);
                }
                x++;
            }
        }
    }
    frames->cnt = x;
    DEBUG_VALIDATE_BUG_ON(le < STREAM_BASE_OFFSET(stream));
    DEBUG_VALIDATE_BUG_ON(le - STREAM_BASE_OFFSET(stream) > UINT32_MAX);
    frames->left_edge_rel = (uint32_t)(le - STREAM_BASE_OFFSET(stream));
#ifdef DEBUG
    SCLogDebug("end: left edge %" PRIu64 ", left_edge_rel %u, stream base %" PRIu64
               ", cnt %u, removed %u, start %u",
            (uint64_t)frames->left_edge_rel + STREAM_BASE_OFFSET(stream), frames->left_edge_rel,
            STREAM_BASE_OFFSET(stream), frames->cnt, removed, start);
    AppLayerFrameDumpForFrames("post_slide", frames);
#endif
    if (frames->cnt > 0) { // if we removed all this can fail
        DEBUG_VALIDATE_BUG_ON(frames_le_start > le);
    }
    DEBUG_VALIDATE_BUG_ON(x != start - removed);
}

struct TxFramesPruneCtx {
    const TcpStream *stream;
    const bool eof;
};
static void TxFramesPruneOne(void *user, Frames *frames)
{
    struct TxFramesPruneCtx *ctx = user;
    FramePrune(frames, ctx->stream, ctx->eof);
}

/** \brief tx-child frame model: prune frames owned by txs */
static void TxFramesPrune(Flow *f, const TcpStream *stream, const bool eof)
{
    if (AppLayerFramesGetContainer(f) == NULL)
        return; /* see AppLayerFlowHasTxFrames: no container, no tx frames */
    struct TxFramesPruneCtx ctx = { .stream = stream, .eof = eof };
    const TcpSession *ssn = f->protoctx;
    const uint8_t dir = stream == &ssn->client ? STREAM_TOSERVER : STREAM_TOCLIENT;
    TxFramesForEach(f, dir, TxFramesPruneOne, &ctx);
}

/** \brief tx-child frame model: free all tx-owned frames containers.
 *  Used when the app layer is disabled for the flow. */
static void TxFramesFreeAll(Flow *f)
{
    if (f->proto != IPPROTO_TCP || f->alstate == NULL || f->alproto == ALPROTO_UNKNOWN)
        return;
    AppLayerGetTxIteratorFunc IterFunc = AppLayerGetTxIterator(f->proto, f->alproto);
    if (IterFunc == NULL)
        return;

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
        FramesFree(&txd->frames->toserver);
        FramesFree(&txd->frames->toclient);
        SCFree(txd->frames);
        txd->frames = NULL;
    }
}

/** \brief tx-child frame model: move the frames of a freed tx into the
 *  flow-level frame container.
 *
 *  A tx can be freed in the same packet in which its last frame completed
 *  (e.g. the final SMTP reply completing the response side). Frame
 *  detection has already run in the tx pass, but the frame JSON logging
 *  and any later frame-pass visit happen after the tx is gone. Re-parenting
 *  the frames to the flow container (keeping their frame id and tx_id
 *  association) keeps them visible so the frame events are not lost. The
 *  frames are pruned from the flow container as usual once their stream
 *  data has been consumed.
 *  The flow container is created on demand: in a tx-child-only
 *  configuration (only tx-child frame rules loaded, no frame JSON output)
 *  it may not exist yet.
 *  The source containers are cleared after copying: the flow container
 *  copies own the frames from now on. For parsers whose tx is freed right
 *  after (HTP/SMTP/SMB) this is a no-op, but for TLS the single tx lives
 *  until flow teardown; leaving the originals would make the frames
 *  reachable from both containers (double inspection/logging once an
 *  unfinished frame completes).
 */
void AppLayerTxFramesDetachToFlow(Flow *f, const AppLayerTxData *txd)
{
    if (f == NULL || txd == NULL || txd->frames == NULL || f->proto != IPPROTO_TCP)
        return;
    FramesContainer *fc = AppLayerFramesSetupContainer(f);
    if (fc == NULL)
        return;

    for (int dir = 0; dir < 2; dir++) {
        const Frames *src = dir == 0 ? &txd->frames->toserver : &txd->frames->toclient;
        Frames *dst = dir == 0 ? &fc->toserver : &fc->toclient;
        for (uint16_t i = 0; i < src->cnt; i++) {
            Frame *frame = FrameGetByIndex((Frames *)src, i);
            if (frame == NULL)
                continue;
            Frame *nf = FrameNewWithId(dst, frame->offset, frame->len, frame->id);
            if (nf == NULL)
                continue;
            FrameCopy(nf, frame);
            TxFramesEdgeInclude(f, dst, dir, nf);
            FrameDebug("detach_to_flow", dst, nf);
        }
    }
    FramesClear((Frames *)&txd->frames->toserver);
    FramesClear((Frames *)&txd->frames->toclient);
}

/** Remove the frame with the given id from a container, compacting the
 *  frame array (the slots after it are shifted down). Used by
 *  AppLayerFrameAttachToTx.
 *  \retval 0 if removed, -1 if not found. */
static int FrameRemoveById(Frames *frames, const FrameId id)
{
    const uint16_t original = frames->cnt;
    uint16_t x = 0;
    for (uint16_t i = 0; i < frames->cnt; i++) {
        Frame *frame = FrameGetByIndex(frames, i);
        if (frame == NULL)
            continue;
        if (frame->id == id) {
            FrameClean(frame);
            continue;
        }
        Frame *nframe = FrameGetByIndex(frames, x);
        if (nframe == NULL) {
            /* can not happen: x <= i < cnt, so slot x is a live frame; the
             * check keeps FrameCopy from being fed a NULL dst on paper. */
            continue;
        }
        if (frame != nframe) {
            FrameCopy(nframe, frame);
            FrameClean(frame);
        }
        x++;
    }
    frames->cnt = x;
    return (x == original - 1) ? 0 : -1;
}

/**
 * \brief Attach a frame created in the flow container to a tx's frames
 *        container (deferred-attach, relaxed tx-child contract).
 *
 * Some parsers create a frame before the owning tx exists (the frame/line
 * is what triggers the tx). This moves the frame from the flow container
 * into the tx's frames container once the tx is formed, so the frame lives
 * and dies with the tx and is inspected in the tx pass. The frame keeps
 * its id, type and offset; its tx_id is set to the owning tx (0-based, as
 * in the tx-child creation API). This is the reverse of
 * AppLayerTxFramesDetachToFlow.
 *
 * \param f flow
 * \param alstate app-layer state
 * \param tx_id the owning tx's id (0-based)
 * \param dir direction (0=toserver, 1=toclient)
 * \param id the frame's id (flow-level)
 * \retval 0 on success, -1 on failure (frame or tx container not found)
 */
int AppLayerFrameAttachToTx(
        Flow *f, void *alstate, const uint64_t tx_id, const int dir, const FrameId id)
{
    if (f == NULL || alstate == NULL)
        return -1;

    FramesContainer *fc = AppLayerFramesGetContainer(f);
    if (fc == NULL)
        return -1;
    Frames *frames = (dir == 0) ? &fc->toserver : &fc->toclient;
    Frame *frame = FrameGetById(frames, id);
    if (frame == NULL)
        return -1;

    void *tx = AppLayerParserGetTx(f->proto, f->alproto, alstate, tx_id);
    if (tx == NULL)
        return -1;
    AppLayerTxData *txd = AppLayerParserGetTxData(f->proto, f->alproto, tx);
    if (txd == NULL)
        return -1;
    FramesContainer *tx_fc = TxFrameContainerGet(f, txd);
    if (tx_fc == NULL)
        return -1;
    Frames *tx_frames = (dir == 0) ? &tx_fc->toserver : &tx_fc->toclient;

    Frame *nf = FrameNewWithId(tx_frames, frame->offset, frame->len, frame->id);
    if (nf == NULL)
        return -1;
    FrameCopy(nf, frame);
    AppLayerFrameSetTxId(nf, tx_id);
    TxFramesEdgeInclude(f, tx_frames, dir, nf);
    FrameDebug("attach_to_tx", tx_frames, nf);

    /* move: drop the original from the flow container */
    if (FrameRemoveById(frames, id) != 0)
        return -1;

    TxFramesGainedLate(f, txd, tx_id, dir);

    return 0;
}

/** \brief tx-child frame model: retire the tx-owned UDP frames of a direction
 *  at the end of the packet that carried them.
 *
 *  A UDP frame has no stream: its offset and bytes belong to the datagram it
 *  was created from. The flow-level container is cleared the same way (see
 *  FramesPrune), and a tx-owned frame needs it just as much, because the tx
 *  outlives the datagram: LDAP keeps a request tx open until its response
 *  arrives, so without this the next to_server datagram walks that tx again
 *  and inspects the old frame against the new packet's bytes, duplicating
 *  alerts and crediting content to the wrong transaction. */
static void TxFramesPruneUdp(Flow *f, const Packet *p)
{
    if (f->alstate == NULL || f->alproto == ALPROTO_UNKNOWN)
        return;
    if (AppLayerFramesGetContainer(f) == NULL)
        return; /* see AppLayerFlowHasTxFrames: no container, no tx frames */
    AppLayerGetTxIteratorFunc IterFunc = AppLayerGetTxIterator(f->proto, f->alproto);
    if (IterFunc == NULL)
        return;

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
        Frames *frames = PKT_IS_TOSERVER(p) ? &txd->frames->toserver : &txd->frames->toclient;
        if (frames->cnt > 0) {
            SCLogDebug("clearing tx %" PRIu64 " UDP frames (%s)", ires.tx_id,
                    PKT_IS_TOSERVER(p) ? "toserver" : "toclient");
            FramesClear(frames);
        }
    }
}

void FramesPrune(Flow *f, Packet *p)
{
    if (f->proto == IPPROTO_TCP && f->protoctx == NULL)
        return;
    FramesContainer *frames_container = AppLayerFramesGetContainer(f);
    if (frames_container == NULL && f->alstate == NULL)
        return;

    Frames *frames;

    if (p->proto == IPPROTO_UDP) {
        if (frames_container != NULL) {
            SCLogDebug("clearing all UDP frames");
            if (PKT_IS_TOSERVER(p)) {
                frames = &frames_container->toserver;
            } else {
                frames = &frames_container->toclient;
            }
            FramesClear(frames);
        }
        /* tx-owned UDP frames are per datagram too: the tx may outlive it. */
        TxFramesPruneUdp(f, p);
        return;
    }

    TcpSession *ssn = f->protoctx;

    if ((ssn->flags & STREAMTCP_FLAG_APP_LAYER_DISABLED) &&
            (p->flags & PKT_PSEUDO_DETECTLOG_FLUSH) == 0) {
        AppLayerFramesFreeContainer(f);
        TxFramesFreeAll(f);
        return;
    }

    TcpStream *stream;
    if (PKT_IS_TOSERVER(p)) {
        stream = &ssn->client;
    } else {
        stream = &ssn->server;
    }

    const bool eof = ssn->state == TCP_CLOSED || PKT_IS_PSEUDOPKT(p);
    SCLogDebug("eof %s", eof ? "TRUE" : "false");
    if (frames_container != NULL) {
        frames = PKT_IS_TOSERVER(p) ? &frames_container->toserver : &frames_container->toclient;
        FramePrune(frames, stream, eof);
    }
    TxFramesPrune(f, stream, eof);
}
