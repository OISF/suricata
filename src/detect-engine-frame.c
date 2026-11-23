/* Copyright (C) 2021-2023 Open Information Security Foundation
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
#include "suricata.h"

#include "app-layer-parser.h"
#include "rust.h"
#include "app-layer-frames.h"

#include "detect-engine.h"
#include "detect-engine-prefilter.h"
#include "detect-engine-content-inspection.h"
#include "detect-engine-mpm.h"
#include "detect-engine-frame.h"

#include "stream-tcp.h"

#include "util-profiling.h"
#include "util-validate.h"
#include "util-print.h"
#include "util-prefilter.h"
#include "util-misc.h"
#include "counters.h"
#include "conf.h"

#ifdef BUILD_HYPERSCAN
#include "util-mpm-hs-core.h"
#endif

struct FrameStreamData {
    // shared between prefilter and inspect
    DetectEngineThreadCtx *det_ctx;
    const DetectEngineTransforms *transforms;
    const Frame *frame;
    int list_id;
    uint32_t idx; /**< multi buffer idx, incremented for each stream chunk */

    // inspection only
    const DetectEngineFrameInspectionEngine *inspect_engine;
    const Signature *s;
    int inspect_result; // DETECT_ENGINE_INSPECT_SIG_MATCH / DETECT_ENGINE_INSPECT_SIG_NO_MATCH
    bool do_search;     /**< prefilter: run the block MPM search in the buffer walk */
    Packet *p;

    // prefilter only
    const MpmCtx *mpm_ctx;            /**< MPM context used by the prefilter */
    uint64_t requested_stream_offset; /**< absolute start of the buffer walk */
};

static bool SetupStreamCallbackData(struct FrameStreamData *dst, const TcpSession *ssn,
        const TcpStream *stream, DetectEngineThreadCtx *det_ctx,
        const DetectEngineTransforms *transforms, const Frames *_frames, const Frame *frame,
        const int list_id, const bool eof);

static bool BufferSetup(struct FrameStreamData *fsd, InspectionBuffer *buffer, const uint8_t *input,
        const uint32_t input_len, const uint64_t input_offset);
static void BufferSetupUdp(DetectEngineThreadCtx *det_ctx, InspectionBuffer *buffer,
        const Frame *frame, const Packet *p, const DetectEngineTransforms *transforms);

void DetectRunPrefilterFrame(DetectEngineThreadCtx *det_ctx, const SigGroupHead *sgh, Packet *p,
        Frames *frames, Frame *frame, const AppProto alproto)
{
    SCLogDebug("pcap_cnt %" PRIu64, PcapPacketCntGet(p));
    PrefilterEngine *engine = sgh->frame_engines;
    do {
        if ((engine->alproto == alproto || engine->alproto == ALPROTO_UNKNOWN) &&
                (engine->ctx.frame_type == frame->type ||
                        engine->ctx.frame_type == FRAME_ANY_TYPE)) {
            SCLogDebug("frame %p engine %p", frame, engine);
            PREFILTER_PROFILING_START(det_ctx);
            engine->cb.PrefilterFrame(det_ctx, engine->pectx, p, frames, frame);
            PREFILTER_PROFILING_END(det_ctx, engine->gid);
        }
        if (engine->is_last)
            break;
        engine++;
    } while (1);
}

/* generic mpm for frame engines */

// TODO same as Generic?
typedef struct PrefilterMpmFrameCtx {
    int list_id;                              /**< frame buffer/list id */
    bool streaming;                           /**< use the stream-mode prefilter */
    const MpmCtx *mpm_ctx;                    /**< pattern matcher context */
    const DetectEngineTransforms *transforms; /**< transforms for this list */
} PrefilterMpmFrameCtx;

/*
 * Per-frame streaming MPM state for frame:stream.
 *
 * The stream is fed once and matches are kept in a small sid -> match_end
 * table. On every prefilter pass the sids whose match end is still inside the
 * window the legacy block MPM would have scanned are replayed into pmq.
 */
#ifdef BUILD_HYPERSCAN

#define FRAME_MPM_STREAM_MAX_MATCHES      2048
#define FRAME_MPM_STREAM_MAX_FEED_MATCHES 4096
#define FRAME_MPM_STREAM_MATCH_INIT       64

SC_ATOMIC_DECLARE(uint64_t, g_frame_mpm_stream_mem);
SC_ATOMIC_DECLARE(uint64_t, g_frame_mpm_stream_streams);
static uint64_t g_frame_mpm_stream_memcap;
static uint64_t g_frame_mpm_stream_flow_memcap;
static bool g_frame_mpm_stream_init;
static bool g_frame_mpm_stream_counters;

/** One pattern's latest match end in the frame stream. */
typedef struct FrameMpmStreamMatch_ {
    uint32_t pat_id;    /**< index into the stream pattern database */
    uint32_t used;      /**< open-addressing slot state */
    uint64_t match_end; /**< absolute stream offset one past the match */
} FrameMpmStreamMatch;

/**
 * Per-frame state for the frame:stream streaming MPM.
 *
 * Stored in Frame::stream_ctx and freed when the frame is cleaned or the
 * flow is freed. The pattern database reference keeps the stream database
 * alive across de_ctx reloads.
 */
typedef struct FrameMpmStreamState_ {
    uint16_t sm_list; /**< frame MPM list this state was opened for */
    bool closed;      /**< frame end/EOF reached, stream closed */
    bool broken;      /**< fall back to the block MPM for this frame */

    uint64_t *flow_mem; /**< Frames::stream_mem of the direction, for the memcap */

    PatternDatabase *pd; /**< reference-held stream pattern database */
    hs_stream_t *hs;     /**< open stream, NULL before open and after close */
    uint64_t base;       /**< absolute stream offset of HS stream offset 0 */
    uint64_t fed;        /**< absolute stream offset fed so far */

    uint64_t mem;    /**< total charged: stream state + match table */
    uint64_t hs_mem; /**< charged stream state, for release on close */

    FrameMpmStreamMatch *matches; /**< pattern -> latest match end hash table */
    uint32_t match_cnt;           /**< used slots */
    uint32_t match_size;          /**< table size, power of two */
} FrameMpmStreamState;

static uint64_t FrameMpmStreamMemuseGlobalCounter(void)
{
    return SC_ATOMIC_GET(g_frame_mpm_stream_mem);
}

static uint64_t FrameMpmStreamsGlobalCounter(void)
{
    return SC_ATOMIC_GET(g_frame_mpm_stream_streams);
}

void FrameStreamInitCtx(void)
{
    if (g_frame_mpm_stream_init)
        return;
    g_frame_mpm_stream_init = true;

    SC_ATOMIC_INIT(g_frame_mpm_stream_mem);
    SC_ATOMIC_INIT(g_frame_mpm_stream_streams);
    g_frame_mpm_stream_memcap = 256ULL * 1024 * 1024;
    g_frame_mpm_stream_flow_memcap = 256ULL * 1024;

    const char *val = NULL;
    if (SCConfGet("detect.mpm.frame.streaming-memcap", &val) == 1 && val != NULL) {
        if (ParseSizeStringU64(val, &g_frame_mpm_stream_memcap) < 0) {
            SCLogError("invalid detect.mpm.frame.streaming-memcap: %s", val);
        }
    }
    if (SCConfGet("detect.mpm.frame.streaming-flow-memcap", &val) == 1 && val != NULL) {
        if (ParseSizeStringU64(val, &g_frame_mpm_stream_flow_memcap) < 0) {
            SCLogError("invalid detect.mpm.frame.streaming-flow-memcap: %s", val);
        }
    }
}

void FrameStreamRegisterGlobalCounters(void)
{
    if (g_frame_mpm_stream_counters)
        return;
    g_frame_mpm_stream_counters = true;
    StatsRegisterGlobalCounter("detect.frame_stream.memuse", FrameMpmStreamMemuseGlobalCounter);
    StatsRegisterGlobalCounter("detect.frame_stream.streams", FrameMpmStreamsGlobalCounter);
}

/* The state struct, the HS stream state and the match table are charged
 * against the caps. Once a cap is hit the state is marked broken and the
 * frame uses the block path, so traffic can only fill up to the configured
 * limits. */
/** Advisory check; FrameMpmStreamMemAdd() reserves globally with CAS. */
static bool FrameMpmStreamMemCanAdd(const FrameMpmStreamState *state, uint64_t delta)
{
    const uint64_t flow = *state->flow_mem + delta;
    const uint64_t global = SC_ATOMIC_GET(g_frame_mpm_stream_mem) + delta;
    return !((g_frame_mpm_stream_flow_memcap != 0 && flow > g_frame_mpm_stream_flow_memcap) ||
             (g_frame_mpm_stream_memcap != 0 && global > g_frame_mpm_stream_memcap));
}

/** Charge memory to the per-direction and global stream caps.
 *
 * The global charge is reserved with CAS so concurrent detection workers
 * cannot all pass a check against the same value and then overshoot the cap.
 */
static bool FrameMpmStreamMemAdd(FrameMpmStreamState *state, uint64_t delta)
{
    if (delta == 0)
        return true;
    if (g_frame_mpm_stream_flow_memcap != 0 &&
            (*state->flow_mem > g_frame_mpm_stream_flow_memcap ||
                    delta > g_frame_mpm_stream_flow_memcap - *state->flow_mem))
        return false;
    if (g_frame_mpm_stream_memcap != 0) {
        uint64_t cur = SC_ATOMIC_GET(g_frame_mpm_stream_mem);
        while (cur <= g_frame_mpm_stream_memcap && delta <= g_frame_mpm_stream_memcap - cur) {
            if (SC_ATOMIC_CAS(&g_frame_mpm_stream_mem, cur, cur + delta)) {
                *state->flow_mem += delta;
                state->mem += delta;
                return true;
            }
            /* Re-read: the non-C11 CAS fallback does not update cur. */
            cur = SC_ATOMIC_GET(g_frame_mpm_stream_mem);
        }
        return false;
    }
    *state->flow_mem += delta;
    state->mem += delta;
    (void)SC_ATOMIC_ADD(g_frame_mpm_stream_mem, delta);
    return true;
}

/** Release memory charged by FrameMpmStreamMemAdd(). */
static void FrameMpmStreamMemSub(FrameMpmStreamState *state, uint64_t delta)
{
    if (delta == 0)
        return;
    if (delta > state->mem)
        delta = state->mem;
    state->mem -= delta;
    *state->flow_mem = *state->flow_mem >= delta ? *state->flow_mem - delta : 0;
    (void)SC_ATOMIC_SUB(g_frame_mpm_stream_mem, delta);
}

static uint32_t FrameMpmStreamMatchHash(uint32_t pat_id, uint32_t size)
{
    return (pat_id * 2654435761u) & (size - 1);
}

/** Free the match table and release its charge. */
static void FrameMpmStreamMatchesFree(FrameMpmStreamState *state)
{
    if (state->matches != NULL) {
        FrameMpmStreamMemSub(state, (uint64_t)state->match_size * sizeof(*state->matches));
        SCFree(state->matches);
        state->matches = NULL;
    }
    state->match_cnt = 0;
    state->match_size = 0;
}

/** Grow and rehash the match table, respecting the memory caps. */
static bool FrameMpmStreamMatchGrow(FrameMpmStreamState *state)
{
    const uint32_t new_size =
            state->match_size == 0 ? FRAME_MPM_STREAM_MATCH_INIT : state->match_size * 2;
    if (new_size > FRAME_MPM_STREAM_MAX_MATCHES)
        return false;
    const uint64_t old_bytes = (uint64_t)state->match_size * sizeof(*state->matches);
    const uint64_t new_bytes = (uint64_t)new_size * sizeof(*state->matches);
    if (!FrameMpmStreamMemAdd(state, new_bytes - old_bytes))
        return false;

    FrameMpmStreamMatch *m = SCCalloc(new_size, sizeof(*m));
    if (m == NULL) {
        FrameMpmStreamMemSub(state, new_bytes - old_bytes);
        return false;
    }
    for (uint32_t i = 0; i < state->match_size; i++) {
        if (!state->matches[i].used)
            continue;
        uint32_t idx = FrameMpmStreamMatchHash(state->matches[i].pat_id, new_size);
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
 * must stay a candidate while that match is still inside the window: it may
 * have trailing content in a later chunk, and IPS re-inspects the slide. The
 * match end lets replay re-add the sids on those passes and expire them once
 * the window has moved past the match. Without the table the rule would only
 * be seen on the reporting pass and alerts would differ from the block path.
 *
 * The table is keyed by the stream pattern id, not by sid, so a match costs
 * one hash update regardless of how many sids the pattern expands to. Sids
 * are looked up only when the entry is replayed. If the table or the memory
 * cap is exhausted the state is marked broken so the frame falls back to the
 * block MPM.
 */
static void FrameMpmStreamAddMatch(FrameMpmStreamState *state, uint32_t pat_id, uint64_t match_end)
{
    if (state->match_size == 0 || (state->match_size < FRAME_MPM_STREAM_MAX_MATCHES &&
                                          (state->match_cnt + 1) * 10 >= state->match_size * 7)) {
        if (!FrameMpmStreamMatchGrow(state)) {
            state->broken = true;
            return;
        }
    }
    /* Keep one slot empty: the deletion walk needs an empty slot to stop. */
    if (state->match_cnt + 1 >= state->match_size) {
        state->broken = true;
        return;
    }

    uint32_t idx = FrameMpmStreamMatchHash(pat_id, state->match_size);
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
static void FrameMpmStreamMatchRemove(FrameMpmStreamState *state, uint32_t idx)
{
    const uint32_t mask = state->match_size - 1;
    uint32_t hole = idx;
    uint32_t next = (hole + 1) & mask;
    uint32_t probes = 0;
    while (state->matches[next].used && probes++ < state->match_size) {
        const uint32_t home =
                FrameMpmStreamMatchHash(state->matches[next].pat_id, state->match_size);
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

static void FrameMpmStreamCloseHs(FrameMpmStreamState *state, MpmThreadCtx *mtc)
{
    if (state->hs != NULL) {
        SCHSStreamClose(state->hs, mtc, NULL, NULL);
        state->hs = NULL;
        (void)SC_ATOMIC_SUB(g_frame_mpm_stream_streams, 1);
        FrameMpmStreamMemSub(state, state->hs_mem);
        state->hs_mem = 0;
    }
    state->closed = true;
}

void FrameStreamCtxFree(void *ptr)
{
    FrameMpmStreamState *state = ptr;
    if (state == NULL)
        return;
    FrameMpmStreamCloseHs(state, NULL);
    FrameMpmStreamMatchesFree(state);
    if (state->pd != NULL) {
        SCHSStreamRelease(state->pd);
        state->pd = NULL;
    }
    FrameMpmStreamMemSub(state, sizeof(*state));
    SCFree(state);
}

static FrameMpmStreamState *FrameMpmStreamStateGet(Frame *frame, Frames *frames,
        const MpmCtx *mpm_ctx, const int list_id, const bool de_ctx_changed)
{
    FrameMpmStreamState *state = frame->stream_ctx;
    const PatternDatabase *pd = SCHSStreamGetPd(mpm_ctx);
    const bool had_state = state != NULL;
    if (state != NULL && (de_ctx_changed || state->sm_list != list_id ||
                                 (state->pd != NULL && state->pd != pd))) {
        /* ruleset / SGH change: drop the stream, let the block path handle
         * the rest of this frame. */
        FrameStreamCtxFree(state);
        frame->stream_ctx = NULL;
        state = NULL;
    }
    if (state == NULL) {
        state = SCCalloc(1, sizeof(*state));
        if (state == NULL)
            return NULL;
        state->flow_mem = &frames->stream_mem;
        state->sm_list = (uint16_t)list_id;
        state->base = frame->offset;
        state->fed = frame->offset;
        state->broken = had_state;
        if (!FrameMpmStreamMemAdd(state, sizeof(*state))) {
            SCFree(state);
            return NULL;
        }
        frame->stream_ctx = state;
    }
    return state;
}

/** Feed data to the stream for the current packet. */
typedef struct FrameMpmFeedCtx_ {
    FrameMpmStreamState *state;     /**< stream state being fed */
    const Frame *frame;             /**< frame used for the end clamp */
    DetectEngineThreadCtx *det_ctx; /**< for the MPM scratch */
    uint64_t frame_end;             /**< absolute end, UINT64_MAX if unknown */
    uint32_t feed_matches;          /**< callback budget for this feed */
} FrameMpmFeedCtx;

static int FrameMpmStreamMatchEvent(unsigned int pat_id, unsigned long long to, void *cb_data)
{
    FrameMpmFeedCtx *fc = cb_data;
    FrameMpmStreamState *state = fc->state;
    uint64_t match_end = state->base + to;
    if (fc->frame->len >= 0 && match_end > fc->frame->offset + (uint64_t)fc->frame->len) {
        return 0;
    }
    if (++fc->feed_matches > FRAME_MPM_STREAM_MAX_FEED_MATCHES) {
        state->broken = true;
        return 1;
    }
    FrameMpmStreamAddMatch(state, pat_id, match_end);
    return state->broken ? 1 : 0;
}

static int FrameMpmStreamFeedCb(
        void *cb_data, const uint8_t *input, const uint32_t input_len, const uint64_t input_offset)
{
    FrameMpmFeedCtx *fc = cb_data;
    FrameMpmStreamState *state = fc->state;
    if (state->broken)
        return 1;
    if (input_offset > state->fed) {
        /* frame start slid out or a reassembly gap */
        state->broken = true;
        return 1;
    }
    if (input_offset + input_len <= state->fed)
        return 0;

    const uint32_t skip = (uint32_t)(state->fed - input_offset);
    uint32_t len = input_len - skip;
    uint64_t end = state->fed + len;
    if (fc->frame_end != UINT64_MAX && end > fc->frame_end) {
        len = (uint32_t)(fc->frame_end - state->fed);
        end = fc->frame_end;
    }
    if (len == 0)
        return (fc->frame_end != UINT64_MAX && state->fed >= fc->frame_end) ? 1 : 0;

    int r = SCHSStreamScan(
            state->hs, &fc->det_ctx->mtc, input + skip, len, FrameMpmStreamMatchEvent, fc);
    if (r != 0) {
        state->broken = true;
        return 1;
    }
    state->fed = end;
    if (fc->frame_end != UINT64_MAX && state->fed >= fc->frame_end) {
        FrameMpmStreamCloseHs(state, &fc->det_ctx->mtc);
        return 1;
    }
    return 0;
}

static bool FrameMpmStreamFeed(FrameMpmStreamState *state, const Frame *frame, TcpSession *ssn,
        TcpStream *stream, DetectEngineThreadCtx *det_ctx, const MpmCtx *mpm_ctx, bool eof)
{
    if (state->broken)
        return false;
    if (state->closed)
        return true;

    if (state->hs == NULL) {
        if (state->fed < STREAM_BASE_OFFSET(stream) || state->fed < frame->offset) {
            state->broken = true;
            return false;
        }
        /* The stream DB compiles offsets relative to the frame, so the
         * stream must start at the frame start. */
        if (state->fed != frame->offset) {
            state->broken = true;
            return false;
        }
        const uint64_t size = SCHSStreamSize(SCHSStreamGetPd(mpm_ctx));
        if (!FrameMpmStreamMemCanAdd(state, size)) {
            state->broken = true;
            return false;
        }
        PatternDatabase *pd = NULL;
        if (SCHSStreamOpen(mpm_ctx, &state->hs, &pd) != 0) {
            state->broken = true;
            return false;
        }
        if (!FrameMpmStreamMemAdd(state, size)) {
            SCHSStreamClose(state->hs, &det_ctx->mtc, NULL, NULL);
            SCHSStreamRelease(pd);
            state->hs = NULL;
            state->broken = true;
            return false;
        }
        state->pd = pd;
        state->base = state->fed;
        state->hs_mem = size;
        (void)SC_ATOMIC_ADD(g_frame_mpm_stream_streams, 1);
    }

    const uint64_t frame_end = frame->len < 0 ? UINT64_MAX : frame->offset + (uint64_t)frame->len;
    if (frame_end != UINT64_MAX && state->fed >= frame_end) {
        FrameMpmStreamCloseHs(state, &det_ctx->mtc);
        return true;
    }

    FrameMpmFeedCtx fc = { state, frame, det_ctx, frame_end, 0 };
    StreamReassembleForFrame(ssn, stream, FrameMpmStreamFeedCb, &fc, state->fed, eof);
    if (state->broken) {
        FrameMpmStreamCloseHs(state, &det_ctx->mtc);
        FrameMpmStreamMatchesFree(state);
        if (state->pd != NULL) {
            SCHSStreamRelease(state->pd);
            state->pd = NULL;
        }
        return false;
    }
    return true;
}

/** Replay live pattern sids for the block window and drop expired entries. */
static void FrameMpmStreamReplay(FrameMpmStreamState *state, const Frame *frame,
        const uint64_t win_start, PrefilterRuleStore *pmq)
{
    if (state->pd == NULL || state->matches == NULL)
        return;
    const uint64_t frame_end = frame->len < 0 ? UINT64_MAX : frame->offset + (uint64_t)frame->len;
    uint32_t i = 0;
    while (i < state->match_size) {
        FrameMpmStreamMatch *m = &state->matches[i];
        if (!m->used) {
            i++;
            continue;
        }
        if (m->match_end <= win_start || (frame_end != UINT64_MAX && m->match_end > frame_end)) {
            FrameMpmStreamMatchRemove(state, i);
            continue;
        }
        const SigIntId *sids = NULL;
        uint32_t sids_size = 0;
        if (SCHSStreamPatternSids(state->pd, m->pat_id, &sids, &sids_size))
            PrefilterAddSids(pmq, sids, sids_size);
        i++;
    }
    SCLogDebug("frame %" PRIi64 " stream replay: win_start %" PRIu64 " -> %u patterns", frame->id,
            win_start, state->match_cnt);
}

#ifdef UNITTESTS
static int FrameMpmStreamTestReplay(void)
{
    uint64_t flow_mem = 0;
    FrameMpmStreamState state = { 0 };
    state.flow_mem = &flow_mem;

    PatternDatabase pd = { 0 };
    SCHSPattern pat = { 0 };
    SigIntId sids[2] = { 100, 101 };
    SCHSPattern *parray[1] = { &pat };
    pd.parray = parray;
    pd.pattern_cnt = 1;
    pat.sids = sids;
    pat.sids_size = 2;
    state.pd = &pd;

    Frame frame = { .len = -1 };
    PrefilterRuleStore pmq;
    FAIL_IF(PmqSetup(&pmq) != 0);

    FrameMpmStreamAddMatch(&state, 0, 100);
    FrameMpmStreamAddMatch(&state, 0, 200);
    FrameMpmStreamReplay(&state, &frame, 150, &pmq);
    FAIL_IF(pmq.rule_id_array_cnt != 2);
    FAIL_IF(pmq.rule_id_array[0] != 100 || pmq.rule_id_array[1] != 101);

    PMQ_RESET(&pmq);
    FrameMpmStreamReplay(&state, &frame, 200, &pmq);
    FAIL_IF(pmq.rule_id_array_cnt != 0);
    FAIL_IF(state.match_cnt != 0);

    FrameMpmStreamMatchesFree(&state);
    PmqFree(&pmq);
    return 1;
}

static int FrameMpmStreamTestExpirePattern(void)
{
    uint64_t flow_mem = 0;
    FrameMpmStreamState state = { 0 };
    state.flow_mem = &flow_mem;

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

    Frame frame = { .len = -1 };
    PrefilterRuleStore pmq;
    FAIL_IF(PmqSetup(&pmq) != 0);

    FrameMpmStreamAddMatch(&state, 0, 50);
    FrameMpmStreamAddMatch(&state, 1, 300);
    FrameMpmStreamReplay(&state, &frame, 100, &pmq);
    FAIL_IF(pmq.rule_id_array_cnt != 1);
    FAIL_IF(pmq.rule_id_array[0] != 20);
    FAIL_IF(state.match_cnt != 1);

    FrameMpmStreamMatchesFree(&state);
    PmqFree(&pmq);
    return 1;
}

static int FrameMpmStreamTestFeedBudget(void)
{
    uint64_t flow_mem = 0;
    FrameMpmStreamState state = { 0 };
    state.flow_mem = &flow_mem;
    Frame frame = { .len = -1 };
    FrameMpmFeedCtx fc = { &state, &frame, NULL, UINT64_MAX, 0 };

    for (uint32_t i = 0; i < FRAME_MPM_STREAM_MAX_FEED_MATCHES; i++)
        FAIL_IF(FrameMpmStreamMatchEvent(0, 0, &fc) != 0);
    FAIL_IF(FrameMpmStreamMatchEvent(0, 0, &fc) != 1);
    FAIL_IF(!state.broken);
    FrameMpmStreamMatchesFree(&state);
    return 1;
}

static int FrameMpmStreamTestSaturatedAdd(void)
{
    uint64_t flow_mem = 0;
    FrameMpmStreamState state = { 0 };
    state.flow_mem = &flow_mem;

    for (uint32_t i = 0; i < FRAME_MPM_STREAM_MAX_MATCHES + 8; i++) {
        FrameMpmStreamAddMatch(&state, i, i + 1);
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
        FrameMpmStreamMatchRemove(&state, idx);
    }
    FrameMpmStreamMatchesFree(&state);
    return 1;
}

static int FrameMpmStreamTestFullTableRemove(void)
{
    uint64_t flow_mem = 0;
    FrameMpmStreamState state = { 0 };
    state.flow_mem = &flow_mem;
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
    FrameMpmStreamMatchRemove(&state, 0);
    FAIL_IF(state.match_cnt != 7);
    FrameMpmStreamMatchesFree(&state);
    return 1;
}

/* Streaming needs the Hyperscan matcher. With mpm-algo set to ac or ac-ks the
 * context behind an MpmCtx is an Aho-Corasick one, so the streaming predicate
 * has to answer no rather than read it as a SCHSCtx: doing that crashed a
 * worker on the first frame prefilter call. */
static int FrameMpmStreamTestNonHsMatcher(void)
{
    MpmCtx mpm_ctx;
    memset(&mpm_ctx, 0, sizeof(mpm_ctx));
    MpmInitCtx(&mpm_ctx, MPM_AC);

    FAIL_IF_NOT(SCHSHasStreamDb(&mpm_ctx) == false);

    mpm_table[MPM_AC].DestroyCtx(&mpm_ctx);
    return 1;
}

void FrameMpmStreamRegisterTests(void)
{
    UtRegisterTest("FrameMpmStreamTestReplay", FrameMpmStreamTestReplay);
    UtRegisterTest("FrameMpmStreamTestExpirePattern", FrameMpmStreamTestExpirePattern);
    UtRegisterTest("FrameMpmStreamTestFeedBudget", FrameMpmStreamTestFeedBudget);
    UtRegisterTest("FrameMpmStreamTestSaturatedAdd", FrameMpmStreamTestSaturatedAdd);
    UtRegisterTest("FrameMpmStreamTestFullTableRemove", FrameMpmStreamTestFullTableRemove);
    UtRegisterTest("FrameMpmStreamTestNonHsMatcher", FrameMpmStreamTestNonHsMatcher);
}
#endif /* UNITTESTS */

#else /* !BUILD_HYPERSCAN */

void FrameStreamInitCtx(void)
{
}

void FrameStreamRegisterGlobalCounters(void)
{
}

void FrameStreamCtxFree(void *ptr)
{
    (void)ptr;
}

#endif /* BUILD_HYPERSCAN */

static int FrameStreamDataPrefilterFunc(
        void *cb_data, const uint8_t *input, const uint32_t input_len, const uint64_t input_offset)
{
    struct FrameStreamData *fsd = cb_data;
    SCLogDebug("prefilter: fsd %p { det_ctx:%p, transforms:%p, frame:%p, list_id:%d, idx:%u, "
               "data_offset:%" PRIu64 "}, input: %p, input_len:%u, input_offset:%" PRIu64,
            fsd, fsd->det_ctx, fsd->transforms, fsd->frame, fsd->list_id, fsd->idx,
            fsd->requested_stream_offset, input, input_len, input_offset);
    // PrintRawDataFp(stdout, input, input_len);

    InspectionBuffer *buffer =
            InspectionBufferMultipleForListGet(fsd->det_ctx, fsd->list_id, fsd->idx++);
    if (buffer == NULL) {
        return 0;
    }
    SCLogDebug("buffer %p idx %u", buffer, fsd->idx);

    const int more_chunks = BufferSetup(fsd, buffer, input, input_len, input_offset);

    const uint32_t data_len = buffer->inspect_len;
    const uint8_t *data = buffer->inspect;
    DetectEngineThreadCtx *det_ctx = fsd->det_ctx;
    const MpmCtx *mpm_ctx = fsd->mpm_ctx;

    if (data != NULL && data_len >= mpm_ctx->minlen) {
        // PrintRawDataFp(stdout, data, data_len);
        if (fsd->do_search) {
            (void)mpm_table[mpm_ctx->mpm_type].Search(
                    mpm_ctx, &det_ctx->mtc, &det_ctx->pmq, data, data_len);
            SCLogDebug("det_ctx->pmq.rule_id_array_cnt %u", det_ctx->pmq.rule_id_array_cnt);
            PREFILTER_PROFILING_ADD_BYTES(det_ctx, data_len);
        }
    }
    return more_chunks;
}

#ifdef BUILD_HYPERSCAN
/** \brief Does this frame need a stream?
 *
 * A frame with a known length that is already fully available in the data the
 * block walk sees is a one-shot: the block MPM can scan it directly, so no
 * stream state is opened. Frames that are still arriving, or already have a
 * stream, keep using the streaming path. UDP frames never reach this path.
 */
static bool FrameMpmStreamNeeded(const Frame *frame, const TcpStream *stream)
{
    if (frame->stream_ctx != NULL)
        return true;
    if (frame->len >= 0 && frame->offset + (uint64_t)frame->len <= STREAM_APP_PROGRESS(stream)) {
        return false;
    }
    return true;
}
#endif

/** \brief Generic Mpm prefilter callback
 *
 *  \param det_ctx detection engine thread ctx
 *  \param frames container for the frames
 *  \param frame frame to inspect
 *  \param pectx inspection context
 */
static void PrefilterMpmFrame(
        DetectEngineThreadCtx *det_ctx, const void *pectx, Packet *p, Frames *frames, Frame *frame)
{
    SCEnter();

    const PrefilterMpmFrameCtx *ctx = (const PrefilterMpmFrameCtx *)pectx;
    const MpmCtx *mpm_ctx = ctx->mpm_ctx;

    SCLogDebug("packet:%" PRIu64 ", prefilter running on list %d -> frame field type %u",
            PcapPacketCntGet(p), ctx->list_id, frame->type);
    if (p->proto == IPPROTO_UDP) {
        // TODO can we use single here? Could it conflict with TCP?
        InspectionBuffer *buffer = InspectionBufferMultipleForListGet(det_ctx, ctx->list_id, 0);
        if (buffer == NULL)
            return;
        DEBUG_VALIDATE_BUG_ON(frame->offset >= p->payload_len);
        if (frame->offset >= p->payload_len)
            return;

        BufferSetupUdp(det_ctx, buffer, frame, p, ctx->transforms);
        const uint32_t data_len = buffer->inspect_len;
        const uint8_t *data = buffer->inspect;

        // PrintRawDataFp(stdout, data, data_len);

        if (data != NULL && data_len >= mpm_ctx->minlen) {
            (void)mpm_table[mpm_ctx->mpm_type].Search(
                    mpm_ctx, &det_ctx->mtc, &det_ctx->pmq, data, data_len);
            SCLogDebug("det_ctx->pmq.rule_id_array_cnt %u", det_ctx->pmq.rule_id_array_cnt);
            PREFILTER_PROFILING_ADD_BYTES(det_ctx, data_len);
        }
    } else if (p->proto == IPPROTO_TCP) {
        DEBUG_VALIDATE_BUG_ON(p->flow->protoctx == NULL);
        TcpSession *ssn = p->flow->protoctx;
        TcpStream *stream;
        if (PKT_IS_TOSERVER(p)) {
            stream = &ssn->client;
        } else {
            stream = &ssn->server;
        }
        const bool eof = ssn->state == TCP_CLOSED || PKT_IS_PSEUDOPKT(p);

        struct FrameStreamData fsd;
        memset(&fsd, 0, sizeof(fsd));
        fsd.mpm_ctx = mpm_ctx;
        fsd.do_search = true;

#ifdef BUILD_HYPERSCAN
        FrameMpmStreamState *stream_state = NULL;
        if (ctx->streaming && frame->type == FRAME_STREAM_TYPE && SCHSHasStreamDb(mpm_ctx) &&
                FrameMpmStreamNeeded(frame, stream)) {
            stream_state = FrameMpmStreamStateGet(
                    frame, frames, mpm_ctx, ctx->list_id, det_ctx->de_ctx_changed);
            if (stream_state != NULL && !stream_state->broken) {
                if (!FrameMpmStreamFeed(stream_state, frame, ssn, stream, det_ctx, mpm_ctx, eof)) {
                    stream_state = NULL;
                }
            }
        }
#else
        void *stream_state = NULL;
        (void)stream_state;
#endif

        if (SetupStreamCallbackData(&fsd, ssn, stream, det_ctx, ctx->transforms, frames, frame,
                    ctx->list_id, eof)) {
#ifdef BUILD_HYPERSCAN
            if (stream_state != NULL && !stream_state->broken) {
                fsd.do_search = false;
                StreamReassembleForFrame(ssn, stream, FrameStreamDataPrefilterFunc, &fsd,
                        fsd.requested_stream_offset, eof);
                FrameMpmStreamReplay(
                        stream_state, frame, fsd.requested_stream_offset, &det_ctx->pmq);
            } else
#endif
            {
                StreamReassembleForFrame(ssn, stream, FrameStreamDataPrefilterFunc, &fsd,
                        fsd.requested_stream_offset, eof);
            }
        }
    } else {
        DEBUG_VALIDATE_BUG_ON(1);
    }
    SCLogDebug("packet:%" PRIu64
               ", prefilter done running on list %d -> frame field type %u; have %u matches",
            PcapPacketCntGet(p), ctx->list_id, frame->type, det_ctx->pmq.rule_id_array_cnt);
}

static void PrefilterMpmFrameFree(void *ptr)
{
    SCFree(ptr);
}

int PrefilterGenericMpmFrameRegister(DetectEngineCtx *de_ctx, SigGroupHead *sgh, MpmCtx *mpm_ctx,
        const DetectBufferMpmRegistry *mpm_reg, int list_id)
{
    SCEnter();
    PrefilterMpmFrameCtx *pectx = SCCalloc(1, sizeof(*pectx));
    if (pectx == NULL)
        return -1;
    pectx->list_id = list_id;
    BUG_ON(mpm_reg->frame_v1.alproto == ALPROTO_UNKNOWN);
    pectx->mpm_ctx = mpm_ctx;
    pectx->transforms = &mpm_reg->transforms;
    int streaming = 0;
    if (mpm_reg->transforms.cnt == 0 &&
            SCConfGetBool("detect.mpm.frame.streaming", &streaming) == 1 && streaming != 0) {
#ifdef BUILD_HYPERSCAN
        /* the stream DB is compiled during MpmCtx prepare, which for shared
         * contexts happens after this registration: use the flag for now and
         * check the DB at run time. */
        pectx->streaming = (mpm_ctx->flags & MPMCTX_FLAGS_MPM_STREAM) != 0;
#else
        pectx->streaming = false;
#endif
    }

    int r = PrefilterAppendFrameEngine(de_ctx, sgh, PrefilterMpmFrame, mpm_reg->frame_v1.alproto,
            mpm_reg->frame_v1.type, pectx, PrefilterMpmFrameFree, mpm_reg->pname);
    if (r != 0) {
        SCFree(pectx);
    }
    return r;
}

bool DetectRunFrameInspectRule(ThreadVars *tv, DetectEngineThreadCtx *det_ctx, const Signature *s,
        Flow *f, Packet *p, const Frames *frames, const Frame *frame)
{
    DEBUG_VALIDATE_BUG_ON(s->frame_inspect == NULL);

    SCLogDebug("inspecting rule %u against frame %p/%" PRIi64 "/%s", s->id, frame, frame->id,
            AppLayerParserGetFrameNameById(f->proto, f->alproto, frame->type));

    for (DetectEngineFrameInspectionEngine *e = s->frame_inspect; e != NULL; e = e->next) {
        if (frame->type == e->type) {
            // TODO check alproto, direction?

            // TODO there should be only one inspect engine for this frame, ever?

            if (e->v1.Callback(det_ctx, e, s, p, frames, frame)) {
                SCLogDebug("sid %u: e %p Callback returned true", s->id, e);
                return true;
            }
            SCLogDebug("sid %u: e %p Callback returned false", s->id, e);
        } else {
            SCLogDebug(
                    "sid %u: e %p not for frame type %u (want %u)", s->id, e, frame->type, e->type);
        }
    }
    return false;
}

static void BufferSetupUdp(DetectEngineThreadCtx *det_ctx, InspectionBuffer *buffer,
        const Frame *frame, const Packet *p, const DetectEngineTransforms *transforms)
{
    uint8_t ci_flags = DETECT_CI_FLAGS_START;
    uint32_t frame_len;
    if (frame->len == -1) {
        frame_len = (uint32_t)(p->payload_len - frame->offset);
    } else {
        frame_len = (uint32_t)frame->len;
    }
    if (frame->offset + frame_len > p->payload_len) {
        frame_len = (uint32_t)(p->payload_len - frame->offset);
    } else {
        ci_flags |= DETECT_CI_FLAGS_END;
    }
    const uint8_t *data = p->payload + frame->offset;
    const uint32_t data_len = frame_len;

    SCLogDebug("packet %" PRIu64 " -> frame %p/%" PRIi64 "/%s offset %" PRIu64
               " type %u len %" PRIi64,
            PcapPacketCntGet(p), frame, frame->id,
            AppLayerParserGetFrameNameById(p->flow->proto, p->flow->alproto, frame->type),
            frame->offset, frame->type, frame->len);

    buffer->inspect_offset = 0;
    InspectionBufferSetupMulti(det_ctx, buffer, transforms, data, data_len);
    buffer->flags = ci_flags;
}

/** \internal
 *  \brief setup buffer based on frame in UDP payload
 */
static int DetectFrameInspectUdp(DetectEngineThreadCtx *det_ctx,
        const DetectEngineFrameInspectionEngine *engine, const Signature *s,
        const DetectEngineTransforms *transforms, Packet *p, const Frames *_frames,
        const Frame *frame, const int list_id)
{
    SCLogDebug("packet:%" PRIu64 ", inspect: s:%p s->id:%u, transforms:%p", PcapPacketCntGet(p), s,
            s->id, transforms);

    // TODO can we use single here? Could it conflict with TCP?
    InspectionBuffer *buffer = InspectionBufferMultipleForListGet(det_ctx, list_id, 0);
    if (buffer == NULL)
        return DETECT_ENGINE_INSPECT_SIG_NO_MATCH;

    DEBUG_VALIDATE_BUG_ON(frame->offset >= p->payload_len);
    if (frame->offset >= p->payload_len)
        return DETECT_ENGINE_INSPECT_SIG_NO_MATCH;

    if (!buffer->initialized)
        BufferSetupUdp(det_ctx, buffer, frame, p, transforms);
    DEBUG_VALIDATE_BUG_ON(!buffer->initialized);
    if (buffer->inspect == NULL)
        return DETECT_ENGINE_INSPECT_SIG_NO_MATCH;

    const bool match = DetectEngineContentInspection(det_ctx->de_ctx, det_ctx, s, engine->smd, p,
            p->flow, buffer->inspect, buffer->inspect_len, 0, buffer->flags,
            DETECT_ENGINE_CONTENT_INSPECTION_MODE_FRAME);
    if (match) {
        SCLogDebug("match!");
        return DETECT_ENGINE_INSPECT_SIG_MATCH;
    } else {
        return DETECT_ENGINE_INSPECT_SIG_NO_MATCH;
    }
}

/**
 *  \retval bool true if callback should run again */
static bool BufferSetup(struct FrameStreamData *fsd, InspectionBuffer *buffer, const uint8_t *input,
        const uint32_t input_len, const uint64_t input_offset)
{
    const Frame *frame = fsd->frame;
    /* so: relative to start of stream */
    const uint64_t so_input_re = input_offset + input_len;
    const uint64_t so_frame_re =
            frame->offset + (uint64_t)frame->len; // TODO if eof, set to available data?
    SCLogDebug("frame offset:%" PRIu64, frame->offset);
    const uint8_t *data = input;
    uint8_t ci_flags = 0;
    uint32_t data_len;

    /* fo: frame offset; offset relative to start of the frame */
    uint64_t fo_inspect_offset = 0;

    if (frame->offset == 0 && input_offset == 0) {
        ci_flags |= DETECT_CI_FLAGS_START;
        SCLogDebug("have frame data start");

        if (frame->len >= 0) {
            data_len = MIN(input_len, (uint32_t)frame->len);
            if (data_len == frame->len) {
                ci_flags |= DETECT_CI_FLAGS_END;
                SCLogDebug("have frame data end");
            }
        } else {
            data_len = input_len;
        }
    } else {
        const uint64_t so_frame_inspect_offset = frame->inspect_progress + frame->offset;
        const uint64_t so_inspect_offset = MAX(input_offset, so_frame_inspect_offset);
        fo_inspect_offset = so_inspect_offset - frame->offset;

        if (frame->offset >= input_offset) {
            ci_flags |= DETECT_CI_FLAGS_START;
            SCLogDebug("have frame data start");
        }
        if (frame->len >= 0) {
            if (fo_inspect_offset >= (uint64_t)frame->len) {
                SCLogDebug("data entirely past frame (%" PRIu64 " > %" PRIi64 ")",
                        fo_inspect_offset, frame->len);
                InspectionBufferSetupMultiEmpty(buffer);
                return false;
            }

            /* in: relative to start of input data */
            DEBUG_VALIDATE_BUG_ON(so_inspect_offset < input_offset);
            DEBUG_VALIDATE_BUG_ON(so_inspect_offset - input_offset > UINT32_MAX);
            const uint32_t in_data_offset = (uint32_t)(so_inspect_offset - input_offset);
            data += in_data_offset;

            uint32_t in_data_excess = 0;
            if (so_input_re >= so_frame_re) {
                ci_flags |= DETECT_CI_FLAGS_END;
                SCLogDebug("have frame data end");
                DEBUG_VALIDATE_BUG_ON(so_input_re - so_frame_re > UINT32_MAX);
                in_data_excess = (uint32_t)(so_input_re - so_frame_re);
            }
            data_len = input_len - in_data_offset - in_data_excess;
        } else {
            /* in: relative to start of input data */
            DEBUG_VALIDATE_BUG_ON(so_inspect_offset < input_offset);
            DEBUG_VALIDATE_BUG_ON(so_inspect_offset - input_offset > UINT32_MAX);
            const uint32_t in_data_offset = (uint32_t)(so_inspect_offset - input_offset);
            data += in_data_offset;
            data_len = input_len - in_data_offset;
        }
    }
    // PrintRawDataFp(stdout, data, data_len);
    SCLogDebug("fsd->transforms %p", fsd->transforms);
    buffer->inspect_offset = fo_inspect_offset;
    InspectionBufferSetupMulti(fsd->det_ctx, buffer, fsd->transforms, data, data_len);
    SCLogDebug("inspect_offset %" PRIu64, fo_inspect_offset);
    buffer->flags = ci_flags;

    if (frame->len >= 0 && so_input_re >= so_frame_re) {
        SCLogDebug("have the full frame, we can set progress accordingly (%" PRIu64 " > %" PRIu64
                   ")",
                so_input_re, so_frame_re);
        fsd->det_ctx->frame_inspect_progress =
                MAX(fo_inspect_offset + data_len, fsd->det_ctx->frame_inspect_progress);
    } else {
        fsd->det_ctx->frame_inspect_progress =
                MAX(fo_inspect_offset + data_len, fsd->det_ctx->frame_inspect_progress);
        /* in IPS mode keep a sliding window */
        const bool ips = StreamTcpInlineMode();
        if (ips) {
            if (fsd->det_ctx->frame_inspect_progress < 2500)
                fsd->det_ctx->frame_inspect_progress = 0;
            else
                fsd->det_ctx->frame_inspect_progress -= 2500;
        }
        SCLogDebug("ips %s inspect_progress %" PRIu64, BOOL2STR(ips),
                fsd->det_ctx->frame_inspect_progress);
    }

    /* keep going as long as there is possibly still data for this frame */
    const bool ret = (frame->len >= 0 && so_input_re >= so_frame_re);
    SCLogDebug("buffer set up, more to do: %s", BOOL2STR(ret));
    return ret;
}

static int FrameStreamDataInspectFunc(
        void *cb_data, const uint8_t *input, const uint32_t input_len, const uint64_t input_offset)
{
    struct FrameStreamData *fsd = cb_data;
    SCLogDebug("inspect: fsd %p { det_ctx:%p, transforms:%p, s:%p, s->id:%u, frame:%p, list_id:%d, "
               "idx:%u, "
               "requested_stream_offset:%" PRIu64
               "}, input: %p, input_len:%u, input_offset:%" PRIu64,
            fsd, fsd->det_ctx, fsd->transforms, fsd->s, fsd->s->id, fsd->frame, fsd->list_id,
            fsd->idx, fsd->requested_stream_offset, input, input_len, input_offset);
    // PrintRawDataFp(stdout, input, input_len);

    InspectionBuffer *buffer =
            InspectionBufferMultipleForListGet(fsd->det_ctx, fsd->list_id, fsd->idx++);
    if (buffer == NULL) {
        return 0;
    }
    SCLogDebug("buffer %p idx %u", buffer, fsd->idx);

    /* if we've not done so already, set up the buffer */
    int more_chunks = 1;
    if (!buffer->initialized) {
        more_chunks = BufferSetup(fsd, buffer, input, input_len, input_offset);
    }
    DEBUG_VALIDATE_BUG_ON(!buffer->initialized);
    if (buffer->inspect == NULL) {
        return more_chunks;
    }

    const uint32_t data_len = buffer->inspect_len;
    const uint8_t *data = buffer->inspect;
    const uint64_t data_offset = buffer->inspect_offset;
    DetectEngineThreadCtx *det_ctx = fsd->det_ctx;

    const DetectEngineFrameInspectionEngine *engine = fsd->inspect_engine;
    const Signature *s = fsd->s;
    Packet *p = fsd->p;

#ifdef DEBUG
    const uint8_t ci_flags = buffer->flags;
    SCLogDebug("frame %p offset %" PRIu64 " type %u len %" PRIi64
               " ci_flags %02x (start:%s, end:%s)",
            fsd->frame, fsd->frame->offset, fsd->frame->type, fsd->frame->len, ci_flags,
            (ci_flags & DETECT_CI_FLAGS_START) ? "true" : "false",
            (ci_flags & DETECT_CI_FLAGS_END) ? "true" : "false");
    SCLogDebug("buffer %p offset %" PRIu64 " len %u ci_flags %02x (start:%s, end:%s)", buffer,
            buffer->inspect_offset, buffer->inspect_len, ci_flags,
            (ci_flags & DETECT_CI_FLAGS_START) ? "true" : "false",
            (ci_flags & DETECT_CI_FLAGS_END) ? "true" : "false");
    // PrintRawDataFp(stdout, data, data_len);
    // PrintRawDataFp(stdout, data, MIN(64, data_len));
#endif
    // Only assert if the engine does not have transforms that may grow the buffer
    DEBUG_VALIDATE_BUG_ON(fsd->frame->len > 0 && (int64_t)data_len > fsd->frame->len &&
                          engine->sm_list == engine->sm_list_base);

    const bool match = DetectEngineContentInspection(det_ctx->de_ctx, det_ctx, s, engine->smd, p,
            p->flow, data, data_len, data_offset, buffer->flags,
            DETECT_ENGINE_CONTENT_INSPECTION_MODE_FRAME);
    if (match) {
        SCLogDebug("DETECT_ENGINE_INSPECT_SIG_MATCH");
        fsd->inspect_result = DETECT_ENGINE_INSPECT_SIG_MATCH;
    } else {
        SCLogDebug("DETECT_ENGINE_INSPECT_SIG_NO_MATCH");
    }
    return more_chunks;
}

static bool SetupStreamCallbackData(struct FrameStreamData *dst, const TcpSession *ssn,
        const TcpStream *stream, DetectEngineThreadCtx *det_ctx,
        const DetectEngineTransforms *transforms, const Frames *_frames, const Frame *frame,
        const int list_id, const bool eof)
{
    SCLogDebug("frame %" PRIi64 ", len %" PRIi64 ", offset %" PRIu64 ", inspect_progress %" PRIu64,
            frame->id, frame->len, frame->offset, frame->inspect_progress);

    const uint64_t frame_offset = frame->offset;
    const uint64_t usable = StreamDataRightEdge(stream, eof);
    if (usable <= frame_offset)
        return false;

    uint64_t want = frame->offset + frame->inspect_progress;
    if (frame->len == -1) {
        if (eof) {
            want = usable;
        } else {
            want += 2500;
        }
    } else {
        /* don't have the full frame yet */
        if (frame->offset + frame->len > usable) {
            want += 2500;
        } else {
            want = frame->offset + frame->len;
        }
    }

    const bool ips = StreamTcpInlineMode();

    const uint64_t have = usable;
    if (!ips && have < want) {
        SCLogDebug("wanted %" PRIu64 " bytes, got %" PRIu64, want, have);
        return false;
    }

    const uint64_t available_data = usable - STREAM_BASE_OFFSET(stream);
    SCLogDebug("check inspection for having 2500 bytes: %" PRIu64, available_data);
    if (!ips && !eof && available_data < 2500 &&
            (frame->len < 0 || frame->len > (int64_t)available_data)) {
        SCLogDebug("skip inspection until we have 2500 bytes (have %" PRIu64 ")", available_data);
        return false;
    }

    const uint64_t offset =
            MAX(STREAM_BASE_OFFSET(stream), frame->offset + frame->inspect_progress);

    dst->det_ctx = det_ctx;
    dst->transforms = transforms;
    dst->frame = frame;
    dst->list_id = list_id;
    dst->requested_stream_offset = offset;
    return true;
}

/**
 * \brief Do the content inspection & validation for a signature
 *
 * \param de_ctx Detection engine context
 * \param det_ctx Detection engine thread context
 * \param s Signature to inspect
 * \param p Packet
 * \param frame stream frame to inspect
 *
 * \retval 0 no match.
 * \retval 1 match.
 */
int DetectEngineInspectFrameBufferGeneric(DetectEngineThreadCtx *det_ctx,
        const DetectEngineFrameInspectionEngine *engine, const Signature *s, Packet *p,
        const Frames *frames, const Frame *frame)
{
    /* if prefilter didn't already run, we need to consider transformations */
    const DetectEngineTransforms *transforms = NULL;
    if (!engine->mpm) {
        transforms = engine->v1.transforms;
    }
    const int list_id = engine->sm_list;
    SCLogDebug("running inspect on %d", list_id);

    if (p->proto == IPPROTO_UDP) {
        return DetectFrameInspectUdp(det_ctx, engine, s, transforms, p, frames, frame, list_id);
    }
    DEBUG_VALIDATE_BUG_ON(p->proto != IPPROTO_TCP);

    SCLogDebug("packet:%" PRIu64 ", frame->id:%" PRIu64
               ", list:%d, transforms:%p, s:%p, s->id:%u, engine:%p",
            PcapPacketCntGet(p), frame->id, engine->sm_list, engine->v1.transforms, s, s->id,
            engine);

    DEBUG_VALIDATE_BUG_ON(p->flow->protoctx == NULL);
    TcpSession *ssn = p->flow->protoctx;
    TcpStream *stream;
    if (PKT_IS_TOSERVER(p)) {
        stream = &ssn->client;
    } else {
        stream = &ssn->server;
    }
    const bool eof = ssn->state == TCP_CLOSED || PKT_IS_PSEUDOPKT(p);

    struct FrameStreamData fsd;
    memset(&fsd, 0, sizeof(fsd));
    fsd.inspect_engine = engine;
    fsd.s = s;
    fsd.inspect_result = DETECT_ENGINE_INSPECT_SIG_NO_MATCH;
    fsd.p = p;

    if (!SetupStreamCallbackData(
                &fsd, ssn, stream, det_ctx, transforms, frames, frame, list_id, eof)) {
        return DETECT_ENGINE_INSPECT_SIG_NO_MATCH;
    }
    StreamReassembleForFrame(
            ssn, stream, FrameStreamDataInspectFunc, &fsd, fsd.requested_stream_offset, eof);

    return fsd.inspect_result;
}
