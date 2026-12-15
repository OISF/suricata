/* Copyright (C) 2015-2023 Open Information Security Foundation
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

#include "suricata-common.h"
#include "util-streaming-buffer.h"
#include "util-print.h"
#include "util-validate.h"
#include "util-debug.h"
#include "util-error.h"

#include "app-layer-htp-mem.h"
#include "conf-yaml-loader.h"
#include "app-layer-htp.h"

static void ListRegions(StreamingBuffer *sb);

#ifdef UNITTESTS
/* StreamingBufferTest28 fabricates the overlapping state the merge guard
 * recovers from and is unreachable from engine paths; Validate() aborts on it
 * before the test reaches the guard. Scoped to that test only. */
static thread_local bool g_ut_skip_validate;
#endif

/** set when an insert is refused by cfg->max_region_size or the region count
 *  limit; consumed by the caller of
 * StreamingBufferInsertAt() right after the failure, so it is per call */
static thread_local bool g_region_size_capped;

/* set when an insert created a region, so a caller tracking a peak count does not
 * have to walk the list on every insert */
static thread_local bool g_region_created;

bool StreamingBufferLastInsertCreatedRegion(void)
{
    return g_region_created;
}

uint32_t StreamingBufferRegionCount(const StreamingBuffer *sb)
{
    uint32_t cnt = 0;
    for (const StreamingBufferRegion *r = &sb->region; r != NULL; r = r->next) {
        cnt++;
    }
    return cnt;
}

bool StreamingBufferLastInsertRegionSizeCapped(void)
{
    return g_region_size_capped;
}

/** \brief clear the region size limit marker of the previous insert attempt */
void StreamingBufferResetLastInsertRegionSizeCapped(void)
{
    g_region_size_capped = false;
    g_region_created = false;
}

#define DUMP_REGIONS 0 // set to 1 to dump a visual representation of the regions list and sbb tree.

/**
 * \file
 *
 * \author Victor Julien <victor@inliniac.net>
 *
 *  \brief Streaming Buffer API
 */

static void *ReallocFunc(void *ptr, const size_t size)
{
    void *ptrmem = SCRealloc(ptr, size);
    if (unlikely(ptrmem == NULL)) {
        sc_errno = SC_ENOMEM;
    }
    return ptrmem;
}

static void *CallocFunc(const size_t nm, const size_t sz)
{
    void *ptrmem = SCCalloc(nm, sz);
    if (unlikely(ptrmem == NULL)) {
        sc_errno = SC_ENOMEM;
    }
    return ptrmem;
}

/* memory handling wrappers. If config doesn't define it's own set of
 * functions, use the defaults */
// TODO the default allocators don't set `sc_errno` yet.
#define CALLOC(cfg, n, s) (cfg)->Calloc ? (cfg)->Calloc((n), (s)) : CallocFunc((n), (s))
#define REALLOC(cfg, ptr, orig_s, s)                                                               \
    (cfg)->Realloc ? (cfg)->Realloc((ptr), (orig_s), (s)) : ReallocFunc((ptr), (s))
#define FREE(cfg, ptr, s) \
    (cfg)->Free ? (cfg)->Free((ptr), (s)) : SCFree((ptr))

static void SBBFree(StreamingBuffer *sb, const StreamingBufferConfig *cfg);

RB_GENERATE(SBB, StreamingBufferBlock, rb, SBBCompare);

int SBBCompare(struct StreamingBufferBlock *a, struct StreamingBufferBlock *b)
{
    SCLogDebug("a %" PRIu64 " len %u, b %" PRIu64 " len %u", a->offset, a->len, b->offset, b->len);

    if (a->offset > b->offset)
        SCReturnInt(1);
    else if (a->offset < b->offset)
        SCReturnInt(-1);
    else {
        if (a->len == 0 || b->len == 0 || a->len ==  b->len)
            SCReturnInt(0);
        else if (a->len > b->len)
            SCReturnInt(1);
        else
            SCReturnInt(-1);
    }
}

/* inclusive compare function that also considers the right edge,
 * not just the offset. */
static inline int InclusiveCompare(StreamingBufferBlock *lookup, StreamingBufferBlock *intree) {
    const uint64_t lre = lookup->offset + lookup->len;
    const uint64_t tre = intree->offset + intree->len;
    if (lre <= intree->offset)   // entirely before
        return -1;
    else if (lookup->offset < tre && lre <= tre) // (some) overlap
        return 0;
    else
        return 1;   // entirely after
}

StreamingBufferBlock *SBB_RB_FIND_INCLUSIVE(struct SBB *head, StreamingBufferBlock *elm)
{
    SCLogDebug("looking up %" PRIu64, elm->offset);

    struct StreamingBufferBlock *tmp = RB_ROOT(head);
    struct StreamingBufferBlock *res = NULL;
    while (tmp) {
        SCLogDebug("compare with %" PRIu64 "/%u", tmp->offset, tmp->len);
        const int comp = InclusiveCompare(elm, tmp);
        SCLogDebug("compare result: %d", comp);
        if (comp < 0) {
            res = tmp;
            tmp = RB_LEFT(tmp, rb);
        } else if (comp > 0) {
            tmp = RB_RIGHT(tmp, rb);
        } else {
            return tmp;
        }
    }
    return res;
}

/** \interal
 *  \brief does data region intersect with list region 'r'
 *  Takes the max gap into account.
 */
static inline bool RegionsIntersect(const StreamingBufferConfig *cfg,
        const StreamingBufferRegion *r, const uint64_t offset, const uint64_t re)
{
    /* create the data range for the region, adding the max gap */
    const uint64_t reg_o =
            r->stream_offset > cfg->region_gap ? (r->stream_offset - cfg->region_gap) : 0;
    const uint64_t reg_re = r->stream_offset + r->buf_size + cfg->region_gap;
    SCLogDebug("r %p: %" PRIu64 "/%" PRIu64 " - adjusted %" PRIu64 "/%" PRIu64, r, r->stream_offset,
            r->stream_offset + r->buf_size, reg_o, reg_re);
    /* check if data range intersects with region range */
    /* [offset:re] and [reg_o:reg_re] do not intersect if and only if
     * re < reg_o or if reg_re < offset (one segment is strictly before the other)
     * trusting that offset<=re and reg_o<=reg_re
     */
    return re >= reg_o && reg_re >= offset;
}

/** \internal
 *  \brief find the first region for merging.
 */
static StreamingBufferRegion *FindFirstRegionForOffset(const StreamingBufferConfig *cfg,
        StreamingBufferRegion *r, const uint64_t offset, const uint32_t len,
        StreamingBufferRegion **prev)
{
    const uint64_t data_re = offset + len;
    SCLogDebug("looking for first region matching %" PRIu64 "/%" PRIu64, offset, data_re);

    StreamingBufferRegion *p = NULL;
    for (; r != NULL; r = r->next) {
        if (RegionsIntersect(cfg, r, offset, data_re)) {
            *prev = p;
            return r;
        }
        p = r;
    }
    *prev = NULL;
    return NULL;
}

static StreamingBufferRegion *FindLargestRegionForOffset(const StreamingBufferConfig *cfg,
        StreamingBufferRegion *r, const uint64_t offset, const uint32_t len)
{
    const uint64_t data_re = offset + len;
    SCLogDebug("starting at %p/%" PRIu64 ", offset %" PRIu64 ", data_re %" PRIu64, r,
            r->stream_offset, offset, data_re);
    StreamingBufferRegion *candidate = r;
    for (; r != NULL; r = r->next) {
#ifdef DEBUG
        const uint64_t reg_re = r->stream_offset + r->buf_size;
        SCLogDebug("checking: %p/%" PRIu64 "/%" PRIu64 ", offset %" PRIu64 "/%" PRIu64, r,
                r->stream_offset, reg_re, offset, data_re);
#endif
        if (!RegionsIntersect(cfg, r, offset, data_re))
            return candidate;

        if (r->buf_size > candidate->buf_size) {
            SCLogDebug("candidate %p as size %u > %u", candidate, r->buf_size, candidate->buf_size);
            candidate = r;
        }
    }
    return candidate;
}

static StreamingBufferRegion *FindRightEdge(const StreamingBufferConfig *cfg,
        StreamingBufferRegion *r, const uint64_t offset, const uint32_t len)
{
    const uint64_t data_re = offset + len;
    StreamingBufferRegion *candidate = r;
    for (; r != NULL; r = r->next) {
        if (!RegionsIntersect(cfg, r, offset, data_re)) {
            SCLogDebug(
                    "r %p is out of scope: %" PRIu64 "/%u/%" PRIu64, r, offset, len, offset + len);
            return candidate;
        }
        candidate = r;
    }
    return candidate;
}

/** \note uses sc_errno to give error details
 *  \param max_size cap for the allocation, 0 for none. A new region is placed
 *                  in front of an existing one, so it must not reach it. */
static inline StreamingBufferRegion *InitBufferRegion(StreamingBuffer *sb,
        const StreamingBufferConfig *cfg, const uint32_t min_size, const uint32_t max_size)
{
    /* Walked rather than counted: region creation walks this list anyway, and
     * cfg->max_regions is capped, so the walk is bounded. 0 means unlimited. */
    if (cfg->max_regions != 0 && StreamingBufferRegionCount(sb) >= cfg->max_regions) {
        SCLogDebug("max regions reached");
        /* reported through the region limit path: the insert is refused and the
         * data lost, same as the size cap */
        g_region_size_capped = true;
        sc_errno = SC_ELIMIT;
        return NULL;
    }

    StreamingBufferRegion *aux_r = CALLOC(cfg, 1, sizeof(*aux_r));
    if (aux_r == NULL) {
        return NULL;
    }

    /* a single insert can be bigger than the region limit: never allocate past
     * it, GrowRegionToSize() reports the limit for the insert itself */
    if (cfg->max_region_size != 0 && min_size > cfg->max_region_size) {
        SCLogDebug("initial region size %u exceeds limit %u", min_size, cfg->max_region_size);
        g_region_size_capped = true;
        sc_errno = SC_ELIMIT;
        FREE(cfg, aux_r, sizeof(*aux_r));
        return NULL;
    }
    /* the new region must not reach the next one: an insert bigger than the
     * space before it has to merge/consolidate instead of getting a short
     * allocation and a full-length write behind it */
    if (max_size != 0 && min_size > max_size) {
        DEBUG_VALIDATE_BUG_ON(min_size > max_size);
        sc_errno = SC_ELIMIT;
        FREE(cfg, aux_r, sizeof(*aux_r));
        return NULL;
    }
    uint32_t size = MAX(cfg->buf_size, min_size);
    if (max_size != 0 && size > max_size)
        size = max_size;
    aux_r->buf = CALLOC(cfg, 1, size);
    if (aux_r->buf == NULL) {
        FREE(cfg, aux_r, sizeof(*aux_r));
        return NULL;
    }
    aux_r->buf_size = size;
    g_region_created = true;
    return aux_r;
}

static inline int InitBufferWithSize(
        StreamingBuffer *sb, const StreamingBufferConfig *cfg, const uint32_t size)
{
    sb->region.buf = CALLOC(cfg, 1, size);
    if (sb->region.buf == NULL) {
        return sc_errno;
    }
    sb->region.buf_size = size;
    return SC_OK;
}

static inline int InitBuffer(StreamingBuffer *sb, const StreamingBufferConfig *cfg)
{
    return InitBufferWithSize(sb, cfg, cfg->buf_size);
}

StreamingBuffer *StreamingBufferInit(const StreamingBufferConfig *cfg)
{
    StreamingBuffer *sb = CALLOC(cfg, 1, sizeof(StreamingBuffer));
    if (sb == NULL) {
        return NULL;
    }

    sb->region.buf_size = cfg->buf_size;

    if (cfg->buf_size == 0) {
        return sb;
    }

    int r = InitBuffer(sb, cfg);
    if (r != SC_OK) {
        FREE(cfg, sb, sizeof(StreamingBuffer));
        sc_errno = r;
        return NULL;
    }
    return sb;
}

void StreamingBufferClear(StreamingBuffer *sb, const StreamingBufferConfig *cfg)
{
    if (sb != NULL) {
        SCLogDebug("sb->region.buf_size %u max %u", sb->region.buf_size, sb->buf_size_max);

        SBBFree(sb, cfg);
        ListRegions(sb);
        if (sb->region.buf != NULL) {
            FREE(cfg, sb->region.buf, sb->region.buf_size);
            sb->region.buf = NULL;
        }

        for (StreamingBufferRegion *r = sb->region.next; r != NULL;) {
            StreamingBufferRegion *next = r->next;
            FREE(cfg, r->buf, r->buf_size);
            FREE(cfg, r, sizeof(*r));
            r = next;
        }
        sb->region.next = NULL;
        sb->region.buf_size = 0;
        sb->region.buf_offset = 0;
        sb->region.stream_offset = 0;
        sb->defer = 0;
    }
}

void StreamingBufferFree(StreamingBuffer *sb, const StreamingBufferConfig *cfg)
{
    if (sb != NULL) {
        StreamingBufferClear(sb, cfg);
        FREE(cfg, sb, sizeof(StreamingBuffer));
    }
}

#ifdef DEBUG
static void SBBPrintList(StreamingBuffer *sb)
{
    StreamingBufferBlock *sbb = NULL;
    RB_FOREACH(sbb, SBB, &sb->sbb_tree) {
        SCLogDebug("sbb: offset %" PRIu64 ", len %u", sbb->offset, sbb->len);
        StreamingBufferBlock *next = SBB_RB_NEXT(sbb);
        if (next) {
            if ((sbb->offset + sbb->len) != next->offset) {
                SCLogDebug("gap: offset %" PRIu64 ", len %" PRIu64, (sbb->offset + sbb->len),
                        next->offset - (sbb->offset + sbb->len));
            }
        }
    }
}
#endif

/* setup with gap between 2 blocks
 *
 * [block][gap][block]
 **/
static int WARN_UNUSED SBBInit(StreamingBuffer *sb, const StreamingBufferConfig *cfg,
        StreamingBufferRegion *region, uint32_t rel_offset, uint32_t data_len)
{
    DEBUG_VALIDATE_BUG_ON(!RB_EMPTY(&sb->sbb_tree));
    DEBUG_VALIDATE_BUG_ON(region->buf_offset > region->stream_offset + rel_offset);

    /* need to set up 2: existing data block and new data block */
    StreamingBufferBlock *sbb = CALLOC(cfg, 1, sizeof(*sbb));
    if (sbb == NULL) {
        return sc_errno;
    }
    sbb->offset = sb->region.stream_offset;
    sbb->len = sb->region.buf_offset;
    (void)SBB_RB_INSERT(&sb->sbb_tree, sbb);
    sb->head = sbb;
    sb->sbb_size = sbb->len;

    StreamingBufferBlock *sbb2 = CALLOC(cfg, 1, sizeof(*sbb2));
    if (sbb2 == NULL) {
        return sc_errno;
    }
    sbb2->offset = region->stream_offset + rel_offset;
    sbb2->len = data_len;
    DEBUG_VALIDATE_BUG_ON(sbb2->offset < sbb->len);
    SCLogDebug("sbb1 %" PRIu64 ", len %u, sbb2 %" PRIu64 ", len %u", sbb->offset, sbb->len,
            sbb2->offset, sbb2->len);

    sb->sbb_size += sbb2->len;
    if (SBB_RB_INSERT(&sb->sbb_tree, sbb2) != NULL) {
        FREE(cfg, sbb2, sizeof(*sbb2));
        return SC_EINVAL;
    }

#ifdef DEBUG
    SBBPrintList(sb);
#endif
    return SC_OK;
}

/* setup with leading gap
 *
 * [gap][block]
 **/
static int WARN_UNUSED SBBInitLeadingGap(
        StreamingBuffer *sb, const StreamingBufferConfig *cfg, uint64_t offset, uint32_t data_len)
{
    DEBUG_VALIDATE_BUG_ON(!RB_EMPTY(&sb->sbb_tree));

    StreamingBufferBlock *sbb = CALLOC(cfg, 1, sizeof(*sbb));
    if (sbb == NULL) {
        return sc_errno;
    }
    sbb->offset = offset;
    sbb->len = data_len;

    sb->head = sbb;
    sb->sbb_size = sbb->len;
    (void)SBB_RB_INSERT(&sb->sbb_tree, sbb);

    SCLogDebug("sbb %" PRIu64 ", len %u", sbb->offset, sbb->len);
#ifdef DEBUG
    SBBPrintList(sb);
#endif
    return SC_OK;
}

static inline void ConsolidateFwd(StreamingBuffer *sb, const StreamingBufferConfig *cfg,
        StreamingBufferRegion *region, struct SBB *tree, StreamingBufferBlock *sa)
{
    uint64_t sa_re = sa->offset + sa->len;
    StreamingBufferBlock *tr, *s = sa;
    RB_FOREACH_FROM(tr, SBB, s) {
        if (sa == tr)
            continue;

        const uint64_t tr_re = tr->offset + tr->len;
        SCLogDebug("-> (fwd) tr %p %" PRIu64 "/%u re %" PRIu64, tr, tr->offset, tr->len, tr_re);

        if (sa_re < tr->offset) {
            SCLogDebug("entirely before: %" PRIu64 " < %" PRIu64, sa_re, tr->offset);
            break; // entirely before
        }

        /* new block (sa) entirely eclipsed by in tree block (tr)
            sa:     [   ]
            tr: [           ]
            sa:     [   ]
            tr:     [       ]
            sa:     [   ]
            tr: [       ]
        */
        if (sa->offset >= tr->offset && sa_re <= tr_re) {
            sb->sbb_size -= sa->len;
            sa->len = tr->len;
            sa->offset = tr->offset;
            sa_re = sa->offset + sa->len;
            SCLogDebug("-> (fwd) tr %p %" PRIu64 "/%u REMOVED ECLIPSED (sa overlapped by tr)", tr,
                    tr->offset, tr->len);
            SBB_RB_REMOVE(tree, tr);
            FREE(cfg, tr, sizeof(StreamingBufferBlock));
            /* new block (sa) entire eclipses in tree block (tr)
                sa: [         ]
                tr: [         ]
                sa: [         ]
                tr:    [      ]
                sa: [         ]
                tr:    [   ]
            */
        } else if (sa->offset <= tr->offset && sa_re >= tr_re) {
            SCLogDebug("-> (fwd) tr %p %" PRIu64 "/%u REMOVED ECLIPSED (tr overlapped by sa)", tr,
                    tr->offset, tr->len);
            SBB_RB_REMOVE(tree, tr);
            sb->sbb_size -= tr->len;
            FREE(cfg, tr, sizeof(StreamingBufferBlock));

            SCLogDebug("-> (fwd) tr %p %" PRIu64 "/%u region %p so %" PRIu64 " bo %u sz %u", sa,
                    sa->offset, sa->len, region, region->stream_offset, region->buf_offset,
                    region->buf_size);
            if (sa->offset == region->stream_offset &&
                    sa_re > (region->stream_offset + region->buf_offset)) {
                DEBUG_VALIDATE_BUG_ON(sa_re < region->stream_offset);
                DEBUG_VALIDATE_BUG_ON(sa_re - region->stream_offset > UINT32_MAX);
                region->buf_offset = (uint32_t)(sa_re - region->stream_offset);
                SCLogDebug("-> (fwd) tr %p %" PRIu64 "/%u region %p so %" PRIu64
                           " bo %u sz %u BUF_OFFSET UPDATED",
                        sa, sa->offset, sa->len, region, region->stream_offset, region->buf_offset,
                        region->buf_size);
            }
            /* new block (sa) extended by in tree block (tr)
                sa: [         ]
                tr:      [         ]
                sa: [       ]
                tr:         [       ]
            */
        } else if (sa->offset < tr->offset && // starts before
                   sa_re >= tr->offset && sa_re < tr_re) // ends inside
        {
            // merge. sb->sbb_size includes both so we need to adjust that too.
            DEBUG_VALIDATE_BUG_ON(sa->len + tr->len > UINT32_MAX);
            uint32_t combined_len = (uint32_t)(sa->len + tr->len);
            DEBUG_VALIDATE_BUG_ON(tr_re - sa->offset > UINT32_MAX);
            sa->len = (uint32_t)(tr_re - sa->offset);
            sa_re = sa->offset + sa->len;
            SCLogDebug("-> (fwd) tr %p %" PRIu64 "/%u REMOVED MERGED", tr, tr->offset, tr->len);
            SBB_RB_REMOVE(tree, tr);
            sb->sbb_size -= (combined_len - sa->len); // remove what we added twice
            FREE(cfg, tr, sizeof(StreamingBufferBlock));
            SCLogDebug("-> (fwd) tr %p %" PRIu64 "/%u RESULT", sa, sa->offset, sa->len);
            SCLogDebug("-> (fwd) tr %p %" PRIu64 "/%u region %p so %" PRIu64 " bo %u sz %u", sa,
                    sa->offset, sa->len, region, region->stream_offset, region->buf_offset,
                    region->buf_size);
            if (sa->offset == region->stream_offset &&
                    sa_re > (region->stream_offset + region->buf_offset)) {
                DEBUG_VALIDATE_BUG_ON(sa_re < region->stream_offset);
                DEBUG_VALIDATE_BUG_ON(sa_re - region->stream_offset > UINT32_MAX);
                region->buf_offset = (uint32_t)(sa_re - region->stream_offset);
                SCLogDebug("-> (fwd) tr %p %" PRIu64 "/%u region %p so %" PRIu64
                           " bo %u sz %u BUF_OFFSET UPDATED",
                        sa, sa->offset, sa->len, region, region->stream_offset, region->buf_offset,
                        region->buf_size);
            }
        }
    }
}

static inline void ConsolidateBackward(StreamingBuffer *sb, const StreamingBufferConfig *cfg,
        StreamingBufferRegion *region, struct SBB *tree, StreamingBufferBlock *sa)
{
    uint64_t sa_re = sa->offset + sa->len;
    StreamingBufferBlock *tr, *s = sa;
    RB_FOREACH_REVERSE_FROM(tr, SBB, s) {
        if (sa == tr)
            continue;
        const uint64_t tr_re = tr->offset + tr->len;
        SCLogDebug("-> (bwd) tr %p %" PRIu64 "/%u", tr, tr->offset, tr->len);

        if (sa->offset > tr_re)
            break; // entirely after

        /* new block (sa) entirely eclipsed by in tree block (tr)
            sa: [         ]
            tr: [         ]
            sa:    [      ]
            tr: [         ]
            sa:    [   ]
            tr: [         ]
        */
        if (sa->offset >= tr->offset && sa_re <= tr_re) {
            sb->sbb_size -= sa->len; // sa entirely eclipsed so remove double accounting
            sa->len = tr->len;
            sa->offset = tr->offset;
            sa_re = sa->offset + sa->len;
            SCLogDebug("-> (bwd) tr %p %" PRIu64 "/%u REMOVED ECLIPSED (sa overlapped by tr)", tr,
                    tr->offset, tr->len);
            if (sb->head == tr)
                sb->head = sa;
            SBB_RB_REMOVE(tree, tr);
            FREE(cfg, tr, sizeof(StreamingBufferBlock));
            /* new block (sa) entire eclipses in tree block (tr)
                sa: [         ]
                tr:    [      ]
                sa: [         ]
                tr: [      ]
                sa: [         ]
                tr:    [    ]
            */
        } else if (sa->offset <= tr->offset && sa_re >= tr_re) {
            SCLogDebug("-> (bwd) tr %p %" PRIu64 "/%u REMOVED ECLIPSED (tr overlapped by sa)", tr,
                    tr->offset, tr->len);
            if (sb->head == tr)
                sb->head = sa;
            SBB_RB_REMOVE(tree, tr);
            sb->sbb_size -= tr->len; // tr entirely eclipsed so remove double accounting
            FREE(cfg, tr, sizeof(StreamingBufferBlock));

            SCLogDebug("-> (bwd) tr %p %" PRIu64 "/%u region %p so %" PRIu64 " bo %u sz %u", sa,
                    sa->offset, sa->len, region, region->stream_offset, region->buf_offset,
                    region->buf_size);

            if (sa->offset == region->stream_offset &&
                    sa_re > (region->stream_offset + region->buf_offset)) {
                DEBUG_VALIDATE_BUG_ON(sa_re < region->stream_offset);
                DEBUG_VALIDATE_BUG_ON(sa_re - region->stream_offset > UINT32_MAX);
                region->buf_offset = (uint32_t)(sa_re - region->stream_offset);
                SCLogDebug("-> (bwd) tr %p %" PRIu64 "/%u region %p so %" PRIu64
                           " bo %u sz %u BUF_OFFSET UPDATED",
                        sa, sa->offset, sa->len, region, region->stream_offset, region->buf_offset,
                        region->buf_size);
            }

            /* new block (sa) extends in tree block (tr)
                sa:     [   ]
                tr: [   ]
                sa:    [    ]
                tr: [   ]
            */
        } else if (sa->offset > tr->offset && sa_re > tr_re && sa->offset <= tr_re) {
            // merge. sb->sbb_size includes both so we need to adjust that too.
            DEBUG_VALIDATE_BUG_ON(sa->len + tr->len > UINT32_MAX);
            uint32_t combined_len = (uint32_t)(sa->len + tr->len);
            DEBUG_VALIDATE_BUG_ON(sa_re - tr->offset > UINT32_MAX);
            sa->len = (uint32_t)(sa_re - tr->offset);
            sa->offset = tr->offset;
            sa_re = sa->offset + sa->len;
            SCLogDebug("-> (bwd) tr %p %" PRIu64 "/%u REMOVED MERGED", tr, tr->offset, tr->len);
            if (sb->head == tr)
                sb->head = sa;
            SBB_RB_REMOVE(tree, tr);
            sb->sbb_size -= (combined_len - sa->len); // remove what we added twice
            FREE(cfg, tr, sizeof(StreamingBufferBlock));

            SCLogDebug("-> (bwd) tr %p %" PRIu64 "/%u region %p so %" PRIu64 " bo %u sz %u", sa,
                    sa->offset, sa->len, region, region->stream_offset, region->buf_offset,
                    region->buf_size);
            if (sa->offset == region->stream_offset &&
                    sa_re > (region->stream_offset + region->buf_offset)) {
                DEBUG_VALIDATE_BUG_ON(sa_re < region->stream_offset);
                DEBUG_VALIDATE_BUG_ON(sa_re - region->stream_offset > UINT32_MAX);
                region->buf_offset = (uint32_t)(sa_re - region->stream_offset);
                SCLogDebug("-> (bwd) tr %p %" PRIu64 "/%u region %p so %" PRIu64
                           " bo %u sz %u BUF_OFFSET UPDATED",
                        sa, sa->offset, sa->len, region, region->stream_offset, region->buf_offset,
                        region->buf_size);
            }
        }
    }
}

/** \internal
 *  \param region the region that holds the new data
 */
static int SBBUpdate(StreamingBuffer *sb, const StreamingBufferConfig *cfg,
        StreamingBufferRegion *region, uint32_t rel_offset, uint32_t len)
{
    struct SBB *tree = &sb->sbb_tree;
    SCLogDebug("* inserting: %u/%u", rel_offset, len);

    StreamingBufferBlock *sbb = CALLOC(cfg, 1, sizeof(*sbb));
    if (sbb == NULL) {
        return sc_errno;
    }
    sbb->offset = region->stream_offset + rel_offset;
    sbb->len = len;

    StreamingBufferBlock *res = SBB_RB_INSERT(tree, sbb);
    if (res) {
        // exact overlap
        SCLogDebug("* insert failed: exact match in tree with %p %" PRIu64 "/%u", res, res->offset,
                res->len);
        FREE(cfg, sbb, sizeof(StreamingBufferBlock));
        return SC_OK;
    }
    sb->sbb_size += len; // may adjust based on consolidation below

    /* handle backwards and forwards overlaps */
    if (SBB_RB_PREV(sbb) == NULL) {
        sb->head = sbb;
    } else {
        ConsolidateBackward(sb, cfg, region, tree, sbb);
    }
    ConsolidateFwd(sb, cfg, region, tree, sbb);
#ifdef DEBUG
    SBBPrintList(sb);
#endif
    if (sbb->offset == region->stream_offset) {
        SCLogDebug("insert at region head");
        region->buf_offset = sbb->len;
    }
    return SC_OK;
}

static void SBBFree(StreamingBuffer *sb, const StreamingBufferConfig *cfg)
{
    StreamingBufferBlock *sbb = NULL, *safe = NULL;
    RB_FOREACH_SAFE(sbb, SBB, &sb->sbb_tree, safe) {
        SBB_RB_REMOVE(&sb->sbb_tree, sbb);
        sb->sbb_size -= sbb->len;
        FREE(cfg, sbb, sizeof(StreamingBufferBlock));
    }
    sb->head = NULL;
}

/** \brief absolute end of the last SBB in `r`, 0 if it has none */
static uint64_t SBBRegionDataEnd(const StreamingBuffer *sb, const StreamingBufferRegion *r)
{
    const uint64_t limit = r->next ? r->next->stream_offset : UINT64_MAX;
    StreamingBufferBlock *sbb = NULL;
    RB_FOREACH_REVERSE (sbb, SBB, (struct SBB *)&sb->sbb_tree) {
        if (sbb->offset >= limit)
            continue; /* belongs to a later region */
        if (sbb->offset + sbb->len <= r->stream_offset)
            break; /* no data in this region */
        return sbb->offset + sbb->len;
    }
    return 0;
}

/** \brief buf_offset of a region starting at `start`: the contiguous data
 * prefix, 0 when the first SBB starts later (a leading gap) */
static uint32_t SBBRegionStartExtent(
        const StreamingBuffer *sb, const uint64_t start, const uint64_t data_end)
{
    if (RB_EMPTY(&sb->sbb_tree)) {
        const uint64_t len = (data_end > start) ? data_end - start : 0;
        return (uint32_t)MIN(len, (uint64_t)UINT32_MAX);
    }
    StreamingBufferBlock key = { .offset = start, .len = 0 };
    const StreamingBufferBlock *sbb = SBB_RB_FIND_INCLUSIVE((struct SBB *)&sb->sbb_tree, &key);
    if (sbb == NULL || sbb->offset > start)
        return 0;
    return (uint32_t)(sbb->offset + sbb->len - start);
}

/** \brief slide size at which the backlog is physically compacted
 *
 * Compacting every slide is what makes sparse regions expensive: the cost is
 * the allocation, not the live data. Defer until a meaningful part of the
 * buffer is reclaimable so the copies amortise to linear. */
static inline uint32_t SBBCompactionThreshold(
        const StreamingBufferRegion *r, const StreamingBufferConfig *cfg)
{
    const uint32_t half = r->buf_size / 2;
    return MAX((uint32_t)cfg->buf_size, half);
}

/** \brief is relocating the live blocks cheaper than one memmove?
 *
 * A block visit costs roughly as much as moving 64 bytes, so relocate only
 * when the live data is small compared to the bytes a full memmove moves.
 * Live data is tracked per buffer, which errs on the side of the memmove. */
static inline bool SBBRelocateCheaper(const StreamingBuffer *sb, const uint32_t move)
{
    if (sb->head == NULL || move == 0)
        return false;
    return ((uint64_t)sb->sbb_size * 64) < (uint64_t)move;
}

/** \internal
 *  \brief prune the SBB tree to the region start and optionally relocate the
 *         surviving blocks
 *
 * Called after the slide has updated region->stream_offset. When `move_by` is
 * non-zero the caller did not move the payload, so every surviving block is
 * moved down by `move_by` here: its data sits at (off - stream_offset) +
 * move_by and belongs at (off - stream_offset). Moving in ascending offset
 * order is safe: a destination always ends below the next block's source.
 *
 * \param move_by bytes the payload still has to move, 0 if already in place
 */
static void SBBPrune(StreamingBuffer *sb, const StreamingBufferConfig *cfg, const uint64_t target,
        const uint32_t move_by)
{
    SCLogDebug("pruning %p to %" PRIu64 " (relocate %u)", sb, target, move_by);
    const bool sparse = !RB_EMPTY(&sb->sbb_tree);
    StreamingBufferBlock *sbb = NULL, *safe = NULL;
    RB_FOREACH_SAFE(sbb, SBB, &sb->sbb_tree, safe) {
        /* completely beyond window, we're done */
        if (sbb->offset >= target) {
            if (sb->head == NULL)
                sb->head = sbb;
            if (move_by == 0)
                break;
            /* blocks past this region belong to another region */
            if (sb->region.next != NULL && sbb->offset >= sb->region.next->stream_offset)
                break;
            DEBUG_VALIDATE_BUG_ON(sbb->offset - sb->region.stream_offset > UINT32_MAX);
            const uint32_t idx = (uint32_t)(sbb->offset - sb->region.stream_offset);
            DEBUG_VALIDATE_BUG_ON(idx + move_by + sbb->len > sb->region.buf_size);
            SCMemmove(sb->region.buf + idx, sb->region.buf_size - idx,
                    sb->region.buf + idx + move_by, sbb->len);
#ifdef UNITTESTS
            sb->moved += sbb->len;
#endif
            continue;
        }

        /* partly before, partly beyond. Adjust */
        if (sbb->offset < target && sbb->offset + sbb->len > target) {
            DEBUG_VALIDATE_BUG_ON(target - sbb->offset > UINT32_MAX);
            uint32_t shrink_by = (uint32_t)(target - sbb->offset);
            DEBUG_VALIDATE_BUG_ON(shrink_by > sbb->len);
            if (sbb->len >= shrink_by) {
                sbb->len -=  shrink_by;
                sbb->offset += shrink_by;
                sb->sbb_size -= shrink_by;
                SCLogDebug("shrunk by %u", shrink_by);
                DEBUG_VALIDATE_BUG_ON(sbb->offset != target);
            }
            sb->head = sbb;
            if (move_by == 0)
                break;
            /* the survivor starts at the new region start, which sits at
             * index move_by in the pre-slide layout */
            const uint32_t src = move_by;
            DEBUG_VALIDATE_BUG_ON(src + sbb->len > sb->region.buf_size);
            SCMemmove(sb->region.buf, sb->region.buf_size, sb->region.buf + src, sbb->len);
#ifdef UNITTESTS
            sb->moved += sbb->len;
#endif
            continue;
        }

        SBB_RB_REMOVE(&sb->sbb_tree, sbb);
        /* either we set it again for the next sbb, or there isn't any */
        sb->head = NULL;
        sb->sbb_size -= sbb->len;
        SCLogDebug("sb %p removed %p %" PRIu64 ", %u", sb, sbb, sbb->offset, sbb->len);
        FREE(cfg, sbb, sizeof(StreamingBufferBlock));
    }
    if (sparse && target == sb->region.stream_offset) {
        /* derive buf_offset once, from the first surviving block: the relocate
         * path above visits every block and only the first one is contiguous
         * with the region start. A deferred slide leaves buf_offset where the
         * previous start was. Dense buffers have no blocks to derive it from. */
        if (sb->head != NULL && sb->head->offset == target) {
            DEBUG_VALIDATE_BUG_ON(sb->head->len > sb->region.buf_size);
            sb->region.buf_offset = sb->head->len;
        } else {
            /* leading gap: nothing contiguous from the start */
            sb->region.buf_offset = 0;
        }
    }
#ifdef DEBUG
    SBBPrintList(sb);
#endif
}

/** \brief shrink `r` so that it does not reach the next region
 *
 * Region sizes are rounded up to a multiple of the buffer size, which can push
 * the extent past the next region's start when the gap is smaller or a region
 * grew beyond it. */
static void ClampRegionToNext(const StreamingBufferConfig *cfg, StreamingBufferRegion *r)
{
    if (r->next == NULL)
        return;
    if (r->stream_offset + r->buf_size <= r->next->stream_offset)
        return;
    DEBUG_VALIDATE_BUG_ON(r->next->stream_offset <= r->stream_offset);
    if (r->next->stream_offset <= r->stream_offset)
        return;
    const uint32_t avail = (uint32_t)(r->next->stream_offset - r->stream_offset);
    DEBUG_VALIDATE_BUG_ON(avail < r->buf_offset);
    if (avail < r->buf_offset)
        return;
    void *ptr = REALLOC(cfg, r->buf, r->buf_size, avail);
    if (ptr != NULL) {
        r->buf = ptr;
        r->buf_size = avail;
    }
}

/** \brief physically compact a deferred slide
 *
 * Makes region shaped operations (consolidation, merges) see the plain layout
 * where the physical base is the logical start. */
static void SBBCompactBacklog(StreamingBuffer *sb, const StreamingBufferConfig *cfg)
{
    StreamingBufferRegion *r = &sb->region;
    if (sb->defer == 0)
        return;
    const uint32_t s = sb->defer;
    SCLogDebug("compacting deferred backlog of %u bytes", s);
    sb->defer = 0;
    r->stream_offset += s;
    if (sb->head != NULL) {
        /* buf_offset is relative to the old base, SBBPrune re-syncs it when
         * a block starts at the new one */
        if (r->buf_offset > s) {
            r->buf_offset -= s;
        } else {
            r->buf_offset = 0;
        }
        /* runs on nearly every insert: same cost choice as the slide */
        uint32_t move_by = s;
        if (s < r->buf_size && !SBBRelocateCheaper(sb, r->buf_size - s)) {
            SCMemmove(r->buf, r->buf_size, r->buf + s, r->buf_size - s);
#ifdef UNITTESTS
            sb->moved += r->buf_size - s;
#endif
            move_by = 0;
        }
        SBBPrune(sb, cfg, r->stream_offset, move_by);
    } else if (r->buf_offset > s) {
        SCMemmove(r->buf, r->buf_size, r->buf + s, r->buf_offset - s);
        r->buf_offset -= s;
    } else {
        r->buf_offset = 0;
    }
    /* the start moved forward, the allocation must not follow it into next */
    ClampRegionToNext(cfg, r);
}

static inline uint32_t ToNextMultipleOf(const uint32_t in, const uint32_t m)
{
    uint32_t r = in;
    if (m > 0) {
        const uint32_t x = in % m;
        if (x != 0) {
            r = (in - x) + m;
        }
    }
    return r;
}

static thread_local bool g2s_warn_once = false;

/* the default stream depth: in-order buffers up to it keep their allocation and
 * double, larger ones grow by it */
#define SB_DENSE_STEP (1024 * 1024)

/** \brief size an in-order buffer shrinks to after a slide, 0 to keep it */
static inline uint32_t DenseShrinkTo(
        const StreamingBufferConfig *cfg, const uint32_t buf_size, const uint32_t live)
{
    const uint32_t need = MAX(ToNextMultipleOf(live, cfg->buf_size), cfg->buf_size);
    if (buf_size > SB_DENSE_STEP && need <= buf_size / 4) {
        return need * 2;
    }
    return 0;
}

/* page size: out of order data grows in pages rather than buf_size steps */
#define SB_GAP_GROW_STEP 4096

enum SBGrow {
    SB_GROW_EXACT,    /**< region consolidation and merges: caller sized it */
    SB_GROW_IN_ORDER, /**< data contiguous with the region's data */
    SB_GROW_GAP,      /**< data leaving a gap */
};

static inline int WARN_UNUSED GrowRegionToSize(StreamingBuffer *sb,
        const StreamingBufferConfig *cfg, StreamingBufferRegion *region, const uint32_t size,
        const uint32_t exempt, const enum SBGrow mode)
{
    DEBUG_VALIDATE_BUG_ON(region->buf_size > BIT_U32(30));
    if (size > BIT_U32(30)) { // 1GiB
        if (!g2s_warn_once) {
            SCLogWarning("StreamingBuffer::GrowRegionToSize() tried to alloc %u bytes, exceeds "
                         "limit of %" PRIu32,
                    size, BIT_U32(30));
            g2s_warn_once = true;
        }
        return SC_ELIMIT;
    }

    /* try to grow in multiples of cfg->buf_size */
    uint32_t grow = ToNextMultipleOf(size, cfg->buf_size);

    /* the limit is on what lies past `exempt`: in-order data in front of the first
     * hole and bytes a deferred slide left in place do not count. The allocation
     * rounding may neither refuse data within it nor take the region past it. */
    if (cfg->max_region_size != 0) {
        const uint32_t region_size = size > exempt ? size - exempt : 0;
        if (region_size > cfg->max_region_size) {
            SCLogDebug("region size %u exceeds limit %u", region_size, cfg->max_region_size);
            g_region_size_capped = true;
            sc_errno = SC_ELIMIT;
            return sc_errno;
        }
        const uint64_t cap = (uint64_t)cfg->max_region_size + exempt;
        if (grow > cap)
            grow = (uint32_t)cap;
    }
    SCLogDebug("grow %u", grow);
    if (grow <= region->buf_size) {
        // do not try to shrink, and do not memset with diff having unsigned underflow
        return SC_OK;
    }

    /* in-order data without blocks doubles, so regrowth after a shrink is cheap.
     * The allocation is the region's span: it must not reach the next region */
    uint32_t target = grow;
    if (mode != SB_GROW_EXACT) {
        uint64_t lim = BIT_U32(30);
        if (cfg->max_region_size != 0) {
            lim = MIN(lim, (uint64_t)cfg->max_region_size + exempt);
        }
        if (region->next != NULL && region->next->stream_offset > region->stream_offset) {
            lim = MIN(lim, region->next->stream_offset - region->stream_offset);
        }
        if (cfg->buf_size != 0) {
            lim -= lim % cfg->buf_size;
        }
        uint64_t want = ToNextMultipleOf(size, SB_GAP_GROW_STEP);
        if (mode == SB_GROW_IN_ORDER && region == &sb->region && region->next == NULL &&
                sb->head == NULL) {
            want = (uint64_t)region->buf_size + MIN(region->buf_size, SB_DENSE_STEP);
        }
        want = MIN(want, lim);
        if (want > grow) {
            target = (uint32_t)want;
        }
    }

    const SCError errno_before = sc_errno;
    void *ptr = REALLOC(cfg, region->buf, region->buf_size, target);
    if (ptr == NULL && target > grow) {
        /* the rounding up hit the memcap: settle for what the insert needs */
        sc_errno = errno_before;
        target = grow;
        ptr = REALLOC(cfg, region->buf, region->buf_size, target);
    }
    if (ptr == NULL) {
        if (sc_errno == SC_OK)
            sc_errno = SC_ENOMEM;
        return sc_errno;
    }
    /* for safe printing and general caution, lets memset the
     * new data to 0 */
    size_t diff = target - region->buf_size;
    void *new_mem = ((char *)ptr) + region->buf_size;
    memset(new_mem, 0, diff);

    region->buf = ptr;
    region->buf_size = target;
    SCLogDebug("grown buffer to %u", grow);
#ifdef DEBUG
    if (region->buf_size > sb->buf_size_max) {
        sb->buf_size_max = region->buf_size;
    }
#endif
    return SC_OK;
}

static int WARN_UNUSED GrowToSize(
        StreamingBuffer *sb, const StreamingBufferConfig *cfg, uint32_t size)
{
    /* appends are in order */
    return GrowRegionToSize(sb, cfg, &sb->region, size, size, SB_GROW_IN_ORDER);
}

/** \brief shrink a merged region to the size its data needs
 *
 * A merge can keep the larger allocation of one of its inputs; everything past
 * its data would reach into the region after it. */
static void TrimRegionToSize(
        const StreamingBufferConfig *cfg, StreamingBufferRegion *region, const uint32_t size)
{
    if (size == 0 || size >= region->buf_size)
        return;
    void *ptr = REALLOC(cfg, region->buf, region->buf_size, size);
    if (ptr != NULL) {
        region->buf = ptr;
        region->buf_size = size;
    }
}

static inline bool RegionBeforeOffset(const StreamingBufferRegion *r, const uint64_t o)
{
    return (r->stream_offset + r->buf_size <= o);
}

static inline bool RegionContainsOffset(const StreamingBufferRegion *r, const uint64_t o)
{
    return (o >= r->stream_offset && (r->stream_offset + r->buf_size) >= o);
}

/** \internal
 *  \brief slide to offset for regions
 *
 *
 *     [ main ] [ gap ] [ aux ] [ gap ] [ aux ]
 *                 ^
 *     - main reset to 0
 *
 *
 *     [ main ] [ gap ] [ aux ] [ gap ] [ aux ]
 *         ^
 *     - main shift
 *
 *     [ main ] [ gap ] [ aux ] [ gap ] [ aux ]
 *                          ^
 *     - main reset
 *     - move aux into main
 *     - free aux
 *     - shift
 *
 *     [ main ] [ gap ] [ aux ] [ gap ] [ aux ]
 *                      ^
 *     - main reset
 *     - move aux into main
 *     - free aux
 *     - no shift
 */
static inline uint32_t StreamingBufferSlideToOffsetWithRegions(StreamingBuffer *sb,
        const StreamingBufferConfig *cfg, const uint64_t slide_offset, uint32_t *shrink_to)
{
    ListRegions(sb);
    DEBUG_VALIDATE_BUG_ON(slide_offset == sb->region.stream_offset);

    uint32_t move_by = 0;
    *shrink_to = 0;

    SCLogDebug("slide_offset %" PRIu64, slide_offset);
    SCLogDebug("main: offset %" PRIu64 " buf %p size %u offset %u", sb->region.stream_offset,
            sb->region.buf, sb->region.buf_size, sb->region.buf_offset);

    StreamingBufferRegion *to_shift = NULL;
    const bool main_is_oow = RegionBeforeOffset(&sb->region, slide_offset);
    if (main_is_oow) {
        SCLogDebug("main_is_oow");
        if (sb->region.buf != NULL) {
            SCLogDebug("clearing main");
            FREE(cfg, sb->region.buf, sb->region.buf_size);
            sb->region.buf = NULL;
            sb->region.buf_size = 0;
            sb->region.buf_offset = 0;
            sb->region.stream_offset = slide_offset;
            sb->defer = 0;
        } else {
            sb->region.stream_offset = slide_offset;
            sb->defer = 0;
        }

        /* remove regions that are out of window & select the region to
         * become the new main */
        StreamingBufferRegion *prev = &sb->region;
        for (StreamingBufferRegion *r = sb->region.next; r != NULL;) {
            SCLogDebug("r %p so %" PRIu64 ", re %" PRIu64, r, r->stream_offset,
                    r->stream_offset + r->buf_offset);
            StreamingBufferRegion *next = r->next;
            if (RegionBeforeOffset(r, slide_offset)) {
                SCLogDebug("r %p so %" PRIu64 ", re %" PRIu64 " -> before", r, r->stream_offset,
                        r->stream_offset + r->buf_offset);
                DEBUG_VALIDATE_BUG_ON(r == &sb->region);
                prev->next = next;

                FREE(cfg, r->buf, r->buf_size);
                FREE(cfg, r, sizeof(*r));
            } else if (RegionContainsOffset(r, slide_offset)) {
                SCLogDebug("r %p so %" PRIu64 ", re %" PRIu64 " -> within", r, r->stream_offset,
                        r->stream_offset + r->buf_offset);
                /* remove from list, we will xfer contents to main below */
                prev->next = next;
                to_shift = r;
                break;
            } else {
                SCLogDebug("r %p so %" PRIu64 ", re %" PRIu64 " -> post", r, r->stream_offset,
                        r->stream_offset + r->buf_offset);
                /* implied beyond slide offset */
                DEBUG_VALIDATE_BUG_ON(r->stream_offset < slide_offset);
                break;
            }
            r = next;
        }
        SCLogDebug("to_shift %p", to_shift);

        // this region is main, or will xfer its buffer to main
        if (to_shift && to_shift != &sb->region) {
            SCLogDebug("main: offset %" PRIu64 " buf %p size %u offset %u", to_shift->stream_offset,
                    to_shift->buf, to_shift->buf_size, to_shift->buf_offset);
            DEBUG_VALIDATE_BUG_ON(sb->region.buf != NULL);

            sb->region.buf = to_shift->buf;
            sb->region.stream_offset = to_shift->stream_offset;
            sb->defer = 0;
            sb->region.buf_offset = to_shift->buf_offset;
            sb->region.buf_size = to_shift->buf_size;
            sb->region.next = to_shift->next;

            BUG_ON(to_shift == &sb->region);
            FREE(cfg, to_shift, sizeof(*to_shift));
            to_shift = &sb->region;
        }

    } else {
        to_shift = &sb->region;
        SCLogDebug("shift start region %p", to_shift);
    }

    // this region is main, or will xfer its buffer to main
    if (to_shift) {
        // Do the shift. If new region is exactly at the slide offset we can skip this.
        DEBUG_VALIDATE_BUG_ON(to_shift->stream_offset > slide_offset);
        DEBUG_VALIDATE_BUG_ON(slide_offset - to_shift->stream_offset > UINT32_MAX);
        const uint32_t s = (uint32_t)(slide_offset - to_shift->stream_offset);
        if (s > 0) {
            const uint32_t new_data_size = to_shift->buf_size - s;
            uint32_t new_mem_size = ToNextMultipleOf(new_data_size, cfg->buf_size);

            /* see if after the slide we'd overlap with the next region. If so, we need
             * to consolidate them into one. Error handling is a bit peculiar. We need
             * to grow a region, move data from another region into it, then free the
             * other region. This could fail if we're close to the memcap. In this case
             * we relax our rounding up logic so we only shrink and don't merge the 2
             * regions after all. */
            if (to_shift->next && slide_offset + new_mem_size >= to_shift->next->stream_offset) {
                StreamingBufferRegion *start = to_shift;
                StreamingBufferRegion *next = start->next;
                /* the merged region's data ends at the later of the inputs'
                 * data ends; buf_offset must follow, it is not the allocation */
                const uint64_t start_data_end = start->stream_offset + start->buf_offset;
                const uint64_t next_data_end = next->stream_offset + next->buf_offset;
                const uint64_t data_end = MAX(start_data_end, next_data_end);
                /* next has to start at or after the slide offset: region sizes
                 * that understate their data (#7393) can leave a region behind
                 * the slide offset here, and the uint32 offsets below would
                 * underflow into an out of bounds memmove. Only slide the main
                 * region in that case. This state is unreachable from engine
                 * paths; a validation build aborting on it is the validator
                 * working, so this is a release-mode backstop. */
                if (slide_offset > next->stream_offset) {
                    SCLogDebug("next %" PRIu64 " starts before slide offset %" PRIu64
                               ", not merging",
                            next->stream_offset, slide_offset);
                    new_mem_size = new_data_size;
                    goto just_main;
                }
                const uint64_t next_re = next->stream_offset + next->buf_size;
                DEBUG_VALIDATE_BUG_ON(next_re - slide_offset > UINT32_MAX);
                const uint32_t mem_size =
                        ToNextMultipleOf((uint32_t)(next_re - slide_offset), cfg->buf_size);

                /* using next as the new main */
                if (start->buf_size < next->buf_size) {
                    SCLogDebug("replace main with the next bigger region");

                    DEBUG_VALIDATE_BUG_ON(next->stream_offset - slide_offset > UINT32_MAX);
                    const uint32_t next_data_offset =
                            (uint32_t)(next->stream_offset - slide_offset);
                    const uint32_t prev_buf_size = next->buf_size;
                    DEBUG_VALIDATE_BUG_ON(slide_offset - start->stream_offset > UINT32_MAX);
                    const uint32_t start_data_offset =
                            (uint32_t)(slide_offset - start->stream_offset);
                    DEBUG_VALIDATE_BUG_ON(start_data_offset > start->buf_size);
                    if (start_data_offset > start->buf_size) {
                        new_mem_size = new_data_size;
                        goto just_main;
                    }
                    /* next becomes the new main: it must hold its own data
                     * moved up by next_data_offset and, in front of it, the
                     * surviving part of start (which is smaller here) */
                    const uint32_t next_need = next_data_offset + prev_buf_size;
                    const uint32_t next_size =
                            MAX(mem_size, ToNextMultipleOf(next_need, cfg->buf_size));
                    /* expand "next" to include relevant part of "start" */
                    if (GrowRegionToSize(sb, cfg, next, next_size, 0, SB_GROW_EXACT) != 0) {
                        new_mem_size = new_data_size;
                        goto just_main;
                    }
                    SCLogDebug("region now sized %u", next_size);

                    // slide "next":
                    // pre-grow: [nextnextnext]
                    // post-grow [nextnextnextXXX]
                    // post-move [XXXnextnextnext]
                    SCMemmove(next->buf + next_data_offset, next->buf_size - next_data_offset,
                            next->buf, prev_buf_size);

                    // move portion of "start" into "next"
                    //
                    // start: [ooooookkkkk] (o: old, k: keep)
                    // pre-next     [xxxxxnextnextnext]
                    // post-next    [kkkkknextnextnext]
                    const uint32_t start_data_size = start->buf_size - start_data_offset;
                    memcpy(next->buf, start->buf + start_data_offset, start_data_size);

                    // free "start"s buffer, we will use the one from "next"
                    FREE(cfg, start->buf, start->buf_size);

                    // update "main" to use "next"
                    start->stream_offset = slide_offset;
                    sb->defer = 0;
                    start->buf = next->buf;
                    start->buf_size = next->buf_size;
                    start->next = next->next;
                    start->buf_offset = SBBRegionStartExtent(sb, slide_offset, data_end);
                    /* a buffer larger than the merged data would reach into
                     * the region after next */
                    TrimRegionToSize(cfg, start, next_size);

                    // free "next"
                    FREE(cfg, next, sizeof(*next));

                    goto done;
                } else {
                    /* using "main", expand to include "next": it has to hold
                     * start's surviving data and next's data after it, which can
                     * be more than the region size computed above when next starts
                     * before the end of start's data. next keeps its distance from
                     * the new start: the regions need not be adjacent. */
                    DEBUG_VALIDATE_BUG_ON(next->stream_offset - slide_offset > UINT32_MAX);
                    const uint32_t next_data_offset =
                            (uint32_t)(next->stream_offset - slide_offset);
                    const uint32_t start_need = next_data_offset + next->buf_size;
                    const uint32_t start_size =
                            MAX(mem_size, ToNextMultipleOf(start_need, cfg->buf_size));
                    if (start_size > start->buf_size) {
                        // Check that start->buf_size is actually not big enough
                        // As mem_size computation and earlier checks do not make it clear.
                        if (GrowRegionToSize(sb, cfg, start, start_size, 0, SB_GROW_EXACT) != 0) {
                            new_mem_size = new_data_size;
                            goto just_main;
                        }
                    }
                    SCLogDebug("start->buf now size %u", start_size);

                    // slide "start"
                    // pre:     [xxxxxxxAAA]
                    // post:    [AAAxxxxxxx]
                    SCLogDebug("s %u new_data_size %u", s, new_data_size);
                    SCMemmove(start->buf, start->buf_size, start->buf + s, new_data_size);

                    // copy in "next"
                    // pre:     [AAAxxxxxxx]
                    //             [BBBBBBB]
                    // post:    [AAABBBBBBB]
                    SCLogDebug("copy next->buf %p/%u to start->buf offset %u", next->buf,
                            next->buf_size, next_data_offset);
                    memcpy(start->buf + next_data_offset, next->buf, next->buf_size);

                    start->stream_offset = slide_offset;
                    sb->defer = 0;
                    start->next = next->next;
                    start->buf_offset = SBBRegionStartExtent(sb, slide_offset, data_end);
                    /* a buffer larger than the merged data would reach into
                     * the region after next */
                    TrimRegionToSize(cfg, start, start_size);

                    // free "next"
                    FREE(cfg, next->buf, next->buf_size);
                    FREE(cfg, next, sizeof(*next));

                    goto done;
                }
            }

        just_main:
            SCLogDebug("s %u new_data_size %u", s, new_data_size);
            if (sb->head != NULL && s < SBBCompactionThreshold(to_shift, cfg)) {
                /* keep the data where it is: only the logical start moves */
                sb->defer = s;
                move_by = 0;
            } else {
                if (SBBRelocateCheaper(sb, new_data_size)) {
                    /* move only the live blocks, done by SBBPrune after this */
                    move_by = s;
                    /* size the region to its live data, so repeated slides can not
                     * grow the allocation past the next region's start */
                    const uint64_t end = SBBRegionDataEnd(sb, to_shift);
                    if (end > slide_offset) {
                        DEBUG_VALIDATE_BUG_ON(end - slide_offset > UINT32_MAX);
                        *shrink_to =
                                ToNextMultipleOf((uint32_t)(end - slide_offset), cfg->buf_size);
                    } else {
                        *shrink_to = cfg->buf_size;
                    }
                } else {
                    SCMemmove(to_shift->buf, to_shift->buf_size, to_shift->buf + s, new_data_size);
#ifdef UNITTESTS
                    sb->moved += new_data_size;
#endif
                    /* shrink only after the relocation, by the caller */
                    *shrink_to = new_mem_size;
                }
                if (s < to_shift->buf_offset)
                    to_shift->buf_offset -= s;
                else
                    to_shift->buf_offset = 0;
                to_shift->stream_offset = slide_offset;
                sb->defer = 0;
            }
        }
    }

done:
    SCLogDebug("main: offset %" PRIu64 " buf %p size %u offset %u", sb->region.stream_offset,
            sb->region.buf, sb->region.buf_size, sb->region.buf_offset);
    SCLogDebug("end of slide");
    return move_by;
}

/**
 *  \brief slide to absolute offset
 *  \todo if sliding beyond window, we could perhaps reset?
 */
void StreamingBufferSlideToOffset(
        StreamingBuffer *sb, const StreamingBufferConfig *cfg, uint64_t offset)
{
    SCLogDebug("sliding to offset %" PRIu64, offset);
    ListRegions(sb);
#ifdef DEBUG
    SBBPrintList(sb);
#endif

    if (sb->region.next) {
        const bool was_sparse = (sb->head != NULL);
        uint32_t shrink_to = 0;
        const uint32_t move_by =
                StreamingBufferSlideToOffsetWithRegions(sb, cfg, offset, &shrink_to);
        SBBPrune(sb, cfg, offset, move_by);
        if (was_sparse && sb->head == NULL) {
            /* everything was consumed: nothing is left to relocate. Keep the
             * deferral, it is what records that the logical start moved; the
             * dense path advances the physical base on a later slide. */
            sb->region.buf_offset = 0;
        }
        if (shrink_to != 0 && shrink_to < sb->region.buf_size) {
            void *ptr = REALLOC(cfg, sb->region.buf, sb->region.buf_size, shrink_to);
            if (ptr != NULL) {
                sb->region.buf = ptr;
                sb->region.buf_size = shrink_to;
            }
        }
        ClampRegionToNext(cfg, &sb->region);
        SCLogDebug("post SBBPrune");
        ListRegions(sb);
#ifdef DEBUG
        SBBPrintList(sb);
#endif
        DEBUG_VALIDATE_BUG_ON(sb->region.buf != NULL && sb->region.buf_size == 0);
        DEBUG_VALIDATE_BUG_ON(sb->region.buf_offset > sb->region.buf_size);
        DEBUG_VALIDATE_BUG_ON(offset > sb->region.stream_offset + sb->defer);
        DEBUG_VALIDATE_BUG_ON(sb->head && sb->head->offset == sb->region.stream_offset &&
                              sb->head->len > sb->region.buf_offset);
        DEBUG_VALIDATE_BUG_ON(sb->region.stream_offset + sb->defer < offset);
        return;
    }

    if (offset > sb->region.stream_offset) {
        DEBUG_VALIDATE_BUG_ON(offset - sb->region.stream_offset > UINT32_MAX);
        const uint32_t slide = (uint32_t)(offset - sb->region.stream_offset);
        const bool was_sparse = (sb->head != NULL);
        uint32_t move_by = 0;
        uint32_t shrink_to = 0;
        if (was_sparse) {
            /* have sbb's, so can't rely on buf_offset for the slide */
            if (slide < SBBCompactionThreshold(&sb->region, cfg)) {
                /* keep the data where it is: only the logical start moves */
                sb->defer = slide;
            } else if (slide < sb->region.buf_size) {
                const uint32_t size = sb->region.buf_size - slide;
                SCLogDebug("sliding %u forward, size of original buffer left after slide %u", slide,
                        size);
                if (SBBRelocateCheaper(sb, size)) {
                    move_by = slide;
                    const uint64_t end = SBBRegionDataEnd(sb, &sb->region);
                    if (end > offset) {
                        DEBUG_VALIDATE_BUG_ON(end - offset > UINT32_MAX);
                        shrink_to = ToNextMultipleOf((uint32_t)(end - offset), cfg->buf_size);
                    } else {
                        shrink_to = cfg->buf_size;
                    }
                } else {
                    SCMemmove(sb->region.buf, sb->region.buf_size, sb->region.buf + slide, size);
#ifdef UNITTESTS
                    sb->moved += size;
#endif
                    shrink_to = ToNextMultipleOf(size, cfg->buf_size);
                }
                if (sb->region.buf_offset > slide) {
                    sb->region.buf_offset -= slide;
                } else {
                    sb->region.buf_offset = 0;
                }
                sb->region.stream_offset = offset;
                sb->defer = 0;
            } else {
                sb->region.buf_offset = 0;
                sb->region.stream_offset = offset;
                sb->defer = 0;
            }
        } else {
            /* no sbb's, so we can use buf_offset */
            if (offset <= sb->region.stream_offset + sb->region.buf_offset) {
                const uint32_t size = sb->region.buf_offset - slide;
                SCLogDebug("sliding %u forward, size of original buffer left after slide %u", slide,
                        size);
                SCMemmove(sb->region.buf, sb->region.buf_size, sb->region.buf + slide, size);
#ifdef UNITTESTS
                sb->moved += size;
#endif
                shrink_to = DenseShrinkTo(cfg, sb->region.buf_size, size);
                sb->region.stream_offset = offset;
                sb->defer = 0;
                sb->region.buf_offset = size;
            } else {
                /* moved past all data */
                shrink_to = DenseShrinkTo(cfg, sb->region.buf_size, 0);
                sb->region.stream_offset = offset;
                sb->defer = 0;
                sb->region.buf_offset = 0;
            }
        }
        SBBPrune(sb, cfg, offset, move_by);
        if (was_sparse && sb->head == NULL) {
            /* everything was consumed: nothing is left to relocate. Keep the
             * deferral, it is what records that the logical start moved; the
             * dense path advances the physical base on a later slide. */
            sb->region.buf_offset = 0;
        }
        if (shrink_to != 0 && shrink_to < sb->region.buf_size) {
            void *ptr = REALLOC(cfg, sb->region.buf, sb->region.buf_size, shrink_to);
            if (ptr != NULL) {
                sb->region.buf = ptr;
                sb->region.buf_size = shrink_to;
            }
        }
    }
#ifdef DEBUG
    SBBPrintList(sb);
#endif
    DEBUG_VALIDATE_BUG_ON(sb->region.stream_offset + sb->defer < offset);
}

static int DataFits(const StreamingBuffer *sb, const uint32_t len)
{
    uint64_t buf_offset64 = sb->region.buf_offset;
    uint64_t len64 = len;
    if (len64 + buf_offset64 > UINT32_MAX) {
        return -1;
    }
    return sb->region.buf_offset + len <= sb->region.buf_size;
}

int StreamingBufferAppend(StreamingBuffer *sb, const StreamingBufferConfig *cfg,
        StreamingBufferSegment *seg, const uint8_t *data, uint32_t data_len)
{
    DEBUG_VALIDATE_BUG_ON(seg == NULL);
    DEBUG_VALIDATE_BUG_ON(data_len > BIT_U32(27)); // 128MiB is excessive already

    if (sb->region.buf == NULL) {
        if (InitBuffer(sb, cfg) == -1)
            return -1;
    }
    /* a deferred slide left the logical start ahead of the physical one */
    SBBCompactBacklog(sb, cfg);

    int r = DataFits(sb, data_len);
    if (r < 0) {
        DEBUG_VALIDATE_BUG_ON(1);
        return -1;
    } else if (r == 0) {
        if (sb->region.buf_size == 0) {
            if (GrowToSize(sb, cfg, data_len) != SC_OK)
                return -1;
        } else {
            if (GrowToSize(sb, cfg, sb->region.buf_offset + data_len) != SC_OK)
                return -1;
        }
    }
    DEBUG_VALIDATE_BUG_ON(DataFits(sb, data_len) != 1);
    if (DataFits(sb, data_len) != 1)
        return -1;

    memcpy(sb->region.buf + sb->region.buf_offset, data, data_len);
    seg->stream_offset = sb->region.stream_offset + sb->region.buf_offset;
    seg->segment_len = data_len;
    uint32_t rel_offset = sb->region.buf_offset;
    sb->region.buf_offset += data_len;

    if (!RB_EMPTY(&sb->sbb_tree)) {
        return SBBUpdate(sb, cfg, &sb->region, rel_offset, data_len);
    } else {
        return 0;
    }
}

/**
 *  \brief add data w/o tracking a segment
 */
int StreamingBufferAppendNoTrack(StreamingBuffer *sb, const StreamingBufferConfig *cfg,
        const uint8_t *data, uint32_t data_len)
{
    DEBUG_VALIDATE_BUG_ON(data_len > BIT_U32(27)); // 128MiB is excessive already

    if (sb->region.buf == NULL) {
        if (InitBuffer(sb, cfg) == -1)
            return -1;
    }
    /* a deferred slide left the logical start ahead of the physical one */
    SBBCompactBacklog(sb, cfg);

    int r = DataFits(sb, data_len);
    if (r < 0) {
        DEBUG_VALIDATE_BUG_ON(1);
        return -1;
    } else if (r == 0) {
        if (sb->region.buf_size == 0) {
            if (GrowToSize(sb, cfg, data_len) != SC_OK)
                return -1;
        } else {
            if (GrowToSize(sb, cfg, sb->region.buf_offset + data_len) != SC_OK)
                return -1;
        }
    }
    DEBUG_VALIDATE_BUG_ON(DataFits(sb, data_len) != 1);

    memcpy(sb->region.buf + sb->region.buf_offset, data, data_len);
    uint32_t rel_offset = sb->region.buf_offset;
    sb->region.buf_offset += data_len;

    if (!RB_EMPTY(&sb->sbb_tree)) {
        return SBBUpdate(sb, cfg, &sb->region, rel_offset, data_len);
    } else {
        return 0;
    }
}

static int DataFitsAtOffset(
        const StreamingBufferRegion *region, const uint32_t len, const uint32_t offset)
{
    const uint64_t offset64 = offset;
    const uint64_t len64 = len;
    if (offset64 + len64 > UINT32_MAX)
        return -1;
    return (offset + len <= region->buf_size);
}

#if defined(DEBUG) || defined(DEBUG_VALIDATION)
static void Validate(const StreamingBuffer *sb)
{
    bool bail = false;
    uint32_t cnt = 0;
    for (const StreamingBufferRegion *r = &sb->region; r != NULL; r = r->next) {
        cnt++;
        if (r->next) {
            bail |= ((r->stream_offset + r->buf_size) > r->next->stream_offset);
        }

        bail |= (r->buf != NULL && r->buf_size == 0);
        bail |= (r->buf_offset > r->buf_size);
    }
    /* buf_offset is relative to the physical base, defer holds consumed bytes
     * that a deferred slide left in place */
    const uint64_t logical = sb->region.stream_offset + sb->defer;
    BUG_ON(sb->defer > sb->region.buf_size);
    if (sb->defer == 0) {
        // leading gap, so buf_offset should be 0?
        if (sb->head && sb->head->offset > logical) {
            SCLogDebug("leading gap of size %" PRIu64, sb->head->offset - logical);
            BUG_ON(sb->region.buf_offset != 0);
        }

        if (sb->head && sb->head->offset == logical) {
            BUG_ON(sb->head->len > sb->region.buf_offset);
            BUG_ON(sb->head->len < sb->region.buf_offset);
        }
    }
    BUG_ON(StreamingBufferRegionCount(sb) != cnt);
    BUG_ON(bail);
}
#endif

static void ListRegions(StreamingBuffer *sb)
{
    if (sb->region.buf == NULL && sb->region.buf_offset == 0 && sb->region.next == NULL)
        return;
#if defined(DEBUG) && DUMP_REGIONS == 1
    uint32_t cnt = 0;
    for (StreamingBufferRegion *r = &sb->region; r != NULL; r = r->next) {
        cnt++;
        char gap[64] = "";
        if (r->next) {
            snprintf(gap, sizeof(gap), "[ gap:%" PRIu64 " ]",
                    r->next->stream_offset - (r->stream_offset + r->buf_size));
        }

        printf("[ %s offset:%" PRIu64 " size:%u offset:%u ]%s", r == &sb->region ? "main" : "aux",
                r->stream_offset, r->buf_size, r->buf_offset, gap);
    }
    printf("(cnt %u)\n", cnt);
    bool at_least_one = false;
    uint64_t last_re = sb->region.stream_offset;
    StreamingBufferBlock *sbb = NULL;
    RB_FOREACH(sbb, SBB, &sb->sbb_tree)
    {
        if (last_re != sbb->offset) {
            printf("[ gap:%" PRIu64 " ]", sbb->offset - last_re);
        }
        printf("[ sbb offset:%" PRIu64 " len:%u ]", sbb->offset, sbb->len);
        at_least_one = true;
        last_re = sbb->offset + sbb->len;
    }
    if (at_least_one)
        printf("\n");
#endif
#if defined(DEBUG) || defined(DEBUG_VALIDATION)
    StreamingBufferBlock *sbb2 = NULL;
    RB_FOREACH(sbb2, SBB, &sb->sbb_tree)
    {
        const uint8_t *_data = NULL;
        uint32_t _data_len = 0;
        (void)StreamingBufferSBBGetData(sb, sbb2, &_data, &_data_len);
    }
#ifdef UNITTESTS
    if (!g_ut_skip_validate)
#endif
        Validate(sb);
#endif
}

/** \internal
 *  \brief process insert by consolidating the affected regions into one
 *  \note sets sc_errno
 */
static StreamingBufferRegion *BufferInsertAtRegionConsolidate(StreamingBuffer *sb,
        const StreamingBufferConfig *cfg, StreamingBufferRegion *dst,
        StreamingBufferRegion *src_start, StreamingBufferRegion *src_end,
        const uint64_t data_offset, const uint32_t data_len, StreamingBufferRegion *prev,
        const uint32_t dst_min_size)
{
    int retval;
#ifdef DEBUG
    const uint64_t data_re = data_offset + data_len;
    SCLogDebug("sb %p dst %p src_start %p src_end %p data_offset %" PRIu64
               "/data_len %u/data_re %" PRIu64,
            sb, dst, src_start, src_end, data_offset, data_len, data_re);
#endif

    // 1. determine size and offset for dst.
    const uint64_t dst_offset = MIN(src_start->stream_offset, data_offset);
    DEBUG_VALIDATE_BUG_ON(dst_offset < sb->region.stream_offset);
    const uint32_t dst_size = dst_min_size;
    SCLogDebug("dst_size %u", dst_size);

    // 2. resize dst
    const uint32_t old_size = dst->buf_size;
    DEBUG_VALIDATE_BUG_ON(dst->stream_offset - dst_offset > UINT32_MAX);
    const uint32_t dst_copy_offset = (uint32_t)(dst->stream_offset - dst_offset);
#ifdef DEBUG
    const uint32_t old_offset = dst->buf_offset;
    SCLogDebug("old_size %u, old_offset %u, dst_copy_offset %u", old_size, old_offset,
            dst_copy_offset);
#endif
    /* dst gets main's offsets when main starts the merge: main's data in front of its
     * first hole is in order, and so is a write that extends it */
    uint32_t exempt = 0;
    if (src_start == &sb->region) {
        exempt = MAX(sb->defer, src_start->buf_offset);
        if (data_offset <= src_start->stream_offset + src_start->buf_offset) {
            DEBUG_VALIDATE_BUG_ON(data_offset + data_len - dst_offset > UINT32_MAX);
            exempt = MAX(exempt, (uint32_t)(data_offset + data_len - dst_offset));
        }
    }
    if ((retval = GrowRegionToSize(sb, cfg, dst, dst_size, exempt, SB_GROW_EXACT)) != SC_OK) {
        sc_errno = retval;
        return NULL;
    }
    SCLogDebug("resized to %u -> %u", dst_size, dst->buf_size);
    DEBUG_VALIDATE_BUG_ON(dst_size > dst->buf_size);
    if (dst_copy_offset != 0)
        SCMemmove(dst->buf + dst_copy_offset, dst->buf_size - dst_copy_offset, dst->buf, old_size);
    if (dst_offset != dst->stream_offset) {
        dst->stream_offset = dst_offset;
        // buf_offset no longer valid, reset.
        dst->buf_offset = 0;
    }

    uint32_t new_offset = src_start->buf_offset;
    if (data_offset == src_start->stream_offset + src_start->buf_offset) {
        new_offset += data_len;
    }

    bool start_is_main = false;
    if (src_start == &sb->region) {
        DEBUG_VALIDATE_BUG_ON(src_start->stream_offset != dst_offset);

        start_is_main = true;
        SCLogDebug("src_start is main region");
        if (src_start != dst && src_start->buf != NULL) {
            /* main can be sparse: all of its data stays at the same offsets in
             * dst, not just the contiguous prefix */
            DEBUG_VALIDATE_BUG_ON(src_start->buf_size > dst->buf_size);
            memcpy(dst->buf, src_start->buf, MIN(src_start->buf_size, dst->buf_size));
        }
        if (src_start == src_end) {
            SCLogDebug("src_start == src_end == main, we're done");
            DEBUG_VALIDATE_BUG_ON(src_start != dst);
            return src_start;
        }
        prev = src_start;
        src_start = src_start->next; // skip in the loop below
    }

    // 3. copy all regions from src_start to dst_start into the new region
    for (StreamingBufferRegion *r = src_start; r != NULL;) {
        SCLogDebug("r %p %" PRIu64 ", offset %u, len %u, %s, last %s", r, r->stream_offset,
                r->buf_offset, r->buf_size, r == &sb->region ? "main" : "aux",
                BOOL2STR(r == src_end));
        // skip dst
        if (r == dst) {
            SCLogDebug("skipping r %p as it is 'dst'", r);
            if (r == src_end)
                break;
            prev = r;
            r = r->next;
            continue;
        }
        DEBUG_VALIDATE_BUG_ON(r->stream_offset - dst_offset > UINT32_MAX);
        const uint32_t target_offset = (uint32_t)(r->stream_offset - dst_offset);
        SCLogDebug("r %p: target_offset %u", r, target_offset);
        DEBUG_VALIDATE_BUG_ON(target_offset > dst->buf_size);
        DEBUG_VALIDATE_BUG_ON(target_offset + r->buf_size > dst->buf_size);
        memcpy(dst->buf + target_offset, r->buf, r->buf_size);

        StreamingBufferRegion *next = r->next;
        FREE(cfg, r->buf, r->buf_size);
        FREE(cfg, r, sizeof(*r));
        DEBUG_VALIDATE_BUG_ON(prev == NULL && src_start != &sb->region);
        if (prev != NULL) {
            SCLogDebug("setting prev %p next to %p (was %p)", prev, next, prev->next);
            prev->next = next;
        } else {
            SCLogDebug("no prev yet");
        }

        if (r == src_end)
            break;
        r = next;
    }

    /* special handling of main region being the start, but not the
     * region we expand. In this case we'll have main and dst. We will
     * move the buffer from dst into main and free dst. */
    if (start_is_main && dst != &sb->region) {
        DEBUG_VALIDATE_BUG_ON(sb->region.next != dst);
        SCLogDebug("start_is_main && dst != main region");
        FREE(cfg, sb->region.buf, sb->region.buf_size);
        sb->region.buf = dst->buf;
        sb->region.buf_size = dst->buf_size;
        sb->region.buf_offset = new_offset;
        SCLogDebug("sb->region.buf_offset set to %u", sb->region.buf_offset);
        sb->region.next = dst->next;
        FREE(cfg, dst, sizeof(*dst));
        dst = &sb->region;
    } else {
        SCLogDebug("dst: %p next %p", dst, dst->next);
    }

    ClampRegionToNext(cfg, dst);
    SCLogDebug("returning dst %p stream_offset %" PRIu64 " buf_offset %u buf_size %u", dst,
            dst->stream_offset, dst->buf_offset, dst->buf_size);
    return dst;
}

/** \note sets sc_errno */
static StreamingBufferRegion *BufferInsertAtRegionDo(StreamingBuffer *sb,
        const StreamingBufferConfig *cfg, const uint64_t offset, const uint32_t len)
{
    SCLogDebug("offset %" PRIu64 ", len %u", offset, len);
    StreamingBufferRegion *start_prev = NULL;
    StreamingBufferRegion *start =
            FindFirstRegionForOffset(cfg, &sb->region, offset, len, &start_prev);
    if (start) {
        const uint64_t insert_re = offset + len;
        const uint64_t insert_start_offset = MIN(start->stream_offset, offset);
        uint64_t insert_adjusted_re = insert_re;

        SCLogDebug("start region %p/%" PRIu64 "/%u", start, start->stream_offset, start->buf_size);
        StreamingBufferRegion *big = FindLargestRegionForOffset(cfg, start, offset, len);
        DEBUG_VALIDATE_BUG_ON(big == NULL);
        if (big == NULL) {
            sc_errno = SC_EINVAL;
            return NULL;
        }
        SCLogDebug("big region %p/%" PRIu64 "/%u", big, big->stream_offset, big->buf_size);
        StreamingBufferRegion *end = FindRightEdge(cfg, big, offset, len);
        DEBUG_VALIDATE_BUG_ON(end == NULL);
        if (end == NULL) {
            sc_errno = SC_EINVAL;
            return NULL;
        }
        insert_adjusted_re = MAX(insert_adjusted_re, (end->stream_offset + end->buf_size));

        DEBUG_VALIDATE_BUG_ON(insert_adjusted_re - insert_start_offset > UINT32_MAX);
        const uint32_t new_buf_size = ToNextMultipleOf(
                (uint32_t)(insert_adjusted_re - insert_start_offset), cfg->buf_size);
        SCLogDebug("new_buf_size %u", new_buf_size);

        /* see if our new buf size + cfg->buf_size margin leads to an overlap with the next region.
         * If so, include that in the consolidation. */
        if (end->next != NULL && new_buf_size + insert_start_offset > end->next->stream_offset) {
            SCLogDebug("adjusted end from %p to %p", end, end->next);
            end = end->next;
            insert_adjusted_re = MAX(insert_adjusted_re, (end->stream_offset + end->buf_size));
            DEBUG_VALIDATE_BUG_ON(insert_adjusted_re - insert_start_offset > UINT32_MAX);
        }

        SCLogDebug("end region %p/%" PRIu64 "/%u", end, end->stream_offset, end->buf_size);
        /* unrounded: GrowRegionToSize() checks the region limit on the span and
         * clamps the rounding to it. Sets sc_errno. */
        StreamingBufferRegion *ret = BufferInsertAtRegionConsolidate(sb, cfg, big, start, end,
                offset, len, start_prev, (uint32_t)(insert_adjusted_re - insert_start_offset));
        return ret;
    } else {
        /* if there was no region we can use we add a new region and insert it */
        StreamingBufferRegion *append = &sb->region;
        /* carry the successor while walking: 'append' is only ever assigned a live
         * node, but reading append->next straight after the walk makes scan-build
         * assume the first walk test may see r == NULL and report a null deref. */
        StreamingBufferRegion *append_next = append->next;
        for (StreamingBufferRegion *r = append; r != NULL; r = r->next) {
            if (r->stream_offset > offset) {
                break;
            } else {
                append = r;
                append_next = r->next;
            }
        }

        SCLogDebug("no matching region found, append to %p (%s)", append,
                append == &sb->region ? "main" : "aux");
        /* sets sc_errno */
        uint32_t max_size = 0;
        if (append_next != NULL) {
            DEBUG_VALIDATE_BUG_ON(append_next->stream_offset <= offset);
            const uint64_t avail = append_next->stream_offset - offset;
            max_size = (uint32_t)MIN(avail, (uint64_t)UINT32_MAX);
        }
        StreamingBufferRegion *add = InitBufferRegion(sb, cfg, len, max_size);
        if (add == NULL)
            return NULL;
        add->stream_offset = offset;
        add->next = append_next;
        append->next = add;
        SCLogDebug("new region %p offset %" PRIu64, add, add->stream_offset);
        return add;
    }
}

/** \internal
 *  \brief return the region to put the new data in
 *
 *  Will find an existing region, expand it if needed. If no existing region exists or is
 *  a good fit, it will try to set up a new region. If the region then overlaps or gets
 *  too close to the next, merge them.
 *
 *  \note sets sc_errno
 */
static StreamingBufferRegion *BufferInsertAtRegion(StreamingBuffer *sb,
        const StreamingBufferConfig *cfg, const uint32_t data_len, const uint64_t data_offset)
{
    SCLogDebug("data_offset %" PRIu64 ", data_len %u, re %" PRIu64, data_offset, data_len,
            data_offset + data_len);
    ListRegions(sb);

    SBBCompactBacklog(sb, cfg);

    if (RegionsIntersect(cfg, &sb->region, data_offset, data_offset + data_len)) {
        SCLogDebug("data_offset %" PRIu64 ", data_len %u intersects with main region (next %p)",
                data_offset, data_len, sb->region.next);
        if (sb->region.next == NULL ||
                !RegionsIntersect(cfg, sb->region.next, data_offset, data_offset + data_len)) {
            SCLogDebug(
                    "data_offset %" PRIu64
                    ", data_len %u intersects with main region, no next or way before next region",
                    data_offset, data_len);
            if (sb->region.buf == NULL) {
                /* the next region bounds how far main may reach */
                uint32_t size = cfg->buf_size;
                if (sb->region.next != NULL &&
                        sb->region.next->stream_offset - sb->region.stream_offset < size) {
                    DEBUG_VALIDATE_BUG_ON(
                            sb->region.next->stream_offset - sb->region.stream_offset == 0);
                    size = (uint32_t)(sb->region.next->stream_offset - sb->region.stream_offset);
                }
                int r;
                if ((r = InitBufferWithSize(sb, cfg, MAX(size, 1))) != SC_OK) {
                    sc_errno = r;
                    return NULL;
                }
            }
            return &sb->region;
        }
    } else if (sb->region.next == NULL) {
        /* InitBufferRegion sets sc_errno */
        StreamingBufferRegion *aux_r = sb->region.next = InitBufferRegion(sb, cfg, data_len, 0);
        if (aux_r == NULL)
            return NULL;
        aux_r->stream_offset = data_offset;
        DEBUG_VALIDATE_BUG_ON(data_len > aux_r->buf_size);
        SCLogDebug("created new region %p with offset %" PRIu64 ", size %u", aux_r,
                aux_r->stream_offset, aux_r->buf_size);
        return aux_r;
    }
    /* BufferInsertAtRegionDo sets sc_errno */
    StreamingBufferRegion *blob = BufferInsertAtRegionDo(sb, cfg, data_offset, data_len);
    SCLogDebug("blob %p (%s)", blob, blob == &sb->region ? "main" : "aux");
    return blob;
}

/**
 *  \param offset offset relative to StreamingBuffer::stream_offset
 *
 *  \return SC_OK in case of success
 *  \return SC_E* errors otherwise
 */
int StreamingBufferInsertAt(StreamingBuffer *sb, const StreamingBufferConfig *cfg,
        StreamingBufferSegment *seg, const uint8_t *data, uint32_t data_len, uint64_t offset)
{
    DEBUG_VALIDATE_BUG_ON(seg == NULL);
    DEBUG_VALIDATE_BUG_ON(data_len > BIT_U32(27)); // 128MiB is excessive already
    const uint64_t logical = sb->region.stream_offset + sb->defer;
    DEBUG_VALIDATE_BUG_ON(offset < logical);
    if (offset < logical) {
        return SC_EINVAL;
    }

    g_region_size_capped = false;
    StreamingBufferRegion *region = BufferInsertAtRegion(sb, cfg, data_len, offset);
    if (region == NULL) {
        return sc_errno;
    }

    const bool region_is_main = region == &sb->region;

    SCLogDebug("inserting %" PRIu64 "/%u using %s region %p", offset, data_len,
            region == &sb->region ? "main" : "aux", region);

    DEBUG_VALIDATE_BUG_ON(offset - region->stream_offset > UINT32_MAX);
    uint32_t rel_offset = (uint32_t)(offset - region->stream_offset);
    int r = DataFitsAtOffset(region, data_len, rel_offset);
    if (r < 0) {
        DEBUG_VALIDATE_BUG_ON(1);
        return SC_ELIMIT;
    } else if (r == 0) {
        const enum SBGrow mode = rel_offset <= region->buf_offset ? SB_GROW_IN_ORDER : SB_GROW_GAP;
        /* main's data in front of its first hole is in order */
        const uint32_t in_order =
                mode == SB_GROW_IN_ORDER ? rel_offset + data_len : region->buf_offset;
        const uint32_t exempt = region_is_main ? MAX(sb->defer, in_order) : 0;
        if ((r = GrowRegionToSize(sb, cfg, region, rel_offset + data_len, exempt, mode)) != SC_OK)
            return r;
    }
    DEBUG_VALIDATE_BUG_ON(DataFitsAtOffset(region, data_len, rel_offset) != 1);

    SCLogDebug("offset %" PRIu64 " data_len %u, rel_offset %u into region offset %" PRIu64
               ", buf_offset %u, buf_size %u",
            offset, data_len, rel_offset, region->stream_offset, region->buf_offset,
            region->buf_size);
    memcpy(region->buf + rel_offset, data, data_len);
    seg->stream_offset = offset;
    seg->segment_len = data_len;

    SCLogDebug("rel_offset %u region->stream_offset %" PRIu64 ", buf_offset %u", rel_offset,
            region->stream_offset, region->buf_offset);

    if (RB_EMPTY(&sb->sbb_tree)) {
        SCLogDebug("empty sbb list");

        if (region_is_main) {
            if (sb->region.stream_offset == offset) {
                SCLogDebug("empty sbb list: block exactly what was expected, fall through");
                /* empty list, data is exactly what is expected (append),
                 * so do nothing.
                 * Update buf_offset if needed, but in case of overlaps it might be beyond us. */
                sb->region.buf_offset = MAX(sb->region.buf_offset, rel_offset + data_len);
            } else if ((rel_offset + data_len) <= sb->region.buf_offset) {
                SCLogDebug("empty sbb list: block is within existing main data region");
            } else {
                if (sb->region.buf_offset && rel_offset == sb->region.buf_offset) {
                    SCLogDebug("exactly at expected offset");
                    // nothing to do
                    sb->region.buf_offset = rel_offset + data_len;

                } else if (rel_offset < sb->region.buf_offset) {
                    // nothing to do

                    SCLogDebug("before expected offset: %u < sb->region.buf_offset %u", rel_offset,
                            sb->region.buf_offset);
                    if (rel_offset + data_len > sb->region.buf_offset) {
                        SCLogDebug("before expected offset, ends after: %u < sb->region.buf_offset "
                                   "%u, %u > %u",
                                rel_offset, sb->region.buf_offset, rel_offset + data_len,
                                sb->region.buf_offset);
                        sb->region.buf_offset = rel_offset + data_len;
                    }

                } else if (sb->region.buf_offset) {
                    SCLogDebug("beyond expected offset: SBBInit");
                    /* existing data, but there is a gap between us */
                    if ((r = SBBInit(sb, cfg, region, rel_offset, data_len)) != SC_OK)
                        return r;
                } else {
                    /* gap before data in empty list */
                    SCLogDebug("empty sbb list: invoking SBBInitLeadingGap");
                    if ((r = SBBInitLeadingGap(sb, cfg, offset, data_len)) != SC_OK)
                        return r;
                }
            }
        } else {
            if (sb->region.buf_offset) {
                /* existing data, but there is a gap between us */
                SCLogDebug("empty sbb list, no data in main: use SBBInit");
                if ((r = SBBInit(sb, cfg, region, rel_offset, data_len)) != SC_OK)
                    return r;
            } else {
                /* gap before data in empty list */
                SCLogDebug("empty sbb list: invoking SBBInitLeadingGap");
                if ((r = SBBInitLeadingGap(sb, cfg, offset, data_len)) != SC_OK)
                    return r;
            }
            if (rel_offset == region->buf_offset) {
                SCLogDebug("pre region->buf_offset %u", region->buf_offset);
                region->buf_offset = rel_offset + data_len;
                SCLogDebug("post region->buf_offset %u", region->buf_offset);
            }
        }
    } else {
        SCLogDebug("updating sbb tree");
        /* already have blocks, so append new block based on new data */
        if ((r = SBBUpdate(sb, cfg, region, rel_offset, data_len)) != SC_OK)
            return r;
    }
    DEBUG_VALIDATE_BUG_ON(!region_is_main && sb->head == NULL);

    /* buf_offset is a cache of the data contiguous from the region start.
     * Derive it from the head block on every insert so no insert path (merge,
     * consolidate, extend) can leave it behind the head block's length. */
    if (sb->defer == 0 && sb->head != NULL) {
        sb->region.buf_offset = (sb->head->offset == sb->region.stream_offset) ? sb->head->len : 0;
    }
    /* growing rounded up: the data never reaches the next region, the extent must not */
    ClampRegionToNext(cfg, region);

    ListRegions(sb);
    if (RB_EMPTY(&sb->sbb_tree)) {
        DEBUG_VALIDATE_BUG_ON(offset + data_len > sb->region.stream_offset + sb->region.buf_offset);
    }

    return SC_OK;
}

int StreamingBufferSegmentIsBeforeWindow(const StreamingBuffer *sb,
                                         const StreamingBufferSegment *seg)
{
    /* the logical start, which a deferred slide can put ahead of the physical
     * base */
    const uint64_t logical = sb->region.stream_offset + sb->defer;
    if (seg->stream_offset < logical) {
        if (seg->stream_offset + seg->segment_len <= logical) {
            return 1;
        }
    }
    return 0;
}

static inline const StreamingBufferRegion *GetRegionForOffset(
        const StreamingBuffer *sb, const uint64_t offset)
{
    if (sb == NULL)
        return NULL;
    /* below the main region is data slid out of it: the callers read what is left
     * from its start */
    if (sb->region.next == NULL || offset < sb->region.stream_offset) {
        return &sb->region;
    }
    if (offset >= sb->region.stream_offset &&
            offset < (sb->region.stream_offset + sb->region.buf_size)) {
        return &sb->region;
    }
    for (const StreamingBufferRegion *r = sb->region.next; r != NULL; r = r->next) {
        if (offset >= r->stream_offset && offset < (r->stream_offset + r->buf_size)) {
            return r;
        }
    }
    return NULL;
}

/** \brief get the data for one SBB */
void StreamingBufferSBBGetData(const StreamingBuffer *sb,
                               const StreamingBufferBlock *sbb,
                               const uint8_t **data, uint32_t *data_len)
{
    const StreamingBufferRegion *region = GetRegionForOffset(sb, sbb->offset);
    SCLogDebug("first find our region (offset %" PRIu64 ") -> %p", sbb->offset, region);
    if (region) {
        SCLogDebug("region %p found %" PRIu64 "/%u/%u", region, region->stream_offset,
                region->buf_size, region->buf_offset);
        DEBUG_VALIDATE_BUG_ON(
                region->stream_offset == sbb->offset && region->buf_offset > sbb->len);
        // buf_offset should match first sbb len if it has the same offset

        if (sbb->offset >= region->stream_offset) {
            SCLogDebug("1");
            uint64_t offset = sbb->offset - region->stream_offset;
            /* a region that understates its data must not hand out an OOB read */
            if (offset + sbb->len > region->buf_size) {
                DEBUG_VALIDATE_BUG_ON(offset + sbb->len > region->buf_size);
            } else {
                *data = region->buf + offset;
                *data_len = sbb->len;
                return;
            }
        } else {
            SCLogDebug("2");
            uint32_t offset = (uint32_t)(region->stream_offset - sbb->offset);
            if (offset < sbb->len) {
                const uint32_t len = sbb->len - offset;
                if (len > region->buf_size) {
                    DEBUG_VALIDATE_BUG_ON(len > region->buf_size);
                } else {
                    *data = region->buf;
                    *data_len = len;
                    return;
                }
            }
            SCLogDebug("3");
        }
    }
    *data = NULL;
    *data_len = 0;
}

/** \brief get the data for one SBB */
void StreamingBufferSBBGetDataAtOffset(const StreamingBuffer *sb,
                                       const StreamingBufferBlock *sbb,
                                       const uint8_t **data, uint32_t *data_len,
                                       uint64_t offset)
{
    /* validate that we are looking for a offset within the sbb */
    DEBUG_VALIDATE_BUG_ON(!(offset >= sbb->offset && offset < (sbb->offset + sbb->len)));
    if (!(offset >= sbb->offset && offset < (sbb->offset + sbb->len))) {
        *data = NULL;
        *data_len = 0;
        return;
    }

    const StreamingBufferRegion *region = GetRegionForOffset(sb, offset);
    if (region) {
        DEBUG_VALIDATE_BUG_ON(sbb->len - (offset - sbb->offset) > UINT32_MAX);
        uint32_t sbblen = (uint32_t)(sbb->len - (offset - sbb->offset));

        if (offset >= region->stream_offset) {
            const uint32_t data_offset = (uint32_t)(offset - region->stream_offset);
            if (data_offset > region->buf_size || sbblen > region->buf_size - data_offset) {
                /* do not form a pointer past the allocation or underflow len */
                DEBUG_VALIDATE_BUG_ON(
                        data_offset > region->buf_size || sbblen > region->buf_size - data_offset);
                *data = NULL;
                *data_len = 0;
                return;
            }
            *data = region->buf + data_offset;
            *data_len = sbblen;
            DEBUG_VALIDATE_BUG_ON(*data_len > sbblen);
            return;
        } else {
            uint32_t data_offset = (uint32_t)(region->stream_offset - sbb->offset);
            if (data_offset < sbblen) {
                const uint32_t len = sbblen - data_offset;
                if (len > region->buf_size) {
                    DEBUG_VALIDATE_BUG_ON(len > region->buf_size);
                } else {
                    *data = region->buf;
                    *data_len = len;
                    DEBUG_VALIDATE_BUG_ON(*data_len > sbblen);
                    return;
                }
            }
        }
    }

    *data = NULL;
    *data_len = 0;
}

void StreamingBufferSegmentGetData(const StreamingBuffer *sb,
                                   const StreamingBufferSegment *seg,
                                   const uint8_t **data, uint32_t *data_len)
{
    const StreamingBufferRegion *region = GetRegionForOffset(sb, seg->stream_offset);
    if (region) {
        /* a deferred slide moves the logical start but leaves the data in place,
         * so the bytes below the start are consumed: a segment straddling it must
         * read from the start, as with a slide that physically moved the data.
         * \see StreamingBufferTestStraddleAfterSlide */
        const uint64_t logical =
                region == &sb->region ? region->stream_offset + sb->defer : region->stream_offset;
        if (seg->stream_offset >= logical) {
            const uint32_t offset = (uint32_t)(seg->stream_offset - region->stream_offset);
            if (offset > region->buf_size || seg->segment_len > region->buf_size - offset) {
                /* do not form a pointer past the allocation or underflow len */
                DEBUG_VALIDATE_BUG_ON(
                        offset > region->buf_size || seg->segment_len > region->buf_size - offset);
                *data = NULL;
                *data_len = 0;
                return;
            }
            *data = region->buf + offset;
            *data_len = seg->segment_len;
            SCLogDebug("*data_len %u", *data_len);
            return;
        } else {
            const uint32_t skip = (uint32_t)(logical - seg->stream_offset);
            if (skip < seg->segment_len) {
                const uint32_t len = seg->segment_len - skip;
                const uint32_t offset = (uint32_t)(logical - region->stream_offset);
                if (offset > region->buf_size || len > region->buf_size - offset) {
                    DEBUG_VALIDATE_BUG_ON(
                            offset > region->buf_size || len > region->buf_size - offset);
                    *data = NULL;
                    *data_len = 0;
                    return;
                }
                *data = region->buf + offset;
                *data_len = len;
                SCLogDebug("*data_len %u", *data_len);
                return;
            }
        }
    }
    *data = NULL;
    *data_len = 0;
}

/**
 *  \retval 1 data is the same
 *  \retval 0 data is different
 */
int StreamingBufferSegmentCompareRawData(const StreamingBuffer *sb,
                                         const StreamingBufferSegment *seg,
                                         const uint8_t *rawdata, uint32_t rawdata_len)
{
    const uint8_t *segdata = NULL;
    uint32_t segdata_len = 0;
    StreamingBufferSegmentGetData(sb, seg, &segdata, &segdata_len);
    if (segdata && segdata_len &&
        segdata_len == rawdata_len &&
        memcmp(segdata, rawdata, segdata_len) == 0)
    {
        return 1;
    }
    return 0;
}

int StreamingBufferGetData(const StreamingBuffer *sb,
        const uint8_t **data, uint32_t *data_len,
        uint64_t *stream_offset)
{
    if (sb != NULL && sb->region.buf != NULL) {
        *data = sb->region.buf;
        *data_len = sb->region.buf_offset;
        *stream_offset = sb->region.stream_offset;
        return 1;
    } else {
        *data = NULL;
        *data_len = 0;
        *stream_offset = 0;
        return 0;
    }
}

int StreamingBufferGetDataAtOffset (const StreamingBuffer *sb,
        const uint8_t **data, uint32_t *data_len,
        uint64_t offset)
{
    const StreamingBufferRegion *region = GetRegionForOffset(sb, offset);
    if (region != NULL && region->buf != NULL && offset >= region->stream_offset &&
            region->buf_offset <= region->buf_size &&
            offset < (region->stream_offset + region->buf_offset)) {
        DEBUG_VALIDATE_BUG_ON(offset - region->stream_offset > UINT32_MAX);
        uint32_t skip = (uint32_t)(offset - region->stream_offset);
        *data = region->buf + skip;
        *data_len = region->buf_offset - skip;
        return 1;
    } else {
        *data = NULL;
        *data_len = 0;
        return 0;
    }
}

/**
 *  \retval 1 data is the same
 *  \retval 0 data is different
 */
int StreamingBufferCompareRawData(const StreamingBuffer *sb,
                                  const uint8_t *rawdata, uint32_t rawdata_len)
{
    const uint8_t *sbdata = NULL;
    uint32_t sbdata_len = 0;
    uint64_t offset = 0;
    StreamingBufferGetData(sb, &sbdata, &sbdata_len, &offset);
    if (offset == 0 &&
        sbdata && sbdata_len &&
        sbdata_len == rawdata_len &&
        memcmp(sbdata, rawdata, sbdata_len) == 0)
    {
        return 1;
    }
    SCLogDebug("sbdata_len %u, offset %" PRIu64, sbdata_len, offset);
    printf("got:\n");
    PrintRawDataFp(stdout, sbdata,sbdata_len);
    printf("wanted:\n");
    PrintRawDataFp(stdout, rawdata,rawdata_len);
    return 0;
}

#ifdef UNITTESTS
static void Dump(StreamingBuffer *sb)
{
    PrintRawDataFp(stdout, sb->region.buf, sb->region.buf_offset);
}

static void DumpSegment(StreamingBuffer *sb, StreamingBufferSegment *seg)
{
    const uint8_t *data = NULL;
    uint32_t data_len = 0;
    StreamingBufferSegmentGetData(sb, seg, &data, &data_len);
    if (data && data_len) {
        PrintRawDataFp(stdout, data, data_len);
    }
}

static int StreamingBufferTest02(void)
{
    StreamingBufferConfig cfg = { 24, 1, STREAMING_BUFFER_REGION_GAP_DEFAULT, 0, NULL, NULL, NULL };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);

    StreamingBufferSegment seg1;
    FAIL_IF(StreamingBufferAppend(sb, &cfg, &seg1, (const uint8_t *)"ABCDEFGH", 8) != 0);
    StreamingBufferSegment seg2;
    FAIL_IF(StreamingBufferAppend(sb, &cfg, &seg2, (const uint8_t *)"01234567", 8) != 0);
    FAIL_IF(sb->region.stream_offset != 0);
    FAIL_IF(sb->region.buf_offset != 16);
    FAIL_IF(seg1.stream_offset != 0);
    FAIL_IF(seg2.stream_offset != 8);
    FAIL_IF(StreamingBufferSegmentIsBeforeWindow(sb,&seg1));
    FAIL_IF(StreamingBufferSegmentIsBeforeWindow(sb,&seg2));
    Dump(sb);
    DumpSegment(sb, &seg1);
    DumpSegment(sb, &seg2);
    FAIL_IF_NOT_NULL(sb->head);
    FAIL_IF_NOT(sb->head == RB_MIN(SBB, &sb->sbb_tree));

    StreamingBufferSlideToOffset(sb, &cfg, 6);
    FAIL_IF_NOT_NULL(sb->head);
    FAIL_IF_NOT(sb->head == RB_MIN(SBB, &sb->sbb_tree));

    StreamingBufferSegment seg3;
    FAIL_IF(StreamingBufferAppend(sb, &cfg, &seg3, (const uint8_t *)"QWERTY", 6) != 0);
    FAIL_IF(sb->region.stream_offset != 6);
    FAIL_IF(sb->region.buf_offset != 16);
    FAIL_IF(seg3.stream_offset != 16);
    FAIL_IF(StreamingBufferSegmentIsBeforeWindow(sb,&seg1));
    FAIL_IF(StreamingBufferSegmentIsBeforeWindow(sb,&seg2));
    FAIL_IF(StreamingBufferSegmentIsBeforeWindow(sb,&seg3));
    Dump(sb);
    DumpSegment(sb, &seg1);
    DumpSegment(sb, &seg2);
    DumpSegment(sb, &seg3);
    FAIL_IF_NOT_NULL(sb->head);
    FAIL_IF_NOT(sb->head == RB_MIN(SBB, &sb->sbb_tree));

    StreamingBufferSlideToOffset(sb, &cfg, 12);
    FAIL_IF(!StreamingBufferSegmentIsBeforeWindow(sb,&seg1));
    FAIL_IF(StreamingBufferSegmentIsBeforeWindow(sb,&seg2));
    FAIL_IF(StreamingBufferSegmentIsBeforeWindow(sb,&seg3));
    Dump(sb);
    DumpSegment(sb, &seg1);
    DumpSegment(sb, &seg2);
    DumpSegment(sb, &seg3);
    FAIL_IF_NOT_NULL(sb->head);
    FAIL_IF_NOT(sb->head == RB_MIN(SBB, &sb->sbb_tree));

    StreamingBufferFree(sb, &cfg);
    PASS;
}

static int StreamingBufferTest03(void)
{
    StreamingBufferConfig cfg = { 24, 1, STREAMING_BUFFER_REGION_GAP_DEFAULT, 0, NULL, NULL, NULL };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);

    StreamingBufferSegment seg1;
    FAIL_IF(StreamingBufferAppend(sb, &cfg, &seg1, (const uint8_t *)"ABCDEFGH", 8) != 0);
    StreamingBufferSegment seg2;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg2, (const uint8_t *)"01234567", 8, 14) != 0);
    FAIL_IF(sb->region.stream_offset != 0);
    FAIL_IF(sb->region.buf_offset != 8);
    FAIL_IF(seg1.stream_offset != 0);
    FAIL_IF(seg2.stream_offset != 14);
    FAIL_IF(StreamingBufferSegmentIsBeforeWindow(sb,&seg1));
    FAIL_IF(StreamingBufferSegmentIsBeforeWindow(sb,&seg2));
    Dump(sb);
    DumpSegment(sb, &seg1);
    DumpSegment(sb, &seg2);
    FAIL_IF_NULL(sb->head);
    FAIL_IF_NOT(sb->sbb_size == 16);
    FAIL_IF_NOT(sb->head == RB_MIN(SBB, &sb->sbb_tree));

    StreamingBufferSegment seg3;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg3, (const uint8_t *)"QWERTY", 6, 8) != 0);
    FAIL_IF(sb->region.stream_offset != 0);
    FAIL_IF(sb->region.buf_offset != 22);
    FAIL_IF(seg3.stream_offset != 8);
    FAIL_IF(StreamingBufferSegmentIsBeforeWindow(sb,&seg1));
    FAIL_IF(StreamingBufferSegmentIsBeforeWindow(sb,&seg2));
    FAIL_IF(StreamingBufferSegmentIsBeforeWindow(sb,&seg3));
    Dump(sb);
    DumpSegment(sb, &seg1);
    DumpSegment(sb, &seg2);
    DumpSegment(sb, &seg3);
    FAIL_IF_NULL(sb->head);
    FAIL_IF_NOT(sb->sbb_size == 22);
    FAIL_IF_NOT(sb->head == RB_MIN(SBB, &sb->sbb_tree));

    StreamingBufferSlideToOffset(sb, &cfg, 10);
    FAIL_IF(!StreamingBufferSegmentIsBeforeWindow(sb,&seg1));
    FAIL_IF(StreamingBufferSegmentIsBeforeWindow(sb,&seg2));
    FAIL_IF(StreamingBufferSegmentIsBeforeWindow(sb,&seg3));
    Dump(sb);
    DumpSegment(sb, &seg1);
    DumpSegment(sb, &seg2);
    DumpSegment(sb, &seg3);
    FAIL_IF_NULL(sb->head);
    FAIL_IF_NOT(sb->sbb_size == 12);
    FAIL_IF_NOT(sb->head == RB_MIN(SBB, &sb->sbb_tree));

    StreamingBufferFree(sb, &cfg);
    PASS;
}

static int StreamingBufferTest04(void)
{
    StreamingBufferConfig cfg = { 16, 1, STREAMING_BUFFER_REGION_GAP_DEFAULT, 0, NULL, NULL, NULL };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);

    StreamingBufferSegment seg1;
    FAIL_IF(StreamingBufferAppend(sb, &cfg, &seg1, (const uint8_t *)"ABCDEFGH", 8) != 0);
    FAIL_IF(!RB_EMPTY(&sb->sbb_tree));
    StreamingBufferSegment seg2;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg2, (const uint8_t *)"01234567", 8, 14) != 0);
    FAIL_IF(sb->region.stream_offset != 0);
    FAIL_IF(sb->region.buf_offset != 8);
    FAIL_IF(seg1.stream_offset != 0);
    FAIL_IF(seg2.stream_offset != 14);
    FAIL_IF(StreamingBufferSegmentIsBeforeWindow(sb,&seg1));
    FAIL_IF(StreamingBufferSegmentIsBeforeWindow(sb,&seg2));
    FAIL_IF(RB_EMPTY(&sb->sbb_tree));
    StreamingBufferBlock *sbb1 = RB_MIN(SBB, &sb->sbb_tree);
    FAIL_IF(sbb1 != sb->head);
    FAIL_IF_NULL(sbb1);
    FAIL_IF(sbb1->offset != 0);
    FAIL_IF(sbb1->len != 8);
    StreamingBufferBlock *sbb2 = SBB_RB_NEXT(sbb1);
    FAIL_IF_NULL(sbb2);
    FAIL_IF(sbb2 == sb->head);
    FAIL_IF(sbb2->offset != 14);
    FAIL_IF(sbb2->len != 8);
    Dump(sb);
    DumpSegment(sb, &seg1);
    DumpSegment(sb, &seg2);
    FAIL_IF_NOT(sb->head == RB_MIN(SBB, &sb->sbb_tree));

    StreamingBufferSegment seg3;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg3, (const uint8_t *)"QWERTY", 6, 8) != 0);
    FAIL_IF(sb->region.stream_offset != 0);
    FAIL_IF(sb->region.buf_offset != 22);
    FAIL_IF(seg3.stream_offset != 8);
    FAIL_IF(StreamingBufferSegmentIsBeforeWindow(sb,&seg1));
    FAIL_IF(StreamingBufferSegmentIsBeforeWindow(sb,&seg2));
    FAIL_IF(StreamingBufferSegmentIsBeforeWindow(sb,&seg3));
    sbb1 = RB_MIN(SBB, &sb->sbb_tree);
    FAIL_IF_NULL(sbb1);
    FAIL_IF(sbb1 != sb->head);
    FAIL_IF(sbb1->offset != 0);
    FAIL_IF(sbb1->len != 22);
    FAIL_IF(SBB_RB_NEXT(sbb1));
    Dump(sb);
    DumpSegment(sb, &seg1);
    DumpSegment(sb, &seg2);
    DumpSegment(sb, &seg3);
    FAIL_IF_NULL(sb->head);
    FAIL_IF_NOT(sb->sbb_size == 22);
    FAIL_IF_NOT(sb->head == RB_MIN(SBB, &sb->sbb_tree));

    /* far ahead of curve: */
    StreamingBufferSegment seg4;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg4, (const uint8_t *)"XYZ", 3, 124) != 0);
    FAIL_IF(sb->region.stream_offset != 0);
    FAIL_IF(sb->region.buf_offset != 22);
    FAIL_IF(sb->region.buf_size != 4096); /* a gap grows by pages */
    FAIL_IF(seg4.stream_offset != 124);
    FAIL_IF(StreamingBufferSegmentIsBeforeWindow(sb,&seg1));
    FAIL_IF(StreamingBufferSegmentIsBeforeWindow(sb,&seg2));
    FAIL_IF(StreamingBufferSegmentIsBeforeWindow(sb,&seg3));
    FAIL_IF(StreamingBufferSegmentIsBeforeWindow(sb,&seg4));
    sbb1 = RB_MIN(SBB, &sb->sbb_tree);
    FAIL_IF_NULL(sbb1);
    FAIL_IF(sbb1 != sb->head);
    FAIL_IF(sbb1->offset != 0);
    FAIL_IF(sbb1->len != 22);
    FAIL_IF(!SBB_RB_NEXT(sbb1));
    Dump(sb);
    DumpSegment(sb, &seg1);
    DumpSegment(sb, &seg2);
    DumpSegment(sb, &seg3);
    DumpSegment(sb, &seg4);
    FAIL_IF_NULL(sb->head);
    FAIL_IF_NOT(sb->sbb_size == 25);
    FAIL_IF_NOT(sb->head == RB_MIN(SBB, &sb->sbb_tree));

    FAIL_IF(!StreamingBufferSegmentCompareRawData(sb,&seg1,(const uint8_t *)"ABCDEFGH", 8));
    FAIL_IF(!StreamingBufferSegmentCompareRawData(sb,&seg2,(const uint8_t *)"01234567", 8));
    FAIL_IF(!StreamingBufferSegmentCompareRawData(sb,&seg3,(const uint8_t *)"QWERTY", 6));
    FAIL_IF(!StreamingBufferSegmentCompareRawData(sb,&seg4,(const uint8_t *)"XYZ", 3));

    StreamingBufferFree(sb, &cfg);
    PASS;
}

/** \test lots of gaps in block list */
static int StreamingBufferTest06(void)
{
    StreamingBufferConfig cfg = { 16, 1, STREAMING_BUFFER_REGION_GAP_DEFAULT, 0, NULL, NULL, NULL };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);

    StreamingBufferSegment seg1;
    FAIL_IF(StreamingBufferAppend(sb, &cfg, &seg1, (const uint8_t *)"A", 1) != 0);
    StreamingBufferSegment seg2;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg2, (const uint8_t *)"C", 1, 2) != 0);
    Dump(sb);
    FAIL_IF_NULL(sb->head);
    FAIL_IF_NOT(sb->sbb_size == 2);
    FAIL_IF_NOT(sb->head == RB_MIN(SBB, &sb->sbb_tree));

    StreamingBufferSegment seg3;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg3, (const uint8_t *)"F", 1, 5) != 0);
    Dump(sb);
    FAIL_IF_NULL(sb->head);
    FAIL_IF_NOT(sb->sbb_size == 3);
    FAIL_IF_NOT(sb->head == RB_MIN(SBB, &sb->sbb_tree));

    StreamingBufferSegment seg4;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg4, (const uint8_t *)"H", 1, 7) != 0);
    Dump(sb);
    FAIL_IF_NULL(sb->head);
    FAIL_IF_NOT(sb->sbb_size == 4);
    FAIL_IF_NOT(sb->head == RB_MIN(SBB, &sb->sbb_tree));

    StreamingBufferSegment seg5;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg5, (const uint8_t *)"ABCDEFGHIJ", 10, 0) != 0);
    Dump(sb);
    StreamingBufferBlock *sbb1 = RB_MIN(SBB, &sb->sbb_tree);
    FAIL_IF_NULL(sbb1);
    FAIL_IF(sbb1->offset != 0);
    FAIL_IF(sbb1->len != 10);
    FAIL_IF(SBB_RB_NEXT(sbb1));
    FAIL_IF_NULL(sb->head);
    FAIL_IF_NOT(sb->sbb_size == 10);
    FAIL_IF_NOT(sb->head == RB_MIN(SBB, &sb->sbb_tree));

    StreamingBufferSegment seg6;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg6, (const uint8_t *)"abcdefghij", 10, 0) != 0);
    Dump(sb);
    sbb1 = RB_MIN(SBB, &sb->sbb_tree);
    FAIL_IF_NULL(sbb1);
    FAIL_IF(sbb1->offset != 0);
    FAIL_IF(sbb1->len != 10);
    FAIL_IF(SBB_RB_NEXT(sbb1));
    FAIL_IF_NULL(sb->head);
    FAIL_IF_NOT(sb->sbb_size == 10);
    FAIL_IF_NOT(sb->head == RB_MIN(SBB, &sb->sbb_tree));

    StreamingBufferFree(sb, &cfg);
    PASS;
}

/** \test lots of gaps in block list */
static int StreamingBufferTest07(void)
{
    StreamingBufferConfig cfg = { 16, 1, STREAMING_BUFFER_REGION_GAP_DEFAULT, 0, NULL, NULL, NULL };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);

    StreamingBufferSegment seg1;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg1, (const uint8_t *)"B", 1, 1) != 0);
    StreamingBufferSegment seg2;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg2, (const uint8_t *)"D", 1, 3) != 0);
    Dump(sb);
    FAIL_IF_NULL(sb->head);
    FAIL_IF_NOT(sb->sbb_size == 2);
    FAIL_IF_NOT(sb->head == RB_MIN(SBB, &sb->sbb_tree));

    StreamingBufferSegment seg3;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg3, (const uint8_t *)"F", 1, 5) != 0);
    Dump(sb);
    FAIL_IF_NULL(sb->head);
    FAIL_IF_NOT(sb->sbb_size == 3);
    FAIL_IF_NOT(sb->head == RB_MIN(SBB, &sb->sbb_tree));

    StreamingBufferSegment seg4;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg4, (const uint8_t *)"H", 1, 7) != 0);
    Dump(sb);
    FAIL_IF_NULL(sb->head);
    FAIL_IF_NOT(sb->sbb_size == 4);
    FAIL_IF_NOT(sb->head == RB_MIN(SBB, &sb->sbb_tree));

    StreamingBufferSegment seg5;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg5, (const uint8_t *)"ABCDEFGHIJ", 10, 0) != 0);
    Dump(sb);
    StreamingBufferBlock *sbb1 = RB_MIN(SBB, &sb->sbb_tree);
    FAIL_IF_NULL(sbb1);
    FAIL_IF(sbb1->offset != 0);
    FAIL_IF(sbb1->len != 10);
    FAIL_IF(SBB_RB_NEXT(sbb1));
    FAIL_IF_NULL(sb->head);
    FAIL_IF_NOT(sb->sbb_size == 10);
    FAIL_IF_NOT(sb->head == RB_MIN(SBB, &sb->sbb_tree));

    StreamingBufferSegment seg6;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg6, (const uint8_t *)"abcdefghij", 10, 0) != 0);
    Dump(sb);
    sbb1 = RB_MIN(SBB, &sb->sbb_tree);
    FAIL_IF_NULL(sbb1);
    FAIL_IF(sbb1->offset != 0);
    FAIL_IF(sbb1->len != 10);
    FAIL_IF(SBB_RB_NEXT(sbb1));
    FAIL_IF_NULL(sb->head);
    FAIL_IF_NOT(sb->sbb_size == 10);
    FAIL_IF_NOT(sb->head == RB_MIN(SBB, &sb->sbb_tree));

    StreamingBufferFree(sb, &cfg);
    PASS;
}

/** \test lots of gaps in block list */
static int StreamingBufferTest08(void)
{
    StreamingBufferConfig cfg = { 16, 1, STREAMING_BUFFER_REGION_GAP_DEFAULT, 0, NULL, NULL, NULL };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);

    StreamingBufferSegment seg1;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg1, (const uint8_t *)"B", 1, 1) != 0);
    StreamingBufferSegment seg2;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg2, (const uint8_t *)"D", 1, 3) != 0);
    Dump(sb);
    FAIL_IF_NULL(sb->head);
    FAIL_IF_NOT(sb->sbb_size == 2);
    FAIL_IF_NOT(sb->head == RB_MIN(SBB, &sb->sbb_tree));

    StreamingBufferSegment seg3;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg3, (const uint8_t *)"F", 1, 5) != 0);
    Dump(sb);
    FAIL_IF_NULL(sb->head);
    FAIL_IF_NOT(sb->sbb_size == 3);
    FAIL_IF_NOT(sb->head == RB_MIN(SBB, &sb->sbb_tree));

    StreamingBufferSegment seg4;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg4, (const uint8_t *)"H", 1, 7) != 0);
    Dump(sb);
    FAIL_IF_NULL(sb->head);
    FAIL_IF_NOT(sb->sbb_size == 4);
    FAIL_IF_NOT(sb->head == RB_MIN(SBB, &sb->sbb_tree));

    StreamingBufferSegment seg5;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg5, (const uint8_t *)"ABCDEFGHIJ", 10, 0) != 0);
    Dump(sb);
    StreamingBufferBlock *sbb1 = RB_MIN(SBB, &sb->sbb_tree);
    FAIL_IF_NULL(sbb1);
    FAIL_IF(sbb1->offset != 0);
    FAIL_IF(sbb1->len != 10);
    FAIL_IF(SBB_RB_NEXT(sbb1));
    FAIL_IF_NULL(sb->head);
    FAIL_IF_NOT(sb->sbb_size == 10);
    FAIL_IF_NOT(sb->head == RB_MIN(SBB, &sb->sbb_tree));

    StreamingBufferSegment seg6;
    FAIL_IF(StreamingBufferAppend(sb, &cfg, &seg6, (const uint8_t *)"abcdefghij", 10) != 0);
    Dump(sb);
    sbb1 = RB_MIN(SBB, &sb->sbb_tree);
    FAIL_IF_NULL(sbb1);
    FAIL_IF(sbb1->offset != 0);
    FAIL_IF(sbb1->len != 20);
    FAIL_IF(SBB_RB_NEXT(sbb1));
    FAIL_IF_NULL(sb->head);
    FAIL_IF_NOT(sb->sbb_size == 20);
    FAIL_IF_NOT(sb->head == RB_MIN(SBB, &sb->sbb_tree));

    StreamingBufferFree(sb, &cfg);
    PASS;
}

/** \test lots of gaps in block list */
static int StreamingBufferTest09(void)
{
    StreamingBufferConfig cfg = { 16, 1, STREAMING_BUFFER_REGION_GAP_DEFAULT, 0, NULL, NULL, NULL };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);

    StreamingBufferSegment seg1;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg1, (const uint8_t *)"B", 1, 1) != 0);
    StreamingBufferSegment seg2;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg2, (const uint8_t *)"D", 1, 3) != 0);
    Dump(sb);
    FAIL_IF_NULL(sb->head);
    FAIL_IF_NOT(sb->sbb_size == 2);
    FAIL_IF_NOT(sb->head == RB_MIN(SBB, &sb->sbb_tree));

    StreamingBufferSegment seg3;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg3, (const uint8_t *)"H", 1, 7) != 0);
    Dump(sb);
    FAIL_IF_NULL(sb->head);
    FAIL_IF_NOT(sb->sbb_size == 3);
    FAIL_IF_NOT(sb->head == RB_MIN(SBB, &sb->sbb_tree));

    StreamingBufferSegment seg4;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg4, (const uint8_t *)"F", 1, 5) != 0);
    Dump(sb);
    FAIL_IF_NULL(sb->head);
    FAIL_IF_NOT(sb->sbb_size == 4);
    FAIL_IF_NOT(sb->head == RB_MIN(SBB, &sb->sbb_tree));

    StreamingBufferSegment seg5;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg5, (const uint8_t *)"ABCDEFGHIJ", 10, 0) != 0);
    Dump(sb);
    StreamingBufferBlock *sbb1 = RB_MIN(SBB, &sb->sbb_tree);
    FAIL_IF_NULL(sbb1);
    FAIL_IF(sbb1->offset != 0);
    FAIL_IF(sbb1->len != 10);
    FAIL_IF(SBB_RB_NEXT(sbb1));
    FAIL_IF_NULL(sb->head);
    FAIL_IF_NOT(sb->sbb_size == 10);
    FAIL_IF_NOT(sb->head == RB_MIN(SBB, &sb->sbb_tree));

    StreamingBufferSegment seg6;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg6, (const uint8_t *)"abcdefghij", 10, 0) != 0);
    Dump(sb);
    sbb1 = RB_MIN(SBB, &sb->sbb_tree);
    FAIL_IF_NULL(sbb1);
    FAIL_IF(sbb1->offset != 0);
    FAIL_IF(sbb1->len != 10);
    FAIL_IF(SBB_RB_NEXT(sbb1));
    FAIL_IF_NULL(sb->head);
    FAIL_IF_NOT(sb->sbb_size == 10);
    FAIL_IF_NOT(sb->head == RB_MIN(SBB, &sb->sbb_tree));

    StreamingBufferFree(sb, &cfg);
    PASS;
}

/** \test lots of gaps in block list */
static int StreamingBufferTest10(void)
{
    StreamingBufferConfig cfg = { 16, 1, STREAMING_BUFFER_REGION_GAP_DEFAULT, 0, NULL, NULL, NULL };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);

    StreamingBufferSegment seg1;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg1, (const uint8_t *)"A", 1, 0) != 0);
    Dump(sb);
    StreamingBufferSegment seg2;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg2, (const uint8_t *)"D", 1, 3) != 0);
    Dump(sb);
    StreamingBufferSegment seg3;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg3, (const uint8_t *)"H", 1, 7) != 0);
    Dump(sb);
    FAIL_IF_NULL(sb->head);
    FAIL_IF_NOT(sb->sbb_size == 3);

    StreamingBufferSegment seg4;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg4, (const uint8_t *)"B", 1, 1) != 0);
    Dump(sb);
    StreamingBufferSegment seg5;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg5, (const uint8_t *)"C", 1, 2) != 0);
    Dump(sb);
    StreamingBufferSegment seg6;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg6, (const uint8_t *)"G", 1, 6) != 0);
    Dump(sb);
    FAIL_IF_NOT(sb->head == RB_MIN(SBB, &sb->sbb_tree));
    FAIL_IF_NULL(sb->head);
    FAIL_IF_NOT(sb->sbb_size == 6);

    StreamingBufferSegment seg7;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg7, (const uint8_t *)"ABCDEFGHIJ", 10, 0) != 0);
    Dump(sb);
    StreamingBufferBlock *sbb1 = RB_MIN(SBB, &sb->sbb_tree);
    FAIL_IF_NULL(sbb1);
    FAIL_IF(sbb1->offset != 0);
    FAIL_IF(sbb1->len != 10);
    FAIL_IF(SBB_RB_NEXT(sbb1));
    FAIL_IF_NULL(sb->head);
    FAIL_IF_NOT(sb->sbb_size == 10);

    StreamingBufferSegment seg8;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg8, (const uint8_t *)"abcdefghij", 10, 0) != 0);
    Dump(sb);
    sbb1 = RB_MIN(SBB, &sb->sbb_tree);
    FAIL_IF_NOT(sb->head == RB_MIN(SBB, &sb->sbb_tree));
    FAIL_IF_NULL(sbb1);
    FAIL_IF(sbb1->offset != 0);
    FAIL_IF(sbb1->len != 10);
    FAIL_IF(SBB_RB_NEXT(sbb1));
    FAIL_IF_NULL(sb->head);
    FAIL_IF_NOT(sb->sbb_size == 10);

    StreamingBufferFree(sb, &cfg);
    PASS;
}

static int StreamingBufferTest11(void)
{
    StreamingBufferConfig cfg = { 24, 1, STREAMING_BUFFER_REGION_GAP_DEFAULT, 0, NULL, NULL, NULL };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);

    StreamingBufferSegment seg1;
    FAIL_IF(StreamingBufferAppend(sb, &cfg, &seg1, (const uint8_t *)"ABCDEFGH", 8) != 0);
    StreamingBufferSegment seg2;
    unsigned int data_len = 0xffffffff;
    FAIL_IF(StreamingBufferAppend(sb, &cfg, &seg2, (const uint8_t *)"unused", data_len) != -1);
    FAIL_IF(StreamingBufferInsertAt(
                    sb, &cfg, &seg2, (const uint8_t *)"abcdefghij", data_len, 100000) != SC_ELIMIT);
    StreamingBufferFree(sb, &cfg);
    PASS;
}

static const char *dummy_conf_string = "%YAML 1.1\n"
                                       "---\n"
                                       "\n"
                                       "app-layer:\n"
                                       "  protocols:\n"
                                       "    http:\n"
                                       "      enabled: yes\n"
                                       "      memcap: 88\n"
                                       "\n";

static int StreamingBufferTest12(void)
{
    SCConfCreateContextBackup();
    SCConfInit();
    HtpConfigCreateBackup();
    SCConfYamlLoadString((const char *)dummy_conf_string, strlen(dummy_conf_string));
    HTPConfigure();

    StreamingBufferConfig cfg = { 8, 1, STREAMING_BUFFER_REGION_GAP_DEFAULT, 0, HTPCalloc,
        HTPRealloc, HTPFree };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);

    StreamingBufferSegment seg1;
    FAIL_IF(StreamingBufferAppend(sb, &cfg, &seg1, (const uint8_t *)"ABCDEFGHIJKLMNOP", 16) != 0);

    StreamingBufferSegment seg2;
    FAIL_IF(StreamingBufferAppend(sb, &cfg, &seg2,
                    (const uint8_t *)"ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGHIJKLMNOPQRSTUVWXYZ",
                    52) != -1);
    FAIL_IF(sc_errno != SC_ELIMIT);

    StreamingBufferFree(sb, &cfg);
    HTPFreeConfig();
    SCConfDeInit();
    HtpConfigRestoreBackup();
    SCConfRestoreContextBackup();

    PASS;
}

/** \test helper: does the SBB block at `offset` hold `expect`? */
static int SBBDataMatches(StreamingBuffer *sb, uint64_t offset, const char *expect, uint32_t len)
{
    StreamingBufferBlock key = { .offset = offset, .len = 0 };
    StreamingBufferBlock *blk = SBB_RB_FIND_INCLUSIVE((struct SBB *)&sb->sbb_tree, &key);
    FAIL_IF_NULL(blk);
    FAIL_IF(blk->offset != offset);
    const uint8_t *data = NULL;
    uint32_t data_len = 0;
    StreamingBufferSBBGetData(sb, blk, &data, &data_len);
    FAIL_IF_NULL(data);
    FAIL_IF(data_len != len);
    FAIL_IF(memcmp(data, expect, len) != 0);
    PASS;
}

/** \test sparse region slide moves only the live blocks */
static int StreamingBufferTest13(void)
{
    StreamingBufferConfig cfg = { 16, 1, STREAMING_BUFFER_REGION_GAP_DEFAULT, 0, NULL, NULL, NULL };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);

    /* 6 byte islands 5000 bytes apart: one region, almost all holes */
    StreamingBufferSegment s[4];
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s[0], (const uint8_t *)"AAAAAA", 6, 0) != SC_OK);
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s[1], (const uint8_t *)"BBBBBB", 6, 5000) != SC_OK);
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s[2], (const uint8_t *)"CCCCCC", 6, 10000) != SC_OK);
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s[3], (const uint8_t *)"DDDDDD", 6, 15000) != SC_OK);
    FAIL_IF_NULL(sb->head);
    FAIL_IF(sb->sbb_size != 24);
    FAIL_IF(sb->region.buf_size < 15006);

    const uint64_t moved_before = sb->moved;
    StreamingBufferSlideToOffset(sb, &cfg, 9000);

    /* the two live islands were moved (12 bytes), not the ~6000 byte region */
    FAIL_IF(sb->moved - moved_before != 12);
    FAIL_IF(sb->region.stream_offset != 9000);
    FAIL_IF(sb->sbb_size != 12);
    FAIL_IF(sb->region.buf_size > 7000);
    FAIL_IF_NOT(sb->head != NULL && sb->head->offset == 10000);
    FAIL_IF(SBBDataMatches(sb, 10000, "CCCCCC", 6) != 1);
    FAIL_IF(SBBDataMatches(sb, 15000, "DDDDDD", 6) != 1);

    /* partial consume of the last block, then slide past it */
    StreamingBufferSlideToOffset(sb, &cfg, 15003);
    FAIL_IF_NOT(sb->head != NULL && sb->head->offset == 15003);
    FAIL_IF_NOT(sb->head->len == 3);
    StreamingBufferSlideToOffset(sb, &cfg, 15006);
    FAIL_IF_NOT(sb->head == NULL);
    FAIL_IF_NOT(RB_EMPTY(&sb->sbb_tree));
    FAIL_IF_NOT(sb->sbb_size == 0);

    StreamingBufferFree(sb, &cfg);
    PASS;
}

/** \test slide into a block: the survivor is relocated to the region start */
static int StreamingBufferTest14(void)
{
    StreamingBufferConfig cfg = { 16, 1, STREAMING_BUFFER_REGION_GAP_DEFAULT, 0, NULL, NULL, NULL };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);

    StreamingBufferSegment s1;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s1, (const uint8_t *)"ABCDEFGHIJ", 10, 0) != SC_OK);
    StreamingBufferSegment s2;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s2, (const uint8_t *)"0123456789", 10, 100000) !=
            SC_OK);
    FAIL_IF(sb->sbb_size != 20);

    const uint64_t moved_before = sb->moved;
    StreamingBufferSlideToOffset(sb, &cfg, 5);

    /* below the compaction threshold: nothing moves, the start is deferred */
    FAIL_IF(sb->region.stream_offset != 0);
    FAIL_IF(sb->defer != 5);
    FAIL_IF(sb->moved - moved_before != 0);
    FAIL_IF(sb->sbb_size != 15);
    FAIL_IF(SBBDataMatches(sb, 5, "FGHIJ", 5) != 1);
    FAIL_IF(SBBDataMatches(sb, 100000, "0123456789", 10) != 1);

    StreamingBufferFree(sb, &cfg);
    PASS;
}

/** \test repeated sparse slides keep every surviving block readable */
static int StreamingBufferTest15(void)
{
    StreamingBufferConfig cfg = { 16, 1, STREAMING_BUFFER_REGION_GAP_DEFAULT, 0, NULL, NULL, NULL };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);

    enum { BLOCKS = 8 };
    StreamingBufferSegment seg[BLOCKS];
    char expect[BLOCKS][4];
    for (int i = 0; i < BLOCKS; i++) {
        snprintf(expect[i], sizeof(expect[i]), "%03d", i);
        FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg[i], (const uint8_t *)expect[i], 3,
                        (uint64_t)i * 2000) != SC_OK);
    }
    for (int step = 1; step < BLOCKS; step++) {
        const uint64_t target = (uint64_t)step * 2000;
        StreamingBufferSlideToOffset(sb, &cfg, target);
        FAIL_IF(sb->region.stream_offset + sb->defer != target);
        FAIL_IF(sb->head == NULL || sb->head->offset != target);
        for (int i = step; i < BLOCKS; i++) {
            FAIL_IF(SBBDataMatches(sb, (uint64_t)i * 2000, expect[i], 3) != 1);
        }
    }

    StreamingBufferFree(sb, &cfg);
    PASS;
}

/** \test sub-threshold slides are deferred and later compacted */
static int StreamingBufferTest19(void)
{
    StreamingBufferConfig cfg = { 16, 1, STREAMING_BUFFER_REGION_GAP_DEFAULT, 0, NULL, NULL, NULL };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);

    StreamingBufferSegment s1;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s1, (const uint8_t *)"AAAAAA", 6, 0) != SC_OK);
    StreamingBufferSegment s2;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s2, (const uint8_t *)"BBBBBB", 6, 5000) != SC_OK);
    FAIL_IF(sb->region.buf_size < 5006);
    /* threshold is half the buffer, so a 1000 byte slide must defer */
    FAIL_IF(sb->region.buf_size / 2 <= 1000);

    uint64_t moved_before = sb->moved;
    StreamingBufferSlideToOffset(sb, &cfg, 1000);
    FAIL_IF(sb->region.stream_offset != 0);
    FAIL_IF(sb->defer != 1000);
    FAIL_IF(sb->moved != moved_before);
    FAIL_IF(sb->head == NULL || sb->head->offset != 5000);
    FAIL_IF(SBBDataMatches(sb, 5000, "BBBBBB", 6) != 1);

    /* a slide past the threshold compacts the backlog plus this step */
    FAIL_IF(sb->region.buf_size / 2 >= 4500);
    moved_before = sb->moved;
    StreamingBufferSlideToOffset(sb, &cfg, 4500);
    FAIL_IF(sb->defer != 0);
    FAIL_IF(sb->region.stream_offset != 4500);
    FAIL_IF(sb->moved - moved_before != 6); /* only the live block */
    FAIL_IF(sb->head == NULL || sb->head->offset != 5000);
    FAIL_IF(SBBDataMatches(sb, 5000, "BBBBBB", 6) != 1);

    /* the fully consumed head block was pruned, the rest is untouched */
    StreamingBufferSlideToOffset(sb, &cfg, 5003);
    FAIL_IF(SBBDataMatches(sb, 5003, "BBB", 3) != 1);
    FAIL_IF(sb->sbb_size != 3);

    StreamingBufferFree(sb, &cfg);
    PASS;
}

/** \test compacting many small blocks costs one memmove, not one per block */
static int StreamingBufferTest43(void)
{
    StreamingBufferConfig cfg = { 16, 1, STREAMING_BUFFER_REGION_GAP_DEFAULT, 0, NULL, NULL, NULL };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);

    /* 1 byte blocks with 1 byte holes */
    enum { BLOCKS = 2000 };
    StreamingBufferSegment seg;
    for (uint32_t i = 0; i < BLOCKS; i++) {
        const uint8_t c = (uint8_t)('a' + i % 26);
        FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg, &c, 1, (uint64_t)i * 2) != SC_OK);
    }
    FAIL_IF(sb->sbb_size != BLOCKS);

    StreamingBufferSlideToOffset(sb, &cfg, 1000);
    FAIL_IF(sb->defer != 1000);
    const uint32_t size = sb->region.buf_size;

    /* the next insert compacts the deferred slide */
    const uint64_t moved_before = sb->moved;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg, (const uint8_t *)"Z", 1, BLOCKS * 2) != SC_OK);
    FAIL_IF(sb->defer != 0);
    FAIL_IF(sb->region.stream_offset != 1000);
    FAIL_IF(sb->moved - moved_before != size - 1000);
    FAIL_IF(sb->region.buf_offset != 1);
    for (uint32_t i = 500; i < BLOCKS; i++) {
        const uint8_t c = (uint8_t)('a' + i % 26);
        FAIL_IF(SBBDataMatches(sb, (uint64_t)i * 2, (const char *)&c, 1) != 1);
    }
    FAIL_IF(SBBDataMatches(sb, BLOCKS * 2, "Z", 1) != 1);

    StreamingBufferFree(sb, &cfg);
    PASS;
}

/** \test max-region-size refuses to grow the region beyond the limit */
static int StreamingBufferTest20(void)
{
    StreamingBufferConfig cfg = { 16, 4, STREAMING_BUFFER_REGION_GAP_DEFAULT, 1024, NULL, NULL,
        NULL };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);

    StreamingBufferSegment s1;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s1, (const uint8_t *)"AAAAAA", 6, 0) != SC_OK);
    StreamingBufferSegment s2;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s2, (const uint8_t *)"BBBBBB", 6, 1000) != SC_OK);
    FAIL_IF(sb->region.buf_size < 1006);

    /* beyond the limit: refused, reported with its own error */
    StreamingBufferSegment s3;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s3, (const uint8_t *)"CCCCCC", 6, 1116) !=
            SC_ELIMIT);
    FAIL_IF(sc_errno != SC_ELIMIT);
    FAIL_IF(sb->region.buf_size < 1006);
    FAIL_IF(SBBDataMatches(sb, 1000, "BBBBBB", 6) != 1);

    /* 0 disables the limit */
    cfg.max_region_size = 0;
    StreamingBufferSegment s4;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s4, (const uint8_t *)"CCCCCC", 6, 1116) != SC_OK);
    FAIL_IF(SBBDataMatches(sb, 1116, "CCCCCC", 6) != 1);

    StreamingBufferFree(sb, &cfg);
    PASS;
}

/** \test in-order data does not count against max-region-size, data past a hole does */
static int StreamingBufferTest44(void)
{
    StreamingBufferConfig cfg = { 16, 4, STREAMING_BUFFER_REGION_GAP_DEFAULT, 1024, NULL, NULL,
        NULL };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);
    uint8_t data[1500];
    memset(data, 'A', sizeof(data));

    StreamingBufferSegment seg;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg, data, 1000, 0) != SC_OK);
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg, data, 1000, 1000) != SC_OK);
    FAIL_IF(StreamingBufferLastInsertRegionSizeCapped());

    /* past a hole the limit counts from the end of the in-order data */
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg, data, 10, 2010) != SC_OK);
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg, data, 10, 3000) != SC_OK);
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg, data, 10, 3100) != SC_ELIMIT);
    FAIL_IF_NOT(StreamingBufferLastInsertRegionSizeCapped());

    /* filling the hole puts the data behind it in order */
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg, data, 10, 2000) != SC_OK);
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg, data, 1500, 2020) != SC_OK);
    FAIL_IF_NOT(StreamingBufferSegmentCompareRawData(sb, &seg, data, 1500));
    StreamingBufferFree(sb, &cfg);

    /* in-order data that closes the hole to an aux region */
    StreamingBufferConfig cfg2 = { 16, 4, 64, 1024, NULL, NULL, NULL };
    sb = StreamingBufferInit(&cfg2);
    FAIL_IF(sb == NULL);
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg2, &seg, data, 900, 0) != SC_OK);
    StreamingBufferSegment seg2;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg2, &seg2, data, 600, 1100) != SC_OK);
    FAIL_IF(sb->region.next == NULL);
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg2, &seg, data, 200, 900) != SC_OK);
    FAIL_IF(sb->region.next != NULL);
    FAIL_IF_NOT(StreamingBufferSegmentCompareRawData(sb, &seg, data, 200));
    FAIL_IF_NOT(StreamingBufferSegmentCompareRawData(sb, &seg2, data, 600));
    StreamingBufferFree(sb, &cfg2);

    /* a write past the hole that merges main with an aux region: main's in-order
     * data does not count there either */
    sb = StreamingBufferInit(&cfg2);
    FAIL_IF(sb == NULL);
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg2, &seg, data, 1000, 0) != SC_OK);
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg2, &seg, data, 1000, 1000) != SC_OK);
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg2, &seg2, data, 10, 2100) != SC_OK);
    FAIL_IF(sb->region.next == NULL);
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg2, &seg, data, 40, 2050) != SC_OK);
    FAIL_IF(sb->region.next != NULL);
    FAIL_IF_NOT(StreamingBufferSegmentCompareRawData(sb, &seg, data, 40));
    FAIL_IF_NOT(StreamingBufferSegmentCompareRawData(sb, &seg2, data, 10));
    StreamingBufferFree(sb, &cfg2);
    PASS;
}

/** \test a deferred slide keeps the logical start when it consumes everything */
static int StreamingBufferTest21(void)
{
    StreamingBufferConfig cfg = { 16, 4, STREAMING_BUFFER_REGION_GAP_DEFAULT, 0, NULL, NULL, NULL };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);

    StreamingBufferSegment s1;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s1, (const uint8_t *)"AAAAAA", 6, 0) != SC_OK);
    StreamingBufferSegment s2;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s2, (const uint8_t *)"CCCCCC", 6, 5000) != SC_OK);
    FAIL_IF_NULL(sb->head);

    /* below the compaction threshold: deferred, no data moved */
    StreamingBufferSlideToOffset(sb, &cfg, 1000);
    FAIL_IF(sb->defer != 1000);
    FAIL_IF(sb->region.stream_offset != 0);
    FAIL_IF(SBBDataMatches(sb, 5000, "CCCCCC", 6) != 1);

    /* past the threshold: compacts, the first block is consumed */
    StreamingBufferSlideToOffset(sb, &cfg, 5003);
    FAIL_IF(sb->defer != 0);
    FAIL_IF(sb->region.stream_offset != 5003);
    FAIL_IF(SBBDataMatches(sb, 5003, "CCC", 3) != 1);

    /* the rest of the block is consumed while the next slide is deferred */
    StreamingBufferSlideToOffset(sb, &cfg, 5006);
    FAIL_IF_NOT(sb->head == NULL);
    FAIL_IF_NOT(sb->sbb_size == 0);
    FAIL_IF(sb->region.buf_offset != 0);
    /* the logical start is still where the slide put it */
    FAIL_IF(sb->region.stream_offset + sb->defer != 5006);

    /* a slide past the empty region advances the physical base */
    StreamingBufferSlideToOffset(sb, &cfg, 5010);
    FAIL_IF(sb->defer != 0);
    FAIL_IF(sb->region.stream_offset != 5010);

    StreamingBufferFree(sb, &cfg);
    PASS;
}

/** \test a limit that is not a multiple of cfg->buf_size
 *
 * Data up to the limit fits, and the rounding of the allocation stops at it. */
static int StreamingBufferTest25(void)
{
    StreamingBufferConfig cfg = { 16, 4, STREAMING_BUFFER_REGION_GAP_DEFAULT, 1000, NULL, NULL,
        NULL };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);

    StreamingBufferSegment s1;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s1, (const uint8_t *)"AAAAAA", 6, 0) != SC_OK);
    FAIL_IF(sb->region.buf_size != 16);

    /* 1000 bytes past the in-order data: rounding to 16 would allocate 1008 */
    StreamingBufferSegment s2;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s2, (const uint8_t *)"BBBBBB", 6, 1000) != SC_OK);
    FAIL_IF(sb->region.buf_size != 1006);
    FAIL_IF(SBBDataMatches(sb, 1000, "BBBBBB", 6) != 1);

    /* one byte past the limit */
    StreamingBufferSegment s3;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s3, (const uint8_t *)"C", 1, 1006) != SC_ELIMIT);
    FAIL_IF_NOT(StreamingBufferLastInsertRegionSizeCapped());
    FAIL_IF(sb->region.buf_size != 1006);

    /* the same at an aux region, which grows through consolidation */
    StreamingBufferSegment s4;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s4, (const uint8_t *)"DDDDDD", 6, 400000) != SC_OK);
    FAIL_IF(sb->region.next == NULL);
    StreamingBufferSegment s5;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s5, (const uint8_t *)"EEEEEE", 6, 400994) != SC_OK);
    FAIL_IF(sb->region.next->buf_size != 1000);
    FAIL_IF(SBBDataMatches(sb, 400994, "EEEEEE", 6) != 1);
    StreamingBufferSegment s6;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s6, (const uint8_t *)"F", 1, 401000) != SC_ELIMIT);
    FAIL_IF_NOT(StreamingBufferLastInsertRegionSizeCapped());
    FAIL_IF(sb->region.next->buf_size != 1000);

    StreamingBufferFree(sb, &cfg);
    PASS;
}

/** \test an aux region whose data does not fit the limit is refused */
static int StreamingBufferTest26(void)
{
    StreamingBufferConfig cfg = { 16, 4, STREAMING_BUFFER_REGION_GAP_DEFAULT, 100, NULL, NULL,
        NULL };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);

    uint8_t data[200];
    memset(data, 'B', sizeof(data));
    StreamingBufferSegment s1;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s1, (const uint8_t *)"AAAAAA", 6, 0) != SC_OK);

    /* a new region needs 200 bytes, past the 100 byte limit */
    StreamingBufferSegment s2;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s2, data, sizeof(data), 400000) != SC_ELIMIT);
    FAIL_IF_NOT(StreamingBufferLastInsertRegionSizeCapped());
    FAIL_IF_NOT(sb->region.next == NULL);
    FAIL_IF(StreamingBufferRegionCount(sb) != 1);

    /* the same insert fits once the limit covers it */
    cfg.max_region_size = 200;
    StreamingBufferSegment s3;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s3, data, sizeof(data), 400000) != SC_OK);
    FAIL_IF_NOT(sb->region.next != NULL);
    FAIL_IF(sb->region.next->stream_offset != 400000);
    FAIL_IF(SBBDataMatches(sb, 400000, (const char *)data, sizeof(data)) != 1);

    StreamingBufferFree(sb, &cfg);
    PASS;
}

/** \test a deferred compaction relocates the surviving part of a straddling block */
static int StreamingBufferTest27(void)
{
    StreamingBufferConfig cfg = { 16, 4, STREAMING_BUFFER_REGION_GAP_DEFAULT, 0, NULL, NULL, NULL };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);

    uint8_t data[100];
    memset(data, 'A', sizeof(data));
    StreamingBufferSegment s1;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s1, data, sizeof(data), 0) != SC_OK);
    /* a far second island in the region makes it sparse, so the slide can be
     * deferred, and large, so relocating the blocks beats one memmove */
    StreamingBufferSegment s2;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s2, (const uint8_t *)"BBBBBB", 6, 50000) != SC_OK);

    /* below the compaction threshold: deferred */
    StreamingBufferSlideToOffset(sb, &cfg, 50);
    FAIL_IF(sb->defer != 50);
    FAIL_IF(sb->region.stream_offset != 0);

    /* the head block straddles the new start: compaction relocates its tail */
    const uint64_t moved_before = sb->moved;
    StreamingBufferSegment s3;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s3, (const uint8_t *)"CCCCCC", 6, 200) != SC_OK);
    FAIL_IF(sb->moved - moved_before != 50 + 6);
    FAIL_IF(sb->defer != 0);
    FAIL_IF(sb->region.stream_offset != 50);
    FAIL_IF_NOT(sb->head != NULL && sb->head->offset == 50);
    FAIL_IF_NOT(sb->head->len == 50);
    FAIL_IF(SBBDataMatches(sb, 50, (const char *)&data[50], 50) != 1);
    FAIL_IF(SBBDataMatches(sb, 200, "CCCCCC", 6) != 1);
    FAIL_IF(SBBDataMatches(sb, 50000, "BBBBBB", 6) != 1);

    StreamingBufferFree(sb, &cfg);
    PASS;
}

/** \test the slide merge refuses a next region that starts before the slide
 *
 * The guard only runs from a state the validator flags as overlapping regions
 * (and which is unreachable from engine paths), so the validator is scoped off
 * for this test instead of dropping the coverage. */
static int StreamingBufferTest28(void)
{
    StreamingBufferConfig cfg = { 16, 4, 0, 0, NULL, NULL, NULL };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);

    uint8_t data[400];
    memset(data, 'A', sizeof(data));
    StreamingBufferSegment s1;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s1, data, sizeof(data), 0) != SC_OK);
    StreamingBufferSegment s2;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s2, (const uint8_t *)"BBBBBB", 6, 400000) != SC_OK);
    FAIL_IF_NULL(sb->region.next);

    /* simulate a region that understates its data: next starts behind the
     * slide offset while still intersecting the rounded main window */
    sb->region.next->stream_offset = 300;
    g_ut_skip_validate = true;
    StreamingBufferSlideToOffset(sb, &cfg, 350);
    g_ut_skip_validate = false;

    /* the merge is refused, both regions survive */
    FAIL_IF(StreamingBufferRegionCount(sb) != 2);
    FAIL_IF(sb->region.stream_offset != 350);
    FAIL_IF(sb->region.next->stream_offset != 300);

    /* the buffer is still in the fabricated state when Clear() lists it */
    g_ut_skip_validate = true;
    StreamingBufferFree(sb, &cfg);
    g_ut_skip_validate = false;
    PASS;
}

/** \test the slide merge where next is the bigger region and absorbs main */
static int StreamingBufferTest29(void)
{
    StreamingBufferConfig cfg = { 16, 4, 0, 0, NULL, NULL, NULL };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);

    uint8_t data[400];
    memset(data, 'C', sizeof(data));
    StreamingBufferSegment s1;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s1, (const uint8_t *)"AAAAAA", 6, 0) != SC_OK);
    StreamingBufferSegment s2;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s2, (const uint8_t *)"BBBBBB", 6, 100) != SC_OK);
    StreamingBufferSegment s3;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s3, data, sizeof(data), 120) != SC_OK);
    FAIL_IF(StreamingBufferRegionCount(sb) != 3);

    /* promote the middle region and merge the big one into it */
    StreamingBufferSlideToOffset(sb, &cfg, 110);
    FAIL_IF(StreamingBufferRegionCount(sb) != 1);
    FAIL_IF(sb->region.stream_offset != 110);
    FAIL_IF(sb->region.buf_size != 416);
    FAIL_IF(SBBDataMatches(sb, 120, (const char *)data, sizeof(data)) != 1);

    StreamingBufferFree(sb, &cfg);
    PASS;
}

/** \test the slide merge where main absorbs the bigger next region */
static int StreamingBufferTest30(void)
{
    StreamingBufferConfig cfg = { 16, 4, 0, 0, NULL, NULL, NULL };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);

    uint8_t main_data[400];
    memset(main_data, 'A', sizeof(main_data));
    StreamingBufferSegment s1;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s1, main_data, sizeof(main_data), 0) != SC_OK);
    StreamingBufferSegment s2;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s2, (const uint8_t *)"BBBBBBBBBBBBBBBB", 16, 410) !=
            SC_OK);
    FAIL_IF(StreamingBufferRegionCount(sb) != 2);

    /* the rounded main window reaches next: main absorbs it */
    StreamingBufferSlideToOffset(sb, &cfg, 10);
    FAIL_IF(StreamingBufferRegionCount(sb) != 1);
    FAIL_IF(sb->region.stream_offset != 10);
    FAIL_IF(sb->region.buf_size != 416);
    FAIL_IF(SBBDataMatches(sb, 10, (const char *)&main_data[10], sizeof(main_data) - 10) != 1);
    FAIL_IF(SBBDataMatches(sb, 410, "BBBBBBBBBBBBBBBB", 16) != 1);

    StreamingBufferFree(sb, &cfg);
    PASS;
}

/** \test a non-deferred sparse slide relocates the tail of a straddling block
 *
 * The prune's "partly before, partly beyond" branch with move_by != 0: the
 * slide is past the compaction threshold, relocating is cheaper than the
 * memmove, and a block spans the slide offset. */
static int StreamingBufferTest31(void)
{
    StreamingBufferConfig cfg = { 16, 1, STREAMING_BUFFER_REGION_GAP_DEFAULT, 0, NULL, NULL, NULL };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);

    char straddle[20];
    for (int i = 0; i < 20; i++)
        straddle[i] = (char)('a' + i);
    StreamingBufferSegment s[3];
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s[0], (const uint8_t *)"AAAAAA", 6, 0) != SC_OK);
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s[1], (const uint8_t *)straddle, 20, 59990) !=
            SC_OK);
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s[2], (const uint8_t *)"BBBBBB", 6, 100000) !=
            SC_OK);
    FAIL_IF(sb->region.next != NULL);

    const uint64_t moved_before = sb->moved;
    StreamingBufferSlideToOffset(sb, &cfg, 60000);
    FAIL_IF(sb->defer != 0);
    FAIL_IF(sb->region.stream_offset != 60000);
    FAIL_IF(sb->moved - moved_before != 10 + 6);
    FAIL_IF(SBBDataMatches(sb, 60000, straddle + 10, 10) != 1);
    FAIL_IF(SBBDataMatches(sb, 100000, "BBBBBB", 6) != 1);

    StreamingBufferFree(sb, &cfg);
    PASS;
}

/** \test a failed grow in the merge falls back to sliding main only */

static int StreamingBufferTest32(void)
{
    StreamingBufferConfig cfg = { 16, 4, 0, 400, NULL, NULL, NULL };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);

    uint8_t main_data[400];
    memset(main_data, 'A', sizeof(main_data));
    StreamingBufferSegment s1;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s1, main_data, sizeof(main_data), 0) != SC_OK);
    StreamingBufferSegment s2;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s2, (const uint8_t *)"BBBBBBBBBBBBBBBB", 16, 410) !=
            SC_OK);
    FAIL_IF(StreamingBufferRegionCount(sb) != 2);

    /* the merged region would need 416 bytes, past the 400 byte limit: the grow
     * fails and only main slides */
    StreamingBufferSlideToOffset(sb, &cfg, 10);
    FAIL_IF(StreamingBufferRegionCount(sb) != 2);
    FAIL_IF(sb->defer != 10);
    FAIL_IF(sb->region.stream_offset + sb->defer != 10);
    FAIL_IF(sb->region.next->stream_offset != 410);
    FAIL_IF(SBBDataMatches(sb, 10, (const char *)&main_data[10], sizeof(main_data) - 10) != 1);
    FAIL_IF(SBBDataMatches(sb, 410, "BBBBBBBBBBBBBBBB", 16) != 1);

    StreamingBufferFree(sb, &cfg);
    PASS;
}
/** \test slide merge: buf_offset follows the merged data, not the old region */
static int StreamingBufferTest38(void)
{
    StreamingBufferConfig cfg = { 2048, 4, 64, 0, NULL, NULL, NULL };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);

    /* straddling SBB: data [0,1500) and [3000,3004), slide to 1000 merges */
    uint8_t filler[1500];
    memset(filler, 'A', sizeof(filler));
    StreamingBufferSegment s1, s2;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s1, filler, sizeof(filler), 0) != SC_OK);
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s2, (const uint8_t *)"BBBB", 4, 3000) != SC_OK);
    StreamingBufferSlideToOffset(sb, &cfg, 1000);
    const uint8_t *data = NULL;
    uint32_t data_len = 0;
    StreamingBufferSegmentGetData(sb, &s2, &data, &data_len);
    FAIL_IF(data == NULL || data_len != 4 || memcmp(data, "BBBB", 4) != 0);
    FAIL_IF(sb->region.buf_offset != 500);
    FAIL_IF(StreamingBufferGetDataAtOffset(sb, &data, &data_len, 1000) != 1 || data_len != 500 ||
            memcmp(data, "AAAA", 4) != 0);
    StreamingBufferFree(sb, &cfg);

    /* leading gap: data [0,4) and [3000,3004), slide to 1000 */
    sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s1, (const uint8_t *)"AAAA", 4, 0) != SC_OK);
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s2, (const uint8_t *)"BBBB", 4, 3000) != SC_OK);
    StreamingBufferSlideToOffset(sb, &cfg, 1000);
    FAIL_IF(sb->region.buf_offset != 0);
    StreamingBufferSegmentGetData(sb, &s2, &data, &data_len);
    FAIL_IF(data == NULL || data_len != 4 || memcmp(data, "BBBB", 4) != 0);
    StreamingBufferFree(sb, &cfg);
    PASS;
}

/** \test a NULL buffer is a gap, not a crash */
static int StreamingBufferTest39(void)
{
    const uint8_t *data = (const uint8_t *)"x";
    uint32_t data_len = 42;
    FAIL_IF(StreamingBufferGetDataAtOffset(NULL, &data, &data_len, 0) != 0);
    FAIL_IF(data != NULL || data_len != 0);
    PASS;
}

/** \test the buffer structs keep the layout the memuse baseline was made with
 *
 * Every StreamingBuffer lives twice per TcpSession, so growing these structs
 * changes per-session memory (and the QA memuse baseline). Pin the layout so a
 * new field is a deliberate decision instead of a surprise in a QA report.
 *
 * sizeof depends on the ABI (pointer size, how the 64 bit members align), so
 * the expectation is the mirror of the fields below rather than a constant: a
 * hard coded number only holds on the ABI it was written on. */
static int StreamingBufferTest24(void)
{
    typedef struct {
        uint8_t *buf;
        uint32_t buf_size;
        uint32_t buf_offset;
        uint64_t stream_offset;
        StreamingBufferRegion *next;
    } ExpectedRegion;
    FAIL_IF(sizeof(StreamingBufferRegion) != sizeof(ExpectedRegion));

    typedef struct {
        StreamingBufferRegion region;
        StreamingBufferBlock *sbb_tree; /**< RB_HEAD() is a single pointer */
        StreamingBufferBlock *head;
        uint32_t sbb_size;
        uint32_t defer;
#ifdef DEBUG
        uint32_t buf_size_max;
#endif
#ifdef UNITTESTS
        uint64_t moved;
#endif
    } ExpectedBuffer;
    FAIL_IF(sizeof(StreamingBuffer) != sizeof(ExpectedBuffer));
    PASS;
}

/** \test defer, then compact: buf_offset must match the head block */
static int StreamingBufferTest23(void)
{
    StreamingBufferConfig cfg = { 16, 4, STREAMING_BUFFER_REGION_GAP_DEFAULT, 0, NULL, NULL, NULL };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);

    StreamingBufferSegment s1;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s1, (const uint8_t *)"AAAAAA", 6, 0) != SC_OK);
    StreamingBufferSegment s2;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s2, (const uint8_t *)"CCCCCC", 6, 5000) != SC_OK);

    /* below the threshold: deferred, the head is set by this prune */
    StreamingBufferSlideToOffset(sb, &cfg, 1000);
    FAIL_IF(sb->defer != 1000);
    FAIL_IF_NOT(sb->head != NULL && sb->head->offset == 5000);

    /* compaction after a deferred slide: head is already set, buf_offset must
     * still follow the new start (Validate() checks exactly this) */
    StreamingBufferSlideToOffset(sb, &cfg, 5003);
    FAIL_IF(sb->defer != 0);
    FAIL_IF(sb->region.stream_offset != 5003);
    FAIL_IF_NOT(sb->head != NULL && sb->head->offset == 5003);
    FAIL_IF(sb->region.buf_offset != sb->head->len);

    StreamingBufferFree(sb, &cfg);
    PASS;
}

/** \test the region size limit leaves an auxiliary region alone */
static int StreamingBufferTest22(void)
{
    StreamingBufferConfig cfg = { 16, 4, STREAMING_BUFFER_REGION_GAP_DEFAULT, 1024, NULL, NULL,
        NULL };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);

    StreamingBufferSegment s1;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s1, (const uint8_t *)"AAAAAA", 6, 0) != SC_OK);
    /* beyond the gap: own region */
    StreamingBufferSegment s2;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s2, (const uint8_t *)"XXXXXX", 6, 400000) != SC_OK);
    FAIL_IF(sb->region.next == NULL);

    /* beyond the limit: refused, the aux region is untouched */
    StreamingBufferSegment s3;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s3, (const uint8_t *)"BBBBBB", 6, 2000) !=
            SC_ELIMIT);
    FAIL_IF(sb->region.next == NULL);
    FAIL_IF(sb->region.next->stream_offset != 400000);
    FAIL_IF(SBBDataMatches(sb, 400000, "XXXXXX", 6) != 1);
    FAIL_IF(SBBDataMatches(sb, 0, "AAAAAA", 6) != 1);

    StreamingBufferFree(sb, &cfg);
    PASS;
}

/** \test dense (no SBB) slides keep using the single memmove */
static int StreamingBufferTest16(void)
{
    StreamingBufferConfig cfg = { 16, 1, STREAMING_BUFFER_REGION_GAP_DEFAULT, 0, NULL, NULL, NULL };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);

    StreamingBufferSegment seg;
    FAIL_IF(StreamingBufferAppend(sb, &cfg, &seg, (const uint8_t *)"ABCDEFGHIJ", 10) != 0);
    FAIL_IF_NOT(RB_EMPTY(&sb->sbb_tree));
    FAIL_IF_NOT(sb->head == NULL);

    const uint64_t moved_before = sb->moved;
    StreamingBufferSlideToOffset(sb, &cfg, 4);
    FAIL_IF(sb->moved - moved_before != 6); /* live prefix only */
    FAIL_IF(sb->region.buf_offset != 6);
    const uint8_t *data = NULL;
    uint32_t data_len = 0;
    uint64_t data_offset = 0;
    FAIL_IF(StreamingBufferGetData(sb, &data, &data_len, &data_offset) != 1);
    FAIL_IF(data_offset != 4);
    FAIL_IF(data_len != 6);
    FAIL_IF(memcmp(data, "EFGHIJ", 6) != 0);

    /* in-order growth doubles */
    uint8_t fill[20];
    memset(fill, 'y', sizeof(fill));
    FAIL_IF(StreamingBufferAppend(sb, &cfg, &seg, fill, sizeof(fill)) != 0);
    FAIL_IF(sb->region.buf_size != 32);
    FAIL_IF(StreamingBufferAppend(sb, &cfg, &seg, fill, sizeof(fill)) != 0);
    FAIL_IF(sb->region.buf_size != 64);

    /* below the floor the allocation is kept */
    StreamingBufferSlideToOffset(sb, &cfg, 48);
    FAIL_IF(sb->region.buf_offset != 2);
    FAIL_IF(sb->region.buf_size != 64);

    /* above it, kept until the data fits a quarter */
    const uint32_t big_len = 2 * 1024 * 1024;
    uint8_t *big = SCCalloc(1, big_len);
    FAIL_IF_NULL(big);
    FAIL_IF(StreamingBufferAppend(sb, &cfg, &seg, big, big_len) != 0);
    const uint32_t big_size = sb->region.buf_size;
    FAIL_IF(big_size < big_len + 2);
    StreamingBufferSlideToOffset(sb, &cfg, 50 + big_len / 2);
    FAIL_IF(sb->region.buf_size != big_size);
    StreamingBufferSlideToOffset(sb, &cfg, 50 + big_len - 100);
    FAIL_IF(sb->region.buf_size != 224);
    FAIL_IF(StreamingBufferGetData(sb, &data, &data_len, &data_offset) != 1);
    FAIL_IF(data_offset != 50 + big_len - 100);
    FAIL_IF(data_len != 100);
    FAIL_IF(memcmp(data, big, 100) != 0);

    /* fully consumed */
    FAIL_IF(StreamingBufferAppend(sb, &cfg, &seg, big, big_len) != 0);
    StreamingBufferSlideToOffset(sb, &cfg, 50 + 2 * big_len);
    FAIL_IF(sb->region.buf_offset != 0);
    FAIL_IF(sb->region.buf_size != 32);
    SCFree(big);

    StreamingBufferFree(sb, &cfg);
    PASS;
}

static uint32_t ut_realloc_limit;

static void *UtLimitRealloc(void *ptr, size_t orig_size, size_t size)
{
    if (size > ut_realloc_limit) {
        sc_errno = SC_ELIMIT;
        return NULL;
    }
    return SCRealloc(ptr, size);
}

/** \test a doubling the memcap refuses falls back to the needed size */
static int StreamingBufferTest40(void)
{
    StreamingBufferConfig cfg = { 16, 1, STREAMING_BUFFER_REGION_GAP_DEFAULT, 0, NULL,
        UtLimitRealloc, NULL };
    ut_realloc_limit = 100;
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);

    uint8_t data[80];
    for (uint32_t i = 0; i < sizeof(data); i++)
        data[i] = (uint8_t)i;
    StreamingBufferSegment seg;
    FAIL_IF(StreamingBufferAppend(sb, &cfg, &seg, data, 10) != 0);
    FAIL_IF(StreamingBufferAppend(sb, &cfg, &seg, data + 10, 40) != 0);
    FAIL_IF(sb->region.buf_size != 64);
    sc_errno = SC_OK;
    /* 128 is refused, 80 fits */
    FAIL_IF(StreamingBufferAppend(sb, &cfg, &seg, data + 50, 30) != 0);
    FAIL_IF(sb->region.buf_size != 80);
    FAIL_IF(sc_errno != SC_OK);
    const uint8_t *out = NULL;
    uint32_t out_len = 0;
    uint64_t out_offset = 0;
    FAIL_IF(StreamingBufferGetData(sb, &out, &out_len, &out_offset) != 1);
    FAIL_IF(out_len != 80);
    FAIL_IF(memcmp(out, data, 80) != 0);

    StreamingBufferFree(sb, &cfg);
    PASS;
}

/** \test in-order data doubles up to 1 MiB steps, other growth rounds to
 *  pages, within the region limit and short of the next region */
static int StreamingBufferTest41(void)
{
    StreamingBufferConfig cfg = { 2048, 8, STREAMING_BUFFER_REGION_GAP_DEFAULT, 0, NULL, NULL,
        NULL };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);
    const uint32_t data_len = 16384;
    uint8_t *data = SCCalloc(1, data_len);
    FAIL_IF_NULL(data);
    for (uint32_t i = 0; i < data_len; i++)
        data[i] = (uint8_t)i;
    StreamingBufferSegment seg;

    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg, data, 2048, 0) != 0);
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg, data, 2048, 2048) != 0);
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg, data, 1, 4096) != 0);
    FAIL_IF(sb->region.buf_size != 8192);
    /* a gap: next page, not 16384 */
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg, data, 100, 8292) != 0);
    FAIL_IF(sb->region.buf_size != 12288);
    FAIL_IF(sb->head == NULL);
    FAIL_IF_NOT(StreamingBufferSegmentCompareRawData(sb, &seg, data, 100));
    /* blocks: in-order data rounds to pages as well */
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg, data, 8300, 4097) != 0);
    FAIL_IF(sb->region.buf_size != 16384);
    FAIL_IF_NOT(StreamingBufferSegmentCompareRawData(sb, &seg, data, 8300));
    StreamingBufferFree(sb, &cfg);

    /* past 1 MiB in-order data grows by 1 MiB */
    const uint32_t mib = 1024 * 1024;
    uint8_t *big = SCCalloc(1, mib);
    FAIL_IF_NULL(big);
    sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg, big, mib, 0) != 0);
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg, big, mib, mib) != 0);
    FAIL_IF(sb->region.buf_size != 2 * mib);
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg, data, 1, 2 * mib) != 0);
    FAIL_IF(sb->region.buf_size != 3 * mib);
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg, big, mib, 2 * mib + 1) != 0);
    FAIL_IF(sb->region.buf_size != 4 * mib);
    FAIL_IF(sb->head != NULL);
    StreamingBufferFree(sb, &cfg);
    SCFree(big);

    /* the limit counts past the 2048 in-order bytes: 11048 clamps the page to 10240 */
    cfg.max_region_size = 9000;
    sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg, data, 2048, 0) != 0);
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &seg, data, 100, 8292) != 0);
    FAIL_IF(sb->region.buf_size != 10240);
    StreamingBufferFree(sb, &cfg);

    StreamingBufferConfig cfg2 = { 16, 8, 64, 0, NULL, NULL, NULL };
    sb = StreamingBufferInit(&cfg2);
    FAIL_IF(sb == NULL);
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg2, &seg, data, 10, 0) != 0);
    StreamingBufferSegment seg2;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg2, &seg2, data, 10, 1000) != 0);
    FAIL_IF(sb->region.next == NULL);
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg2, &seg, data, 10, 40) != 0);
    FAIL_IF(sb->region.next == NULL);
    FAIL_IF(sb->region.next->stream_offset != 1000);
    FAIL_IF(sb->region.buf_size != 992);
    FAIL_IF_NOT(StreamingBufferSegmentCompareRawData(sb, &seg, data, 10));
    FAIL_IF_NOT(StreamingBufferSegmentCompareRawData(sb, &seg2, data, 10));
    StreamingBufferFree(sb, &cfg2);

    SCFree(data);
    PASS;
}

/** \test sliding the main region does not touch an auxiliary region */
static int StreamingBufferTest17(void)
{
    StreamingBufferConfig cfg = { 16, 4, STREAMING_BUFFER_REGION_GAP_DEFAULT, 0, NULL, NULL, NULL };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF(sb == NULL);

    StreamingBufferSegment s[3];
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s[0], (const uint8_t *)"AAAAAA", 6, 0) != SC_OK);
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s[1], (const uint8_t *)"CCCCCC", 6, 10000) != SC_OK);
    /* beyond the region gap: new (aux) region */
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s[2], (const uint8_t *)"XXXXXX", 6, 400000) !=
            SC_OK);
    FAIL_IF(sb->region.next == NULL);
    FAIL_IF(sb->region.next->stream_offset != 400000);

    StreamingBufferSlideToOffset(sb, &cfg, 9000);
    FAIL_IF(sb->region.stream_offset + sb->defer != 9000);
    FAIL_IF(SBBDataMatches(sb, 10000, "CCCCCC", 6) != 1);
    FAIL_IF(SBBDataMatches(sb, 400000, "XXXXXX", 6) != 1);
    FAIL_IF(sb->region.next->stream_offset != 400000);

    StreamingBufferFree(sb, &cfg);
    PASS;
}

/** \test a segment straddling the slide offset reads from the slide offset:
 *  callers (inline compare/replace, overlap copy) index its data from base_seq,
 *  which is the logical start, so a deferred slide must not hand out consumed bytes */
static int StreamingBufferTestStraddleAfterSlide(void)
{
    StreamingBufferConfig cfg = {
        .buf_size = 16, .max_regions = 8, .region_gap = STREAMING_BUFFER_REGION_GAP_DEFAULT
    };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF_NULL(sb);

    uint8_t d1[100], d2[16];
    for (int i = 0; i < 100; i++)
        d1[i] = (uint8_t)i;
    memset(d2, 'x', sizeof(d2));
    StreamingBufferSegment s1, s2;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s1, d1, sizeof(d1), 0) != 0);
    /* gap: the buffer is sparse, the slide below is small */
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s2, d2, sizeof(d2), 200) != 0);

    StreamingBufferSlideToOffset(sb, &cfg, 50);
    /* the slide is deferred, so the data stayed put: this is what the accessor
     * must compensate for */
    FAIL_IF(sb->defer != 50);

    const uint8_t *data = NULL;
    uint32_t data_len = 0;
    StreamingBufferSegmentGetData(sb, &s1, &data, &data_len);
    FAIL_IF_NULL(data);
    FAIL_IF_NOT(data_len == 50);
    FAIL_IF_NOT(data[0] == 50);

    StreamingBufferFree(sb, &cfg);
    PASS;
}

/** \test a segment whose head was slid out reads from the main region when an
 *  auxiliary region exists */
static int StreamingBufferTest42(void)
{
    StreamingBufferConfig cfg = { 16, 8, 64, 0, NULL, NULL, NULL };
    StreamingBuffer *sb = StreamingBufferInit(&cfg);
    FAIL_IF_NULL(sb);

    uint8_t d1[100], d2[16];
    for (int i = 0; i < 100; i++)
        d1[i] = (uint8_t)i;
    memset(d2, 'x', sizeof(d2));
    StreamingBufferSegment s1, s2;
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s1, d1, sizeof(d1), 0) != 0);
    FAIL_IF(StreamingBufferInsertAt(sb, &cfg, &s2, d2, sizeof(d2), 1000) != 0);
    FAIL_IF_NULL(sb->region.next);

    StreamingBufferSlideToOffset(sb, &cfg, 60);
    FAIL_IF(sb->region.stream_offset != 60);
    FAIL_IF(sb->defer != 0);

    const uint8_t *data = NULL;
    uint32_t data_len = 0;
    StreamingBufferSegmentGetData(sb, &s1, &data, &data_len);
    FAIL_IF_NULL(data);
    FAIL_IF_NOT(data_len == 40);
    FAIL_IF_NOT(data[0] == 60);
    FAIL_IF_NOT(StreamingBufferSegmentCompareRawData(sb, &s2, d2, sizeof(d2)));

    StreamingBufferFree(sb, &cfg);
    PASS;
}

#endif

void StreamingBufferRegisterTests(void)
{
#ifdef UNITTESTS
    UtRegisterTest("StreamingBufferTestStraddleAfterSlide", StreamingBufferTestStraddleAfterSlide);
    UtRegisterTest("StreamingBufferTest42 slid head with aux region", StreamingBufferTest42);
    UtRegisterTest("StreamingBufferTest02", StreamingBufferTest02);
    UtRegisterTest("StreamingBufferTest03", StreamingBufferTest03);
    UtRegisterTest("StreamingBufferTest04", StreamingBufferTest04);
    UtRegisterTest("StreamingBufferTest06", StreamingBufferTest06);
    UtRegisterTest("StreamingBufferTest07", StreamingBufferTest07);
    UtRegisterTest("StreamingBufferTest08", StreamingBufferTest08);
    UtRegisterTest("StreamingBufferTest09", StreamingBufferTest09);
    UtRegisterTest("StreamingBufferTest10", StreamingBufferTest10);
    UtRegisterTest("StreamingBufferTest11 Bug 6903", StreamingBufferTest11);
    UtRegisterTest("StreamingBufferTest12 Bug 6782", StreamingBufferTest12);
    UtRegisterTest("StreamingBufferTest13 sparse slide", StreamingBufferTest13);
    UtRegisterTest("StreamingBufferTest14 sparse straddle", StreamingBufferTest14);
    UtRegisterTest("StreamingBufferTest15 sparse repeated", StreamingBufferTest15);
    UtRegisterTest("StreamingBufferTest16 dense slide", StreamingBufferTest16);
    UtRegisterTest("StreamingBufferTest40 grow fallback", StreamingBufferTest40);
    UtRegisterTest("StreamingBufferTest41 grow modes", StreamingBufferTest41);
    UtRegisterTest("StreamingBufferTest17 aux region", StreamingBufferTest17);
    UtRegisterTest("StreamingBufferTest19 deferred slide", StreamingBufferTest19);
    UtRegisterTest("StreamingBufferTest43 compact many blocks", StreamingBufferTest43);
    UtRegisterTest("StreamingBufferTest20 max-region-size", StreamingBufferTest20);
    UtRegisterTest("StreamingBufferTest44 max-region-size in order", StreamingBufferTest44);
    UtRegisterTest("StreamingBufferTest21 deferred consume all", StreamingBufferTest21);
    UtRegisterTest("StreamingBufferTest22 limit with aux", StreamingBufferTest22);
    UtRegisterTest("StreamingBufferTest23 defer then compact", StreamingBufferTest23);
    UtRegisterTest("StreamingBufferTest24 struct sizes", StreamingBufferTest24);
    UtRegisterTest("StreamingBufferTest25 unaligned region cap", StreamingBufferTest25);
    UtRegisterTest("StreamingBufferTest26 aux region limit", StreamingBufferTest26);
    UtRegisterTest("StreamingBufferTest27 compact straddling block", StreamingBufferTest27);
    UtRegisterTest("StreamingBufferTest28 merge guard", StreamingBufferTest28);
    UtRegisterTest("StreamingBufferTest29 merge next bigger", StreamingBufferTest29);
    UtRegisterTest("StreamingBufferTest30 merge main bigger", StreamingBufferTest30);
    UtRegisterTest("StreamingBufferTest31 straddle relocate", StreamingBufferTest31);
    UtRegisterTest("StreamingBufferTest32 merge grow failure", StreamingBufferTest32);
    UtRegisterTest("StreamingBufferTest38 slide merge buf offset", StreamingBufferTest38);
    UtRegisterTest("StreamingBufferTest39 null buffer get data", StreamingBufferTest39);
#endif
}
