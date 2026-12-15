/* Copyright (C) 2015-2016 Open Information Security Foundation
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

/*
 * This API is meant to be used with streaming data. A single memory
 * block is used to store the data. StreamingBufferSegment points to
 * chunk of data in the single StreamingBuffer. It points by offset
 * and length, so no pointers. The buffer is resized on demand and
 * slides forward, either automatically or manually.
 *
 * When a segment needs it's data it uses StreamingBufferSegmentGetData
 * which takes care of checking if the segment still has a valid offset
 * and length.
 *
 * The StreamingBuffer::stream_offset is an absolute offset since the
 * start of the data streaming.
 *
 * Similarly, StreamingBufferSegment::stream_offset is also an absolute
 * offset.
 *
 * Using the segments is optional.
 *
 *
 * stream_offset            buf_offset          stream_offset + buf_size
 * ^                        ^                   ^
 * |                        |                   |
 * |                        |                   |
 * +--------------------------------------------+
 * |         data           |     empty         |
 * |      xxxxxxxxxx        |                   |
 * +------^--------^--------+-------------------+
 *        |        |
 *        |        |
 *        |        |
 *        |        |
 *        |        |
 * +------+--------+-------+
 * | StreamingBufferSegment|
 * +-----------+-----------+
 * | offset    | len       |
 * +-----------+-----------+
 */

#ifndef SURICATA_UTIL_STREAMING_BUFFER_H
#define SURICATA_UTIL_STREAMING_BUFFER_H

#include "tree.h"

#define STREAMING_BUFFER_REGION_GAP_DEFAULT 262144

typedef struct StreamingBufferConfig_ {
    uint32_t buf_size;
    uint16_t max_regions; /**< max concurrent memory regions. 0 means no limit. */
    uint32_t region_gap;  /**< max gap size before a new region will be created. */
    uint32_t max_region_size; /**< max bytes past a region's first hole, 0 means no limit. */
    void *(*Calloc)(size_t n, size_t size);
    void *(*Realloc)(void *ptr, size_t orig_size, size_t size);
    void (*Free)(void *ptr, size_t size);
} StreamingBufferConfig;

#define STREAMING_BUFFER_CONFIG_INITIALIZER                                                        \
    {                                                                                              \
        .buf_size = 2048, .max_regions = 8, .region_gap = STREAMING_BUFFER_REGION_GAP_DEFAULT,     \
        .max_region_size = 0,                                                                      \
    }

#define STREAMING_BUFFER_REGION_INIT                                                               \
    {                                                                                              \
        NULL, 0, 0, 0ULL, NULL,                                                                    \
    }

typedef struct StreamingBufferRegion_ {
    uint8_t *buf;           /**< memory block for reassembly */
    uint32_t buf_size;      /**< size of memory block */
    uint32_t buf_offset;    /**< how far we are in buf_size */
    uint64_t stream_offset; /**< stream offset of this region */
    struct StreamingBufferRegion_ *next;
} StreamingBufferRegion;

/**
 *  \brief block of continues data
 */
typedef struct StreamingBufferBlock {
    uint64_t offset;
    RB_ENTRY(StreamingBufferBlock) rb;
    uint32_t len;
} __attribute__((__packed__)) StreamingBufferBlock;

int SBBCompare(struct StreamingBufferBlock *a, struct StreamingBufferBlock *b);

/* red-black tree prototype for SACK records */
RB_HEAD(SBB, StreamingBufferBlock);
RB_PROTOTYPE(SBB, StreamingBufferBlock, rb, SBBCompare);
StreamingBufferBlock *SBB_RB_FIND_INCLUSIVE(struct SBB *head, StreamingBufferBlock *elm);

typedef struct StreamingBuffer_ {
    StreamingBufferRegion region;
    struct SBB sbb_tree;        /**< red black tree of Stream Buffer Blocks */
    uint32_t sbb_size;          /**< data size covered by sbbs */
    uint32_t defer;             /**< bytes the main region consumed but has not
                                 *   physically compacted yet */
#ifdef DEBUG
    uint32_t buf_size_max;
#endif
#ifdef UNITTESTS
    uint64_t moved; /**< bytes moved by slides, to assert the cost model */
#endif
} StreamingBuffer;

/** \brief first block of the sparse tree, NULL when the buffer is dense */
static inline StreamingBufferBlock *SBBHead(const StreamingBuffer *sb)
{
    StreamingBufferBlock *b = RB_ROOT(&sb->sbb_tree);
    if (b != NULL) {
        while (RB_LEFT(b, rb) != NULL)
            b = RB_LEFT(b, rb);
    }
    return b;
}

static inline bool SBBIsSparse(const StreamingBuffer *sb)
{
    return !RB_EMPTY(&sb->sbb_tree);
}

static inline bool StreamingBufferHasData(const StreamingBuffer *sb)
{
    return (sb->region.stream_offset || sb->region.buf_offset || sb->region.next != NULL ||
            !RB_EMPTY(&sb->sbb_tree));
}

#if defined(DEBUG) || defined(DEBUG_VALIDATION)
void StreamingBufferValidateBufOffset(const StreamingBuffer *sb);
#define SB_VALIDATE_BUF_OFFSET(sb) StreamingBufferValidateBufOffset((sb))
#else
#define SB_VALIDATE_BUF_OFFSET(sb)
#endif

static inline uint64_t StreamingBufferGetConsecutiveDataRightEdge(const StreamingBuffer *sb)
{
    /* buf_offset covers the data contiguous from the start, so only a deferred
     * slide needs the first block */
    if (sb->defer == 0) {
        SB_VALIDATE_BUF_OFFSET(sb);
        return sb->region.stream_offset + sb->region.buf_offset;
    }
    const uint64_t logical = sb->region.stream_offset + sb->defer;
    const StreamingBufferBlock *head = SBBHead(sb);
    if (head != NULL)
        return (head->offset == logical) ? logical + head->len : logical;
    /* no tracked blocks: dense data from the physical base, or nothing at all
     * after a deferred slide consumed everything. MAX() is not available to the
     * bindgen pass that parses this header. */
    const uint64_t physical = sb->region.stream_offset + (uint64_t)sb->region.buf_offset;
    return physical > logical ? physical : logical;
}

static inline uint64_t StreamingBufferGetOffset(const StreamingBuffer *sb)
{
    return sb->region.stream_offset;
}

#define STREAMING_BUFFER_INITIALIZER                                                               \
    {                                                                                              \
        .region = STREAMING_BUFFER_REGION_INIT,                                                    \
        .sbb_tree = { NULL },                                                                      \
        .sbb_size = 0,                                                                             \
    };

typedef struct StreamingBufferSegment_ {
    uint32_t segment_len;
    uint64_t stream_offset;
} __attribute__((__packed__)) StreamingBufferSegment;

StreamingBuffer *StreamingBufferInit(const StreamingBufferConfig *cfg);
void StreamingBufferClear(StreamingBuffer *sb, const StreamingBufferConfig *cfg);
void StreamingBufferFree(StreamingBuffer *sb, const StreamingBufferConfig *cfg);

void StreamingBufferSlideToOffset(
        StreamingBuffer *sb, const StreamingBufferConfig *cfg, uint64_t offset);

int StreamingBufferAppend(StreamingBuffer *sb, const StreamingBufferConfig *cfg,
        StreamingBufferSegment *seg, const uint8_t *data, uint32_t data_len) WARN_UNUSED;
int StreamingBufferAppendNoTrack(StreamingBuffer *sb, const StreamingBufferConfig *cfg,
        const uint8_t *data, uint32_t data_len) WARN_UNUSED;
bool StreamingBufferLastInsertRegionSizeCapped(void);

/** \brief whether the previous insert created a region */
bool StreamingBufferLastInsertCreatedRegion(void);

/** \brief number of regions in the list */
uint32_t StreamingBufferRegionCount(const StreamingBuffer *sb);

void StreamingBufferResetLastInsertRegionSizeCapped(void);
int StreamingBufferInsertAt(StreamingBuffer *sb, const StreamingBufferConfig *cfg,
        StreamingBufferSegment *seg, const uint8_t *data, uint32_t data_len,
        uint64_t offset) WARN_UNUSED;

void StreamingBufferSegmentGetData(const StreamingBuffer *sb,
                                   const StreamingBufferSegment *seg,
                                   const uint8_t **data, uint32_t *data_len);

void StreamingBufferSBBGetData(const StreamingBuffer *sb,
                               const StreamingBufferBlock *sbb,
                               const uint8_t **data, uint32_t *data_len);

void StreamingBufferSBBGetDataAtOffset(const StreamingBuffer *sb,
                                       const StreamingBufferBlock *sbb,
                                       const uint8_t **data, uint32_t *data_len,
                                       uint64_t offset);

int StreamingBufferSegmentCompareRawData(const StreamingBuffer *sb,
                                         const StreamingBufferSegment *seg,
                                         const uint8_t *rawdata, uint32_t rawdata_len);
int StreamingBufferCompareRawData(const StreamingBuffer *sb,
                                  const uint8_t *rawdata, uint32_t rawdata_len);

int StreamingBufferGetData(const StreamingBuffer *sb,
        const uint8_t **data, uint32_t *data_len,
        uint64_t *stream_offset);

int StreamingBufferGetDataAtOffset (const StreamingBuffer *sb,
        const uint8_t **data, uint32_t *data_len,
        uint64_t offset);

int StreamingBufferSegmentIsBeforeWindow(const StreamingBuffer *sb,
                                         const StreamingBufferSegment *seg);

void StreamingBufferRegisterTests(void);

#endif /* SURICATA_UTIL_STREAMING_BUFFER_H */
