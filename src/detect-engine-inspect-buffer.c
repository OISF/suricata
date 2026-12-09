/* Copyright (C) 2025-2026 Open Information Security Foundation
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
 */

#include "suricata-common.h"
#include "detect-engine-inspect-buffer.h"
#include "detect.h"

#include "util-validate.h"
#ifdef UNITTESTS
#include "util-unittest.h"
#endif

/** \brief reset the single buffers of one set that are queued for a clean */
static void InspectionBufferResetQueued(
        InspectionBuffer *buffers, const uint32_t *to_clear_queue, const uint32_t to_clear_idx)
{
    for (uint32_t i = 0; i < to_clear_idx; i++) {
        InspectionBuffer *buffer = &buffers[to_clear_queue[i]];
        buffer->inspect = NULL;
        buffer->initialized = false;
    }
}

/** \brief reset the multi buffers of one set that are queued for a clean */
static void InspectionBufferMultipleForListResetQueued(InspectionBufferMultipleForList *buffers,
        const uint32_t *to_clear_queue, const uint32_t to_clear_idx)
{
    for (uint32_t i = 0; i < to_clear_idx; i++) {
        const uint32_t idx = to_clear_queue[i];
        InspectionBufferMultipleForList *mbuffer = &buffers[idx];
        for (uint32_t x = 0; x <= mbuffer->max; x++) {
            InspectionBuffer *buffer = &mbuffer->inspection_buffers[x];
            buffer->inspect = NULL;
            buffer->initialized = false;
        }
        mbuffer->init = 0;
        mbuffer->max = 0;
    }
}

void InspectionBufferClean(DetectEngineThreadCtx *det_ctx)
{
    /* single buffers, one set per direction engines are inspected in */
    InspectionBufferResetQueued(det_ctx->inspect.buffers, det_ctx->inspect.to_clear_queue,
            det_ctx->inspect.to_clear_idx);
    det_ctx->inspect.to_clear_idx = 0;

    InspectionBufferResetQueued(det_ctx->inspect.xdir_buffers, det_ctx->inspect.xdir_to_clear_queue,
            det_ctx->inspect.xdir_to_clear_idx);
    det_ctx->inspect.xdir_to_clear_idx = 0;

    /* multi buffers, one set per direction engines are inspected in */
    InspectionBufferMultipleForListResetQueued(det_ctx->multi_inspect.buffers,
            det_ctx->multi_inspect.to_clear_queue, det_ctx->multi_inspect.to_clear_idx);
    det_ctx->multi_inspect.to_clear_idx = 0;

    InspectionBufferMultipleForListResetQueued(det_ctx->multi_inspect.xdir_buffers,
            det_ctx->multi_inspect.xdir_to_clear_queue, det_ctx->multi_inspect.xdir_to_clear_idx);
    det_ctx->multi_inspect.xdir_to_clear_idx = 0;
}

InspectionBuffer *SCInspectionBufferGet(DetectEngineThreadCtx *det_ctx, const int list_id)
{
    if (unlikely(det_ctx->inspect.use_xdir)) {
        return &det_ctx->inspect.xdir_buffers[list_id];
    }
    return &det_ctx->inspect.buffers[list_id];
}

static InspectionBufferMultipleForList *SCInspectionBufferGetMulti(
        DetectEngineThreadCtx *det_ctx, const int list_id)
{
    InspectionBufferMultipleForList *buffer;
    uint32_t *to_clear_idx;
    uint32_t **to_clear_queue;
    if (unlikely(det_ctx->inspect.use_xdir)) {
        buffer = &det_ctx->multi_inspect.xdir_buffers[list_id];
        to_clear_idx = &det_ctx->multi_inspect.xdir_to_clear_idx;
        to_clear_queue = &det_ctx->multi_inspect.xdir_to_clear_queue;
    } else {
        buffer = &det_ctx->multi_inspect.buffers[list_id];
        to_clear_idx = &det_ctx->multi_inspect.to_clear_idx;
        to_clear_queue = &det_ctx->multi_inspect.to_clear_queue;
    }
    if (!buffer->init) {
        DEBUG_VALIDATE_BUG_ON(*to_clear_idx >= det_ctx->multi_inspect.buffers_size);
        (*to_clear_queue)[(*to_clear_idx)++] = list_id;
        buffer->init = 1;
    }
    return buffer;
}

/** \brief for a InspectionBufferMultipleForList get a InspectionBuffer
 *  \param fb the multiple buffer array
 *  \param local_id the index to get a buffer
 *  \param buffer the inspect buffer or NULL in case of error */
InspectionBuffer *InspectionBufferMultipleForListGet(
        DetectEngineThreadCtx *det_ctx, const int list_id, const uint32_t local_id)
{
    if (unlikely(local_id >= 1024)) {
        DetectEngineSetEvent(det_ctx, DETECT_EVENT_TOO_MANY_BUFFERS);
        return NULL;
    }

    InspectionBufferMultipleForList *fb = SCInspectionBufferGetMulti(det_ctx, list_id);

    if (local_id >= fb->size) {
        uint32_t old_size = fb->size;
        uint32_t new_size = local_id + 1;
        uint32_t grow_by = new_size - old_size;
        SCLogDebug("size is %u, need %u, so growing by %u", old_size, new_size, grow_by);

        SCLogDebug("fb->inspection_buffers %p", fb->inspection_buffers);
        void *ptr = SCRealloc(fb->inspection_buffers, (local_id + 1) * sizeof(InspectionBuffer));
        if (ptr == NULL)
            return NULL;

        InspectionBuffer *to_zero = (InspectionBuffer *)ptr + old_size;
        SCLogDebug("ptr %p to_zero %p", ptr, to_zero);
        memset((uint8_t *)to_zero, 0, (grow_by * sizeof(InspectionBuffer)));
        fb->inspection_buffers = ptr;
        fb->size = new_size;
    }

    fb->max = MAX(fb->max, local_id);
    InspectionBuffer *buffer = &fb->inspection_buffers[local_id];
    SCLogDebug("using buffer %p", buffer);
#ifdef DEBUG_VALIDATION
    buffer->multi = true;
#endif
    return buffer;
}

static inline void InspectionBufferApplyTransformsInternal(DetectEngineThreadCtx *det_ctx,
        InspectionBuffer *buffer, const DetectEngineTransforms *transforms)
{
    if (transforms) {
        for (int i = 0; i < DETECT_TRANSFORMS_MAX; i++) {
            const int id = transforms->transforms[i].transform;
            if (id == 0)
                break;
            DEBUG_VALIDATE_BUG_ON(sigmatch_table[id].Transform == NULL);
            sigmatch_table[id].Transform(det_ctx, buffer, transforms->transforms[i].options);
            SCLogDebug("applied transform %s", sigmatch_table[id].name);
        }
    }
}

void InspectionBufferApplyTransforms(DetectEngineThreadCtx *det_ctx, InspectionBuffer *buffer,
        const DetectEngineTransforms *transforms)
{
    InspectionBufferApplyTransformsInternal(det_ctx, buffer, transforms);
}

void InspectionBufferInit(InspectionBuffer *buffer, uint32_t initial_size)
{
    memset(buffer, 0, sizeof(*buffer));
    buffer->buf = SCCalloc(initial_size, sizeof(uint8_t));
    if (buffer->buf != NULL) {
        buffer->size = initial_size;
    }
}

/** \brief setup the buffer empty */
void InspectionBufferSetupMultiEmpty(InspectionBuffer *buffer)
{
#ifdef DEBUG_VALIDATION
    DEBUG_VALIDATE_BUG_ON(buffer->initialized);
    DEBUG_VALIDATE_BUG_ON(!buffer->multi);
#endif
    buffer->inspect = NULL;
    buffer->inspect_len = 0;
    buffer->len = 0;
    buffer->initialized = true;
}

/** \brief setup the buffer with our initial data */
void InspectionBufferSetupMulti(DetectEngineThreadCtx *det_ctx, InspectionBuffer *buffer,
        const DetectEngineTransforms *transforms, const uint8_t *data, const uint32_t data_len)
{
#ifdef DEBUG_VALIDATION
    DEBUG_VALIDATE_BUG_ON(!buffer->multi);
#endif
    buffer->inspect = buffer->orig = data;
    buffer->inspect_len = buffer->orig_len = data_len;
    buffer->len = 0;
    buffer->initialized = true;

    InspectionBufferApplyTransformsInternal(det_ctx, buffer, transforms);
}

static inline void InspectionBufferSetupInternal(DetectEngineThreadCtx *det_ctx, const int list_id,
        InspectionBuffer *buffer, const uint8_t *data, const uint32_t data_len)
{
#ifdef DEBUG_VALIDATION
    DEBUG_VALIDATE_BUG_ON(buffer->multi);
    DEBUG_VALIDATE_BUG_ON(buffer != SCInspectionBufferGet(det_ctx, list_id));
#endif
    /* 'initialized' doubles as set-flag for the clear queue: enqueue the
     * list_id exactly once per transaction. Queuing on inspect == NULL
     * would append again for every NULL-data setup, overflowing the
     * fixed-size queue (Redmine #9114). */
    if (!buffer->initialized) {
#ifdef UNITTESTS
        if (det_ctx && list_id != -1)
#endif
        {
            /* queued in the set the getters used for this buffer */
            if (unlikely(det_ctx->inspect.use_xdir)) {
                DEBUG_VALIDATE_BUG_ON(
                        det_ctx->inspect.xdir_to_clear_idx >= det_ctx->inspect.buffers_size);
                det_ctx->inspect.xdir_to_clear_queue[det_ctx->inspect.xdir_to_clear_idx++] =
                        list_id;
            } else {
                DEBUG_VALIDATE_BUG_ON(
                        det_ctx->inspect.to_clear_idx >= det_ctx->inspect.buffers_size);
                det_ctx->inspect.to_clear_queue[det_ctx->inspect.to_clear_idx++] = list_id;
            }
        }
        buffer->initialized = true;
    }
    buffer->inspect = buffer->orig = data;
    buffer->inspect_len = buffer->orig_len = data_len;
    buffer->len = 0;
}
/** \brief setup the buffer with our initial data */
void InspectionBufferSetup(DetectEngineThreadCtx *det_ctx, const int list_id,
        InspectionBuffer *buffer, const uint8_t *data, const uint32_t data_len)
{
    InspectionBufferSetupInternal(det_ctx, list_id, buffer, data, data_len);
}

/** \brief setup the buffer with our initial data */
void SCInspectionBufferSetupAndApplyTransforms(DetectEngineThreadCtx *det_ctx, const int list_id,
        InspectionBuffer *buffer, const uint8_t *data, const uint32_t data_len,
        const DetectEngineTransforms *transforms)
{
    InspectionBufferSetupInternal(det_ctx, list_id, buffer, data, data_len);
    InspectionBufferApplyTransformsInternal(det_ctx, buffer, transforms);
}

void InspectionBufferFree(InspectionBuffer *buffer)
{
    if (buffer->buf != NULL) {
        SCFree(buffer->buf);
    }
    memset(buffer, 0, sizeof(*buffer));
}

/**
 * \brief make sure that the buffer has at least 'min_size' bytes
 * Expand the buffer if necessary
 */
uint8_t *SCInspectionBufferCheckAndExpand(InspectionBuffer *buffer, uint32_t min_size)
{
    if (likely(buffer->size >= min_size))
        return buffer->buf;

    uint32_t new_size = (buffer->size == 0) ? 4096 : buffer->size;
    while (new_size < min_size) {
        /* guard against overflow */
        if (new_size > UINT32_MAX / 2) {
            new_size = min_size;
            break;
        }
        new_size *= 2;
    }

    void *ptr = SCRealloc(buffer->buf, new_size);
    if (ptr != NULL) {
        buffer->buf = ptr;
        buffer->size = new_size;
    } else {
        return NULL;
    }
    return buffer->buf;
}

void SCInspectionBufferTruncate(InspectionBuffer *buffer, uint32_t buf_len)
{
    DEBUG_VALIDATE_BUG_ON(buffer->buf == NULL);
    DEBUG_VALIDATE_BUG_ON(buf_len > buffer->size);
    buffer->inspect = buffer->buf;
    buffer->inspect_len = buf_len;
    buffer->initialized = true;
}

/**
 * \brief replace the inspection data with a copy of buf
 *
 * \retval true on success
 * \retval false if memory could not be allocated; the buffer is unchanged
 */
bool InspectionBufferCopy(InspectionBuffer *buffer, uint8_t *buf, uint32_t buf_len)
{
    /* allocate even for an empty copy, so that inspect is not NULL */
    uint8_t *dst = SCInspectionBufferCheckAndExpand(buffer, MAX(buf_len, 1));
    if (dst == NULL) {
        return false;
    }
    if (buf_len > 0) {
        memcpy(dst, buf, buf_len);
    }
    buffer->inspect = dst;
    buffer->inspect_len = buf_len;
    buffer->initialized = true;
    return true;
}

// Returns wether the inspection buffer will make the transform run in-place
// Especially useful for transforms that produces an output longer than the input
bool SCInspectionBufferInPlace(const InspectionBuffer *buffer)
{
    return buffer->inspect == buffer->buf;
}

#ifdef UNITTESTS
/** NULL setups on the same list_id must not append to the clear queue more
 *  than once; queue holds one entry per buffer type (Redmine #9114). */
static int InspectionBufferSetupOverflowUtest(void)
{
    DetectEngineThreadCtx det_ctx = { 0 };
    det_ctx.inspect.buffers_size = 2;
    det_ctx.inspect.buffers = SCCalloc(det_ctx.inspect.buffers_size, sizeof(InspectionBuffer));
    FAIL_IF_NULL(det_ctx.inspect.buffers);
    det_ctx.inspect.to_clear_queue = SCCalloc(det_ctx.inspect.buffers_size, sizeof(uint32_t));
    FAIL_IF_NULL(det_ctx.inspect.to_clear_queue);

    InspectionBuffer *b = &det_ctx.inspect.buffers[1];
    /* repeated NULL setups: one queue entry, buffer stays inactive */
    for (uint32_t i = 0; i < det_ctx.inspect.buffers_size + 10; i++) {
        InspectionBufferSetup(&det_ctx, 1, b, NULL, 0);
    }
    FAIL_IF(det_ctx.inspect.to_clear_idx != 1);
    FAIL_IF(det_ctx.inspect.to_clear_queue[0] != 1);
    FAIL_IF(b->inspect != NULL);

    /* real data: no second append, buffer becomes active */
    InspectionBufferSetup(&det_ctx, 1, b, (const uint8_t *)"abc", 3);
    FAIL_IF(det_ctx.inspect.to_clear_idx != 1);
    FAIL_IF(b->inspect == NULL || b->inspect_len != 3);

    /* clean drains the queue and resets the buffer */
    InspectionBufferClean(&det_ctx);
    FAIL_IF(det_ctx.inspect.to_clear_idx != 0);
    FAIL_IF(b->inspect != NULL || b->initialized);

    /* after clean the list_id is queued again on next setup */
    InspectionBufferSetup(&det_ctx, 1, b, NULL, 0);
    FAIL_IF(det_ctx.inspect.to_clear_idx != 1);
    FAIL_IF(det_ctx.inspect.to_clear_queue[0] != 1);

    SCFree(det_ctx.inspect.to_clear_queue);
    SCFree(det_ctx.inspect.buffers);
    PASS;
}

/** an empty copy into a buffer without memory leaves an empty buffer,
 *  not the input (Redmine #9581) */
static int InspectionBufferCopyEmptyUtest(void)
{
    InspectionBuffer b = { 0 };
    const uint8_t input[] = "/";
    b.inspect = input;
    b.inspect_len = 1;

    FAIL_IF_NOT(InspectionBufferCopy(&b, (uint8_t *)"", 0));
    FAIL_IF_NULL(b.inspect);
    FAIL_IF(b.inspect == input);
    FAIL_IF(b.inspect_len != 0);
    FAIL_IF_NOT(b.initialized);

    /* the same with memory already allocated */
    b.inspect = input;
    b.inspect_len = 1;
    FAIL_IF_NOT(InspectionBufferCopy(&b, (uint8_t *)"", 0));
    FAIL_IF(b.inspect != b.buf);
    FAIL_IF(b.inspect_len != 0);

    /* a non-empty copy */
    FAIL_IF_NOT(InspectionBufferCopy(&b, (uint8_t *)"abc", 3));
    FAIL_IF(b.inspect != b.buf);
    FAIL_IF(b.inspect_len != 3);
    FAIL_IF(memcmp(b.inspect, "abc", 3) != 0);

    InspectionBufferFree(&b);
    PASS;
}

void DetectEngineInspectBufferRegisterTests(void)
{
    UtRegisterTest("InspectionBufferCopyEmptyUtest", InspectionBufferCopyEmptyUtest);
    UtRegisterTest("InspectionBufferSetupOverflowUtest", InspectionBufferSetupOverflowUtest);
}
#endif /* UNITTESTS */
