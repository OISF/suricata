/* Copyright (C) 2007-2016 Open Information Security Foundation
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
 *  Functions for the "inline mode" of the stream engine.
 */

#include "suricata-common.h"
#include "decode.h"
#include "stream-tcp-private.h"
#include "stream-tcp-inline.h"

#include "util-memcmp.h"
#include "util-print.h"

#include "util-validate.h"
#include "util-unittest.h"
#include "util-unittest-helper.h"

/**
 *  \brief Compare the shared data portion of two segments
 *
 *  If no data is shared, 0 will be returned.
 *
 *  \param seg1 first segment
 *  \param seg2 second segment
 *
 *  \retval 0 shared data is the same (or no data is shared)
 *  \retval 1 shared data is different
 */
int StreamTcpInlineSegmentCompare(
        const TcpStream *stream, const TcpSegment *seg, const PktStreamMap *map)
{
    SCEnter();

    if (seg == NULL) {
        SCReturnInt(0);
    }

    const uint8_t *seg_data;
    uint32_t seg_datalen;
    StreamingBufferSegmentGetData(&stream->sb, &seg->sbseg, &seg_data, &seg_datalen);
    if (seg_data == NULL || seg_datalen == 0)
        SCReturnInt(0);

    /* both sides in stream sequence space: the octets the packet contributes
     * to the stream start at map->seq, the accepted segment at seg->seq. */
    const uint32_t pkt_seq = map->seq;
    const uint16_t pkt_len = map->len;

    /* segment head may be pruned: stored data then starts at base_seq,
     * not seg->seq */
    uint32_t seg_seq = seg->seq;
    if (SEQ_LT(seg_seq, stream->base_seq)) {
        seg_seq = stream->base_seq;
    }

    const uint32_t pkt_end = pkt_seq + pkt_len;
    const uint32_t seg_end = seg_seq + seg_datalen;

    if (SEQ_GEQ(seg->seq, stream->base_seq) && SEQ_EQ(pkt_seq, seg->seq) &&
            pkt_len == seg_datalen) {
        int r = SCMemcmp(map->data, seg_data, seg_datalen);
        SCReturnInt(r);
    } else if (SEQ_GT(pkt_seq, seg_end)) {
        SCReturnInt(0);
    } else if (SEQ_GT(seg_seq, pkt_end)) {
        SCReturnInt(0);
    } else {
        SCLogDebug("p %u (%u), seg2 %u (%u)", pkt_seq, pkt_len, seg->seq, seg_datalen);

        /* get the minimal seg*_end */
        uint32_t end = SEQ_MIN(seg_end, pkt_end);
        /* and the max seq (seg_seq already >= base_seq) */
        uint32_t seq = SEQ_MAX(pkt_seq, seg_seq);
        SCLogDebug("pkt_end %u, seg_end %u, seq %u, end %u", pkt_end, seg_end, seq, end);

        uint32_t pkt_off = seq - pkt_seq;
        uint32_t seg_off = seq - seg_seq;
        SCLogDebug("pkt_off %u, seg_off %u", pkt_off, seg_off);

        uint32_t range = end - seq;
        SCLogDebug("range %u", range);
        DEBUG_VALIDATE_BUG_ON(range > 65536);

        if (range) {
            int r = SCMemcmp(map->data + pkt_off, seg_data + seg_off, range);
            SCReturnInt(r);
        }
        SCReturnInt(0);
    }
}

/** \internal
 *  \brief copy stream data into a packet payload, skipping out of band octets
 *
 *  \param off in band offset of the first octet to write, that is an offset in
 *             the data the packet contributes to the stream
 *  \param map the packet's holes: payload indexes that have no stream position,
 *             ascending; the octets at them stay as they came in
 */
static void CopyToPayload(
        Packet *p, const uint8_t *src, uint32_t off, uint32_t len, const PktStreamMap *map)
{
    if (map->holes == NULL || map->nhole == 0) {
        memcpy(p->payload + off, src, len);
        return;
    }
    /* src is in band data and the payload holds the holes, so walk both and let a
     * hole take a wire position without taking an octet of stream data */
    uint32_t wire = 0, inband = 0;
    uint16_t h = 0;
    while (inband < off + len) {
        if (h < map->nhole && wire == (uint32_t)(map->holes[h] - map->hole_base)) {
            wire++;
            h++;
            continue;
        }
        if (inband >= off)
            p->payload[wire] = src[inband - off];
        wire++;
        inband++;
    }
}

/**
 *  \brief Replace (part of) the payload portion of a packet by the data
 *         in a TCP segment
 *
 *  \param p Packet
 *  \param seg TCP segment
 *
 *  \todo What about reassembled fragments?
 *  \todo What about unwrapped tunnel packets?
 */
void StreamTcpInlineSegmentReplacePacket(
        const TcpStream *stream, Packet *p, const TcpSegment *seg, const PktStreamMap *map)
{
    SCEnter();

    const uint8_t *seg_data;
    uint32_t seg_datalen;
    StreamingBufferSegmentGetData(&stream->sb, &seg->sbseg, &seg_data, &seg_datalen);
    if (seg_data == NULL || seg_datalen == 0) {
        SCReturn;
    }

    /* stream sequence of the first octet this packet adds to the stream, and
     * the stream end of its data: an out of band octet is on the wire, but has
     * no place in the stream, so it is not part of either. */
    const uint32_t pseq = map->seq;
    const uint32_t pend = pseq + map->len;

    /* segment head may be pruned: stored data then starts at base_seq,
     * not seg->seq */
    uint32_t tseq = seg->seq;
    if (SEQ_LT(tseq, stream->base_seq)) {
        tseq = stream->base_seq;
    }

    uint32_t tend = tseq + seg_datalen;
    SCLogDebug("pend %u, tend %u", pend, tend);

    /* no overlap with the stored data */
    if (SEQ_GT(pseq, tend) || SEQ_GT(tseq, pend)) {
        SCReturn;
    }

    /* get the minimal seg*_end */
    uint32_t end = (SEQ_GT(pend, tend)) ? tend : pend;
    /* and the max seq */
    uint32_t seq = (SEQ_LT(pseq, tseq)) ? tseq : pseq;
    SCLogDebug("seq %u, end %u", seq, end);

    uint32_t toff = seq - tseq;
    /* in band offset in the packet, not an offset in its payload */
    uint32_t poff = seq - pseq;
    SCLogDebug("poff %u, toff %u", poff, toff);

    uint32_t range = end - seq;
    SCLogDebug("range %u", range);
    DEBUG_VALIDATE_BUG_ON(range > 65536);

    if (range) {
        /* update the packets payload. As payload is a ptr to either
         * p->pkt or p->ext_pkt that is updated as well */
        CopyToPayload(p, seg_data + toff, poff, range, map);

        /* flag as modified so we can reinject / replace after
         * recalculating the checksum */
        p->flags |= PKT_STREAM_MODIFIED;
    }
}

#ifdef UNITTESTS
#include "tests/stream-tcp-inline.c"
#endif
