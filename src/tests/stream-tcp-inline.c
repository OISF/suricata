/* Copyright (C) 2007-2017 Open Information Security Foundation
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

#include "../suricata-common.h"
#include "../stream-tcp-private.h"
#include "../stream-tcp.h"
#include "../stream-tcp-reassemble.h"
#include "../stream-tcp-inline.h"
#include "../stream-tcp-list.h"
#include "../stream-tcp-util.h"
#include "../util-streaming-buffer.h"
#include "../util-print.h"
#include "../util-unittest.h"

static int VALIDATE(TcpStream *stream, uint8_t *data, uint32_t data_len)
{
    if (StreamingBufferCompareRawData(&stream->sb,
                data, data_len) == 0)
    {
        SCReturnInt(0);
    }
    SCLogInfo("OK");
    PrintRawDataFp(stdout, data, data_len);
    return 1;
}

#define INLINE_START(isn)                      \
    Packet *p;                                  \
    TcpReassemblyThreadCtx *ra_ctx = NULL;      \
    TcpSession ssn;                             \
    ThreadVars tv;                              \
    memset(&tv, 0, sizeof(tv));                 \
    \
    StreamTcpUTInit(&ra_ctx);                   \
    StreamTcpUTInitInline();                    \
    \
    StreamTcpUTSetupSession(&ssn);              \
    StreamTcpUTSetupStream(&ssn.server, (isn)); \
    StreamTcpUTSetupStream(&ssn.client, (isn)); \
    \
    TcpStream *stream = &ssn.client;

#define INLINE_END                             \
    StreamTcpUTClearSession(&ssn);              \
    StreamTcpUTDeinit(ra_ctx);                  \
    PASS

#define INLINE_ADD_PAYLOAD(rseq, seg, seglen, packet, packetlen)                                   \
    p = UTHBuildPacketReal(                                                                        \
            (uint8_t *)(seg), (seglen), IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);              \
    FAIL_IF(p == NULL);                                                                            \
    p->l4.hdrs.tcph->th_seq = htonl(stream->isn + (rseq));                                         \
    p->l4.hdrs.tcph->th_ack = htonl(31);                                                           \
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) < 0);         \
    FAIL_IF(memcmp(p->payload, packet, MIN((packetlen), p->payload_len)) != 0);                    \
    UTHFreePacket(p);

#define INLINE_STEP(rseq, seg, seglen, buf, buflen, packet, packetlen)                             \
    INLINE_ADD_PAYLOAD((rseq), (seg), (seglen), (packet), (packetlen));                            \
    FAIL_IF(!(VALIDATE(stream, (uint8_t *)(buf), (buflen))));

int UTHCheckGapAtPosition(TcpStream *stream, int pos, uint64_t offset, uint32_t len);
int UTHCheckDataAtPosition(
        TcpStream *stream, int pos, uint64_t offset, const char *data, uint32_t len);

/** \test full overlap */
static int StreamTcpInlineTest01(void)
{
    INLINE_START(0);
    INLINE_STEP(1, "AAC", 3, "AAC", 3, "AAC", 3);
    INLINE_STEP(1, "ABC", 3, "AAC", 3, "AAC", 3);
    INLINE_END;
}

/** \test full overlap */
static int StreamTcpInlineTest02(void)
{
    INLINE_START(0);
    INLINE_STEP(1, "ABCDE", 5, "ABCDE", 5, "ABCDE", 5);
    INLINE_STEP(2, "xxx", 3, "ABCDE", 5, "BCD", 3);
    INLINE_END;
}

/** \test partial overlap */
static int StreamTcpInlineTest03(void)
{
    INLINE_START(0);
    INLINE_STEP(1, "ABCDE", 5, "ABCDE", 5, "ABCDE", 5);
    INLINE_STEP(3, "xxxxx", 5, "ABCDExx", 7, "CDExx", 5);
    INLINE_END;
}

/** \test partial overlap */
static int StreamTcpInlineTest04(void)
{
    INLINE_START(0);
    INLINE_ADD_PAYLOAD(3, "ABCDE", 5, "ABCDE", 5);
    FAIL_IF_NOT(UTHCheckGapAtPosition(stream, 0, 0, 2) == 1);
    FAIL_IF_NOT(UTHCheckDataAtPosition(stream, 1, 2, "ABCDE", 5) == 1);
    INLINE_STEP(1, "xxxxx", 5, "xxABCDE", 7, "xxABC", 5);
    INLINE_END;
}

/** \test no overlap */
static int StreamTcpInlineTest05(void)
{
    INLINE_START(0);
    INLINE_ADD_PAYLOAD(8, "ABCDE", 5, "ABCDE", 5);
    FAIL_IF_NOT(UTHCheckGapAtPosition(stream, 0, 0, 7) == 1);
    FAIL_IF_NOT(UTHCheckDataAtPosition(stream, 1, 7, "ABCDE", 5) == 1);
    INLINE_ADD_PAYLOAD(1, "xxxxx", 5, "xxxxx", 5);
    FAIL_IF_NOT(UTHCheckDataAtPosition(stream, 0, 0, "xxxxx", 5) == 1);
    FAIL_IF_NOT(UTHCheckGapAtPosition(stream, 1, 5, 2) == 1);
    FAIL_IF_NOT(UTHCheckDataAtPosition(stream, 2, 7, "ABCDE", 5) == 1);
    INLINE_END;
}

/** \test multiple overlaps */
static int StreamTcpInlineTest06(void)
{
    INLINE_START(0);
    INLINE_ADD_PAYLOAD(2, "A", 1, "A", 1);
    FAIL_IF_NOT(UTHCheckGapAtPosition(stream, 0, 0, 1) == 1);
    FAIL_IF_NOT(UTHCheckDataAtPosition(stream, 1, 1, "A", 1) == 1);
    INLINE_ADD_PAYLOAD(4, "A", 1, "A", 1);
    FAIL_IF_NOT(UTHCheckGapAtPosition(stream, 0, 0, 1) == 1);
    FAIL_IF_NOT(UTHCheckDataAtPosition(stream, 1, 1, "A", 1) == 1);
    FAIL_IF_NOT(UTHCheckGapAtPosition(stream, 2, 2, 1) == 1);
    FAIL_IF_NOT(UTHCheckDataAtPosition(stream, 3, 3, "A", 1) == 1);
    INLINE_ADD_PAYLOAD(6, "A", 1, "A", 1);
    FAIL_IF_NOT(UTHCheckGapAtPosition(stream, 0, 0, 1) == 1);
    FAIL_IF_NOT(UTHCheckDataAtPosition(stream, 1, 1, "A", 1) == 1);
    FAIL_IF_NOT(UTHCheckGapAtPosition(stream, 2, 2, 1) == 1);
    FAIL_IF_NOT(UTHCheckDataAtPosition(stream, 3, 3, "A", 1) == 1);
    FAIL_IF_NOT(UTHCheckGapAtPosition(stream, 4, 4, 1) == 1);
    FAIL_IF_NOT(UTHCheckDataAtPosition(stream, 5, 5, "A", 1) == 1);
    INLINE_ADD_PAYLOAD(8, "A", 1, "A", 1);
    FAIL_IF_NOT(UTHCheckGapAtPosition(stream, 0, 0, 1) == 1);
    FAIL_IF_NOT(UTHCheckDataAtPosition(stream, 1, 1, "A", 1) == 1);
    FAIL_IF_NOT(UTHCheckGapAtPosition(stream, 2, 2, 1) == 1);
    FAIL_IF_NOT(UTHCheckDataAtPosition(stream, 3, 3, "A", 1) == 1);
    FAIL_IF_NOT(UTHCheckGapAtPosition(stream, 4, 4, 1) == 1);
    FAIL_IF_NOT(UTHCheckDataAtPosition(stream, 5, 5, "A", 1) == 1);
    FAIL_IF_NOT(UTHCheckGapAtPosition(stream, 6, 6, 1) == 1);
    FAIL_IF_NOT(UTHCheckDataAtPosition(stream, 7, 7, "A", 1) == 1);
    INLINE_STEP(1, "xxxxxxxxx", 9, "xAxAxAxAx", 9, "xAxAxAxAx", 9);
    INLINE_END;
}

/** \test overlap, data not different */
static int StreamTcpInlineTest07(void)
{
    INLINE_START(0);
    INLINE_ADD_PAYLOAD(3, "ABCDE", 5, "ABCDE", 5);
    FAIL_IF_NOT(UTHCheckGapAtPosition(stream, 0, 0, 2) == 1);
    FAIL_IF_NOT(UTHCheckDataAtPosition(stream, 1, 2, "ABCDE", 5) == 1);
    INLINE_STEP(1, "XXABC", 5, "XXABCDE", 7, "XXABC", 5);
    INLINE_END;
}

/** \internal build a segment that carries urgent data
 *  The macros above take the payload as it goes on the wire, so they cannot set
 *  the urgent flag and pointer.
 */
#define INLINE_URG(rseq, seg, seglen, urp)                                                         \
    p = UTHBuildPacketReal(                                                                        \
            (uint8_t *)(seg), (seglen), IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);              \
    FAIL_IF(p == NULL);                                                                            \
    p->l4.hdrs.tcph->th_seq = htonl(stream->isn + (rseq));                                         \
    p->l4.hdrs.tcph->th_ack = htonl(31);                                                           \
    p->flowflags = FLOW_PKT_TOSERVER;                                                              \
    p->l4.hdrs.tcph->th_flags |= TH_URG;                                                           \
    p->l4.hdrs.tcph->th_urp = htons(urp);                                                          \
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) < 0);

#define INLINE_ADD(rseq, seg, seglen)                                                              \
    p = UTHBuildPacketReal(                                                                        \
            (uint8_t *)(seg), (seglen), IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);              \
    FAIL_IF(p == NULL);                                                                            \
    p->l4.hdrs.tcph->th_seq = htonl(stream->isn + (rseq));                                         \
    p->l4.hdrs.tcph->th_ack = htonl(31);                                                           \
    p->flowflags = FLOW_PKT_TOSERVER;                                                              \
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) < 0);

/** \test inline overlap rewrite has to use the stream sequence of the data
 *  The urgent octets accepted before this packet are subtracted from its
 *  sequence, so an accepted segment is held at a lower sequence than the
 *  retransmission of it on the wire. Matching on the wire sequence rewrites the
 *  packet at the wrong offset, which sends the endpoint bytes the sensor never
 *  inspected.
 */
static int StreamTcpInlineTest12(void)
{
    INLINE_START(0);
    stream_config.urgent_policy = TCP_STREAM_URGENT_OOB;

    /* four octets taken out of band, so four sequence numbers the stream never
     * sees */
    INLINE_URG(1, "U", 1, 1);
    UTHFreePacket(p);
    INLINE_URG(2, "V", 1, 1);
    UTHFreePacket(p);
    INLINE_URG(3, "W", 1, 1);
    UTHFreePacket(p);
    INLINE_URG(4, "Y", 1, 1);
    UTHFreePacket(p);
    FAIL_IF(ssn.urg_offset_ts != 4);

    /* on the wire the next octet is 5, in the stream it is 1 */
    INLINE_ADD(5, "ABCDEFGH", 8);
    FAIL_IF(!VALIDATE(stream, (uint8_t *)"ABCDEFGH", 8));
    UTHFreePacket(p);

    /* the retransmission is at the same wire sequence, so it is the same stream
     * data: it has to come out as what was accepted */
    INLINE_ADD(5, "XXXXXXXX", 8);
    FAIL_IF(memcmp(p->payload, "ABCDEFGH", 8) != 0);
    UTHFreePacket(p);

    INLINE_END;
}

/** \test an accepted out of band octet shifts the retransmission it overlaps
 */
static int StreamTcpInlineTest13(void)
{
    INLINE_START(0);
    stream_config.urgent_policy = TCP_STREAM_URGENT_OOB;

    /* 'X' at index 2 is out of band, so "ABDE" is what the stream holds */
    INLINE_URG(1, "ABXDE", 5, 3);
    UTHFreePacket(p);
    FAIL_IF(ssn.urg_offset_ts != 1);
    INLINE_ADD(6, "FG", 2);
    FAIL_IF(!VALIDATE(stream, (uint8_t *)"ABDEFG", 6));
    UTHFreePacket(p);

    /* a retransmission that covers the octet taken out of band: that one has no
     * stream position, so it stays on the wire exactly as it came in, while the
     * octets in front of it keep their own position and the ones behind it take
     * the shift. */
    INLINE_ADD(2, "ZQWE", 4);
    FAIL_IF(memcmp(p->payload, "BQDE", 4) != 0);
    UTHFreePacket(p);

    INLINE_END;
}

/** \test the out of band octet of the packet itself is not a stream position
 *  Patching around it must not slide the octets behind it by one.
 */
static int StreamTcpInlineTest14(void)
{
    INLINE_START(0);
    stream_config.urgent_policy = TCP_STREAM_URGENT_OOB;

    INLINE_ADD(1, "AB", 2);
    UTHFreePacket(p);
    /* urgent pointer on the 'Y' at index 2 */
    INLINE_URG(3, "CDYEFG", 6, 3);
    UTHFreePacket(p);
    FAIL_IF(!VALIDATE(stream, (uint8_t *)"ABCDEFG", 7));

    /* a retransmission of it: the in band octets are the two in front of the
     * urgent one and the three behind it */
    INLINE_URG(3, "XXYXXX", 6, 3);
    FAIL_IF(memcmp(p->payload, "CDYEFG", 6) != 0);
    FAIL_IF(!VALIDATE(stream, (uint8_t *)"ABCDEFG", 7));
    UTHFreePacket(p);

    INLINE_END;
}

/** \test a retransmission of data accepted before an urgent octet sits at its
 *  own stream position: the urgent octets that came after it do not shift it,
 *  so an identical retransmission is not rewritten
 */
static int StreamTcpInlineTest15(void)
{
    INLINE_START(0);
    stream_config.urgent_policy = TCP_STREAM_URGENT_OOB;

    INLINE_ADD(1, "ABCDEFGH", 8);
    FAIL_IF(!VALIDATE(stream, (uint8_t *)"ABCDEFGH", 8));
    UTHFreePacket(p);

    /* one octet taken out of band after the accepted data */
    INLINE_URG(9, "u", 1, 1);
    UTHFreePacket(p);
    FAIL_IF(ssn.urg_offset_ts != 1);

    /* the original got lost behind the sensor and is sent again: the host must
     * get the same octets */
    INLINE_ADD(1, "ABCDEFGH", 8);
    FAIL_IF(memcmp(p->payload, "ABCDEFGH", 8) != 0);
    FAIL_IF(p->flags & PKT_STREAM_MODIFIED);
    UTHFreePacket(p);

    INLINE_END;
}

/** \test a range between two out of band octets is placed exactly
 *  The live holes of a direction are tracked, so a segment that starts between
 *  two of them knows how many sit below it. Nothing here has to be guessed and
 *  nothing has to be left out.
 */
static int StreamTcpInlineTest16(void)
{
    INLINE_START(0);
    stream_config.urgent_policy = TCP_STREAM_URGENT_OOB;

    INLINE_URG(1, "U", 1, 1);
    UTHFreePacket(p);
    INLINE_ADD(2, "ABCD", 4);
    FAIL_IF(!VALIDATE(stream, (uint8_t *)"ABCD", 4));
    UTHFreePacket(p);
    INLINE_URG(6, "V", 1, 1);
    UTHFreePacket(p);
    FAIL_IF(ssn.urg_offset_ts != 2);

    /* a late copy of the data between the two holes: the accepted octets win and
     * the packet is rewritten where the stream holds them */
    INLINE_ADD(2, "ZZZZ", 4);
    FAIL_IF(memcmp(p->payload, "ABCD", 4) != 0);
    FAIL_IF(!(p->flags & PKT_STREAM_MODIFIED));
    FAIL_IF(!VALIDATE(stream, (uint8_t *)"ABCD", 4));
    UTHFreePacket(p);

    /* data behind the last hole takes the full shift and stays contiguous */
    INLINE_ADD(7, "EF", 2);
    FAIL_IF(!VALIDATE(stream, (uint8_t *)"ABCDEF", 6));
    UTHFreePacket(p);

    INLINE_END;
}

/** \test a collapsed retransmission over two out of band octets
 *  A sender that sends the whole range again sets URG again and points at the
 *  last mark, so only one of the two holes is named. Both are octets the
 *  endpoint took out of band, so neither of them is data here.
 */
static int StreamTcpInlineTest17(void)
{
    INLINE_START(0);
    stream_config.urgent_policy = TCP_STREAM_URGENT_OOB;

    INLINE_ADD(1, "ABCDEFGH", 8);
    UTHFreePacket(p);
    INLINE_URG(9, "u", 1, 1);
    UTHFreePacket(p);
    INLINE_ADD(10, "IJKL", 4);
    UTHFreePacket(p);
    INLINE_URG(14, "v", 1, 1);
    UTHFreePacket(p);
    FAIL_IF(ssn.urg_offset_ts != 2);
    FAIL_IF(!VALIDATE(stream, (uint8_t *)"ABCDEFGHIJKL", 12));

    INLINE_URG(1, "ABCDEFGHuIJKLv", 14, 14);
    FAIL_IF(p->flags & PKT_STREAM_MODIFIED);
    FAIL_IF(!VALIDATE(stream, (uint8_t *)"ABCDEFGHIJKL", 12));
    FAIL_IF(ssn.urg_offset_ts != 2);
    UTHFreePacket(p);

    INLINE_END;
}

/** \test other octets between two holes are rewritten, not passed on
 *  The #9203 class for a range sitting between two holes: the accepted data wins
 *  and goes on to the host, with an overlap event.
 */
static int StreamTcpInlineTest18(void)
{
    INLINE_START(0);
    stream_config.urgent_policy = TCP_STREAM_URGENT_OOB;

    INLINE_ADD(1, "GOOD", 4);
    UTHFreePacket(p);
    INLINE_URG(5, "u", 1, 1);
    UTHFreePacket(p);
    INLINE_ADD(6, "DATA", 4);
    UTHFreePacket(p);
    INLINE_URG(10, "v", 1, 1);
    UTHFreePacket(p);
    FAIL_IF(!VALIDATE(stream, (uint8_t *)"GOODDATA", 8));

    INLINE_ADD(6, "EVIL", 4);
    FAIL_IF(memcmp(p->payload, "DATA", 4) != 0);
    FAIL_IF(!(p->flags & PKT_STREAM_MODIFIED));
    UTHFreePacket(p);

    INLINE_END;
}

static int StreamTcpInlineTest08(void)
{
    INLINE_START(0);
    INLINE_STEP(1, "AAAAA", 5, "AAAAA", 5, "AAAAA", 5);
    INLINE_STEP(1, "BBBBB", 5, "AAAAA", 5, "AAAAA", 5);
    INLINE_STEP(1, "CCCCCCCCCC", 10, "AAAAACCCCC", 10, "AAAAACCCCC", 10);
    INLINE_STEP(10, "X", 1, "AAAAACCCCC", 10, "C", 1);
    INLINE_STEP(11, "X", 1, "AAAAACCCCCX", 11, "X", 1);
    INLINE_END;
}

/** \test overlap with a segment whose head is pruned (before base_seq) */
static int StreamTcpInlineTest09(void)
{
    INLINE_START(0);

    /* slide the buffer: base_seq moves past the head of the segment
     * inserted next, so its stored data starts at base_seq */
    stream->base_seq = 3;
    StreamingBufferSlideToOffset(&stream->sb, &stream_config.sbcnf, STREAM_BASE_OFFSET(stream) + 2);

    /* insert [1,11): only [3,11) is stored */
    INLINE_ADD_PAYLOAD(1, "ABCDEFGHIJ", 10, "ABCDEFGHIJ", 10);
    TcpSegment *seg = RB_MIN(TCPSEG, &stream->seg_tree);
    FAIL_IF(seg == NULL);

    /* retransmit at base_seq+1. Pre-fix ReplacePacket takes the stored data
     * offset from the unclamped seq, so it copies [6,8) instead of [4,6). */
    p = UTHBuildPacketReal((uint8_t *)"xy", 2, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF(p == NULL);
    p->l4.hdrs.tcph->th_seq = htonl(stream->isn + 4);
    p->l4.hdrs.tcph->th_ack = htonl(31);
    PktStreamMap map1 = { .data = p->payload, .seq = stream->isn + 4, .len = 2 };
    FAIL_IF(StreamTcpInlineSegmentCompare(stream, seg, &map1) != 1);
    StreamTcpInlineSegmentReplacePacket(stream, p, seg, &map1);
    FAIL_IF(memcmp(p->payload, "DE", 2) != 0);
    FAIL_IF(!(p->flags & PKT_STREAM_MODIFIED));
    UTHFreePacket(p);

    /* straddling retransmit [2,6) with different data. The packet path
     * inserts packets that start before base_seq and end after it, so this
     * shape is reachable too: the shared part [3,6) is rewritten aligned on
     * base_seq */
    p = UTHBuildPacketReal((uint8_t *)"XYYY", 4, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF(p == NULL);
    p->l4.hdrs.tcph->th_seq = htonl(stream->isn + 2);
    p->l4.hdrs.tcph->th_ack = htonl(31);
    PktStreamMap map2 = { .data = p->payload, .seq = stream->isn + 2, .len = 4 };
    FAIL_IF(StreamTcpInlineSegmentCompare(stream, seg, &map2) != 1);
    StreamTcpInlineSegmentReplacePacket(stream, p, seg, &map2);
    FAIL_IF(memcmp(p->payload, "XCDE", 4) != 0);
    FAIL_IF(!(p->flags & PKT_STREAM_MODIFIED));
    UTHFreePacket(p);

    /* same seq as the segment head: only the shared byte [3,4) is
     * rewritten */
    p = UTHBuildPacketReal((uint8_t *)"ZZZ", 3, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF(p == NULL);
    p->l4.hdrs.tcph->th_seq = htonl(stream->isn + 1);
    p->l4.hdrs.tcph->th_ack = htonl(31);
    PktStreamMap map3 = { .data = p->payload, .seq = stream->isn + 1, .len = 3 };
    FAIL_IF(StreamTcpInlineSegmentCompare(stream, seg, &map3) != 1);
    StreamTcpInlineSegmentReplacePacket(stream, p, seg, &map3);
    FAIL_IF(memcmp(p->payload, "ZZC", 3) != 0);
    UTHFreePacket(p);

    INLINE_END;
}

/** \test packet overlapping the pruned head region, ending before base_seq:
 *
 *  No shared data in stored coordinates. Pre-fix `end` was not clamped
 *  while `seq` was, so `range` wrapped to a huge value here.
 */
static int StreamTcpInlineTest10(void)
{
    INLINE_START(0);

    stream->base_seq = 3;
    StreamingBufferSlideToOffset(&stream->sb, &stream_config.sbcnf, STREAM_BASE_OFFSET(stream) + 2);

    /* insert [1,6): only [3,6) is stored */
    INLINE_ADD_PAYLOAD(1, "ABCDE", 5, "ABCDE", 5);
    TcpSegment *seg = RB_MIN(TCPSEG, &stream->seg_tree);
    FAIL_IF(seg == NULL);

    /* retransmit [1,2): overlaps the segment's original head but ends
     * before base_seq: no shared data, no rewrite */
    p = UTHBuildPacketReal((uint8_t *)"Z", 1, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF(p == NULL);
    p->l4.hdrs.tcph->th_seq = htonl(stream->isn + 1);
    p->l4.hdrs.tcph->th_ack = htonl(31);
    PktStreamMap map1 = { .data = p->payload, .seq = stream->isn + 1, .len = 1 };
    FAIL_IF(StreamTcpInlineSegmentCompare(stream, seg, &map1) != 0);
    StreamTcpInlineSegmentReplacePacket(stream, p, seg, &map1);
    FAIL_IF(memcmp(p->payload, "Z", 1) != 0);
    FAIL_IF(p->flags & PKT_STREAM_MODIFIED);
    UTHFreePacket(p);

    INLINE_END;
}

/** \test retransmit overlapping only the tail of a pruned-head segment */
static int StreamTcpInlineTest11(void)
{
    INLINE_START(0);

    stream->base_seq = 3;
    StreamingBufferSlideToOffset(&stream->sb, &stream_config.sbcnf, STREAM_BASE_OFFSET(stream) + 2);

    /* insert [1,11): only [3,11) is stored */
    INLINE_ADD_PAYLOAD(1, "ABCDEFGHIJ", 10, "ABCDEFGHIJ", 10);
    TcpSegment *seg = RB_MIN(TCPSEG, &stream->seg_tree);
    FAIL_IF(seg == NULL);

    /* retransmit [10,12): byte 10 ('J') is stored and must be rewritten.
     * Pre-fix Compare takes the segment end from the unclamped seq
     * (1 + 8 = 9), so this counts as no overlap: not compared, not
     * rewritten. */
    p = UTHBuildPacketReal((uint8_t *)"zz", 2, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF(p == NULL);
    p->l4.hdrs.tcph->th_seq = htonl(stream->isn + 10);
    p->l4.hdrs.tcph->th_ack = htonl(31);
    PktStreamMap map1 = { .data = p->payload, .seq = stream->isn + 10, .len = 2 };
    FAIL_IF(StreamTcpInlineSegmentCompare(stream, seg, &map1) != 1);
    StreamTcpInlineSegmentReplacePacket(stream, p, seg, &map1);
    FAIL_IF(memcmp(p->payload, "Jz", 2) != 0);
    FAIL_IF(!(p->flags & PKT_STREAM_MODIFIED));
    UTHFreePacket(p);

    INLINE_END;
}

/** \test a pointer at an octet the endpoint already has is ignored by it: the
 *  retransmission is patched in full and the octet stays in band
 */
static int StreamTcpInlineTest19(void)
{
    INLINE_START(0);
    stream_config.urgent_policy = TCP_STREAM_URGENT_OOB;

    INLINE_ADD(1, "ABCDEFGH", 8);
    UTHFreePacket(p);

    INLINE_URG(3, "XXYXXX", 6, 3);
    FAIL_IF(memcmp(p->payload, "CDEFGH", 6) != 0);
    bool not_kept = false;
    for (uint8_t i = 0; i < p->events.cnt; i++) {
        if (p->events.events[i] == STREAM_REASSEMBLY_URGENT_OOB_NOT_KEPT)
            not_kept = true;
    }
    FAIL_IF_NOT(not_kept);
    FAIL_IF(ssn.urg_offset_ts != 0);
    FAIL_IF(!VALIDATE(stream, (uint8_t *)"ABCDEFGH", 8));
    UTHFreePacket(p);

    INLINE_END;
}

void StreamTcpInlineRegisterTests(void)
{
    UtRegisterTest("StreamTcpInlineTest01", StreamTcpInlineTest01);
    UtRegisterTest("StreamTcpInlineTest02", StreamTcpInlineTest02);
    UtRegisterTest("StreamTcpInlineTest03", StreamTcpInlineTest03);
    UtRegisterTest("StreamTcpInlineTest04", StreamTcpInlineTest04);
    UtRegisterTest("StreamTcpInlineTest05", StreamTcpInlineTest05);
    UtRegisterTest("StreamTcpInlineTest06", StreamTcpInlineTest06);
    UtRegisterTest("StreamTcpInlineTest07", StreamTcpInlineTest07);
    UtRegisterTest("StreamTcpInlineTest08", StreamTcpInlineTest08);
    UtRegisterTest("StreamTcpInlineTest09", StreamTcpInlineTest09);
    UtRegisterTest("StreamTcpInlineTest10", StreamTcpInlineTest10);
    UtRegisterTest("StreamTcpInlineTest11", StreamTcpInlineTest11);
    UtRegisterTest(
            "StreamTcpInlineTest12 -- inline overlap with urgent data", StreamTcpInlineTest12);
    UtRegisterTest("StreamTcpInlineTest13 -- inline overlap shifted by urgent data",
            StreamTcpInlineTest13);
    UtRegisterTest("StreamTcpInlineTest14 -- inline overlap around the urgent octet",
            StreamTcpInlineTest14);
    UtRegisterTest("StreamTcpInlineTest15 -- inline retransmission before the urgent octet",
            StreamTcpInlineTest15);
    UtRegisterTest("StreamTcpInlineTest16 -- inline range between two urgent octets",
            StreamTcpInlineTest16);
    UtRegisterTest("StreamTcpInlineTest17 -- inline retransmission over two urgent octets",
            StreamTcpInlineTest17);
    UtRegisterTest("StreamTcpInlineTest18 -- inline rewrite between two urgent octets",
            StreamTcpInlineTest18);
    UtRegisterTest("StreamTcpInlineTest19 -- inline urgent pointer at a delivered octet",
            StreamTcpInlineTest19);
}
