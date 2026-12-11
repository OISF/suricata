/* Copyright (C) 2007-2021 Open Information Security Foundation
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
#include "../decode-events.h"
#include "../util-streaming-buffer.h"
#include "../util-print.h"
#include "../util-unittest.h"

struct TestReassembleRawCallbackData {
    const uint8_t *expect_data;
    const uint32_t expect_data_len;
};

static int TestReassembleRawCallback(
        void *cb_data, const uint8_t *data, const uint32_t data_len, const uint64_t offset)
{
    struct TestReassembleRawCallbackData *cb = cb_data;

    SCLogNotice("have %u expect %u", data_len, cb->expect_data_len);

    if (data_len == cb->expect_data_len &&
        memcmp(data, cb->expect_data, data_len) == 0) {
        return 1;
    } else {
        SCLogNotice("data mismatch. Expected:");
        PrintRawDataFp(stdout, cb->expect_data, cb->expect_data_len);
        SCLogNotice("Got:");
        PrintRawDataFp(stdout, data, data_len);
        return -1;
    }
}

static int TestReassembleRawValidate(TcpSession *ssn, Packet *p,
        const uint8_t *data, const uint32_t data_len)
{
    struct TestReassembleRawCallbackData cb = { data, data_len };
    uint64_t progress = 0;
    int r = StreamReassembleRaw(ssn, p, TestReassembleRawCallback, &cb, &progress, false);
    if (r == 1) {
        StreamReassembleRawUpdateProgress(ssn, p, progress);
    }
    SCLogNotice("r %d", r);
    return r;
}

#define RAWREASSEMBLY_START(isn)                \
    TcpReassemblyThreadCtx *ra_ctx = NULL;      \
    TcpSession ssn;                             \
    ThreadVars tv;                              \
    memset(&tv, 0, sizeof(tv));                 \
    Packet *p = NULL;                           \
    \
                                                \
    StreamTcpUTInit(&ra_ctx);                   \
    StreamTcpUTInitInline();                    \
    stream_config.reassembly_toserver_chunk_size = 9;   \
    stream_config.reassembly_toclient_chunk_size = 9;   \
    StreamTcpUTSetupSession(&ssn);              \
    StreamTcpUTSetupStream(&ssn.server, (isn)); \
    StreamTcpUTSetupStream(&ssn.client, (isn)); \
    ssn.server.last_ack = (isn) + 1;            \
    ssn.client.last_ack = (isn) + 1;            \
                                                \
    TcpStream *stream = &ssn.client;

#define RAWREASSEMBLY_END                       \
    StreamTcpUTClearSession(&ssn);              \
    StreamTcpUTDeinit(ra_ctx);                  \
    PASS

#define RAWREASSEMBLY_STEP(seq, seg, seglen, buf, buflen)                                          \
    p = PacketGetFromAlloc();                                                                      \
    FAIL_IF_NULL(p);                                                                               \
    {                                                                                              \
        SCLogNotice("SEQ %u block of %u", (seq), (seglen));                                        \
        p->flowflags = FLOW_PKT_TOSERVER;                                                          \
        TCPHdr tcphdr;                                                                             \
        memset(&tcphdr, 0, sizeof(tcphdr));                                                        \
        UTHSetTCPHdr(p, &tcphdr);                                                                  \
        tcphdr.th_seq = htonl((seq));                                                              \
        tcphdr.th_ack = htonl(10);                                                                 \
        p->payload_len = (seglen);                                                                 \
                                                                                                   \
        FAIL_IF(StreamTcpUTAddPayload(                                                             \
                        &tv, ra_ctx, &ssn, stream, (seq), (uint8_t *)(seg), (seglen)) != 0);       \
        p->flags |= PKT_STREAM_ADD;                                                                \
        FAIL_IF(!(TestReassembleRawValidate(&ssn, p, (uint8_t *)(buf), (buflen))));                \
    }                                                                                              \
    PacketFree(p);

#define RAWREASSEMBLY_STEP_WITH_PROGRESS(seq, seg, seglen, buf, buflen, lastack, progress) \
    stream->last_ack = (lastack);                               \
    RAWREASSEMBLY_STEP((seq),(seg),(seglen),(buf),(buflen));    \
    FAIL_IF(STREAM_RAW_PROGRESS(stream) != (progress));

static int StreamTcpReassembleRawTest01 (void)
{
    RAWREASSEMBLY_START(1);
    RAWREASSEMBLY_STEP(2, "AAA", 3, "AAA", 3);
    RAWREASSEMBLY_STEP(5, "BBB", 3, "AAABBB", 6);
    RAWREASSEMBLY_STEP(8, "CCC", 3, "AAABBBCCC", 9);
    RAWREASSEMBLY_END;
}

static int StreamTcpReassembleRawTest02 (void)
{
    RAWREASSEMBLY_START(1);
    RAWREASSEMBLY_STEP(2, "AAA", 3, "AAA", 3);
    RAWREASSEMBLY_STEP(5, "BBB", 3, "AAABBB", 6);
    RAWREASSEMBLY_STEP(11,"DDD", 3, "DDD", 3);
    RAWREASSEMBLY_STEP(8, "CCC", 3, "BBBCCCDDD", 9);
    RAWREASSEMBLY_END;
}

static int StreamTcpReassembleRawTest03 (void)
{
    RAWREASSEMBLY_START(1);
    RAWREASSEMBLY_STEP(2, "AAA", 3, "AAA", 3);
    RAWREASSEMBLY_STEP(11,"DDD", 3, "DDD", 3);
    RAWREASSEMBLY_STEP(8, "CCC", 3, "CCCDDD", 6);
    RAWREASSEMBLY_END;
}

static int StreamTcpReassembleRawTest04 (void)
{
    RAWREASSEMBLY_START(1);
    RAWREASSEMBLY_STEP(2, "AAAAA", 5, "AAAAA", 5);
    RAWREASSEMBLY_STEP(10,"CCCCC", 5, "CCCCC", 5);
    RAWREASSEMBLY_STEP(7, "BBB", 3, "AAABBBCCC", 9);
    RAWREASSEMBLY_END;
}

static int StreamTcpReassembleRawTest05 (void)
{
    RAWREASSEMBLY_START(1);
    RAWREASSEMBLY_STEP(2, "AAAAA", 5, "AAAAA", 5);
    RAWREASSEMBLY_STEP(10,"CCCCC", 5, "CCCCC", 5);
    RAWREASSEMBLY_STEP(2, "EEEEEEEEEEEEE", 13, "AAAAAEEECCCCC", 13);
    RAWREASSEMBLY_END;
}

static int StreamTcpReassembleRawTest06 (void)
{
    RAWREASSEMBLY_START(1);
    RAWREASSEMBLY_STEP(2, "AAAAA", 5, "AAAAA", 5);
    RAWREASSEMBLY_STEP(16,"CCCCC", 5, "CCCCC", 5);
    RAWREASSEMBLY_STEP(7, "BBBBBBBBB", 9, "ABBBBBBBBBC", 11);
    RAWREASSEMBLY_STEP(21,"DDDDDDDDDD",10,"CCCDDDDDDDDDD", 13);
    RAWREASSEMBLY_END;
}

static int StreamTcpReassembleRawTest07 (void)
{
    RAWREASSEMBLY_START(1);
    RAWREASSEMBLY_STEP(2, "AAAAAAA", 7, "AAAAAAA", 7);
    RAWREASSEMBLY_STEP(9, "BBBBBBB", 7, "AAABBBBBBB", 10);
    RAWREASSEMBLY_STEP(16,"C", 1, "ABBBBBBBC", 9);
    RAWREASSEMBLY_STEP(17,"DDDDDDDD",8,"BBCDDDDDDDD", 11);
    RAWREASSEMBLY_END;
}

static int StreamTcpReassembleRawTest08 (void)
{
    RAWREASSEMBLY_START(1);
    RAWREASSEMBLY_STEP_WITH_PROGRESS(2, "AAA", 3, "AAA", 3, 3, 3);
    RAWREASSEMBLY_STEP_WITH_PROGRESS(8, "CCC", 3, "CCC", 3, 3, 3);
    // segment lost, last_ack updated
    RAWREASSEMBLY_STEP_WITH_PROGRESS(11, "DDD", 3, "CCCDDD", 6, 8, 12);
    RAWREASSEMBLY_END;
}

/** \test urgent oob must drop the octet the urgent pointer aims at, not the
 *        segment tail
 */
static int StreamTcpReassembleUrgentTest01(void)
{
    TcpReassemblyThreadCtx *ra_ctx = NULL;
    TcpSession ssn;
    ThreadVars tv;
    memset(&tv, 0, sizeof(tv));

    StreamTcpUTInit(&ra_ctx);
    StreamTcpUTSetupSession(&ssn);
    StreamTcpUTSetupStream(&ssn.server, 0);
    StreamTcpUTSetupStream(&ssn.client, 0);
    ssn.client.os_policy = OS_POLICY_LAST;
    stream_config.reassembly_toserver_chunk_size = 9;
    stream_config.reassembly_toclient_chunk_size = 9;
    stream_config.urgent_policy = TCP_STREAM_URGENT_OOB;
    TcpStream *stream = &ssn.client;

    const uint8_t *d = NULL;
    uint32_t dl = 0;

    /* pointer on 'X', the third octet: a receiver hands "ABDE" up, so that is
     * what must come out of reassembly. */
    Packet *p =
            UTHBuildPacketReal((uint8_t *)"ABXDE", 5, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(1);
    p->l4.hdrs.tcph->th_flags |= TH_URG;
    p->l4.hdrs.tcph->th_urp = htons(3);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    StreamingBufferGetDataAtOffset(&stream->sb, &d, &dl, 0);
    FAIL_IF(dl < 4 || memcmp(d, "ABDE", 4) != 0);
    UTHFreePacket(p);

    /* the octets behind the out of band one stay in band, so the next segment
     * lands right after them */
    p = UTHBuildPacketReal((uint8_t *)"FG", 2, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(6);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    StreamingBufferGetDataAtOffset(&stream->sb, &d, &dl, 4);
    FAIL_IF(dl != 2 || memcmp(d, "FG", 2) != 0);
    /* one octet left the sequence space: that is the mapping of the wire */
    FAIL_IF(ssn.urg_offset_ts != 1);
    UTHFreePacket(p);

    StreamTcpUTClearSession(&ssn);
    StreamTcpUTDeinit(ra_ctx);
    PASS;
}

/** \test an urgent pointer on the last octet must keep dropping that octet
 */
static int StreamTcpReassembleUrgentTest02(void)
{
    TcpReassemblyThreadCtx *ra_ctx = NULL;
    TcpSession ssn;
    ThreadVars tv;
    memset(&tv, 0, sizeof(tv));

    StreamTcpUTInit(&ra_ctx);
    StreamTcpUTSetupSession(&ssn);
    StreamTcpUTSetupStream(&ssn.server, 0);
    StreamTcpUTSetupStream(&ssn.client, 0);
    ssn.client.os_policy = OS_POLICY_LAST;
    stream_config.reassembly_toserver_chunk_size = 9;
    stream_config.reassembly_toclient_chunk_size = 9;
    stream_config.urgent_policy = TCP_STREAM_URGENT_OOB;
    TcpStream *stream = &ssn.client;

    /* pointer on 'E', the last octet: the tail truncation is already the right
     * emulation here, so it must stay. */
    Packet *p =
            UTHBuildPacketReal((uint8_t *)"ABXDE", 5, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(1);
    p->l4.hdrs.tcph->th_flags |= TH_URG;
    p->l4.hdrs.tcph->th_urp = htons(5);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);

    const uint8_t *d = NULL;
    uint32_t dl = 0;
    StreamingBufferGetDataAtOffset(&stream->sb, &d, &dl, 0);
    FAIL_IF(dl != 4 || memcmp(d, "ABXD", 4) != 0);
    FAIL_IF(ssn.urg_offset_ts != 1);
    UTHFreePacket(p);

    StreamTcpUTClearSession(&ssn);
    StreamTcpUTDeinit(ra_ctx);
    PASS;
}

/** \test an octet held back at the limit that is out of band already
 *
 *  With the budget spent and oob-limit-policy gap, what is held back is the last
 *  octet of the range. When that one was taken aside by an earlier mark there is
 *  nothing left to hold, and counting it again loses an in band octet.
 */
static int StreamTcpReassembleUrgentTest03(void)
{
    TcpReassemblyThreadCtx *ra_ctx = NULL;
    TcpSession ssn;
    ThreadVars tv;
    memset(&tv, 0, sizeof(tv));

    StreamTcpUTInit(&ra_ctx);
    StreamTcpUTSetupSession(&ssn);
    StreamTcpUTSetupStream(&ssn.server, 0);
    StreamTcpUTSetupStream(&ssn.client, 0);
    ssn.client.os_policy = OS_POLICY_LAST;
    stream_config.reassembly_toserver_chunk_size = 9;
    stream_config.reassembly_toclient_chunk_size = 9;
    stream_config.urgent_policy = TCP_STREAM_URGENT_OOB;
    stream_config.urgent_oob_limit_policy = TCP_STREAM_URGENT_GAP;
    StreamTcpUTSetupStream(&ssn.client, 2);
    TcpStream *stream = &ssn.client;

    const uint8_t *d = NULL;
    uint32_t dl = 0;

    /* 'X' at sequence 6 goes out of band, so the stream holds "ABC" */
    Packet *p =
            UTHBuildPacketReal((uint8_t *)"ABCX", 4, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(3);
    p->l4.hdrs.tcph->th_flags |= TH_URG;
    p->l4.hdrs.tcph->th_urp = htons(4);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);
    StreamingBufferGetDataAtOffset(&stream->sb, &d, &dl, 0);
    FAIL_IF(dl != 3 || memcmp(d, "ABC", 3) != 0);

    /* the budget is spent, and a resend of the same range marks its first octet
     * urgent: the tail it would hold back is sequence 6, already out of band */
    ssn.urg_offset_ts = UINT16_MAX;
    p = UTHBuildPacketReal((uint8_t *)"ABCD", 4, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(3);
    p->l4.hdrs.tcph->th_flags |= TH_URG;
    p->l4.hdrs.tcph->th_urp = htons(1);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);
    StreamingBufferGetDataAtOffset(&stream->sb, &d, &dl, 0);
    FAIL_IF(dl != 3 || memcmp(d, "ABC", 3) != 0);

    StreamTcpUTClearSession(&ssn);
    StreamTcpUTDeinit(ra_ctx);
    PASS;
}

/** \brief one-octet urgent segment at \param seq, its octet out of band */
static Packet *UrgTestOobOctet(uint32_t seq)
{
    Packet *p = UTHBuildPacketReal((uint8_t *)"U", 1, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    if (p == NULL)
        return NULL;
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(seq);
    p->l4.hdrs.tcph->th_flags |= TH_URG;
    p->l4.hdrs.tcph->th_urp = htons(1);
    return p;
}

/** \test an insert that would move too many holes is refused
 *
 *  Descending octets all insert at the front of the sorted list, the costly
 *  order. Past the bound the limit policy applies; appends move nothing.
 */
static int StreamTcpReassembleUrgentInsertBoundTest(void)
{
    TcpReassemblyThreadCtx *ra_ctx = NULL;
    TcpSession ssn;
    ThreadVars tv;
    memset(&tv, 0, sizeof(tv));

    StreamTcpUTInit(&ra_ctx);
    StreamTcpUTSetupSession(&ssn);
    StreamTcpUTSetupStream(&ssn.server, 0);
    StreamTcpUTSetupStream(&ssn.client, 0);
    ssn.client.os_policy = OS_POLICY_LAST;
    stream_config.urgent_policy = TCP_STREAM_URGENT_OOB;
    stream_config.urgent_oob_limit_policy = TCP_STREAM_URGENT_DROP;
    TcpStream *stream = &ssn.client;

    const uint32_t n = TCP_STREAM_URGENT_HOLES_MOVE_MAX + 1;
    const uint32_t top = 1000 + n;
    for (uint32_t i = 0; i < n; i++) {
        Packet *p = UrgTestOobOctet(top - i);
        FAIL_IF_NULL(p);
        FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
        FAIL_IF(PacketCheckAction(p, ACTION_DROP));
        FAIL_IF(ENGINE_ISSET_EVENT(p, STREAM_REASSEMBLY_URGENT_OOB_LIMIT_REACHED));
        UTHFreePacket(p);
    }
    TcpUrgHoles *h = StreamTcpUrgStateGet(&ssn, STREAM_TOSERVER, false);
    FAIL_IF_NULL(h);
    FAIL_IF(h->holes != n);
    FAIL_IF(ssn.urg_offset_ts != n);

    /* below all of them: the limit policy, not another entry */
    Packet *p = UrgTestOobOctet(top - n);
    FAIL_IF_NULL(p);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    FAIL_IF_NOT(PacketCheckAction(p, ACTION_DROP));
    FAIL_IF_NOT(ENGINE_ISSET_EVENT(p, STREAM_REASSEMBLY_URGENT_OOB_LIMIT_REACHED));
    FAIL_IF(h->holes != n);
    FAIL_IF(ssn.urg_offset_ts != n);
    UTHFreePacket(p);

    /* above all of them: an append moves nothing */
    p = UrgTestOobOctet(top + 1);
    FAIL_IF_NULL(p);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    FAIL_IF(PacketCheckAction(p, ACTION_DROP));
    FAIL_IF(h->holes != n + 1);
    FAIL_IF(ssn.urg_offset_ts != n + 1);
    UTHFreePacket(p);

    StreamTcpUTClearSession(&ssn);
    StreamTcpUTDeinit(ra_ctx);
    PASS;
}

/** \test urgent state and list growth stay within stream.memcap
 *
 *  Room for the state, the first array and one more step of growth: the growth
 *  is checked for what it adds, so the list doubles once and then stops.
 */
static int StreamTcpReassembleUrgentMemcapTest(void)
{
    TcpReassemblyThreadCtx *ra_ctx = NULL;
    TcpSession ssn;
    ThreadVars tv;
    memset(&tv, 0, sizeof(tv));

    StreamTcpUTInit(&ra_ctx);
    StreamTcpUTSetupSession(&ssn);
    StreamTcpUTSetupStream(&ssn.server, 0);
    StreamTcpUTSetupStream(&ssn.client, 0);
    ssn.client.os_policy = OS_POLICY_LAST;
    stream_config.urgent_policy = TCP_STREAM_URGENT_OOB;
    stream_config.urgent_oob_limit_policy = TCP_STREAM_URGENT_DROP;
    TcpStream *stream = &ssn.client;
    const uint64_t memcap = StreamTcpGetMemcap();

    /* no room for the state: the octet stays in band */
    FAIL_IF(StreamTcpSetMemcap(StreamTcpMemuseCounter() + 1) != 1);
    Packet *p = UrgTestOobOctet(1000);
    FAIL_IF_NULL(p);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    FAIL_IF_NOT(ENGINE_ISSET_EVENT(p, STREAM_REASSEMBLY_URGENT_OOB_LIMIT_REACHED));
    FAIL_IF_NOT_NULL(StreamTcpUrgStateGet(&ssn, STREAM_TOSERVER, false));
    FAIL_IF(ssn.urg_offset_ts != 0);
    UTHFreePacket(p);

    const uint64_t step = TCP_STREAM_URGENT_HOLES_STEP * sizeof(uint32_t);
    FAIL_IF(StreamTcpSetMemcap(StreamTcpMemuseCounter() + sizeof(TcpExceptionState) +
                               sizeof(TcpUrgHoles) + 2 * step) != 1);
    for (uint32_t i = 0; i < 2 * TCP_STREAM_URGENT_HOLES_STEP + 1; i++) {
        p = UrgTestOobOctet(2000 + i);
        FAIL_IF_NULL(p);
        FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
        const bool over = i == 2 * TCP_STREAM_URGENT_HOLES_STEP;
        FAIL_IF(ENGINE_ISSET_EVENT(p, STREAM_REASSEMBLY_URGENT_OOB_LIMIT_REACHED) != over);
        UTHFreePacket(p);
    }
    TcpUrgHoles *h = StreamTcpUrgStateGet(&ssn, STREAM_TOSERVER, false);
    FAIL_IF_NULL(h);
    FAIL_IF(h->holes != 2 * TCP_STREAM_URGENT_HOLES_STEP);
    FAIL_IF(ssn.urg_offset_ts != 2 * TCP_STREAM_URGENT_HOLES_STEP);

    StreamTcpUTClearSession(&ssn);
    FAIL_IF(StreamTcpSetMemcap(memcap) != 1);
    StreamTcpUTDeinit(ra_ctx);
    PASS;
}

/** \test the holes of a range are inside it and ascending, or there are none */
static int StreamTcpReassembleUrgentHoleWindowTest(void)
{
    const uint32_t b = 0x10000000;
    uint32_t seq[2] = { b + 4, b + 0x40000002 };
    TcpUrgHoles h = { .holes = 2, .alloc = 2, .seq = seq };
    uint16_t n = 99;

    const uint32_t *w = StreamTcpUrgHoleWindow(&h, b, 8, &n);
    FAIL_IF_NULL(w);
    FAIL_IF_NOT(n == 1 && w[0] == b + 4);
    /* half the space away the bisect ends the range before its start */
    FAIL_IF_NOT_NULL(StreamTcpUrgHoleWindow(&h, b + 0xbffffff8, 1325, &n));
    FAIL_IF_NOT(n == 0);

    uint32_t unsorted[2] = { b + 5, b + 3 };
    h.seq = unsorted;
    n = 99;
    FAIL_IF_NOT_NULL(StreamTcpUrgHoleWindow(&h, b, 10, &n));
    FAIL_IF_NOT(n == 0);
    PASS;
}

/** \brief urgent hole state next to a 3WHS candidate in the same session
 *
 *  Both kinds of rare state share one list now, so this is the shape a union
 *  would have broken: the holes must keep mapping while a handshake candidate
 *  is queued, and the transition that drops the candidate must keep the holes.
 */
static int StreamTcpReassembleUrgentTest04(void)
{
    TcpReassemblyThreadCtx *ra_ctx = NULL;
    TcpSession ssn;
    ThreadVars tv;
    memset(&tv, 0, sizeof(tv));

    StreamTcpUTInit(&ra_ctx);
    StreamTcpUTSetupSession(&ssn);
    StreamTcpUTSetupStream(&ssn.server, 0);
    StreamTcpUTSetupStream(&ssn.client, 2);
    stream_config.urgent_policy = TCP_STREAM_URGENT_OOB;
    stream_config.urgent_oob_limit_policy = TCP_STREAM_URGENT_GAP;
    stream_config.reassembly_toserver_chunk_size = 9;
    TcpStream *stream = &ssn.client;

    /* a SYN/ACK candidate, as the 3WHS code would leave it */
    TcpExceptionState *hs = SCCalloc(1, sizeof(*hs));
    FAIL_IF_NULL(hs);
    hs->type = TCP_EXCEPTION_HANDSHAKE;
    hs->seq = 1000;
    hs->ack = 2000;
    ssn.exception = hs;
    ssn.hs_count = 1;
    StreamTcpIncrMemuse((uint64_t)sizeof(*hs)); /* what the queueing code would have done */

    const uint8_t *d = NULL;
    uint32_t dl = 0;

    /* 'X' at sequence 6 goes out of band, so the stream holds "ABC" */
    Packet *p =
            UTHBuildPacketReal((uint8_t *)"ABCX", 4, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(3);
    p->l4.hdrs.tcph->th_flags |= TH_URG;
    p->l4.hdrs.tcph->th_urp = htons(4);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);
    StreamingBufferGetDataAtOffset(&stream->sb, &d, &dl, 0);
    FAIL_IF(dl != 3 || memcmp(d, "ABC", 3) != 0);

    /* the hole state joined the list behind the candidate, and is not counted
     * against the handshake limit */
    FAIL_IF(ssn.exception != hs);
    FAIL_IF(hs->next == NULL);
    FAIL_IF(hs->next->type != TCP_EXCEPTION_URGENT);
    FAIL_IF(ssn.hs_count != 1);

    /* a resend that covers the hole still maps around it, candidate and all */
    p = UTHBuildPacketReal((uint8_t *)"ABCD", 4, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(3);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);
    StreamingBufferGetDataAtOffset(&stream->sb, &d, &dl, 0);
    FAIL_IF(dl != 3 || memcmp(d, "ABC", 3) != 0);
    FAIL_IF(hs->next == NULL || hs->next->type != TCP_EXCEPTION_URGENT);

    /* the transition out of the handshake drops the candidate, not the holes */
    StreamTcp3whsFreeCandidates(&ssn);
    FAIL_IF(ssn.exception == NULL);
    FAIL_IF(ssn.exception->type != TCP_EXCEPTION_URGENT);
    FAIL_IF(ssn.hs_count != 0);
    FAIL_IF_NULL(StreamTcpUrgStateGet(&ssn, STREAM_TOSERVER, false));
    FAIL_IF(StreamTcpUrgStateGet(&ssn, STREAM_TOCLIENT, false) != NULL);

    /* and the data behind the hole still lands where the endpoint has it */
    p = UTHBuildPacketReal((uint8_t *)"DEFG", 4, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(7);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);
    StreamingBufferGetDataAtOffset(&stream->sb, &d, &dl, 0);
    FAIL_IF(dl != 7 || memcmp(d, "ABCDEFG", 7) != 0);

    StreamTcpUTClearSession(&ssn);
    StreamTcpUTDeinit(ra_ctx);
    PASS;
}

/** \brief urgent state follows a flow direction reversal
 *
 *  FlowSwap() swaps the contents of ssn->server and ssn->client, so the data of a
 *  direction moves. The hole list and the totals are keyed by that direction, so
 *  they have to move with it, or a resend after the swap maps with the wrong
 *  number of holes. Midstream detection is what triggers this in the engine.
 */
static int StreamTcpReassembleUrgentTest05(void)
{
    TcpReassemblyThreadCtx *ra_ctx = NULL;
    TcpSession ssn;
    ThreadVars tv;
    Flow f;
    memset(&tv, 0, sizeof(tv));
    memset(&f, 0, sizeof(f));

    StreamTcpUTInit(&ra_ctx);
    StreamTcpUTSetupSession(&ssn);
    StreamTcpUTSetupStream(&ssn.server, 2);
    StreamTcpUTSetupStream(&ssn.client, 2);
    f.proto = IPPROTO_TCP;
    f.protoctx = &ssn;
    stream_config.urgent_policy = TCP_STREAM_URGENT_OOB;
    stream_config.urgent_oob_limit_policy = TCP_STREAM_URGENT_GAP;
    stream_config.reassembly_toclient_chunk_size = 9;

    const uint8_t *d = NULL;
    uint32_t dl = 0;

    /* 'X' at sequence 6 goes out of band, so the stream holds "ABC" */
    Packet *p =
            UTHBuildPacketReal((uint8_t *)"ABCX", 4, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->flow = &f;
    p->l4.hdrs.tcph->th_seq = htonl(3);
    p->l4.hdrs.tcph->th_flags |= TH_URG;
    p->l4.hdrs.tcph->th_urp = htons(4);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, &ssn.client, p) != 0);
    UTHFreePacket(p);
    FAIL_IF(ssn.urg_offset_ts != 1);

    /* the flow turns out to be reversed: the data moves to the other stream, and
     * so must the total and the node that records the hole */
    FlowSwap(&f);
    FAIL_IF(ssn.urg_offset_ts != 0 || ssn.urg_offset_tc != 1);
    FAIL_IF(StreamTcpUrgStateGet(&ssn, STREAM_TOCLIENT, false) == NULL);
    FAIL_IF(StreamTcpUrgStateGet(&ssn, STREAM_TOSERVER, false) != NULL);

    /* the same host's next segment reads as toclient now, and lands where the
     * endpoint has it, one lower than the wire says */
    p = UTHBuildPacketReal((uint8_t *)"DEFG", 4, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOCLIENT;
    p->flow = &f;
    p->l4.hdrs.tcph->th_seq = htonl(7);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, &ssn.server, p) != 0);
    UTHFreePacket(p);
    StreamingBufferGetDataAtOffset(&ssn.server.sb, &d, &dl, 0);
    FAIL_IF(dl != 7 || memcmp(d, "ABCDEFG", 7) != 0);

    /* and a resend that covers the hole still finds it */
    p = UTHBuildPacketReal((uint8_t *)"ABCD", 4, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOCLIENT;
    p->flow = &f;
    p->l4.hdrs.tcph->th_seq = htonl(3);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, &ssn.server, p) != 0);
    UTHFreePacket(p);
    StreamingBufferGetDataAtOffset(&ssn.server.sb, &d, &dl, 0);
    FAIL_IF(dl != 7 || memcmp(d, "ABCDEFG", 7) != 0);

    StreamTcpUTClearSession(&ssn);
    StreamTcpUTDeinit(ra_ctx);
    PASS;
}

/** \test an urgent pointer of 0 names the first octet, not the one before
 *
 *  Measured against a Linux receiver: tcp_check_urg() only decrements a non-zero
 *  pointer, so a URG packet with a pointer of 0 loses its first octet from the
 *  stream. Reading 0 as "no pointer" leaves that octet in band here instead.
 */
static int StreamTcpReassembleUrgentTest06(void)
{
    TcpReassemblyThreadCtx *ra_ctx = NULL;
    TcpSession ssn;
    ThreadVars tv;
    memset(&tv, 0, sizeof(tv));

    StreamTcpUTInit(&ra_ctx);
    StreamTcpUTSetupSession(&ssn);
    StreamTcpUTSetupStream(&ssn.server, 0);
    StreamTcpUTSetupStream(&ssn.client, 0);
    ssn.client.os_policy = OS_POLICY_LINUX;
    stream_config.reassembly_toserver_chunk_size = 9;
    stream_config.reassembly_toclient_chunk_size = 9;
    stream_config.urgent_policy = TCP_STREAM_URGENT_OOB;
    TcpStream *stream = &ssn.client;

    Packet *p = UTHBuildPacketReal(
            (uint8_t *)"GET /XX", 7, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(1);
    p->l4.hdrs.tcph->th_flags |= TH_URG;
    p->l4.hdrs.tcph->th_urp = htons(0);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);
    FAIL_IF(ssn.urg_offset_ts != 1);

    const uint8_t *d = NULL;
    uint32_t dl = 0;
    StreamingBufferGetDataAtOffset(&stream->sb, &d, &dl, 0);
    FAIL_IF(dl < 6 || memcmp(d, "ET /XX", 6) != 0);

    StreamTcpUTClearSession(&ssn);
    StreamTcpUTDeinit(ra_ctx);
    PASS;
}

/** \test BSD ignores an urgent pointer of 0: the octet stays in band */
static int StreamTcpReassembleUrgentZeroBsdTest(void)
{
    TcpReassemblyThreadCtx *ra_ctx = NULL;
    TcpSession ssn;
    ThreadVars tv;
    memset(&tv, 0, sizeof(tv));

    StreamTcpUTInit(&ra_ctx);
    StreamTcpUTSetupSession(&ssn);
    StreamTcpUTSetupStream(&ssn.server, 0);
    StreamTcpUTSetupStream(&ssn.client, 0);
    ssn.client.os_policy = OS_POLICY_BSD;
    stream_config.reassembly_toserver_chunk_size = 9;
    stream_config.reassembly_toclient_chunk_size = 9;
    stream_config.urgent_policy = TCP_STREAM_URGENT_OOB;
    TcpStream *stream = &ssn.client;

    Packet *p = UTHBuildPacketReal(
            (uint8_t *)"GET /XX", 7, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(1);
    p->l4.hdrs.tcph->th_flags |= TH_URG;
    p->l4.hdrs.tcph->th_urp = htons(0);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);
    FAIL_IF(ssn.urg_offset_ts != 0);

    const uint8_t *d = NULL;
    uint32_t dl = 0;
    StreamingBufferGetDataAtOffset(&stream->sb, &d, &dl, 0);
    FAIL_IF(dl < 7 || memcmp(d, "GET /XX", 7) != 0);

    StreamTcpUTClearSession(&ssn);
    StreamTcpUTDeinit(ra_ctx);
    PASS;
}

static bool UTHPacketHasEvent(const Packet *p, uint16_t event)
{
    for (uint8_t i = 0; i < p->events.cnt; i++) {
        if (p->events.events[i] == event)
            return true;
    }
    return false;
}

/** \brief is a segment of \param len stored at stream sequence \param seq
 *
 *  Data past a gap is held as a segment, not in the contiguous region, so the
 *  placement is what a buffer read cannot show.
 */
static bool UrgTestSegAt(TcpStream *stream, uint32_t seq, uint16_t len)
{
    TcpSegment *seg = NULL;
    RB_FOREACH(seg, TCPSEG, &stream->seg_tree)
    {
        if (seg->seq == seq && TCP_SEG_LEN(seg) == len)
            return true;
    }
    return false;
}

/** \test a pointer aimed beyond the segment is kept for the octet when it arrives
 *
 *  The pointer is a sequence, not an index into this packet. An endpoint takes the
 *  octet aside whenever it shows up, so a sensor that only looks at packets carrying
 *  URG keeps an octet the host never delivers in band: #9165 one octet further on.
 */
static int StreamTcpReassembleUrgentTest07(void)
{
    TcpReassemblyThreadCtx *ra_ctx = NULL;
    TcpSession ssn;
    ThreadVars tv;
    memset(&tv, 0, sizeof(tv));

    StreamTcpUTInit(&ra_ctx);
    StreamTcpUTSetupSession(&ssn);
    StreamTcpUTSetupStream(&ssn.server, 0);
    StreamTcpUTSetupStream(&ssn.client, 0);
    ssn.client.os_policy = OS_POLICY_LINUX;
    stream_config.reassembly_toserver_chunk_size = 9;
    stream_config.reassembly_toclient_chunk_size = 9;
    stream_config.urgent_policy = TCP_STREAM_URGENT_OOB;
    TcpStream *stream = &ssn.client;

    const uint8_t *d = NULL;
    uint32_t dl = 0;

    /* "GET /" with a pointer of 6: the octet it aims at is sequence 6, which is
     * not on the wire yet, so nothing may be taken aside here */
    Packet *p =
            UTHBuildPacketReal((uint8_t *)"GET /", 5, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(1);
    p->l4.hdrs.tcph->th_flags |= TH_URG;
    p->l4.hdrs.tcph->th_urp = htons(6);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);
    StreamingBufferGetDataAtOffset(&stream->sb, &d, &dl, 0);
    FAIL_IF(dl < 5 || memcmp(d, "GET /", 5) != 0);
    FAIL_IF(ssn.urg_offset_ts != 0);
    TcpUrgHoles *h = StreamTcpUrgStateGet(&ssn, STREAM_TOSERVER, false);
    FAIL_IF_NULL(h);
    FAIL_IF(!h->pending);
    FAIL_IF(h->pending_seq != 6);

    /* the promised octet arrives with no URG of its own: the host does not get it,
     * so "attack HTTP/1.1" is what follows "GET /" in the stream */
    p = UTHBuildPacketReal(
            (uint8_t *)"Xattack HTTP/1.1", 16, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(6);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);
    StreamingBufferGetDataAtOffset(&stream->sb, &d, &dl, 0);
    FAIL_IF(dl < 20 || memcmp(d, "GET /attack HTTP/1.1", 20) != 0);
    FAIL_IF(ssn.urg_offset_ts != 1);
    FAIL_IF(StreamTcpUrgStateGet(&ssn, STREAM_TOSERVER, false)->pending);

    StreamTcpUTClearSession(&ssn);
    StreamTcpUTDeinit(ra_ctx);
    PASS;
}

/** \brief "GET /at", then a URG ACK without data at \a seq whose pointer names
 *  sequence 9, then "tXack HTTP/1.1" with no URG; \retval the stream read */
static int UrgNoDataRun(
        uint8_t os_policy, uint32_t seq, uint32_t last_ack, const char *expect, uint16_t urg_total)
{
    TcpReassemblyThreadCtx *ra_ctx = NULL;
    TcpSession ssn;
    ThreadVars tv;
    Flow f;
    memset(&tv, 0, sizeof(tv));
    memset(&f, 0, sizeof(f));

    StreamTcpUTInit(&ra_ctx);
    StreamTcpUTSetupSession(&ssn);
    StreamTcpUTSetupStream(&ssn.server, 0);
    StreamTcpUTSetupStream(&ssn.client, 0);
    ssn.client.os_policy = os_policy;
    ssn.client.last_ack = last_ack;
    f.proto = IPPROTO_TCP;
    f.protoctx = &ssn;
    stream_config.reassembly_toserver_chunk_size = 9;
    stream_config.reassembly_toclient_chunk_size = 9;
    stream_config.urgent_policy = TCP_STREAM_URGENT_OOB;
    TcpStream *stream = &ssn.client;

    Packet *p = UTHBuildPacketReal(
            (uint8_t *)"GET /at", 7, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->flow = &f;
    p->l4.hdrs.tcph->th_seq = htonl(1);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);

    /* through the segment handler: a bare ACK never reaches HandleData() */
    p = UTHBuildPacketReal(NULL, 0, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->flow = &f;
    p->l4.hdrs.tcph->th_seq = htonl(seq);
    p->l4.hdrs.tcph->th_flags |= TH_URG;
    p->l4.hdrs.tcph->th_urp = htons((uint16_t)(10 - seq));
    FAIL_IF(StreamTcpReassembleHandleSegment(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);
    const TcpUrgHoles *h = StreamTcpUrgStateGet(&ssn, STREAM_TOSERVER, false);
    if (urg_total) {
        FAIL_IF(h == NULL || !h->pending || h->pending_seq != 9);
    } else {
        FAIL_IF(h != NULL && h->pending);
    }

    p = UTHBuildPacketReal(
            (uint8_t *)"tXack HTTP/1.1", 14, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->flow = &f;
    p->l4.hdrs.tcph->th_seq = htonl(8);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);
    FAIL_IF(ssn.urg_offset_ts != urg_total);

    const uint8_t *d = NULL;
    uint32_t dl = 0;
    const uint32_t len = (uint32_t)strlen(expect);
    StreamingBufferGetDataAtOffset(&stream->sb, &d, &dl, 0);
    FAIL_IF(dl != len || memcmp(d, expect, len) != 0);

    StreamTcpUTClearSession(&ssn);
    StreamTcpUTDeinit(ra_ctx);
    PASS;
}

/** \test Linux arms the pointer of a URG segment without data */
static int StreamTcpReassembleUrgentNoDataTest(void)
{
    return UrgNoDataRun(OS_POLICY_LINUX, 8, 0, "GET /attack HTTP/1.1", 1);
}

/** \test a keep-alive before the last ACK: Linux drops it, pointer unread */
static int StreamTcpReassembleUrgentKeepAliveTest(void)
{
    return UrgNoDataRun(OS_POLICY_LINUX, 7, 8, "GET /attXack HTTP/1.1", 0);
}

/** \test BSD takes only an octet in the segment, so a bare ACK names none */
static int StreamTcpReassembleUrgentNoDataBsdTest(void)
{
    return UrgNoDataRun(OS_POLICY_BSD, 8, 0, "GET /attXack HTTP/1.1", 0);
}

/** \test the pointer of the arriving packet is the marker, not an older promise
 *
 *  An endpoint holds one urgent marker, so a newer pointer replaces an older one
 *  whether or not the older octet ever arrived. The promised 'X' comes in band,
 *  and the first 'a' is what leaves the stream.
 */
static int StreamTcpReassembleUrgentTest08(void)
{
    TcpReassemblyThreadCtx *ra_ctx = NULL;
    TcpSession ssn;
    ThreadVars tv;
    memset(&tv, 0, sizeof(tv));

    StreamTcpUTInit(&ra_ctx);
    StreamTcpUTSetupSession(&ssn);
    StreamTcpUTSetupStream(&ssn.server, 0);
    StreamTcpUTSetupStream(&ssn.client, 0);
    ssn.client.os_policy = OS_POLICY_LINUX;
    stream_config.reassembly_toserver_chunk_size = 9;
    stream_config.reassembly_toclient_chunk_size = 9;
    stream_config.urgent_policy = TCP_STREAM_URGENT_OOB;
    TcpStream *stream = &ssn.client;

    Packet *p =
            UTHBuildPacketReal((uint8_t *)"GET /", 5, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(1);
    p->l4.hdrs.tcph->th_flags |= TH_URG;
    p->l4.hdrs.tcph->th_urp = htons(6);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);

    /* URG again, pointer 2 on a 7 octet segment: sequence 7, so 'X' at 6 stays in
     * band and the first 'a' goes out of band */
    p = UTHBuildPacketReal((uint8_t *)"Xattack", 7, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(6);
    p->l4.hdrs.tcph->th_flags |= TH_URG;
    p->l4.hdrs.tcph->th_urp = htons(2);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);

    const uint8_t *d = NULL;
    uint32_t dl = 0;
    StreamingBufferGetDataAtOffset(&stream->sb, &d, &dl, 0);
    FAIL_IF(dl < 11 || memcmp(d, "GET /Xttack", 11) != 0);
    FAIL_IF(ssn.urg_offset_ts != 1);
    FAIL_IF(StreamTcpUrgStateGet(&ssn, STREAM_TOSERVER, false)->pending);

    /* what follows lands one lower than the wire says */
    p = UTHBuildPacketReal((uint8_t *)" HTTP/1.1", 10, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(13);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);
    StreamingBufferGetDataAtOffset(&stream->sb, &d, &dl, 0);
    FAIL_IF(dl < 21 || memcmp(d, "GET /Xttack HTTP/1.1", 21) != 0);

    StreamTcpUTClearSession(&ssn);
    StreamTcpUTDeinit(ra_ctx);
    PASS;
}

/** \test a newer pointer beyond the segment replaces the promise before the
 *        promised octet is looked for: 'X' stays in band, 'Z' leaves the stream
 */
static int StreamTcpReassembleUrgentReplacePendingTest(void)
{
    TcpReassemblyThreadCtx *ra_ctx = NULL;
    TcpSession ssn;
    ThreadVars tv;
    memset(&tv, 0, sizeof(tv));

    StreamTcpUTInit(&ra_ctx);
    StreamTcpUTSetupSession(&ssn);
    StreamTcpUTSetupStream(&ssn.server, 0);
    StreamTcpUTSetupStream(&ssn.client, 0);
    ssn.client.os_policy = OS_POLICY_LINUX;
    stream_config.urgent_policy = TCP_STREAM_URGENT_OOB;
    TcpStream *stream = &ssn.client;

    /* the pointer names sequence 6, past "GET /" */
    Packet *p =
            UTHBuildPacketReal((uint8_t *)"GET /", 5, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(1);
    p->l4.hdrs.tcph->th_flags |= TH_URG;
    p->l4.hdrs.tcph->th_urp = htons(6);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);

    /* holds the promised 'X' at 6, but names 14, past its own end */
    p = UTHBuildPacketReal((uint8_t *)"Xattack", 7, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(6);
    p->l4.hdrs.tcph->th_flags |= TH_URG;
    p->l4.hdrs.tcph->th_urp = htons(9);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);

    FAIL_IF(ssn.urg_offset_ts != 0);
    const TcpUrgHoles *h = StreamTcpUrgStateGet(&ssn, STREAM_TOSERVER, false);
    FAIL_IF_NULL(h);
    FAIL_IF_NOT(h->pending && h->pending_seq == 14);

    p = UTHBuildPacketReal((uint8_t *)"!Z?", 3, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(13);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);

    const uint8_t *d = NULL;
    uint32_t dl = 0;
    StreamingBufferGetDataAtOffset(&stream->sb, &d, &dl, 0);
    FAIL_IF(dl != 14 || memcmp(d, "GET /Xattack!?", 14) != 0);
    FAIL_IF(ssn.urg_offset_ts != 1);

    StreamTcpUTClearSession(&ssn);
    StreamTcpUTDeinit(ra_ctx);
    PASS;
}

/** \test a promise is settled before the packet that lands above it is placed
 *
 *  The octet never has to arrive as data: what forces the answer is the first
 *  segment that would sit above it. Its stream position counts the octet taken
 *  aside below it, so the promise has to be settled on the way in, not when the
 *  octet shows up.
 */
static int StreamTcpReassembleUrgentTest09(void)
{
    TcpReassemblyThreadCtx *ra_ctx = NULL;
    TcpSession ssn;
    ThreadVars tv;
    memset(&tv, 0, sizeof(tv));

    StreamTcpUTInit(&ra_ctx);
    StreamTcpUTSetupSession(&ssn);
    StreamTcpUTSetupStream(&ssn.server, 0);
    StreamTcpUTSetupStream(&ssn.client, 0);
    ssn.client.os_policy = OS_POLICY_LINUX;
    stream_config.reassembly_toserver_chunk_size = 9;
    stream_config.reassembly_toclient_chunk_size = 9;
    stream_config.urgent_policy = TCP_STREAM_URGENT_OOB;
    TcpStream *stream = &ssn.client;

    /* "GET /" with a pointer of 6: the promise is sequence 6 */
    Packet *p =
            UTHBuildPacketReal((uint8_t *)"GET /", 5, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(1);
    p->l4.hdrs.tcph->th_flags |= TH_URG;
    p->l4.hdrs.tcph->th_urp = htons(6);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);
    FAIL_IF(ssn.urg_offset_ts != 0);

    /* out of order data at 8, and the octet at 6 never comes. The endpoint ends up
     * handing "GET /" and then this segment one octet lower than the wire says. */
    p = UTHBuildPacketReal((uint8_t *)"HTT", 3, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(8);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);
    FAIL_IF(ssn.urg_offset_ts != 1);
    FAIL_IF(StreamTcpUrgStateGet(&ssn, STREAM_TOSERVER, false)->pending);

    const uint8_t *d = NULL;
    uint32_t dl = 0;
    /* one below the wire sequence: the promise was settled before this range was
     * placed, which is the whole point of holding it */
    FAIL_IF(!UrgTestSegAt(stream, 7, 3));

    /* and the octet that fills the hole is not data, while the one behind it is */
    p = UTHBuildPacketReal((uint8_t *)"Xa", 2, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(6);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);
    StreamingBufferGetDataAtOffset(&stream->sb, &d, &dl, 0);
    FAIL_IF(dl < 9 || memcmp(d, "GET /aHTT", 9) != 0);
    FAIL_IF(ssn.urg_offset_ts != 1);

    StreamTcpUTClearSession(&ssn);
    StreamTcpUTDeinit(ra_ctx);
    PASS;
}

/** \test a pointer that names an octet the stream already holds cannot be promised
 *
 *  Measured against a Linux receiver: it arms the promise for such an octet, finds
 *  it cannot fetch it from what is queued, and hands the octet up as data. So the
 *  streams agree even though no promise stands, and the event is a marker rather
 *  than a divergence alarm; Test13 is the shape where they really differ.
 */
static int StreamTcpReassembleUrgentTest10(void)
{
    TcpReassemblyThreadCtx *ra_ctx = NULL;
    TcpSession ssn;
    ThreadVars tv;
    memset(&tv, 0, sizeof(tv));

    StreamTcpUTInit(&ra_ctx);
    StreamTcpUTSetupSession(&ssn);
    StreamTcpUTSetupStream(&ssn.server, 0);
    StreamTcpUTSetupStream(&ssn.client, 0);
    ssn.client.os_policy = OS_POLICY_LINUX;
    stream_config.reassembly_toserver_chunk_size = 9;
    stream_config.reassembly_toclient_chunk_size = 9;
    stream_config.urgent_policy = TCP_STREAM_URGENT_OOB;
    TcpStream *stream = &ssn.client;

    Packet *p =
            UTHBuildPacketReal((uint8_t *)"ABC", 3, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(1);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);

    /* out of order data at 8 is in place before any pointer names the octet at 9 */
    p = UTHBuildPacketReal((uint8_t *)"XYZ", 3, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(8);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);

    /* a resend at 4, with a pointer 6 in: sequence 9, which is the 'Y' held above */
    p = UTHBuildPacketReal((uint8_t *)"QQ", 2, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(4);
    p->l4.hdrs.tcph->th_flags |= TH_URG;
    p->l4.hdrs.tcph->th_urp = htons(6);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    FAIL_IF(!UTHPacketHasEvent(p, STREAM_REASSEMBLY_URGENT_OOB_NOT_KEPT));
    UTHFreePacket(p);

    /* so no promise stands, nothing shifts, and the octet stays in band */
    TcpUrgHoles *h = StreamTcpUrgStateGet(&ssn, STREAM_TOSERVER, false);
    FAIL_IF(h != NULL && h->pending);
    FAIL_IF(ssn.urg_offset_ts != 0);
    const uint8_t *d = NULL;
    uint32_t dl = 0;
    StreamingBufferGetDataAtOffset(&stream->sb, &d, &dl, 0);
    FAIL_IF(dl < 3 || memcmp(d, "ABC", 3) != 0);
    /* still where it was put before the promise was even armed: nothing shifted */
    FAIL_IF(!UrgTestSegAt(stream, 8, 3));

    StreamTcpUTClearSession(&ssn);
    StreamTcpUTDeinit(ra_ctx);
    PASS;
}

/** \test a pointer at or before a promise an earlier packet made is no pointer

 *  tcp_check_urg() keeps the promise it has and ignores a pointer that does not
 *  name a later octet, so the octet it aimed at stays in band while the promised
 *  one is still taken aside. Taking the new pointer at its word here would move
 *  the hole a sequence number down and shift the wrong octets.
 */
static int StreamTcpReassembleUrgentTest11(void)
{
    TcpReassemblyThreadCtx *ra_ctx = NULL;
    TcpSession ssn;
    ThreadVars tv;
    memset(&tv, 0, sizeof(tv));

    StreamTcpUTInit(&ra_ctx);
    StreamTcpUTSetupSession(&ssn);
    StreamTcpUTSetupStream(&ssn.server, 0);
    StreamTcpUTSetupStream(&ssn.client, 0);
    ssn.client.os_policy = OS_POLICY_LINUX;
    stream_config.reassembly_toserver_chunk_size = 9;
    stream_config.reassembly_toclient_chunk_size = 9;
    stream_config.urgent_policy = TCP_STREAM_URGENT_OOB;
    TcpStream *stream = &ssn.client;

    /* "GET /" with a pointer of 10: the promise is sequence 10, five octets out
     * of reach of this segment */
    Packet *p =
            UTHBuildPacketReal((uint8_t *)"GET /", 5, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(1);
    p->l4.hdrs.tcph->th_flags |= TH_URG;
    p->l4.hdrs.tcph->th_urp = htons(10);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);
    FAIL_IF(!StreamTcpUrgStateGet(&ssn, STREAM_TOSERVER, false)->pending);

    /* "abcdefgh" at 6, so the promise is the 'e' at 10, and a pointer of 4 naming
     * the 'd' at 9: earlier, so it does not count */
    p = UTHBuildPacketReal((uint8_t *)"abcdefgh", 8, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(6);
    p->l4.hdrs.tcph->th_flags |= TH_URG;
    p->l4.hdrs.tcph->th_urp = htons(4);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);
    FAIL_IF(StreamTcpUrgStateGet(&ssn, STREAM_TOSERVER, false)->pending);
    FAIL_IF(ssn.urg_offset_ts != 1);

    const uint8_t *d = NULL;
    uint32_t dl = 0;
    StreamingBufferGetDataAtOffset(&stream->sb, &d, &dl, 0);
    FAIL_IF(dl < 12 || memcmp(d, "GET /abcdfgh", 12) != 0);

    StreamTcpUTClearSession(&ssn);
    StreamTcpUTDeinit(ra_ctx);
    PASS;
}

/** \test a pointer naming the promised octet is ignored, and the promise settles
 *
 *  The Linux receiver sees a pointer at or before what it already promised and
 *  does not touch that promise; the octet is then taken aside by the packet that
 *  brings it, exactly as if no pointer came with it.
 */
static int StreamTcpReassembleUrgentTest12(void)
{
    TcpReassemblyThreadCtx *ra_ctx = NULL;
    TcpSession ssn;
    ThreadVars tv;
    memset(&tv, 0, sizeof(tv));

    StreamTcpUTInit(&ra_ctx);
    StreamTcpUTSetupSession(&ssn);
    StreamTcpUTSetupStream(&ssn.server, 0);
    StreamTcpUTSetupStream(&ssn.client, 0);
    ssn.client.os_policy = OS_POLICY_LINUX;
    stream_config.reassembly_toserver_chunk_size = 9;
    stream_config.reassembly_toclient_chunk_size = 9;
    stream_config.urgent_policy = TCP_STREAM_URGENT_OOB;
    TcpStream *stream = &ssn.client;

    Packet *p =
            UTHBuildPacketReal((uint8_t *)"GET /", 5, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(1);
    p->l4.hdrs.tcph->th_flags |= TH_URG;
    p->l4.hdrs.tcph->th_urp = htons(6);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);
    FAIL_IF(!StreamTcpUrgStateGet(&ssn, STREAM_TOSERVER, false)->pending);

    /* the promise is this segment's first octet, and the pointer says the same
     * octet: not after, so it counts for nothing */
    p = UTHBuildPacketReal((uint8_t *)"XPOST", 5, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(6);
    p->l4.hdrs.tcph->th_flags |= TH_URG;
    p->l4.hdrs.tcph->th_urp = htons(1);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);
    FAIL_IF(StreamTcpUrgStateGet(&ssn, STREAM_TOSERVER, false)->pending);
    FAIL_IF(ssn.urg_offset_ts != 1);

    const uint8_t *d = NULL;
    uint32_t dl = 0;
    StreamingBufferGetDataAtOffset(&stream->sb, &d, &dl, 0);
    FAIL_IF(dl < 9 || memcmp(d, "GET /POST", 9) != 0);

    StreamTcpUTClearSession(&ssn);
    StreamTcpUTDeinit(ra_ctx);
    PASS;
}

/** \test a promise naming a gap octet below stored out of order data
 *
 *  Measured against a Linux receiver, which arms this promise (its guard is the
 *  in-order edge, not the stored edge) and drops the octet when the gap fills. Here
 *  keeping it would renumber segments stored above it, so no promise stands and the
 *  octet goes in band: a real one-octet divergence, and the shape a follow-up needs
 *  stored-segment renumbering for. Pinned rather than hidden.
 */
static int StreamTcpReassembleUrgentTest13(void)
{
    TcpReassemblyThreadCtx *ra_ctx = NULL;
    TcpSession ssn;
    ThreadVars tv;
    memset(&tv, 0, sizeof(tv));

    StreamTcpUTInit(&ra_ctx);
    StreamTcpUTSetupSession(&ssn);
    StreamTcpUTSetupStream(&ssn.server, 0);
    StreamTcpUTSetupStream(&ssn.client, 0);
    ssn.client.os_policy = OS_POLICY_LINUX;
    stream_config.reassembly_toserver_chunk_size = 16;
    stream_config.reassembly_toclient_chunk_size = 16;
    stream_config.urgent_policy = TCP_STREAM_URGENT_OOB;
    TcpStream *stream = &ssn.client;

    Packet *p =
            UTHBuildPacketReal((uint8_t *)"ABCDEF", 6, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(1);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);

    /* stored above a gap: sequences 10 to 12, so the edge is 13 */
    p = UTHBuildPacketReal((uint8_t *)"XYZ", 3, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(10);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);
    FAIL_IF(!UrgTestSegAt(stream, 10, 3));

    /* "GH" at 7 with a pointer of 3: sequence 9, the one gap octet below XYZ */
    p = UTHBuildPacketReal((uint8_t *)"GH", 2, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(7);
    p->l4.hdrs.tcph->th_flags |= TH_URG;
    p->l4.hdrs.tcph->th_urp = htons(3);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);

    /* refused: no promise, the event says so, and XYZ stays where it was put */
    TcpUrgHoles *h = StreamTcpUrgStateGet(&ssn, STREAM_TOSERVER, false);
    FAIL_IF(h != NULL && h->pending);
    FAIL_IF(!UTHPacketHasEvent(p, STREAM_REASSEMBLY_URGENT_OOB_NOT_KEPT));
    UTHFreePacket(p);
    FAIL_IF(!UrgTestSegAt(stream, 10, 3));

    /* and the octet the endpoint drops arrives in band */
    p = UTHBuildPacketReal((uint8_t *)"i", 1, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(9);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);
    FAIL_IF(ssn.urg_offset_ts != 0);

    const uint8_t *d = NULL;
    uint32_t dl = 0;
    StreamingBufferGetDataAtOffset(&stream->sb, &d, &dl, 0);
    FAIL_IF(dl < 12 || memcmp(d, "ABCDEFGHiXYZ", 12) != 0);

    StreamTcpUTClearSession(&ssn);
    StreamTcpUTDeinit(ra_ctx);
    PASS;
}

/** \test an in-segment pointer at or below stored data cannot take an octet aside
 *
 *  Out of order data is already stored above the named octet, so a hole here
 *  would strand a gap that nothing can fill: stored segments do not move, and the
 *  stream would stop where the octet was removed. The same rule as a promise, so
 *  the octet goes in band and the event says the endpoint may not agree; the
 *  endpoint drops it, so the streams differ by that one octet.
 */
static int StreamTcpReassembleUrgentTest14(void)
{
    TcpReassemblyThreadCtx *ra_ctx = NULL;
    TcpSession ssn;
    ThreadVars tv;
    memset(&tv, 0, sizeof(tv));

    StreamTcpUTInit(&ra_ctx);
    StreamTcpUTSetupSession(&ssn);
    StreamTcpUTSetupStream(&ssn.server, 0);
    StreamTcpUTSetupStream(&ssn.client, 0);
    ssn.client.os_policy = OS_POLICY_LAST;
    stream_config.reassembly_toserver_chunk_size = 24;
    stream_config.reassembly_toclient_chunk_size = 24;
    stream_config.urgent_policy = TCP_STREAM_URGENT_OOB;
    TcpStream *stream = &ssn.client;

    Packet *p =
            UTHBuildPacketReal((uint8_t *)"ABCDEF", 6, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(1);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);

    p = UTHBuildPacketReal((uint8_t *)"XYZ", 3, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(11);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);
    FAIL_IF(!UrgTestSegAt(stream, 11, 3));

    /* "GHIJ" at 7 with a pointer of 4: the 'J' at 10, below the stored "XYZ" */
    p = UTHBuildPacketReal((uint8_t *)"GHIJ", 4, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(7);
    p->l4.hdrs.tcph->th_flags |= TH_URG;
    p->l4.hdrs.tcph->th_urp = htons(4);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    FAIL_IF(!UTHPacketHasEvent(p, STREAM_REASSEMBLY_URGENT_OOB_NOT_KEPT));
    UTHFreePacket(p);

    /* nothing shifted, and the stream is whole rather than stranded */
    FAIL_IF(ssn.urg_offset_ts != 0);
    FAIL_IF(!UrgTestSegAt(stream, 11, 3));
    const uint8_t *d = NULL;
    uint32_t dl = 0;
    StreamingBufferGetDataAtOffset(&stream->sb, &d, &dl, 0);
    FAIL_IF(dl < 13 || memcmp(d, "ABCDEFGHIJXYZ", 13) != 0);

    StreamTcpUTClearSession(&ssn);
    StreamTcpUTDeinit(ra_ctx);
    PASS;
}

/** \test a pointer naming the last stored octet makes no promise either */
static int StreamTcpReassembleUrgentTest15(void)
{
    TcpReassemblyThreadCtx *ra_ctx = NULL;
    TcpSession ssn;
    ThreadVars tv;
    memset(&tv, 0, sizeof(tv));

    StreamTcpUTInit(&ra_ctx);
    StreamTcpUTSetupSession(&ssn);
    StreamTcpUTSetupStream(&ssn.server, 0);
    StreamTcpUTSetupStream(&ssn.client, 0);
    ssn.client.os_policy = OS_POLICY_LINUX;
    stream_config.reassembly_toserver_chunk_size = 9;
    stream_config.reassembly_toclient_chunk_size = 9;
    stream_config.urgent_policy = TCP_STREAM_URGENT_OOB;
    TcpStream *stream = &ssn.client;

    Packet *p =
            UTHBuildPacketReal((uint8_t *)"ABC", 3, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(1);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);

    /* out of order, stored before any pointer names its 'Z' at 10 */
    p = UTHBuildPacketReal((uint8_t *)"XYZ", 3, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(8);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);

    /* pointer 7 from 4 names 10, beyond this segment */
    p = UTHBuildPacketReal((uint8_t *)"QQ", 2, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(4);
    p->l4.hdrs.tcph->th_flags |= TH_URG;
    p->l4.hdrs.tcph->th_urp = htons(7);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    FAIL_IF(!UTHPacketHasEvent(p, STREAM_REASSEMBLY_URGENT_OOB_NOT_KEPT));
    UTHFreePacket(p);

    TcpUrgHoles *h = StreamTcpUrgStateGet(&ssn, STREAM_TOSERVER, false);
    FAIL_IF(h != NULL && h->pending);
    FAIL_IF(ssn.urg_offset_ts != 0);
    const uint8_t *d = NULL;
    uint32_t dl = 0;
    StreamingBufferGetDataAtOffset(&stream->sb, &d, &dl, 0);
    FAIL_IF(dl < 3 || memcmp(d, "ABC", 3) != 0);
    FAIL_IF(!UrgTestSegAt(stream, 8, 3));

    StreamTcpUTClearSession(&ssn);
    StreamTcpUTDeinit(ra_ctx);
    PASS;
}

/** \test a retransmission whose pointer names an octet delivered in order: the
 *  endpoint ignores it, so the stored copy is not shifted under it */
static int StreamTcpReassembleUrgentDeliveredTest(void)
{
    TcpReassemblyThreadCtx *ra_ctx = NULL;
    TcpSession ssn;
    ThreadVars tv;
    memset(&tv, 0, sizeof(tv));

    StreamTcpUTInit(&ra_ctx);
    StreamTcpUTSetupSession(&ssn);
    StreamTcpUTSetupStream(&ssn.server, 0);
    StreamTcpUTSetupStream(&ssn.client, 0);
    ssn.client.os_policy = OS_POLICY_LINUX;
    stream_config.reassembly_toserver_chunk_size = 24;
    stream_config.reassembly_toclient_chunk_size = 24;
    stream_config.urgent_policy = TCP_STREAM_URGENT_OOB;
    TcpStream *stream = &ssn.client;

    Packet *p = UTHBuildPacketReal(
            (uint8_t *)"GET /ev", 7, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(1);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);

    /* the whole line again, the pointer on the 'T' at 3 */
    p = UTHBuildPacketReal(
            (uint8_t *)"GET /evil HTTP", 14, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(1);
    p->l4.hdrs.tcph->th_flags |= TH_URG;
    p->l4.hdrs.tcph->th_urp = htons(3);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    FAIL_IF(!UTHPacketHasEvent(p, STREAM_REASSEMBLY_URGENT_OOB_NOT_KEPT));
    UTHFreePacket(p);

    FAIL_IF(ssn.urg_offset_ts != 0);
    const uint8_t *d = NULL;
    uint32_t dl = 0;
    StreamingBufferGetDataAtOffset(&stream->sb, &d, &dl, 0);
    FAIL_IF(dl < 14 || memcmp(d, "GET /evil HTTP", 14) != 0);

    StreamTcpUTClearSession(&ssn);
    StreamTcpUTDeinit(ra_ctx);
    PASS;
}

/** \test BSD makes no promise for a pointer beyond the segment */
static int StreamTcpReassembleUrgentBeyondBsdTest(void)
{
    TcpReassemblyThreadCtx *ra_ctx = NULL;
    TcpSession ssn;
    ThreadVars tv;
    memset(&tv, 0, sizeof(tv));

    StreamTcpUTInit(&ra_ctx);
    StreamTcpUTSetupSession(&ssn);
    StreamTcpUTSetupStream(&ssn.server, 0);
    StreamTcpUTSetupStream(&ssn.client, 0);
    ssn.client.os_policy = OS_POLICY_BSD;
    stream_config.reassembly_toserver_chunk_size = 9;
    stream_config.reassembly_toclient_chunk_size = 9;
    stream_config.urgent_policy = TCP_STREAM_URGENT_OOB;
    TcpStream *stream = &ssn.client;

    Packet *p =
            UTHBuildPacketReal((uint8_t *)"GET /", 5, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(1);
    p->l4.hdrs.tcph->th_flags |= TH_URG;
    p->l4.hdrs.tcph->th_urp = htons(6);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);
    TcpUrgHoles *h = StreamTcpUrgStateGet(&ssn, STREAM_TOSERVER, false);
    FAIL_IF(h != NULL && h->pending);

    p = UTHBuildPacketReal(
            (uint8_t *)"Xattack HTTP/1.1", 16, IPPROTO_TCP, "1.1.1.1", "2.2.2.2", 1024, 80);
    FAIL_IF_NULL(p);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->l4.hdrs.tcph->th_seq = htonl(6);
    FAIL_IF(StreamTcpReassembleHandleSegmentHandleData(&tv, ra_ctx, &ssn, stream, p) != 0);
    UTHFreePacket(p);
    FAIL_IF(ssn.urg_offset_ts != 0);
    const uint8_t *d = NULL;
    uint32_t dl = 0;
    StreamingBufferGetDataAtOffset(&stream->sb, &d, &dl, 0);
    FAIL_IF(dl < 21 || memcmp(d, "GET /Xattack HTTP/1.1", 21) != 0);

    StreamTcpUTClearSession(&ssn);
    StreamTcpUTDeinit(ra_ctx);
    PASS;
}

static void StreamTcpReassembleUrgentRegisterTests(void)
{
    UtRegisterTest("StreamTcpReassembleUrgentTest01 -- urgent oob drops the pointed octet",
            StreamTcpReassembleUrgentTest01);
    UtRegisterTest("StreamTcpReassembleUrgentTest02 -- urgent oob on the last octet",
            StreamTcpReassembleUrgentTest02);
    UtRegisterTest("StreamTcpReassembleUrgentTest03 -- held octet already out of band",
            StreamTcpReassembleUrgentTest03);
    UtRegisterTest("StreamTcpReassembleUrgentInsertBoundTest -- holes an insert moves are bounded",
            StreamTcpReassembleUrgentInsertBoundTest);
    UtRegisterTest("StreamTcpReassembleUrgentHoleWindowTest -- holes in range and ascending",
            StreamTcpReassembleUrgentHoleWindowTest);
    UtRegisterTest("StreamTcpReassembleUrgentMemcapTest -- urgent state within the memcap",
            StreamTcpReassembleUrgentMemcapTest);
    UtRegisterTest("StreamTcpReassembleUrgentTest04 -- hole state beside a 3WHS candidate",
            StreamTcpReassembleUrgentTest04);
    UtRegisterTest("StreamTcpReassembleUrgentTest05 -- hole state follows a flow swap",
            StreamTcpReassembleUrgentTest05);
    UtRegisterTest("StreamTcpReassembleUrgentTest06 -- a pointer of 0 names the first octet",
            StreamTcpReassembleUrgentTest06);
    UtRegisterTest("StreamTcpReassembleUrgentZeroBsdTest -- BSD ignores a pointer of 0",
            StreamTcpReassembleUrgentZeroBsdTest);
    UtRegisterTest("StreamTcpReassembleUrgentTest07 -- pointer beyond the segment",
            StreamTcpReassembleUrgentTest07);
    UtRegisterTest("StreamTcpReassembleUrgentTest08 -- a newer pointer replaces a promise",
            StreamTcpReassembleUrgentTest08);
    UtRegisterTest("StreamTcpReassembleUrgentNoDataTest -- URG ACK without data, Linux",
            StreamTcpReassembleUrgentNoDataTest);
    UtRegisterTest("StreamTcpReassembleUrgentNoDataBsdTest -- URG ACK without data, BSD",
            StreamTcpReassembleUrgentNoDataBsdTest);
    UtRegisterTest("StreamTcpReassembleUrgentKeepAliveTest -- URG keep-alive before last ACK",
            StreamTcpReassembleUrgentKeepAliveTest);
    UtRegisterTest("StreamTcpReassembleUrgentReplacePendingTest -- a newer pointer beyond the "
                   "segment replaces the promise",
            StreamTcpReassembleUrgentReplacePendingTest);
    UtRegisterTest("StreamTcpReassembleUrgentTest09 -- a promise settles the segment above it",
            StreamTcpReassembleUrgentTest09);
    UtRegisterTest(
            "StreamTcpReassembleUrgentTest10 -- an octet the stream holds cannot be promised",
            StreamTcpReassembleUrgentTest10);
    UtRegisterTest("StreamTcpReassembleUrgentTest11 -- a pointer at or before a promise is ignored",
            StreamTcpReassembleUrgentTest11);
    UtRegisterTest("StreamTcpReassembleUrgentTest12 -- a pointer naming the promise settles it",
            StreamTcpReassembleUrgentTest12);
    UtRegisterTest("StreamTcpReassembleUrgentTest13 -- a gap promise below stored data is refused",
            StreamTcpReassembleUrgentTest13);
    UtRegisterTest("StreamTcpReassembleUrgentTest14 -- no hole at or below stored data",
            StreamTcpReassembleUrgentTest14);
    UtRegisterTest("StreamTcpReassembleUrgentTest15 -- no promise for the last stored octet",
            StreamTcpReassembleUrgentTest15);
    UtRegisterTest("StreamTcpReassembleUrgentDeliveredTest -- no hole in data delivered in order",
            StreamTcpReassembleUrgentDeliveredTest);
    UtRegisterTest("StreamTcpReassembleUrgentBeyondBsdTest -- BSD makes no promise beyond the data",
            StreamTcpReassembleUrgentBeyondBsdTest);
}

static void StreamTcpReassembleRawRegisterTests(void)
{
    UtRegisterTest("StreamTcpReassembleRawTest01",
                   StreamTcpReassembleRawTest01);
    UtRegisterTest("StreamTcpReassembleRawTest02",
                   StreamTcpReassembleRawTest02);
    UtRegisterTest("StreamTcpReassembleRawTest03",
                   StreamTcpReassembleRawTest03);
    UtRegisterTest("StreamTcpReassembleRawTest04",
                   StreamTcpReassembleRawTest04);
    UtRegisterTest("StreamTcpReassembleRawTest05",
                   StreamTcpReassembleRawTest05);
    UtRegisterTest("StreamTcpReassembleRawTest06",
                   StreamTcpReassembleRawTest06);
    UtRegisterTest("StreamTcpReassembleRawTest07",
                   StreamTcpReassembleRawTest07);
    UtRegisterTest("StreamTcpReassembleRawTest08",
                   StreamTcpReassembleRawTest08);
}
