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
#include "../util-streaming-buffer.h"
#include "../util-print.h"
#include "../util-unittest.h"
#include "../util-unittest-helper.h"

#define SET_ISN(stream, setseq)                                                                    \
    (stream)->isn = (setseq);                                                                      \
    (stream)->base_seq = (setseq) + 1

/**
 *  \test   Test the allocation of TCP session for a given packet from the
 *          ssn_pool.
 *
 *  \retval On success it returns 1 and on failure 0.
 */

static int StreamTcpTest01(void)
{
    StreamTcpThread stt;
    TCPHdr tcph;
    memset(&tcph, 0, sizeof(TCPHdr));
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    UTHSetTCPHdr(p, &tcph);
    Flow f;
    memset(&f, 0, sizeof(Flow));
    FLOW_INITIALIZE(&f);
    p->flow = &f;
    StreamTcpUTInit(&stt.ra_ctx);
    TcpSession *ssn = StreamTcpNewSession(NULL, &stt, p, 0);
    FAIL_IF_NULL(ssn);
    f.protoctx = ssn;
    FAIL_IF_NOT_NULL(f.alparser);
    FAIL_IF_NOT(ssn->state == 0);
    StreamTcpSessionClear(p->flow->protoctx);
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    PASS;
}

/**
 *  \test   Test the deallocation of TCP session for a given packet and return
 *          the memory back to ssn_pool and corresponding segments to segment
 *          pool.
 *
 *  \retval On success it returns 1 and on failure 0.
 */

static int StreamTcpTest02(void)
{
    Packet *p = PacketGetFromAlloc();
    FAIL_IF(unlikely(p == NULL));
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    uint8_t payload[4];
    TCPHdr tcph;
    PacketQueueNoLock pq;
    memset(&pq, 0, sizeof(pq));
    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));

    FLOW_INITIALIZE(&f);
    p->flow = &f;
    tcph.th_win = htons(5480);
    tcph.th_flags = TH_SYN;
    UTHSetTCPHdr(p, &tcph);
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpUTInit(&stt.ra_ctx);

    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    tcph.th_ack = htonl(1);
    tcph.th_flags = TH_SYN | TH_ACK;
    p->flowflags = FLOW_PKT_TOCLIENT;

    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    tcph.th_ack = htonl(1);
    tcph.th_seq = htonl(1);
    tcph.th_flags = TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;

    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    tcph.th_ack = htonl(1);
    tcph.th_seq = htonl(2);
    tcph.th_flags = TH_PUSH | TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpCreateTestPacket(payload, 0x41, 3, 4); /*AAA*/
    p->payload = payload;
    p->payload_len = 3;

    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    p->flowflags = FLOW_PKT_TOCLIENT;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    tcph.th_ack = htonl(1);
    tcph.th_seq = htonl(6);
    tcph.th_flags = TH_PUSH | TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpCreateTestPacket(payload, 0x42, 3, 4); /*BBB*/
    p->payload = payload;
    p->payload_len = 3;

    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    p->flowflags = FLOW_PKT_TOCLIENT;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    StreamTcpSessionClear(p->flow->protoctx);
    // StreamTcpUTClearSession(p->flow->protoctx);

    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    PASS;
}

/**
 *  \test   Test the setting up a TCP session when we missed the initial
 *          SYN packet of the session. The session is setup only if midstream
 *          sessions are allowed to setup.
 *
 *  \retval On success it returns 1 and on failure 0.
 */

static int StreamTcpTest03(void)
{
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    PacketQueueNoLock pq;
    memset(&pq, 0, sizeof(pq));
    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));
    FLOW_INITIALIZE(&f);
    p->flow = &f;

    StreamTcpUTInit(&stt.ra_ctx);

    tcph.th_win = htons(5480);
    tcph.th_seq = htonl(10);
    tcph.th_ack = htonl(20);
    tcph.th_flags = TH_SYN | TH_ACK;
    UTHSetTCPHdr(p, &tcph);
    int ret = 0;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_seq = htonl(20);
    tcph.th_ack = htonl(11);
    tcph.th_flags = TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_seq = htonl(19);
    tcph.th_ack = htonl(11);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOSERVER;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    if (!stream_config.midstream) {
        ret = 1;
        goto end;
    }
    if (((TcpSession *)(p->flow->protoctx))->state != TCP_ESTABLISHED)
        goto end;

    if (((TcpSession *)(p->flow->protoctx))->client.next_seq != 20 &&
            ((TcpSession *)(p->flow->protoctx))->server.next_seq != 11)
        goto end;

    StreamTcpSessionClear(p->flow->protoctx);

    ret = 1;
end:
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    return ret;
}

/**
 *  \test   Test the setting up a TCP session when we missed the initial
 *          SYN/ACK packet of the session. The session is setup only if
 *          midstream sessions are allowed to setup.
 *
 *  \retval On success it returns 1 and on failure 0.
 */

static int StreamTcpTest04(void)
{
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    PacketQueueNoLock pq;
    memset(&pq, 0, sizeof(pq));
    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));
    FLOW_INITIALIZE(&f);
    p->flow = &f;

    StreamTcpUTInit(&stt.ra_ctx);

    tcph.th_win = htons(5480);
    tcph.th_seq = htonl(10);
    tcph.th_ack = htonl(20);
    tcph.th_flags = TH_ACK;
    UTHSetTCPHdr(p, &tcph);

    int ret = 0;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_seq = htonl(9);
    tcph.th_ack = htonl(19);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOSERVER;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    if (!stream_config.midstream) {
        ret = 1;
        goto end;
    }
    if (((TcpSession *)(p->flow->protoctx))->state != TCP_ESTABLISHED)
        goto end;

    if (((TcpSession *)(p->flow->protoctx))->client.next_seq != 10 &&
            ((TcpSession *)(p->flow->protoctx))->server.next_seq != 20)
        goto end;

    StreamTcpSessionClear(p->flow->protoctx);

    ret = 1;
end:
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    return ret;
}

/**
 *  \test   Test the setting up a TCP session when we missed the initial
 *          3WHS packet of the session. The session is setup only if
 *          midstream sessions are allowed to setup.
 *
 *  \retval On success it returns 1 and on failure 0.
 */

static int StreamTcpTest05(void)
{
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    uint8_t payload[4];
    PacketQueueNoLock pq;
    memset(&pq, 0, sizeof(PacketQueueNoLock));
    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));
    FLOW_INITIALIZE(&f);
    p->flow = &f;
    int ret = 0;

    StreamTcpUTInit(&stt.ra_ctx);
    tcph.th_win = htons(5480);
    tcph.th_seq = htonl(10);
    tcph.th_ack = htonl(20);
    tcph.th_flags = TH_ACK | TH_PUSH;
    UTHSetTCPHdr(p, &tcph);

    StreamTcpCreateTestPacket(payload, 0x41, 3, 4); /*AAA*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_seq = htonl(20);
    tcph.th_ack = htonl(13);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOCLIENT;

    StreamTcpCreateTestPacket(payload, 0x42, 3, 4); /*BBB*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_seq = htonl(13);
    tcph.th_ack = htonl(23);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpCreateTestPacket(payload, 0x43, 3, 4); /*CCC*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_seq = htonl(19);
    tcph.th_ack = htonl(16);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOCLIENT;

    StreamTcpCreateTestPacket(payload, 0x44, 3, 4); /*DDD*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    if (!stream_config.midstream) {
        ret = 1;
        goto end;
    }
    if (((TcpSession *)(p->flow->protoctx))->state != TCP_ESTABLISHED)
        goto end;

    if (((TcpSession *)(p->flow->protoctx))->client.next_seq != 16 &&
            ((TcpSession *)(p->flow->protoctx))->server.next_seq != 23)
        goto end;

    StreamTcpSessionClear(p->flow->protoctx);

    ret = 1;
end:
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    return ret;
}

/**
 *  \test   Test the setting up a TCP session when we have seen only the
 *          FIN, RST packets packet of the session. The session is setup only if
 *          midstream sessions are allowed to setup.
 *
 *  \retval On success it returns 1 and on failure 0.
 */

static int StreamTcpTest06(void)
{
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    Flow f;
    TcpSession ssn;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    PacketQueueNoLock pq;
    memset(&pq, 0, sizeof(PacketQueueNoLock));
    memset(&f, 0, sizeof(Flow));
    memset(&ssn, 0, sizeof(TcpSession));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));
    FLOW_INITIALIZE(&f);
    p->flow = &f;
    int ret = 0;

    StreamTcpUTInit(&stt.ra_ctx);

    tcph.th_flags = TH_FIN;
    UTHSetTCPHdr(p, &tcph);

    /* StreamTcpPacket returns -1 on unsolicited FIN */
    if (StreamTcpPacket(&tv, p, &stt, &pq) != -1) {
        printf("StreamTcpPacket failed: ");
        goto end;
    }

    if (((TcpSession *)(p->flow->protoctx)) != NULL) {
        printf("we have a ssn while we shouldn't: ");
        goto end;
    }

    tcph.th_flags = TH_RST;
    /* StreamTcpPacket returns -1 on unsolicited RST */
    if (StreamTcpPacket(&tv, p, &stt, &pq) != -1) {
        printf("StreamTcpPacket failed (2): ");
        goto end;
    }

    if (((TcpSession *)(p->flow->protoctx)) != NULL) {
        printf("we have a ssn while we shouldn't (2): ");
        goto end;
    }

    ret = 1;
end:
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    return ret;
}

/**
 *  \test   Test the working on PAWS. The packet will be dropped by stream, as
 *          its timestamp is old, although the segment is in the window.
 */

static int StreamTcpTest07(void)
{
    Packet *p = PacketGetFromAlloc();
    FAIL_IF(unlikely(p == NULL));
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    uint8_t payload[1] = { 0x42 };
    PacketQueueNoLock pq;

    memset(&pq, 0, sizeof(PacketQueueNoLock));
    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));

    FLOW_INITIALIZE(&f);
    p->flow = &f;

    StreamTcpUTInit(&stt.ra_ctx);
    stream_config.midstream = true;

    tcph.th_win = htons(5480);
    tcph.th_seq = htonl(10);
    tcph.th_ack = htonl(20);
    tcph.th_flags = TH_ACK | TH_PUSH;
    UTHSetTCPHdr(p, &tcph);

    p->l4.vars.tcp.ts_set = true;
    p->l4.vars.tcp.ts_val = 10;
    p->l4.vars.tcp.ts_ecr = 11;

    p->payload = payload;
    p->payload_len = 1;

    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    tcph.th_seq = htonl(11);
    tcph.th_ack = htonl(23);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOSERVER;

    p->l4.vars.tcp.ts_val = 2;

    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) != -1);

    FAIL_IF(((TcpSession *)(p->flow->protoctx))->client.next_seq != 11);

    StreamTcpSessionClear(p->flow->protoctx);
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    PASS;
}

/**
 *  \test   Test the working on PAWS. The packet will be accepted by engine as
 *          the timestamp is valid and it is in window.
 */

static int StreamTcpTest08(void)
{
    Packet *p = PacketGetFromAlloc();
    FAIL_IF(unlikely(p == NULL));
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    uint8_t payload[1] = { 0x42 };

    PacketQueueNoLock pq;
    memset(&pq, 0, sizeof(PacketQueueNoLock));
    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));

    FLOW_INITIALIZE(&f);
    p->flow = &f;

    StreamTcpUTInit(&stt.ra_ctx);
    stream_config.midstream = true;

    tcph.th_win = htons(5480);
    tcph.th_seq = htonl(10);
    tcph.th_ack = htonl(20);
    tcph.th_flags = TH_ACK | TH_PUSH;
    UTHSetTCPHdr(p, &tcph);

    p->l4.vars.tcp.ts_set = true;
    p->l4.vars.tcp.ts_val = 10;
    p->l4.vars.tcp.ts_ecr = 11;

    p->payload = payload;
    p->payload_len = 1;

    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    tcph.th_seq = htonl(11);
    tcph.th_ack = htonl(20);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOSERVER;

    p->l4.vars.tcp.ts_val = 12;

    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    FAIL_IF(((TcpSession *)(p->flow->protoctx))->client.next_seq != 12);

    StreamTcpSessionClear(p->flow->protoctx);

    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    PASS;
}

/**
 *  \test   Test the working of No stream reassembly flag. The stream will not
 *          reassemble the segment if the flag is set.
 */

static int StreamTcpTest09(void)
{
    Packet *p = PacketGetFromAlloc();
    FAIL_IF(unlikely(p == NULL));
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    uint8_t payload[1] = { 0x42 };

    PacketQueueNoLock pq;
    memset(&pq, 0, sizeof(PacketQueueNoLock));
    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));

    FLOW_INITIALIZE(&f);
    p->flow = &f;

    StreamTcpUTInit(&stt.ra_ctx);
    stream_config.midstream = true;

    tcph.th_win = htons(5480);
    tcph.th_seq = htonl(10);
    tcph.th_ack = htonl(20);
    tcph.th_flags = TH_ACK | TH_PUSH;
    UTHSetTCPHdr(p, &tcph);

    p->payload = payload;
    p->payload_len = 1;

    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    tcph.th_seq = htonl(12);
    tcph.th_ack = htonl(23);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOSERVER;

    FAIL_IF(p->flow->protoctx == NULL);

    StreamTcpSetSessionNoReassemblyFlag(((TcpSession *)(p->flow->protoctx)), 0);

    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    tcph.th_seq = htonl(11);
    tcph.th_ack = htonl(23);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOSERVER;

    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    TcpSession *ssn = p->flow->protoctx;
    FAIL_IF_NULL(ssn);
    TcpSegment *seg = RB_MIN(TCPSEG, &ssn->client.seg_tree);
    FAIL_IF_NULL(seg);
    FAIL_IF(TCPSEG_RB_NEXT(seg) != NULL);

    StreamTcpSessionClear(p->flow->protoctx);
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    PASS;
}

/**
 *  \test   Test the setting up a TCP session when we are seeing asynchronous
 *          stream, while we see all the packets in that stream from start.
 */

static int StreamTcpTest10(void)
{
    Packet *p = PacketGetFromAlloc();
    FAIL_IF(unlikely(p == NULL));
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    uint8_t payload[4];
    PacketQueueNoLock pq;
    memset(&pq, 0, sizeof(PacketQueueNoLock));
    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));
    FLOW_INITIALIZE(&f);
    p->flow = &f;

    StreamTcpUTInit(&stt.ra_ctx);
    stream_config.async_oneside = true;

    tcph.th_win = htons(5480);
    tcph.th_seq = htonl(10);
    tcph.th_ack = 0;
    tcph.th_flags = TH_SYN;
    UTHSetTCPHdr(p, &tcph);

    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    tcph.th_seq = htonl(11);
    tcph.th_ack = htonl(11);
    tcph.th_flags = TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;

    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    tcph.th_seq = htonl(11);
    tcph.th_ack = htonl(11);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpCreateTestPacket(payload, 0x42, 3, 4); /*BBB*/
    p->payload = payload;
    p->payload_len = 3;

    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    tcph.th_seq = htonl(6);
    tcph.th_ack = htonl(11);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpCreateTestPacket(payload, 0x42, 3, 4); /*BBB*/
    p->payload = payload;
    p->payload_len = 3;

    /* spurious retransmission */
    FAIL_IF_NOT(StreamTcpPacket(&tv, p, &stt, &pq) == 0);

    FAIL_IF(((TcpSession *)(p->flow->protoctx))->state != TCP_ESTABLISHED);

    FAIL_IF(!(((TcpSession *)(p->flow->protoctx))->flags & STREAMTCP_FLAG_ASYNC));

    FAIL_IF(((TcpSession *)(p->flow->protoctx))->client.last_ack != 6 &&
            ((TcpSession *)(p->flow->protoctx))->server.next_seq != 11);

    StreamTcpSessionClear(p->flow->protoctx);

    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    PASS;
}

/**
 *  \test   Test the setting up a TCP session when we are seeing asynchronous
 *          stream, while we missed the SYN packet of that stream.
 */

static int StreamTcpTest11(void)
{
    Packet *p = PacketGetFromAlloc();
    FAIL_IF(unlikely(p == NULL));
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    uint8_t payload[4];
    PacketQueueNoLock pq;
    memset(&pq, 0, sizeof(PacketQueueNoLock));
    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));
    FLOW_INITIALIZE(&f);
    p->flow = &f;

    StreamTcpUTInit(&stt.ra_ctx);
    stream_config.async_oneside = true;

    tcph.th_win = htons(5480);
    tcph.th_seq = htonl(10);
    tcph.th_ack = htonl(1);
    tcph.th_flags = TH_SYN | TH_ACK;
    UTHSetTCPHdr(p, &tcph);

    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    tcph.th_seq = htonl(11);
    tcph.th_ack = htonl(1);
    tcph.th_flags = TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;

    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    tcph.th_seq = htonl(11);
    tcph.th_ack = htonl(1);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpCreateTestPacket(payload, 0x42, 3, 4); /*BBB*/
    p->payload = payload;
    p->payload_len = 3;

    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    tcph.th_seq = htonl(2);
    tcph.th_ack = htonl(1);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpCreateTestPacket(payload, 0x42, 3, 4); /*BBB*/
    p->payload = payload;
    p->payload_len = 3;

    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    TcpSession *ssn = p->flow->protoctx;
    FAIL_IF((ssn->flags & STREAMTCP_FLAG_ASYNC) == 0);
    FAIL_IF(ssn->state != TCP_ESTABLISHED);

    FAIL_IF(ssn->server.last_ack != 11);
    FAIL_IF(ssn->client.next_seq != 14);

    StreamTcpSessionClear(p->flow->protoctx);
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    PASS;
}

/**
 *  \test   Test the setting up a TCP session when we are seeing asynchronous
 *          stream, while we missed the SYN and SYN/ACK packets in that stream.
 *
 *  \retval On success it returns 1 and on failure 0.
 */

static int StreamTcpTest12(void)
{
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    uint8_t payload[4];
    PacketQueueNoLock pq;
    memset(&pq, 0, sizeof(PacketQueueNoLock));
    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));
    FLOW_INITIALIZE(&f);
    p->flow = &f;

    StreamTcpUTInit(&stt.ra_ctx);

    tcph.th_win = htons(5480);
    tcph.th_seq = htonl(10);
    tcph.th_ack = htonl(11);
    tcph.th_flags = TH_ACK;
    UTHSetTCPHdr(p, &tcph);
    int ret = 0;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_seq = htonl(10);
    tcph.th_ack = htonl(11);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpCreateTestPacket(payload, 0x42, 3, 4); /*BBB*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_seq = htonl(6);
    tcph.th_ack = htonl(11);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpCreateTestPacket(payload, 0x42, 3, 4); /*BBB*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    if (!stream_config.async_oneside) {
        ret = 1;
        goto end;
    }

    if (!(((TcpSession *)(p->flow->protoctx))->flags & STREAMTCP_FLAG_ASYNC)) {
        printf("failed in setting asynchronous session\n");
        goto end;
    }

    if (((TcpSession *)(p->flow->protoctx))->state != TCP_ESTABLISHED) {
        printf("failed in setting state\n");
        goto end;
    }

    if (((TcpSession *)(p->flow->protoctx))->client.last_ack != 6 &&
            ((TcpSession *)(p->flow->protoctx))->server.next_seq != 11) {
        printf("failed in seq %" PRIu32 " match\n",
                ((TcpSession *)(p->flow->protoctx))->client.last_ack);
        goto end;
    }

    StreamTcpSessionClear(p->flow->protoctx);

    ret = 1;
end:
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    return ret;
}

/**
 *  \test   Test the setting up a TCP session when we are seeing asynchronous
 *          stream, while we missed the SYN and SYN/ACK packets in that stream.
 *          Later, we start to receive the packet from other end stream too.
 *
 *  \retval On success it returns 1 and on failure 0.
 */

static int StreamTcpTest13(void)
{
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    uint8_t payload[4];
    PacketQueueNoLock pq;
    memset(&pq, 0, sizeof(PacketQueueNoLock));
    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));
    FLOW_INITIALIZE(&f);
    p->flow = &f;

    StreamTcpUTInit(&stt.ra_ctx);

    tcph.th_win = htons(5480);
    tcph.th_seq = htonl(10);
    tcph.th_ack = htonl(11);
    tcph.th_flags = TH_ACK;
    UTHSetTCPHdr(p, &tcph);
    int ret = 0;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_seq = htonl(10);
    tcph.th_ack = htonl(11);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpCreateTestPacket(payload, 0x42, 3, 4); /*BBB*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_seq = htonl(6);
    tcph.th_ack = htonl(11);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpCreateTestPacket(payload, 0x42, 3, 4); /*BBB*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    if (!stream_config.async_oneside) {
        ret = 1;
        goto end;
    }

    if (!(((TcpSession *)(p->flow->protoctx))->flags & STREAMTCP_FLAG_ASYNC)) {
        printf("failed in setting asynchronous session\n");
        goto end;
    }

    if (((TcpSession *)(p->flow->protoctx))->state != TCP_ESTABLISHED) {
        printf("failed in setting state\n");
        goto end;
    }

    tcph.th_seq = htonl(11);
    tcph.th_ack = htonl(9);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOCLIENT;

    StreamTcpCreateTestPacket(payload, 0x42, 3, 4); /*BBB*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    if (((TcpSession *)(p->flow->protoctx))->client.last_ack != 9 &&
            ((TcpSession *)(p->flow->protoctx))->server.next_seq != 14) {
        printf("failed in seq %" PRIu32 " match\n",
                ((TcpSession *)(p->flow->protoctx))->client.last_ack);
        goto end;
    }

    StreamTcpSessionPktFree(p);

    ret = 1;
end:
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    return ret;
}

/* Dummy conf string to setup the OS policy for unit testing */
static const char *dummy_conf_string = "%YAML 1.1\n"
                                       "---\n"
                                       "\n"
                                       "default-log-dir: /var/log/eidps\n"
                                       "\n"
                                       "logging:\n"
                                       "\n"
                                       "  default-log-level: debug\n"
                                       "\n"
                                       "  default-format: \"<%t> - <%l>\"\n"
                                       "\n"
                                       "  default-startup-message: Your IDS has started.\n"
                                       "\n"
                                       "  default-output-filter:\n"
                                       "\n"
                                       "host-os-policy:\n"
                                       "\n"
                                       " windows: 192.168.0.1\n"
                                       "\n"
                                       " linux: 192.168.0.2\n"
                                       "\n";
/* Dummy conf string to setup the OS policy for unit testing */
static const char *dummy_conf_string1 = "%YAML 1.1\n"
                                        "---\n"
                                        "\n"
                                        "default-log-dir: /var/log/eidps\n"
                                        "\n"
                                        "logging:\n"
                                        "\n"
                                        "  default-log-level: debug\n"
                                        "\n"
                                        "  default-format: \"<%t> - <%l>\"\n"
                                        "\n"
                                        "  default-startup-message: Your IDS has started.\n"
                                        "\n"
                                        "  default-output-filter:\n"
                                        "\n"
                                        "host-os-policy:\n"
                                        "\n"
                                        " windows: 192.168.0.0/24,"
                                        "192.168.1.1\n"
                                        "\n"
                                        " linux: 192.168.1.0/24,"
                                        "192.168.0.1\n"
                                        "\n";

/**
 *  \brief  Function to parse the dummy conf string and get the value of IP
 *          address for the corresponding OS policy type.
 *
 *  \param  conf_val_name   Name of the OS policy type
 *  \retval returns IP address as string on success and NULL on failure
 */
static const char *StreamTcpParseOSPolicy(char *conf_var_name)
{
    SCEnter();
    char conf_var_type_name[15] = "host-os-policy";
    char *conf_var_full_name = NULL;
    const char *conf_var_value = NULL;

    if (conf_var_name == NULL)
        goto end;

    /* the + 2 is for the '.' and the string termination character '\0' */
    conf_var_full_name = (char *)SCMalloc(strlen(conf_var_type_name) + strlen(conf_var_name) + 2);
    if (conf_var_full_name == NULL)
        goto end;

    if (snprintf(conf_var_full_name, strlen(conf_var_type_name) + strlen(conf_var_name) + 2,
                "%s.%s", conf_var_type_name, conf_var_name) < 0) {
        SCLogError("Error in making the conf full name");
        goto end;
    }

    if (SCConfGetNonNull(conf_var_full_name, &conf_var_value) != 1) {
        SCLogError("Error in getting conf value for conf name %s", conf_var_full_name);
        goto end;
    }

    SCLogDebug("Value obtained from the yaml conf file, for the var "
               "\"%s\" is \"%s\"",
            conf_var_name, conf_var_value);

end:
    if (conf_var_full_name != NULL)
        SCFree(conf_var_full_name);
    SCReturnCharPtr(conf_var_value);
}
/**
 *  \test   Test the setting up a OS policy. Te OS policy values are defined in
 *          the config string "dummy_conf_string"
 *
 *  \retval On success it returns 1 and on failure 0
 */

static int StreamTcpTest14(void)
{
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    uint8_t payload[4];
    struct in_addr addr;
    IPV4Hdr ipv4h;
    char os_policy_name[10] = "windows";
    const char *ip_addr;
    PacketQueueNoLock pq;
    memset(&pq, 0, sizeof(PacketQueueNoLock));

    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));
    memset(&addr, 0, sizeof(addr));
    memset(&ipv4h, 0, sizeof(ipv4h));
    FLOW_INITIALIZE(&f);
    p->flow = &f;
    int ret = 0;

    StreamTcpUTInit(&stt.ra_ctx);

    /* Load the config string into parser */
    SCConfCreateContextBackup();
    SCConfInit();
    SCConfYamlLoadString(dummy_conf_string, strlen(dummy_conf_string));

    /* Get the IP address as string and add it to Host info tree for lookups */
    ip_addr = StreamTcpParseOSPolicy(os_policy_name);
    SCHInfoAddHostOSInfo(os_policy_name, ip_addr, -1);
    strlcpy(os_policy_name, "linux\0", sizeof(os_policy_name));
    ip_addr = StreamTcpParseOSPolicy(os_policy_name);
    SCHInfoAddHostOSInfo(os_policy_name, ip_addr, -1);
    addr.s_addr = inet_addr("192.168.0.1");
    tcph.th_win = htons(5480);
    tcph.th_seq = htonl(10);
    tcph.th_ack = htonl(20);
    tcph.th_flags = TH_ACK | TH_PUSH;
    UTHSetTCPHdr(p, &tcph);
    p->dst.family = AF_INET;
    p->dst.address.address_un_data32[0] = addr.s_addr;
    UTHSetIPV4Hdr(p, &ipv4h);

    StreamTcpCreateTestPacket(payload, 0x41, 3, sizeof(payload)); /*AAA*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_seq = htonl(20);
    tcph.th_ack = htonl(13);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOCLIENT;

    StreamTcpCreateTestPacket(payload, 0x42, 3, sizeof(payload)); /*BBB*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_seq = htonl(15);
    tcph.th_ack = htonl(23);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpCreateTestPacket(payload, 0x43, 3, sizeof(payload)); /*CCC*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_seq = htonl(14);
    tcph.th_ack = htonl(23);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpCreateTestPacket(payload, 0x43, 3, sizeof(payload)); /*CCC*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    addr.s_addr = inet_addr("192.168.0.2");
    tcph.th_seq = htonl(25);
    tcph.th_ack = htonl(13);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOCLIENT;
    p->dst.address.address_un_data32[0] = addr.s_addr;

    StreamTcpCreateTestPacket(payload, 0x44, 3, sizeof(payload)); /*DDD*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_seq = htonl(24);
    tcph.th_ack = htonl(13);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOCLIENT;

    StreamTcpCreateTestPacket(payload, 0x44, 3, sizeof(payload)); /*DDD*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    if (!stream_config.midstream) {
        ret = 1;
        goto end;
    }
    if (((TcpSession *)(p->flow->protoctx))->state != TCP_ESTABLISHED)
        goto end;

    if (((TcpSession *)(p->flow->protoctx))->client.next_seq != 13 &&
            ((TcpSession *)(p->flow->protoctx))->server.next_seq != 23) {
        printf("failed in next_seq match client.next_seq %" PRIu32 ""
               " server.next_seq %" PRIu32 "\n",
                ((TcpSession *)(p->flow->protoctx))->client.next_seq,
                ((TcpSession *)(p->flow->protoctx))->server.next_seq);
        goto end;
    }

    if (((TcpSession *)(p->flow->protoctx))->client.os_policy != OS_POLICY_WINDOWS &&
            ((TcpSession *)(p->flow->protoctx))->server.os_policy != OS_POLICY_LINUX) {
        printf("failed in setting up OS policy, client.os_policy: %" PRIu8 ""
               " should be %" PRIu8 " and server.os_policy: %" PRIu8 ""
               " should be %" PRIu8 "\n",
                ((TcpSession *)(p->flow->protoctx))->client.os_policy, (uint8_t)OS_POLICY_WINDOWS,
                ((TcpSession *)(p->flow->protoctx))->server.os_policy, (uint8_t)OS_POLICY_LINUX);
        goto end;
    }
    StreamTcpSessionClear(p->flow->protoctx);

    ret = 1;
end:
    SCConfDeInit();
    SCConfRestoreContextBackup();
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    return ret;
}

/**
 *  \test   Test the setting up a TCP session using the 4WHS:
 *          SYN, SYN, SYN/ACK, ACK
 *
 *  \retval On success it returns 1 and on failure 0.
 */

static int StreamTcp4WHSTest01(void)
{
    int ret = 0;
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    PacketQueueNoLock pq;
    memset(&pq, 0, sizeof(PacketQueueNoLock));
    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));
    FLOW_INITIALIZE(&f);
    p->flow = &f;

    StreamTcpUTInit(&stt.ra_ctx);

    tcph.th_win = htons(5480);
    tcph.th_seq = htonl(10);
    tcph.th_ack = 0;
    tcph.th_flags = TH_SYN;
    UTHSetTCPHdr(p, &tcph);

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_seq = htonl(20);
    tcph.th_ack = 0;
    tcph.th_flags = TH_SYN;
    p->flowflags = FLOW_PKT_TOCLIENT;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    if ((!(((TcpSession *)(p->flow->protoctx))->flags & STREAMTCP_FLAG_4WHS))) {
        printf("STREAMTCP_FLAG_4WHS flag not set: ");
        goto end;
    }

    tcph.th_seq = htonl(10);
    tcph.th_ack = htonl(21); /* the SYN/ACK uses the SEQ from the first SYN pkt */
    tcph.th_flags = TH_SYN | TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_seq = htonl(21);
    tcph.th_ack = htonl(10);
    tcph.th_flags = TH_ACK;
    p->flowflags = FLOW_PKT_TOCLIENT;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    if (((TcpSession *)(p->flow->protoctx))->state != TCP_ESTABLISHED) {
        printf("state is not ESTABLISHED: ");
        goto end;
    }

    ret = 1;
end:
    StreamTcpSessionClear(p->flow->protoctx);
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    return ret;
}

/**
 *  \test   set up a TCP session using the 4WHS:
 *          SYN, SYN, SYN/ACK, ACK, but the SYN/ACK does
 *          not have the right SEQ
 *
 *  \retval On success it returns 1 and on failure 0.
 */

static int StreamTcp4WHSTest02(void)
{
    int ret = 0;
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    PacketQueueNoLock pq;
    memset(&pq, 0, sizeof(PacketQueueNoLock));
    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));
    FLOW_INITIALIZE(&f);
    p->flow = &f;

    StreamTcpUTInit(&stt.ra_ctx);

    tcph.th_win = htons(5480);
    tcph.th_seq = htonl(10);
    tcph.th_ack = 0;
    tcph.th_flags = TH_SYN;
    UTHSetTCPHdr(p, &tcph);

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_seq = htonl(20);
    tcph.th_ack = 0;
    tcph.th_flags = TH_SYN;
    p->flowflags = FLOW_PKT_TOCLIENT;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    if ((!(((TcpSession *)(p->flow->protoctx))->flags & STREAMTCP_FLAG_4WHS))) {
        printf("STREAMTCP_FLAG_4WHS flag not set: ");
        goto end;
    }

    tcph.th_seq = htonl(30);
    tcph.th_ack = htonl(21); /* the SYN/ACK uses the SEQ from the first SYN pkt */
    tcph.th_flags = TH_SYN | TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;

    if (StreamTcpPacket(&tv, p, &stt, &pq) != -1) {
        printf("SYN/ACK pkt not rejected but it should have: ");
        goto end;
    }

    ret = 1;
end:
    StreamTcpSessionClear(p->flow->protoctx);
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    return ret;
}

/**
 *  \test   set up a TCP session using the 4WHS:
 *          SYN, SYN, SYN/ACK, ACK: however the SYN/ACK and ACK
 *          are part of a normal 3WHS
 *
 *  \retval On success it returns 1 and on failure 0.
 */

static int StreamTcp4WHSTest03(void)
{
    int ret = 0;
    Packet *p = PacketGetFromAlloc();
    FAIL_IF(unlikely(p == NULL));
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    PacketQueueNoLock pq;
    memset(&pq, 0, sizeof(PacketQueueNoLock));
    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));
    FLOW_INITIALIZE(&f);
    p->flow = &f;

    StreamTcpUTInit(&stt.ra_ctx);

    tcph.th_win = htons(5480);
    tcph.th_seq = htonl(10);
    tcph.th_ack = 0;
    tcph.th_flags = TH_SYN;
    UTHSetTCPHdr(p, &tcph);

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_seq = htonl(20);
    tcph.th_ack = 0;
    tcph.th_flags = TH_SYN;
    p->flowflags = FLOW_PKT_TOCLIENT;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    if ((!(((TcpSession *)(p->flow->protoctx))->flags & STREAMTCP_FLAG_4WHS))) {
        printf("STREAMTCP_FLAG_4WHS flag not set: ");
        goto end;
    }

    tcph.th_seq = htonl(30);
    tcph.th_ack = htonl(11);
    tcph.th_flags = TH_SYN | TH_ACK;
    p->flowflags = FLOW_PKT_TOCLIENT;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_seq = htonl(11);
    tcph.th_ack = htonl(31);
    tcph.th_flags = TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    if (((TcpSession *)(p->flow->protoctx))->state != TCP_ESTABLISHED) {
        printf("state is not ESTABLISHED: ");
        goto end;
    }

    ret = 1;
end:
    StreamTcpSessionClear(p->flow->protoctx);
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    return ret;
}

/**
 *  \test   Test the setting up a OS policy. Te OS policy values are defined in
 *          the config string "dummy_conf_string1"
 *
 *  \retval On success it returns 1 and on failure 0
 */

static int StreamTcpTest15(void)
{
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    uint8_t payload[4];
    struct in_addr addr;
    IPV4Hdr ipv4h;
    char os_policy_name[10] = "windows";
    const char *ip_addr;
    PacketQueueNoLock pq;
    memset(&pq, 0, sizeof(PacketQueueNoLock));

    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));
    memset(&addr, 0, sizeof(addr));
    memset(&ipv4h, 0, sizeof(ipv4h));
    FLOW_INITIALIZE(&f);
    p->flow = &f;
    int ret = 0;

    StreamTcpUTInit(&stt.ra_ctx);

    /* Load the config string into parser */
    SCConfCreateContextBackup();
    SCConfInit();
    SCConfYamlLoadString(dummy_conf_string1, strlen(dummy_conf_string1));

    /* Get the IP address as string and add it to Host info tree for lookups */
    ip_addr = StreamTcpParseOSPolicy(os_policy_name);
    SCHInfoAddHostOSInfo(os_policy_name, ip_addr, -1);
    strlcpy(os_policy_name, "linux\0", sizeof(os_policy_name));
    ip_addr = StreamTcpParseOSPolicy(os_policy_name);
    SCHInfoAddHostOSInfo(os_policy_name, ip_addr, -1);
    addr.s_addr = inet_addr("192.168.0.20");
    tcph.th_win = htons(5480);
    tcph.th_seq = htonl(10);
    tcph.th_ack = htonl(20);
    tcph.th_flags = TH_ACK | TH_PUSH;
    UTHSetTCPHdr(p, &tcph);
    p->dst.family = AF_INET;
    p->dst.address.address_un_data32[0] = addr.s_addr;
    UTHSetIPV4Hdr(p, &ipv4h);

    StreamTcpCreateTestPacket(payload, 0x41, 3, sizeof(payload)); /*AAA*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_seq = htonl(20);
    tcph.th_ack = htonl(13);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOCLIENT;

    StreamTcpCreateTestPacket(payload, 0x42, 3, sizeof(payload)); /*BBB*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_seq = htonl(15);
    tcph.th_ack = htonl(23);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpCreateTestPacket(payload, 0x43, 3, sizeof(payload)); /*CCC*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_seq = htonl(14);
    tcph.th_ack = htonl(23);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpCreateTestPacket(payload, 0x43, 3, sizeof(payload)); /*CCC*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    addr.s_addr = inet_addr("192.168.1.20");
    tcph.th_seq = htonl(25);
    tcph.th_ack = htonl(13);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOCLIENT;
    p->dst.address.address_un_data32[0] = addr.s_addr;

    StreamTcpCreateTestPacket(payload, 0x44, 3, sizeof(payload)); /*DDD*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_seq = htonl(24);
    tcph.th_ack = htonl(13);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOCLIENT;

    StreamTcpCreateTestPacket(payload, 0x44, 3, sizeof(payload)); /*DDD*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    if (!stream_config.midstream) {
        ret = 1;
        goto end;
    }
    if (((TcpSession *)(p->flow->protoctx))->state != TCP_ESTABLISHED)
        goto end;

    if (((TcpSession *)(p->flow->protoctx))->client.next_seq != 13 &&
            ((TcpSession *)(p->flow->protoctx))->server.next_seq != 23) {
        printf("failed in next_seq match client.next_seq %" PRIu32 ""
               " server.next_seq %" PRIu32 "\n",
                ((TcpSession *)(p->flow->protoctx))->client.next_seq,
                ((TcpSession *)(p->flow->protoctx))->server.next_seq);
        goto end;
    }

    if (((TcpSession *)(p->flow->protoctx))->client.os_policy != OS_POLICY_WINDOWS &&
            ((TcpSession *)(p->flow->protoctx))->server.os_policy != OS_POLICY_LINUX) {
        printf("failed in setting up OS policy, client.os_policy: %" PRIu8 ""
               " should be %" PRIu8 " and server.os_policy: %" PRIu8 ""
               " should be %" PRIu8 "\n",
                ((TcpSession *)(p->flow->protoctx))->client.os_policy, (uint8_t)OS_POLICY_WINDOWS,
                ((TcpSession *)(p->flow->protoctx))->server.os_policy, (uint8_t)OS_POLICY_LINUX);
        goto end;
    }
    StreamTcpSessionPktFree(p);

    ret = 1;
end:
    SCConfDeInit();
    SCConfRestoreContextBackup();
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    return ret;
}

/**
 *  \test   Test the setting up a OS policy. Te OS policy values are defined in
 *          the config string "dummy_conf_string1"
 *
 *  \retval On success it returns 1 and on failure 0
 */

static int StreamTcpTest16(void)
{
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    uint8_t payload[4];
    struct in_addr addr;
    IPV4Hdr ipv4h;
    char os_policy_name[10] = "windows";
    const char *ip_addr;
    PacketQueueNoLock pq;
    memset(&pq, 0, sizeof(PacketQueueNoLock));

    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));
    memset(&addr, 0, sizeof(addr));
    memset(&ipv4h, 0, sizeof(ipv4h));
    FLOW_INITIALIZE(&f);
    p->flow = &f;
    int ret = 0;

    StreamTcpUTInit(&stt.ra_ctx);

    /* Load the config string into parser */
    SCConfCreateContextBackup();
    SCConfInit();
    SCConfYamlLoadString(dummy_conf_string1, strlen(dummy_conf_string1));

    /* Get the IP address as string and add it to Host info tree for lookups */
    ip_addr = StreamTcpParseOSPolicy(os_policy_name);
    SCHInfoAddHostOSInfo(os_policy_name, ip_addr, -1);
    strlcpy(os_policy_name, "linux\0", sizeof(os_policy_name));
    ip_addr = StreamTcpParseOSPolicy(os_policy_name);
    SCHInfoAddHostOSInfo(os_policy_name, ip_addr, -1);
    addr.s_addr = inet_addr("192.168.0.1");
    tcph.th_win = htons(5480);
    tcph.th_seq = htonl(10);
    tcph.th_ack = htonl(20);
    tcph.th_flags = TH_ACK | TH_PUSH;
    UTHSetTCPHdr(p, &tcph);
    p->dst.family = AF_INET;
    p->dst.address.address_un_data32[0] = addr.s_addr;
    UTHSetIPV4Hdr(p, &ipv4h);

    StreamTcpCreateTestPacket(payload, 0x41, 3, sizeof(payload)); /*AAA*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_seq = htonl(20);
    tcph.th_ack = htonl(13);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOCLIENT;

    StreamTcpCreateTestPacket(payload, 0x42, 3, sizeof(payload)); /*BBB*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_seq = htonl(15);
    tcph.th_ack = htonl(23);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpCreateTestPacket(payload, 0x43, 3, sizeof(payload)); /*CCC*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_seq = htonl(14);
    tcph.th_ack = htonl(23);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpCreateTestPacket(payload, 0x43, 3, sizeof(payload)); /*CCC*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    addr.s_addr = inet_addr("192.168.1.1");
    tcph.th_seq = htonl(25);
    tcph.th_ack = htonl(13);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOCLIENT;
    p->dst.address.address_un_data32[0] = addr.s_addr;

    StreamTcpCreateTestPacket(payload, 0x44, 3, sizeof(payload)); /*DDD*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_seq = htonl(24);
    tcph.th_ack = htonl(13);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOCLIENT;

    StreamTcpCreateTestPacket(payload, 0x44, 3, sizeof(payload)); /*DDD*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    if (!stream_config.midstream) {
        ret = 1;
        goto end;
    }
    if (((TcpSession *)(p->flow->protoctx))->state != TCP_ESTABLISHED)
        goto end;

    if (((TcpSession *)(p->flow->protoctx))->client.next_seq != 13 &&
            ((TcpSession *)(p->flow->protoctx))->server.next_seq != 23) {
        printf("failed in next_seq match client.next_seq %" PRIu32 ""
               " server.next_seq %" PRIu32 "\n",
                ((TcpSession *)(p->flow->protoctx))->client.next_seq,
                ((TcpSession *)(p->flow->protoctx))->server.next_seq);
        goto end;
    }

    if (((TcpSession *)(p->flow->protoctx))->client.os_policy != OS_POLICY_LINUX &&
            ((TcpSession *)(p->flow->protoctx))->server.os_policy != OS_POLICY_WINDOWS) {
        printf("failed in setting up OS policy, client.os_policy: %" PRIu8 ""
               " should be %" PRIu8 " and server.os_policy: %" PRIu8 ""
               " should be %" PRIu8 "\n",
                ((TcpSession *)(p->flow->protoctx))->client.os_policy, (uint8_t)OS_POLICY_LINUX,
                ((TcpSession *)(p->flow->protoctx))->server.os_policy, (uint8_t)OS_POLICY_WINDOWS);
        goto end;
    }
    StreamTcpSessionPktFree(p);

    ret = 1;
end:
    SCConfDeInit();
    SCConfRestoreContextBackup();
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    return ret;
}

/**
 *  \test   Test the setting up a OS policy. Te OS policy values are defined in
 *          the config string "dummy_conf_string1". To check the setting of
 *          Default os policy
 *
 *  \retval On success it returns 1 and on failure 0
 */

static int StreamTcpTest17(void)
{
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    uint8_t payload[4];
    struct in_addr addr;
    IPV4Hdr ipv4h;
    char os_policy_name[10] = "windows";
    const char *ip_addr;
    PacketQueueNoLock pq;
    memset(&pq, 0, sizeof(PacketQueueNoLock));

    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));
    memset(&addr, 0, sizeof(addr));
    memset(&ipv4h, 0, sizeof(ipv4h));
    FLOW_INITIALIZE(&f);
    p->flow = &f;
    int ret = 0;

    StreamTcpUTInit(&stt.ra_ctx);

    /* Load the config string into parser */
    SCConfCreateContextBackup();
    SCConfInit();
    SCConfYamlLoadString(dummy_conf_string1, strlen(dummy_conf_string1));

    /* Get the IP address as string and add it to Host info tree for lookups */
    ip_addr = StreamTcpParseOSPolicy(os_policy_name);
    SCHInfoAddHostOSInfo(os_policy_name, ip_addr, -1);
    strlcpy(os_policy_name, "linux\0", sizeof(os_policy_name));
    ip_addr = StreamTcpParseOSPolicy(os_policy_name);
    SCHInfoAddHostOSInfo(os_policy_name, ip_addr, -1);
    addr.s_addr = inet_addr("192.168.0.1");
    tcph.th_win = htons(5480);
    tcph.th_seq = htonl(10);
    tcph.th_ack = htonl(20);
    tcph.th_flags = TH_ACK | TH_PUSH;
    UTHSetTCPHdr(p, &tcph);
    p->dst.family = AF_INET;
    p->dst.address.address_un_data32[0] = addr.s_addr;
    UTHSetIPV4Hdr(p, &ipv4h);

    StreamTcpCreateTestPacket(payload, 0x41, 3, sizeof(payload)); /*AAA*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_seq = htonl(20);
    tcph.th_ack = htonl(13);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOCLIENT;

    StreamTcpCreateTestPacket(payload, 0x42, 3, sizeof(payload)); /*BBB*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_seq = htonl(15);
    tcph.th_ack = htonl(23);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpCreateTestPacket(payload, 0x43, 3, sizeof(payload)); /*CCC*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_seq = htonl(14);
    tcph.th_ack = htonl(23);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpCreateTestPacket(payload, 0x43, 3, sizeof(payload)); /*CCC*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    addr.s_addr = inet_addr("10.1.1.1");
    tcph.th_seq = htonl(25);
    tcph.th_ack = htonl(13);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOCLIENT;
    p->dst.address.address_un_data32[0] = addr.s_addr;

    StreamTcpCreateTestPacket(payload, 0x44, 3, sizeof(payload)); /*DDD*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_seq = htonl(24);
    tcph.th_ack = htonl(13);
    tcph.th_flags = TH_ACK | TH_PUSH;
    p->flowflags = FLOW_PKT_TOCLIENT;

    StreamTcpCreateTestPacket(payload, 0x44, 3, sizeof(payload)); /*DDD*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    if (!stream_config.midstream) {
        ret = 1;
        goto end;
    }
    if (((TcpSession *)(p->flow->protoctx))->state != TCP_ESTABLISHED)
        goto end;

    if (((TcpSession *)(p->flow->protoctx))->client.next_seq != 13 &&
            ((TcpSession *)(p->flow->protoctx))->server.next_seq != 23) {
        printf("failed in next_seq match client.next_seq %" PRIu32 ""
               " server.next_seq %" PRIu32 "\n",
                ((TcpSession *)(p->flow->protoctx))->client.next_seq,
                ((TcpSession *)(p->flow->protoctx))->server.next_seq);
        goto end;
    }

    if (((TcpSession *)(p->flow->protoctx))->client.os_policy != OS_POLICY_LINUX &&
            ((TcpSession *)(p->flow->protoctx))->server.os_policy != OS_POLICY_DEFAULT) {
        printf("failed in setting up OS policy, client.os_policy: %" PRIu8 ""
               " should be %" PRIu8 " and server.os_policy: %" PRIu8 ""
               " should be %" PRIu8 "\n",
                ((TcpSession *)(p->flow->protoctx))->client.os_policy, (uint8_t)OS_POLICY_LINUX,
                ((TcpSession *)(p->flow->protoctx))->server.os_policy, (uint8_t)OS_POLICY_DEFAULT);
        goto end;
    }
    StreamTcpSessionPktFree(p);

    ret = 1;
end:
    SCConfDeInit();
    SCConfRestoreContextBackup();
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    return ret;
}

/** \test   Test the various OS policies based on different IP addresses from
            configuration defined in 'dummy_conf_string1' */
static int StreamTcpTest18(void)
{
    StreamTcpThread stt;
    struct in_addr addr;
    char os_policy_name[10] = "windows";
    const char *ip_addr;
    TcpStream stream;
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    IPV4Hdr ipv4h;
    int ret = 0;

    memset(&addr, 0, sizeof(addr));
    memset(&stream, 0, sizeof(stream));
    memset(&ipv4h, 0, sizeof(ipv4h));

    StreamTcpUTInit(&stt.ra_ctx);
    SCHInfoCleanResources();

    /* Load the config string into parser */
    SCConfCreateContextBackup();
    SCConfInit();
    SCConfYamlLoadString(dummy_conf_string1, strlen(dummy_conf_string1));

    /* Get the IP address as string and add it to Host info tree for lookups */
    ip_addr = StreamTcpParseOSPolicy(os_policy_name);
    SCHInfoAddHostOSInfo(os_policy_name, ip_addr, -1);

    p->dst.family = AF_INET;
    UTHSetIPV4Hdr(p, &ipv4h);
    addr.s_addr = inet_addr("192.168.1.1");
    p->dst.address.address_un_data32[0] = addr.s_addr;
    StreamTcpSetOSPolicy(&stream, p);

    if (stream.os_policy != OS_POLICY_WINDOWS)
        goto end;

    ret = 1;
end:
    SCConfDeInit();
    SCConfRestoreContextBackup();
    PacketFree(p);
    StreamTcpUTDeinit(stt.ra_ctx);
    return ret;
}
/** \test   Test the various OS policies based on different IP addresses from
            configuration defined in 'dummy_conf_string1' */
static int StreamTcpTest19(void)
{
    StreamTcpThread stt;
    struct in_addr addr;
    char os_policy_name[10] = "windows";
    const char *ip_addr;
    TcpStream stream;
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    IPV4Hdr ipv4h;
    int ret = 0;

    memset(&addr, 0, sizeof(addr));
    memset(&stream, 0, sizeof(stream));
    memset(&ipv4h, 0, sizeof(ipv4h));

    StreamTcpUTInit(&stt.ra_ctx);
    SCHInfoCleanResources();

    /* Load the config string into parser */
    SCConfCreateContextBackup();
    SCConfInit();
    SCConfYamlLoadString(dummy_conf_string1, strlen(dummy_conf_string1));

    /* Get the IP address as string and add it to Host info tree for lookups */
    ip_addr = StreamTcpParseOSPolicy(os_policy_name);
    SCHInfoAddHostOSInfo(os_policy_name, ip_addr, -1);

    p->dst.family = AF_INET;
    UTHSetIPV4Hdr(p, &ipv4h);
    addr.s_addr = inet_addr("192.168.0.30");
    p->dst.address.address_un_data32[0] = addr.s_addr;
    StreamTcpSetOSPolicy(&stream, p);

    if (stream.os_policy != OS_POLICY_WINDOWS) {
        printf("expected os_policy: %" PRIu8 " but received %" PRIu8 ": ",
                (uint8_t)OS_POLICY_WINDOWS, stream.os_policy);
        goto end;
    }

    ret = 1;
end:
    SCConfDeInit();
    SCConfRestoreContextBackup();
    PacketFree(p);
    StreamTcpUTDeinit(stt.ra_ctx);
    return ret;
}
/** \test   Test the various OS policies based on different IP addresses from
            configuration defined in 'dummy_conf_string1' */
static int StreamTcpTest20(void)
{
    StreamTcpThread stt;
    struct in_addr addr;
    char os_policy_name[10] = "linux";
    const char *ip_addr;
    TcpStream stream;
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    IPV4Hdr ipv4h;
    int ret = 0;

    memset(&addr, 0, sizeof(addr));
    memset(&stream, 0, sizeof(stream));
    memset(&ipv4h, 0, sizeof(ipv4h));

    StreamTcpUTInit(&stt.ra_ctx);
    SCHInfoCleanResources();

    /* Load the config string into parser */
    SCConfCreateContextBackup();
    SCConfInit();
    SCConfYamlLoadString(dummy_conf_string1, strlen(dummy_conf_string1));

    /* Get the IP address as string and add it to Host info tree for lookups */
    ip_addr = StreamTcpParseOSPolicy(os_policy_name);
    SCHInfoAddHostOSInfo(os_policy_name, ip_addr, -1);

    p->dst.family = AF_INET;
    UTHSetIPV4Hdr(p, &ipv4h);
    addr.s_addr = inet_addr("192.168.0.1");
    p->dst.address.address_un_data32[0] = addr.s_addr;
    StreamTcpSetOSPolicy(&stream, p);

    if (stream.os_policy != OS_POLICY_LINUX) {
        printf("expected os_policy: %" PRIu8 " but received %" PRIu8 "\n", (uint8_t)OS_POLICY_LINUX,
                stream.os_policy);
        goto end;
    }

    ret = 1;
end:
    SCConfDeInit();
    SCConfRestoreContextBackup();
    PacketFree(p);
    StreamTcpUTDeinit(stt.ra_ctx);
    return ret;
}
/** \test   Test the various OS policies based on different IP addresses from
            configuration defined in 'dummy_conf_string1' */
static int StreamTcpTest21(void)
{
    StreamTcpThread stt;
    struct in_addr addr;
    char os_policy_name[10] = "linux";
    const char *ip_addr;
    TcpStream stream;
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    IPV4Hdr ipv4h;
    int ret = 0;

    memset(&addr, 0, sizeof(addr));
    memset(&stream, 0, sizeof(stream));
    memset(&ipv4h, 0, sizeof(ipv4h));

    StreamTcpUTInit(&stt.ra_ctx);
    SCHInfoCleanResources();

    /* Load the config string into parser */
    SCConfCreateContextBackup();
    SCConfInit();
    SCConfYamlLoadString(dummy_conf_string1, strlen(dummy_conf_string1));

    /* Get the IP address as string and add it to Host info tree for lookups */
    ip_addr = StreamTcpParseOSPolicy(os_policy_name);
    SCHInfoAddHostOSInfo(os_policy_name, ip_addr, -1);

    p->dst.family = AF_INET;
    UTHSetIPV4Hdr(p, &ipv4h);
    addr.s_addr = inet_addr("192.168.1.30");
    p->dst.address.address_un_data32[0] = addr.s_addr;
    StreamTcpSetOSPolicy(&stream, p);

    if (stream.os_policy != OS_POLICY_LINUX) {
        printf("expected os_policy: %" PRIu8 " but received %" PRIu8 "\n", (uint8_t)OS_POLICY_LINUX,
                stream.os_policy);
        goto end;
    }

    ret = 1;
end:
    SCConfDeInit();
    SCConfRestoreContextBackup();
    PacketFree(p);
    StreamTcpUTDeinit(stt.ra_ctx);
    return ret;
}
/** \test   Test the various OS policies based on different IP addresses from
            configuration defined in 'dummy_conf_string1' */
static int StreamTcpTest22(void)
{
    StreamTcpThread stt;
    struct in_addr addr;
    char os_policy_name[10] = "windows";
    const char *ip_addr;
    TcpStream stream;
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    IPV4Hdr ipv4h;
    int ret = 0;

    memset(&addr, 0, sizeof(addr));
    memset(&stream, 0, sizeof(stream));
    memset(&ipv4h, 0, sizeof(ipv4h));

    StreamTcpUTInit(&stt.ra_ctx);
    SCHInfoCleanResources();

    /* Load the config string into parser */
    SCConfCreateContextBackup();
    SCConfInit();
    SCConfYamlLoadString(dummy_conf_string1, strlen(dummy_conf_string1));

    /* Get the IP address as string and add it to Host info tree for lookups */
    ip_addr = StreamTcpParseOSPolicy(os_policy_name);
    SCHInfoAddHostOSInfo(os_policy_name, ip_addr, -1);

    p->dst.family = AF_INET;
    UTHSetIPV4Hdr(p, &ipv4h);
    addr.s_addr = inet_addr("123.231.2.1");
    p->dst.address.address_un_data32[0] = addr.s_addr;
    StreamTcpSetOSPolicy(&stream, p);

    if (stream.os_policy != OS_POLICY_DEFAULT) {
        printf("expected os_policy: %" PRIu8 " but received %" PRIu8 "\n",
                (uint8_t)OS_POLICY_DEFAULT, stream.os_policy);
        goto end;
    }

    ret = 1;
end:
    SCConfDeInit();
    SCConfRestoreContextBackup();
    PacketFree(p);
    StreamTcpUTDeinit(stt.ra_ctx);
    return ret;
}

/** \test   Test the stream mem leaks conditions. */
static int StreamTcpTest23(void)
{
    StreamTcpThread stt;
    TcpSession ssn;
    Flow f;
    TCPHdr tcph;
    uint8_t packet[1460] = "";
    ThreadVars tv;

    Packet *p = PacketGetFromAlloc();
    FAIL_IF(p == NULL);

    memset(&f, 0, sizeof(Flow));
    memset(&tcph, 0, sizeof(TCPHdr));
    memset(&tv, 0, sizeof(ThreadVars));

    StreamTcpUTInit(&stt.ra_ctx);
    StreamTcpUTSetupSession(&ssn);
    FLOW_INITIALIZE(&f);
    ssn.client.os_policy = OS_POLICY_BSD;
    f.protoctx = &ssn;
    p->src.family = AF_INET;
    p->dst.family = AF_INET;
    p->proto = IPPROTO_TCP;
    p->flow = &f;
    tcph.th_win = 5480;
    tcph.th_flags = TH_PUSH | TH_ACK;
    UTHSetTCPHdr(p, &tcph);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->payload = packet;
    SET_ISN(&ssn.client, 3184324452UL);

    tcph.th_seq = htonl(3184324453UL);
    tcph.th_ack = htonl(3373419609UL);
    p->payload_len = 2;

    FAIL_IF(StreamTcpReassembleHandleSegment(&tv, stt.ra_ctx, &ssn, &ssn.client, p) == -1);

    tcph.th_seq = htonl(3184324455UL);
    tcph.th_ack = htonl(3373419621UL);
    p->payload_len = 2;

    FAIL_IF(StreamTcpReassembleHandleSegment(&tv, stt.ra_ctx, &ssn, &ssn.client, p) == -1);

    tcph.th_seq = htonl(3184324453UL);
    tcph.th_ack = htonl(3373419621UL);
    p->payload_len = 6;

    FAIL_IF(StreamTcpReassembleHandleSegment(&tv, stt.ra_ctx, &ssn, &ssn.client, p) == -1);

    TcpSegment *seg = RB_MAX(TCPSEG, &ssn.client.seg_tree);
    FAIL_IF_NULL(seg);
    FAIL_IF(TCP_SEG_LEN(seg) != 6);

    StreamTcpUTClearSession(&ssn);
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    FAIL_IF(SC_ATOMIC_GET(st_memuse) > 0);
    PASS;
}

/** \test   Test the stream mem leaks conditions. */
static int StreamTcpTest24(void)
{
    StreamTcpThread stt;
    TcpSession ssn;
    Packet *p = PacketGetFromAlloc();
    FAIL_IF(p == NULL);
    Flow f;
    TCPHdr tcph;
    uint8_t packet[1460] = "";
    ThreadVars tv;
    memset(&tv, 0, sizeof(ThreadVars));

    StreamTcpUTInit(&stt.ra_ctx);
    StreamTcpUTSetupSession(&ssn);

    memset(&f, 0, sizeof(Flow));
    memset(&tcph, 0, sizeof(TCPHdr));
    FLOW_INITIALIZE(&f);
    ssn.client.os_policy = OS_POLICY_BSD;
    f.protoctx = &ssn;
    p->src.family = AF_INET;
    p->dst.family = AF_INET;
    p->proto = IPPROTO_TCP;
    p->flow = &f;
    tcph.th_win = 5480;
    tcph.th_flags = TH_PUSH | TH_ACK;
    UTHSetTCPHdr(p, &tcph);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->payload = packet;
    // ssn.client.ra_app_base_seq = ssn.client.ra_raw_base_seq = ssn.client.last_ack = 3184324453UL;
    SET_ISN(&ssn.client, 3184324453UL);

    tcph.th_seq = htonl(3184324455UL);
    tcph.th_ack = htonl(3373419621UL);
    p->payload_len = 4;

    FAIL_IF(StreamTcpReassembleHandleSegment(&tv, stt.ra_ctx, &ssn, &ssn.client, p) == -1);

    tcph.th_seq = htonl(3184324459UL);
    tcph.th_ack = htonl(3373419633UL);
    p->payload_len = 2;

    FAIL_IF(StreamTcpReassembleHandleSegment(&tv, stt.ra_ctx, &ssn, &ssn.client, p) == -1);

    tcph.th_seq = htonl(3184324459UL);
    tcph.th_ack = htonl(3373419657UL);
    p->payload_len = 4;

    FAIL_IF(StreamTcpReassembleHandleSegment(&tv, stt.ra_ctx, &ssn, &ssn.client, p) == -1);

    TcpSegment *seg = RB_MAX(TCPSEG, &ssn.client.seg_tree);
    FAIL_IF_NULL(seg);
    FAIL_IF(TCP_SEG_LEN(seg) != 4);

    StreamTcpUTClearSession(&ssn);
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    FAIL_IF(SC_ATOMIC_GET(st_memuse) > 0);
    PASS;
}

/**
 *  \test   Test the initialization of tcp streams with congestion flags
 *
 *  \retval On success it returns 1 and on failure 0.
 */
static int StreamTcpTest25(void)
{
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    uint8_t payload[4];
    TCPHdr tcph;
    int ret = 0;
    PacketQueueNoLock pq;
    memset(&pq, 0, sizeof(PacketQueueNoLock));

    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));

    FLOW_INITIALIZE(&f);
    p->flow = &f;
    tcph.th_win = htons(5480);
    tcph.th_flags = TH_SYN | TH_CWR;
    UTHSetTCPHdr(p, &tcph);
    p->flowflags = FLOW_PKT_TOSERVER;
    StreamTcpUTInit(&stt.ra_ctx);

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_ack = htonl(1);
    tcph.th_flags = TH_SYN | TH_ACK;
    p->flowflags = FLOW_PKT_TOCLIENT;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1 || (TcpSession *)p->flow->protoctx == NULL)
        goto end;

    tcph.th_ack = htonl(1);
    tcph.th_seq = htonl(1);
    tcph.th_flags = TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1 || (TcpSession *)p->flow->protoctx == NULL)
        goto end;

    tcph.th_ack = htonl(1);
    tcph.th_seq = htonl(2);
    tcph.th_flags = TH_PUSH | TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpCreateTestPacket(payload, 0x41, 3, 4); /*AAA*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1 || (TcpSession *)p->flow->protoctx == NULL)
        goto end;

    p->flowflags = FLOW_PKT_TOCLIENT;
    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1 || (TcpSession *)p->flow->protoctx == NULL)
        goto end;

    tcph.th_ack = htonl(1);
    tcph.th_seq = htonl(6);
    tcph.th_flags = TH_PUSH | TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpCreateTestPacket(payload, 0x42, 3, 4); /*BBB*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1 || (TcpSession *)p->flow->protoctx == NULL)
        goto end;

    p->flowflags = FLOW_PKT_TOCLIENT;
    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1 || (TcpSession *)p->flow->protoctx == NULL)
        goto end;

    StreamTcpSessionClear(p->flow->protoctx);

    ret = 1;
end:
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    return ret;
}

/**
 *  \test   Test the initialization of tcp streams with congestion flags
 *
 *  \retval On success it returns 1 and on failure 0.
 */
static int StreamTcpTest26(void)
{
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    uint8_t payload[4];
    TCPHdr tcph;
    int ret = 0;
    PacketQueueNoLock pq;
    memset(&pq, 0, sizeof(PacketQueueNoLock));

    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));

    FLOW_INITIALIZE(&f);
    p->flow = &f;
    tcph.th_win = htons(5480);
    tcph.th_flags = TH_SYN | TH_ECN;
    UTHSetTCPHdr(p, &tcph);
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpUTInit(&stt.ra_ctx);

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_ack = htonl(1);
    tcph.th_flags = TH_SYN | TH_ACK;
    p->flowflags = FLOW_PKT_TOCLIENT;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1 || (TcpSession *)p->flow->protoctx == NULL)
        goto end;

    tcph.th_ack = htonl(1);
    tcph.th_seq = htonl(1);
    tcph.th_flags = TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1 || (TcpSession *)p->flow->protoctx == NULL)
        goto end;

    tcph.th_ack = htonl(1);
    tcph.th_seq = htonl(2);
    tcph.th_flags = TH_PUSH | TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpCreateTestPacket(payload, 0x41, 3, 4); /*AAA*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1 || (TcpSession *)p->flow->protoctx == NULL)
        goto end;

    p->flowflags = FLOW_PKT_TOCLIENT;
    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1 || (TcpSession *)p->flow->protoctx == NULL)
        goto end;

    tcph.th_ack = htonl(1);
    tcph.th_seq = htonl(6);
    tcph.th_flags = TH_PUSH | TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpCreateTestPacket(payload, 0x42, 3, 4); /*BBB*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1 || (TcpSession *)p->flow->protoctx == NULL)
        goto end;

    p->flowflags = FLOW_PKT_TOCLIENT;
    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1 || (TcpSession *)p->flow->protoctx == NULL)
        goto end;

    StreamTcpSessionClear(p->flow->protoctx);

    ret = 1;
end:
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    return ret;
}

/**
 *  \test   Test the initialization of tcp streams with congestion flags
 *
 *  \retval On success it returns 1 and on failure 0.
 */
static int StreamTcpTest27(void)
{
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    uint8_t payload[4];
    TCPHdr tcph;
    int ret = 0;
    PacketQueueNoLock pq;
    memset(&pq, 0, sizeof(PacketQueueNoLock));

    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));

    FLOW_INITIALIZE(&f);
    p->flow = &f;
    tcph.th_win = htons(5480);
    tcph.th_flags = TH_SYN | TH_CWR | TH_ECN;
    UTHSetTCPHdr(p, &tcph);
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpUTInit(&stt.ra_ctx);

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    tcph.th_ack = htonl(1);
    tcph.th_flags = TH_SYN | TH_ACK;
    p->flowflags = FLOW_PKT_TOCLIENT;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1 || (TcpSession *)p->flow->protoctx == NULL)
        goto end;

    tcph.th_ack = htonl(1);
    tcph.th_seq = htonl(1);
    tcph.th_flags = TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1 || (TcpSession *)p->flow->protoctx == NULL)
        goto end;

    tcph.th_ack = htonl(1);
    tcph.th_seq = htonl(2);
    tcph.th_flags = TH_PUSH | TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpCreateTestPacket(payload, 0x41, 3, 4); /*AAA*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1 || (TcpSession *)p->flow->protoctx == NULL)
        goto end;

    p->flowflags = FLOW_PKT_TOCLIENT;
    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1 || (TcpSession *)p->flow->protoctx == NULL)
        goto end;

    tcph.th_ack = htonl(1);
    tcph.th_seq = htonl(6);
    tcph.th_flags = TH_PUSH | TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpCreateTestPacket(payload, 0x42, 3, 4); /*BBB*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1 || (TcpSession *)p->flow->protoctx == NULL)
        goto end;

    p->flowflags = FLOW_PKT_TOCLIENT;
    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1 || (TcpSession *)p->flow->protoctx == NULL)
        goto end;

    StreamTcpSessionClear(p->flow->protoctx);

    ret = 1;
end:
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    return ret;
}

/** \test   Test the memcap incrementing/decrementing and memcap check */
static int StreamTcpTest28(void)
{
    StreamTcpThread stt;
    StreamTcpUTInit(&stt.ra_ctx);

    uint32_t memuse = SC_ATOMIC_GET(st_memuse);

    StreamTcpIncrMemuse(500);
    FAIL_IF(SC_ATOMIC_GET(st_memuse) != (memuse + 500));

    StreamTcpDecrMemuse(500);
    FAIL_IF(SC_ATOMIC_GET(st_memuse) != memuse);

    FAIL_IF(StreamTcpCheckMemcap(500) != 1);

    FAIL_IF(StreamTcpCheckMemcap((memuse + SC_ATOMIC_GET(stream_config.memcap))) != 0);

    StreamTcpUTDeinit(stt.ra_ctx);

    FAIL_IF(SC_ATOMIC_GET(st_memuse) != 0);
    PASS;
}

/**
 *  \test   Test the processing of out of order FIN packets in tcp session.
 *
 *  \retval On success it returns 1 and on failure 0.
 */
static int StreamTcpTest37(void)
{
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    uint8_t payload[4];
    TCPHdr tcph;
    int ret = 0;
    PacketQueueNoLock pq;
    memset(&pq, 0, sizeof(PacketQueueNoLock));

    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));

    FLOW_INITIALIZE(&f);

    p->flow = &f;
    tcph.th_win = htons(5480);
    tcph.th_flags = TH_SYN;
    UTHSetTCPHdr(p, &tcph);
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpUTInit(&stt.ra_ctx);

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1) {
        printf("failed in processing packet\n");
        goto end;
    }

    tcph.th_ack = htonl(1);
    tcph.th_flags = TH_SYN | TH_ACK;
    p->flowflags = FLOW_PKT_TOCLIENT;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1 || (TcpSession *)p->flow->protoctx == NULL) {
        printf("failed in processing packet\n");
        goto end;
    }

    tcph.th_ack = htonl(1);
    tcph.th_seq = htonl(1);
    tcph.th_flags = TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1 || (TcpSession *)p->flow->protoctx == NULL) {
        printf("failed in processing packet\n");
        goto end;
    }

    if (((TcpSession *)p->flow->protoctx)->state != TCP_ESTABLISHED) {
        printf("the TCP state should be TCP_ESTABLISHED\n");
        goto end;
    }

    tcph.th_ack = htonl(2);
    tcph.th_seq = htonl(4);
    tcph.th_flags = TH_ACK | TH_FIN;
    p->flowflags = FLOW_PKT_TOSERVER;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1 || (TcpSession *)p->flow->protoctx == NULL) {
        printf("failed in processing packet\n");
        goto end;
    }

    if (((TcpSession *)p->flow->protoctx)->state != TCP_CLOSE_WAIT) {
        printf("the TCP state should be TCP_CLOSE_WAIT\n");
        goto end;
    }

    tcph.th_ack = htonl(1);
    tcph.th_seq = htonl(1);
    tcph.th_flags = TH_PUSH | TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpCreateTestPacket(payload, 0x41, 3, 4); /*AAA*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1 || (TcpSession *)p->flow->protoctx == NULL) {
        printf("failed in processing packet\n");
        goto end;
    }

    tcph.th_ack = htonl(4);
    tcph.th_seq = htonl(2);
    tcph.th_flags = TH_ACK;
    p->payload_len = 0;
    p->flowflags = FLOW_PKT_TOCLIENT;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1 || (TcpSession *)p->flow->protoctx == NULL) {
        printf("failed in processing packet\n");
        goto end;
    }

    TcpStream *stream = &(((TcpSession *)p->flow->protoctx)->client);
    FAIL_IF(STREAM_RAW_PROGRESS(stream) != 0); // no detect no progress update

    StreamTcpSessionClear(p->flow->protoctx);

    ret = 1;
end:
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    return ret;
}

/**
 *  \test   Test the validation of the ACK number before setting up the
 *          stream.last_ack.
 *
 *  \retval On success it returns 1 and on failure 0.
 */

static int StreamTcpTest38(void)
{
    int ret = 0;
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    uint8_t payload[128];
    TCPHdr tcph;
    PacketQueueNoLock pq;

    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));
    memset(&pq, 0, sizeof(PacketQueueNoLock));

    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);

    FLOW_INITIALIZE(&f);
    p->flow = &f;
    tcph.th_win = htons(5480);
    tcph.th_flags = TH_SYN;
    UTHSetTCPHdr(p, &tcph);
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpUTInit(&stt.ra_ctx);
    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1) {
        printf("failed in processing packet in StreamTcpPacket\n");
        goto end;
    }

    tcph.th_ack = htonl(1);
    tcph.th_flags = TH_SYN | TH_ACK;
    p->flowflags = FLOW_PKT_TOCLIENT;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1) {
        printf("failed in processing packet in StreamTcpPacket\n");
        goto end;
    }

    tcph.th_ack = htonl(1);
    tcph.th_seq = htonl(1);
    tcph.th_flags = TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1) {
        printf("failed in processing packet in StreamTcpPacket\n");
        goto end;
    }

    tcph.th_ack = htonl(29847);
    tcph.th_seq = htonl(2);
    tcph.th_flags = TH_PUSH | TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpCreateTestPacket(payload, 0x41, 3, 4); /*AAA*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1) {
        printf("failed in processing packet in StreamTcpPacket\n");
        goto end;
    }

    /* last_ack value should be 1 as the previous sent ACK value is out of
       window */
    if (((TcpSession *)(p->flow->protoctx))->server.last_ack != 1) {
        printf("the server.last_ack should be 1, but it is %" PRIu32 "\n",
                ((TcpSession *)(p->flow->protoctx))->server.last_ack);
        goto end;
    }

    tcph.th_ack = htonl(1);
    tcph.th_seq = htonl(1);
    tcph.th_flags = TH_PUSH | TH_ACK;
    p->flowflags = FLOW_PKT_TOCLIENT;

    StreamTcpCreateTestPacket(payload, 0x41, 127, 128); /*AAA*/
    p->payload = payload;
    p->payload_len = 127;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1) {
        printf("failed in processing packet in StreamTcpPacket\n");
        goto end;
    }

    if (((TcpSession *)(p->flow->protoctx))->server.next_seq != 128) {
        printf("the server.next_seq should be 128, but it is %" PRIu32 "\n",
                ((TcpSession *)(p->flow->protoctx))->server.next_seq);
        goto end;
    }

    tcph.th_ack = htonl(256); // in window, but beyond next_seq
    tcph.th_seq = htonl(5);
    tcph.th_flags = TH_PUSH | TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpCreateTestPacket(payload, 0x41, 3, 4); /*AAA*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1) {
        printf("failed in processing packet in StreamTcpPacket\n");
        goto end;
    }

    /* last_ack value should be 256, as the previous sent ACK value
       is inside window */
    if (((TcpSession *)(p->flow->protoctx))->server.last_ack != 256) {
        printf("the server.last_ack should be 1, but it is %" PRIu32 "\n",
                ((TcpSession *)(p->flow->protoctx))->server.last_ack);
        goto end;
    }

    tcph.th_ack = htonl(128);
    tcph.th_seq = htonl(8);
    tcph.th_flags = TH_PUSH | TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpCreateTestPacket(payload, 0x41, 3, 4); /*AAA*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1) {
        printf("failed in processing packet in StreamTcpPacket\n");
        goto end;
    }

    /* last_ack value should be 256 as the previous sent ACK value is inside
       window */
    if (((TcpSession *)(p->flow->protoctx))->server.last_ack != 256) {
        printf("the server.last_ack should be 256, but it is %" PRIu32 "\n",
                ((TcpSession *)(p->flow->protoctx))->server.last_ack);
        goto end;
    }

    ret = 1;

end:
    StreamTcpSessionClear(p->flow->protoctx);
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    return ret;
}

/**
 *  \test   Test the validation of the ACK number before setting up the
 *          stream.last_ack and update the next_seq after loosing the .
 *
 *  \retval On success it returns 1 and on failure 0.
 */

static int StreamTcpTest39(void)
{
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    uint8_t payload[4];
    TCPHdr tcph;
    PacketQueueNoLock pq;

    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));
    memset(&pq, 0, sizeof(PacketQueueNoLock));

    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);

    FLOW_INITIALIZE(&f);
    p->flow = &f;
    tcph.th_win = htons(5480);
    tcph.th_flags = TH_SYN;
    UTHSetTCPHdr(p, &tcph);
    p->flowflags = FLOW_PKT_TOSERVER;
    int ret = 0;

    StreamTcpUTInit(&stt.ra_ctx);

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1) {
        printf("failed in processing packet in StreamTcpPacket\n");
        goto end;
    }

    tcph.th_ack = htonl(1);
    tcph.th_flags = TH_SYN | TH_ACK;
    p->flowflags = FLOW_PKT_TOCLIENT;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1) {
        printf("failed in processing packet in StreamTcpPacket\n");
        goto end;
    }

    tcph.th_ack = htonl(1);
    tcph.th_seq = htonl(1);
    tcph.th_flags = TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1) {
        printf("failed in processing packet in StreamTcpPacket\n");
        goto end;
    }

    tcph.th_ack = htonl(1);
    tcph.th_seq = htonl(1);
    tcph.th_flags = TH_PUSH | TH_ACK;
    p->flowflags = FLOW_PKT_TOCLIENT;

    StreamTcpCreateTestPacket(payload, 0x41, 3, 4); /*AAA*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1) {
        printf("failed in processing packet in StreamTcpPacket\n");
        goto end;
    }

    if (((TcpSession *)(p->flow->protoctx))->server.next_seq != 4) {
        printf("the server.next_seq should be 4, but it is %" PRIu32 "\n",
                ((TcpSession *)(p->flow->protoctx))->server.next_seq);
        goto end;
    }

    tcph.th_ack = htonl(4);
    tcph.th_seq = htonl(2);
    tcph.th_flags = TH_PUSH | TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;

    StreamTcpCreateTestPacket(payload, 0x41, 3, 4); /*AAA*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1) {
        printf("failed in processing packet in StreamTcpPacket\n");
        goto end;
    }

    /* last_ack value should be 4 as the previous sent ACK value is inside
       window */
    if (((TcpSession *)(p->flow->protoctx))->server.last_ack != 4) {
        printf("the server.last_ack should be 4, but it is %" PRIu32 "\n",
                ((TcpSession *)(p->flow->protoctx))->server.last_ack);
        goto end;
    }

    tcph.th_seq = htonl(4);
    tcph.th_ack = htonl(5);
    tcph.th_flags = TH_PUSH | TH_ACK;
    p->flowflags = FLOW_PKT_TOCLIENT;

    StreamTcpCreateTestPacket(payload, 0x41, 3, 4); /*AAA*/
    p->payload = payload;
    p->payload_len = 3;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1) {
        printf("failed in processing packet in StreamTcpPacket\n");
        goto end;
    }

    /* next_seq value should be 2987 as the previous sent ACK value is inside
       window */
    if (((TcpSession *)(p->flow->protoctx))->server.next_seq != 7) {
        printf("the server.next_seq should be 7, but it is %" PRIu32 "\n",
                ((TcpSession *)(p->flow->protoctx))->server.next_seq);
        goto end;
    }

    ret = 1;

end:
    StreamTcpSessionClear(p->flow->protoctx);
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    return ret;
}

/** \test multiple different SYN/ACK, pick first */
static int StreamTcpTest42(void)
{
    int ret = 0;
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    PacketQueueNoLock pq;
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    TcpSession *ssn;

    memset(&pq, 0, sizeof(PacketQueueNoLock));
    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));

    StreamTcpUTInit(&stt.ra_ctx);

    FLOW_INITIALIZE(&f);
    UTHSetTCPHdr(p, &tcph);
    tcph.th_win = htons(5480);
    p->flow = &f;

    /* SYN pkt */
    tcph.th_flags = TH_SYN;
    tcph.th_seq = htonl(100);
    p->flowflags = FLOW_PKT_TOSERVER;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    /* SYN/ACK */
    tcph.th_seq = htonl(500);
    tcph.th_ack = htonl(101);
    tcph.th_flags = TH_SYN | TH_ACK;
    p->flowflags = FLOW_PKT_TOCLIENT;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    /* SYN/ACK */
    tcph.th_seq = htonl(1000);
    tcph.th_ack = htonl(101);
    tcph.th_flags = TH_SYN | TH_ACK;
    p->flowflags = FLOW_PKT_TOCLIENT;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    /* ACK */
    tcph.th_ack = htonl(501);
    tcph.th_seq = htonl(101);
    tcph.th_flags = TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    ssn = p->flow->protoctx;

    if (ssn->state != TCP_ESTABLISHED) {
        printf("state not TCP_ESTABLISHED: ");
        goto end;
    }

    if (ssn->server.isn != 500) {
        SCLogDebug("ssn->server.isn %" PRIu32 " != %" PRIu32 "", ssn->server.isn, 500);
        goto end;
    }
    if (ssn->client.isn != 100) {
        SCLogDebug("ssn->client.isn %" PRIu32 " != %" PRIu32 "", ssn->client.isn, 100);
        goto end;
    }

    StreamTcpSessionClear(p->flow->protoctx);

    ret = 1;
end:
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    return ret;
}

/** \test multiple different SYN/ACK, pick second */
static int StreamTcpTest43(void)
{
    int ret = 0;
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    PacketQueueNoLock pq;
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    TcpSession *ssn;

    memset(&pq, 0, sizeof(PacketQueueNoLock));
    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));

    StreamTcpUTInit(&stt.ra_ctx);

    FLOW_INITIALIZE(&f);
    UTHSetTCPHdr(p, &tcph);
    tcph.th_win = htons(5480);
    p->flow = &f;

    /* SYN pkt */
    tcph.th_flags = TH_SYN;
    tcph.th_seq = htonl(100);
    p->flowflags = FLOW_PKT_TOSERVER;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    /* SYN/ACK */
    tcph.th_seq = htonl(500);
    tcph.th_ack = htonl(101);
    tcph.th_flags = TH_SYN | TH_ACK;
    p->flowflags = FLOW_PKT_TOCLIENT;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    /* SYN/ACK */
    tcph.th_seq = htonl(1000);
    tcph.th_ack = htonl(101);
    tcph.th_flags = TH_SYN | TH_ACK;
    p->flowflags = FLOW_PKT_TOCLIENT;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    /* ACK */
    tcph.th_ack = htonl(1001);
    tcph.th_seq = htonl(101);
    tcph.th_flags = TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    ssn = p->flow->protoctx;

    if (ssn->state != TCP_ESTABLISHED) {
        printf("state not TCP_ESTABLISHED: ");
        goto end;
    }

    if (ssn->server.isn != 1000) {
        SCLogDebug("ssn->server.isn %" PRIu32 " != %" PRIu32 "", ssn->server.isn, 1000);
        goto end;
    }
    if (ssn->client.isn != 100) {
        SCLogDebug("ssn->client.isn %" PRIu32 " != %" PRIu32 "", ssn->client.isn, 100);
        goto end;
    }

    StreamTcpSessionClear(p->flow->protoctx);

    ret = 1;
end:
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    return ret;
}

/** \test multiple different SYN/ACK, pick neither */
static int StreamTcpTest44(void)
{
    int ret = 0;
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    PacketQueueNoLock pq;
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    TcpSession *ssn;

    memset(&pq, 0, sizeof(PacketQueueNoLock));
    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));

    StreamTcpUTInit(&stt.ra_ctx);

    FLOW_INITIALIZE(&f);
    UTHSetTCPHdr(p, &tcph);
    tcph.th_win = htons(5480);
    p->flow = &f;

    /* SYN pkt */
    tcph.th_flags = TH_SYN;
    tcph.th_seq = htonl(100);
    p->flowflags = FLOW_PKT_TOSERVER;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    /* SYN/ACK */
    tcph.th_seq = htonl(500);
    tcph.th_ack = htonl(101);
    tcph.th_flags = TH_SYN | TH_ACK;
    p->flowflags = FLOW_PKT_TOCLIENT;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    /* SYN/ACK */
    tcph.th_seq = htonl(1000);
    tcph.th_ack = htonl(101);
    tcph.th_flags = TH_SYN | TH_ACK;
    p->flowflags = FLOW_PKT_TOCLIENT;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    /* ACK */
    tcph.th_ack = htonl(3001);
    tcph.th_seq = htonl(101);
    tcph.th_flags = TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;

    if (StreamTcpPacket(&tv, p, &stt, &pq) != -1)
        goto end;

    ssn = p->flow->protoctx;

    if (ssn->state != TCP_SYN_RECV) {
        SCLogDebug("state not TCP_SYN_RECV");
        goto end;
    }

    if (ssn->client.isn != 100) {
        SCLogDebug("ssn->client.isn %" PRIu32 " != %" PRIu32 "", ssn->client.isn, 100);
        goto end;
    }

    StreamTcpSessionClear(p->flow->protoctx);

    ret = 1;
end:
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    return ret;
}

/** \test multiple different SYN/ACK, over the queue limit.
 * The newest state is retained by evicting the oldest queued one, so that the
 * final ACK of the handshake can still be reconciled. */
static int StreamTcpTest45(void)
{
    int ret = 0;
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    PacketQueueNoLock pq;
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    TcpSession *ssn;

    memset(&pq, 0, sizeof(PacketQueueNoLock));
    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));

    StreamTcpUTInit(&stt.ra_ctx);
    stream_config.max_synack_queued = 2;

    FLOW_INITIALIZE(&f);
    UTHSetTCPHdr(p, &tcph);
    tcph.th_win = htons(5480);
    p->flow = &f;

    /* SYN pkt */
    tcph.th_flags = TH_SYN;
    tcph.th_seq = htonl(100);
    p->flowflags = FLOW_PKT_TOSERVER;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    /* SYN/ACK */
    tcph.th_seq = htonl(500);
    tcph.th_ack = htonl(101);
    tcph.th_flags = TH_SYN | TH_ACK;
    p->flowflags = FLOW_PKT_TOCLIENT;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    /* SYN/ACK */
    tcph.th_seq = htonl(1000);
    tcph.th_ack = htonl(101);
    tcph.th_flags = TH_SYN | TH_ACK;
    p->flowflags = FLOW_PKT_TOCLIENT;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    /* SYN/ACK */
    tcph.th_seq = htonl(2000);
    tcph.th_ack = htonl(101);
    tcph.th_flags = TH_SYN | TH_ACK;
    p->flowflags = FLOW_PKT_TOCLIENT;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    /* SYN/ACK: over the limit, so the oldest queued state is evicted to make
     * room for this one: it is the one the client is most likely to ack. */
    tcph.th_seq = htonl(3000);
    tcph.th_ack = htonl(101);
    tcph.th_flags = TH_SYN | TH_ACK;
    p->flowflags = FLOW_PKT_TOCLIENT;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    ssn = p->flow->protoctx;

    /* rotating in place must not grow the queue */
    if (ssn->hs_count != stream_config.max_synack_queued) {
        printf("hs_count %u != max_synack_queued %u: ", (unsigned)ssn->hs_count,
                (unsigned)stream_config.max_synack_queued);
        goto end;
    }

    /* ACK */
    tcph.th_ack = htonl(3001);
    tcph.th_seq = htonl(101);
    tcph.th_flags = TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;

    if (StreamTcpPacket(&tv, p, &stt, &pq) == -1)
        goto end;

    if (ssn->state != TCP_ESTABLISHED) {
        printf("state not TCP_ESTABLISHED: ");
        goto end;
    }

    if (ssn->server.isn != 3000) {
        SCLogDebug("ssn->server.isn %" PRIu32 " != %" PRIu32 "", ssn->server.isn, 3000);
        goto end;
    }
    if (ssn->client.isn != 100) {
        SCLogDebug("ssn->client.isn %" PRIu32 " != %" PRIu32 "", ssn->client.isn, 100);
        goto end;
    }

    StreamTcpSessionClear(p->flow->protoctx);

    ret = 1;
end:
    PacketFree(p);
    StreamTcpUTDeinit(stt.ra_ctx);
    return ret;
}

/** \test SYN/ACK queue over the limit: the rotation evicts the oldest queued
 *  candidate and keeps the ones queued after it */
static int StreamTcpTest45b(void)
{
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    PacketQueueNoLock pq;
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);

    memset(&pq, 0, sizeof(PacketQueueNoLock));
    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));

    StreamTcpUTInit(&stt.ra_ctx);
    stream_config.max_synack_queued = 2;

    FLOW_INITIALIZE(&f);
    UTHSetTCPHdr(p, &tcph);
    tcph.th_win = htons(5480);
    p->flow = &f;

    tcph.th_flags = TH_SYN;
    tcph.th_seq = htonl(100);
    p->flowflags = FLOW_PKT_TOSERVER;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    /* 500 becomes the session state, 1000 and 2000 fill the queue, 3000
     * rotates out the oldest queued one: 1000 */
    const uint32_t synacks[] = { 500, 1000, 2000, 3000 };
    for (size_t i = 0; i < sizeof(synacks) / sizeof(synacks[0]); i++) {
        tcph.th_seq = htonl(synacks[i]);
        tcph.th_ack = htonl(101);
        tcph.th_flags = TH_SYN | TH_ACK;
        p->flowflags = FLOW_PKT_TOCLIENT;
        FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);
    }

    TcpSession *ssn = p->flow->protoctx;
    FAIL_IF_NOT(ssn->hs_count == 2);
    bool has1000 = false, has2000 = false, has3000 = false;
    for (const TcpExceptionState *q = ssn->exception; q != NULL; q = q->next) {
        has1000 |= q->seq == 1000;
        has2000 |= q->seq == 2000;
        has3000 |= q->seq == 3000;
    }
    FAIL_IF(has1000);
    FAIL_IF_NOT(has2000);
    FAIL_IF_NOT(has3000);

    StreamTcpSessionClear(p->flow->protoctx);
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    PASS;
}

/** \test SYN/ACK candidates are freed once the 3WHS completes on one of them */
static int StreamTcpTest45c(void)
{
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    PacketQueueNoLock pq;
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);

    memset(&pq, 0, sizeof(PacketQueueNoLock));
    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));

    StreamTcpUTInit(&stt.ra_ctx);
    stream_config.max_synack_queued = 2;

    FLOW_INITIALIZE(&f);
    UTHSetTCPHdr(p, &tcph);
    tcph.th_win = htons(5480);
    p->flow = &f;

    tcph.th_flags = TH_SYN;
    tcph.th_seq = htonl(100);
    p->flowflags = FLOW_PKT_TOSERVER;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    /* 500 becomes the session state, 1000 and 2000 are queued */
    const uint32_t synacks[] = { 500, 1000, 2000 };
    for (size_t i = 0; i < sizeof(synacks) / sizeof(synacks[0]); i++) {
        tcph.th_seq = htonl(synacks[i]);
        tcph.th_ack = htonl(101);
        tcph.th_flags = TH_SYN | TH_ACK;
        p->flowflags = FLOW_PKT_TOCLIENT;
        FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);
    }
    TcpSession *ssn = p->flow->protoctx;
    FAIL_IF_NOT(ssn->hs_count == 2);

    /* ACK for a queued candidate */
    tcph.th_seq = htonl(101);
    tcph.th_ack = htonl(1001);
    tcph.th_flags = TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    FAIL_IF_NOT(ssn->state == TCP_ESTABLISHED);
    FAIL_IF_NOT(ssn->server.isn == 1000);
    FAIL_IF_NOT(ssn->hs_count == 0);
    FAIL_IF_NOT(ssn->exception == NULL);

    StreamTcpSessionClear(p->flow->protoctx);
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    PASS;
}

/** \test a RST in SYN_RECV that the server ignores: the queued SYN/ACKs survive the
 *  CLOSED detour, so the ACK for one still completes the 3WHS */
static int StreamTcpTest45d(void)
{
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    PacketQueueNoLock pq;
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);

    memset(&pq, 0, sizeof(PacketQueueNoLock));
    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));

    StreamTcpUTInit(&stt.ra_ctx);
    stream_config.max_synack_queued = 2;

    FLOW_INITIALIZE(&f);
    UTHSetTCPHdr(p, &tcph);
    tcph.th_win = htons(5480);
    p->flow = &f;

    tcph.th_flags = TH_SYN;
    tcph.th_seq = htonl(100);
    p->flowflags = FLOW_PKT_TOSERVER;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    /* 500 becomes the session state, 1000 is queued */
    const uint32_t synacks[] = { 500, 1000 };
    for (size_t i = 0; i < sizeof(synacks) / sizeof(synacks[0]); i++) {
        tcph.th_seq = htonl(synacks[i]);
        tcph.th_ack = htonl(101);
        tcph.th_flags = TH_SYN | TH_ACK;
        p->flowflags = FLOW_PKT_TOCLIENT;
        FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);
    }
    TcpSession *ssn = p->flow->protoctx;
    FAIL_IF_NOT(ssn->hs_count == 1);

    tcph.th_seq = htonl(101);
    tcph.th_ack = 0;
    tcph.th_flags = TH_RST;
    p->flowflags = FLOW_PKT_TOSERVER;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);
    FAIL_IF_NOT(ssn->state == TCP_CLOSED);
    FAIL_IF_NOT(ssn->hs_count == 1);

    /* ACK for the queued candidate: the session resumes from SYN_RECV */
    p->events.cnt = 0;
    tcph.th_seq = htonl(101);
    tcph.th_ack = htonl(1001);
    tcph.th_flags = TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    for (uint8_t i = 0; i < p->events.cnt; i++) {
        FAIL_IF(p->events.events[i] == STREAM_3WHS_RIGHT_SEQ_WRONG_ACK_EVASION);
    }
    FAIL_IF_NOT(ssn->state == TCP_ESTABLISHED);
    FAIL_IF_NOT(ssn->server.isn == 1000);
    FAIL_IF_NOT(ssn->hs_count == 0);
    FAIL_IF_NOT(ssn->exception == NULL);

    StreamTcpSessionClear(p->flow->protoctx);
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    PASS;
}

/** \test SYN in ESTABLISHED: the resend events compare its SEQ with the ISN */
static int StreamTcpTestEstSynResend(void)
{
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    PacketQueueNoLock pq;
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);

    memset(&pq, 0, sizeof(PacketQueueNoLock));
    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));

    StreamTcpUTInit(&stt.ra_ctx);
    FLOW_INITIALIZE(&f);
    UTHSetTCPHdr(p, &tcph);
    tcph.th_win = htons(5480);
    p->flow = &f;

    tcph.th_flags = TH_SYN;
    tcph.th_seq = htonl(100);
    p->flowflags = FLOW_PKT_TOSERVER;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    tcph.th_flags = TH_SYN | TH_ACK;
    tcph.th_seq = htonl(500);
    tcph.th_ack = htonl(101);
    p->flowflags = FLOW_PKT_TOCLIENT;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    tcph.th_flags = TH_ACK;
    tcph.th_seq = htonl(101);
    tcph.th_ack = htonl(501);
    p->flowflags = FLOW_PKT_TOSERVER;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);
    TcpSession *ssn = p->flow->protoctx;
    FAIL_IF_NOT(ssn->state == TCP_ESTABLISHED);

    /* resend of the original SYN */
    tcph.th_flags = TH_SYN;
    tcph.th_seq = htonl(100);
    tcph.th_ack = 0;
    p->events.cnt = 0;
    (void)StreamTcpPacket(&tv, p, &stt, &pq);
    FAIL_IF_NOT(ENGINE_ISSET_EVENT(p, STREAM_EST_SYN_RESEND));
    FAIL_IF(ENGINE_ISSET_EVENT(p, STREAM_EST_SYN_RESEND_DIFF_SEQ));

    /* SYN with another SEQ */
    tcph.th_seq = htonl(7000);
    p->events.cnt = 0;
    (void)StreamTcpPacket(&tv, p, &stt, &pq);
    FAIL_IF_NOT(ENGINE_ISSET_EVENT(p, STREAM_EST_SYN_RESEND_DIFF_SEQ));
    FAIL_IF(ENGINE_ISSET_EVENT(p, STREAM_EST_SYN_RESEND));

    StreamTcpSessionClear(p->flow->protoctx);
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    PASS;
}

/**
 *  \brief A direction that stopped reassembling must keep tracking ACK's.
 *
 *  Emulates the stream state of a flow that carried 2^31 bytes past the point
 *  where reassembly depth was reached: base_seq froze there, last_ack is at the
 *  far edge of the sequence space that base_seq can still compare against, and
 *  the next ACK of the peer is a regular in-window one. Taking 2^31 bytes of
 *  traffic to get there is not the point of the test: the arithmetic is what
 *  matters, so the numbers are set directly.
 */
static int StreamTcpTest46(void)
{
    TcpSession ssn;
    memset(&ssn, 0, sizeof(ssn));
    TcpStream *stream = &ssn.client;
    stream->isn = 1000;
    stream->base_seq = stream->isn + 1 + 4096;
    stream->last_ack = stream->base_seq + (uint32_t)INT32_MAX - 1;
    stream->next_seq = stream->last_ack + 1;
    stream->flags = STREAMTCP_STREAM_FLAG_NOREASSEMBLY | STREAMTCP_STREAM_FLAG_DEPTH_REACHED;

    /* what a peer sends: a step forward of one packet, well inside the window */
    const uint32_t ack = stream->next_seq + 8192;
    StreamTcpUpdateLastAck((&ssn), stream, ack);
    FAIL_IF(stream->last_ack != ack);
    PASS;
}

/**
 *  \brief The same ACK must still be refused while the direction is
 *         reassembling, for base_seq tracks the stream there and an ACK that
 *         far ahead of it is not a real one (see Redmine #6865).
 */
static int StreamTcpTest47(void)
{
    TcpSession ssn;
    memset(&ssn, 0, sizeof(ssn));
    TcpStream *stream = &ssn.client;
    stream->isn = 1000;
    stream->base_seq = stream->isn + 1 + 4096;
    stream->last_ack = stream->base_seq + (uint32_t)INT32_MAX - 1;
    stream->next_seq = stream->last_ack + 1;

    const uint32_t prev_last_ack = stream->last_ack;
    const uint32_t ack = stream->next_seq + 8192;
    StreamTcpUpdateLastAck((&ssn), stream, ack);
    FAIL_IF(stream->last_ack != prev_last_ack);
    PASS;
}

/**
 *  \brief the Redmine #6865 shape on a direction that stopped reassembling
 *
 *  The bound is dropped there, so this is the state to check: an ACK that is
 *  ahead of last_ack yet behind base_seq. StreamTcpUpdateLastAck() only ever
 *  moves last_ack forward, as the first half of its condition is
 *  SEQ_GT(ack, last_ack), so what is at stake is not a backwards step but
 *  whether a last_ack behind base_seq is still readable. It is:
 *  STREAM_LASTACK_GT_BASESEQ() is false for it, so the reassembly side takes
 *  the base offset as the absolute last_ack and reports no progress rather
 *  than a negative one. Follow up with a regular ACK to show tracking resumes.
 */
static int StreamTcpTest48(void)
{
    TcpSession ssn;
    memset(&ssn, 0, sizeof(ssn));
    TcpStream *stream = &ssn.client;
    stream->isn = 1000;
    stream->base_seq = stream->isn + 1 + 4096;
    stream->last_ack = stream->base_seq - 8192;
    stream->next_seq = stream->base_seq;
    stream->next_win = stream->last_ack + 65535;
    stream->tcp_flags = TH_ACK;
    stream->flags = STREAMTCP_STREAM_FLAG_NOREASSEMBLY | STREAMTCP_STREAM_FLAG_DEPTH_REACHED;

    /* ahead of last_ack, behind base_seq: what #6865 refuses on a stream that
     * is still being reassembled (see StreamTcpTest47) */
    const uint32_t prev = stream->last_ack;
    const uint32_t ack = stream->base_seq - 4096;
    FAIL_IF(!SEQ_GT(ack, prev));
    FAIL_IF(SEQ_GT(ack, stream->base_seq));
    StreamTcpUpdateLastAck((&ssn), stream, ack);
    FAIL_IF(stream->last_ack != ack);
    FAIL_IF(SEQ_LT(stream->last_ack, prev));
    FAIL_IF(STREAM_LASTACK_GT_BASESEQ(stream));
    FAIL_IF(stream->next_win != prev + 65535);

    /* and the next regular ACK, now past base_seq, tracks as usual */
    const uint32_t next = stream->base_seq + 4096;
    StreamTcpUpdateLastAck((&ssn), stream, next);
    FAIL_IF(stream->last_ack != next);
    FAIL_IF(!STREAM_LASTACK_GT_BASESEQ(stream));
    PASS;
}

/** \test a second queued SYN must not cut the urgent hole state off the list
 *
 *  StreamTcp3whsStoreSyn appends behind the last handshake node it found; the
 *  urgent nodes hang behind that node, so the append has to keep them attached.
 *  Shape: TFO SYN with URG noted a hole in SYN_SENT, then two SYN resends that
 *  differ from the session (a new TSval is enough), so the second one appends.
 */
static int StreamTcpTest52(void)
{
    TcpReassemblyThreadCtx *ra_ctx = NULL;
    TcpSession ssn;
    StreamTcpUTInit(&ra_ctx);
    StreamTcpUTSetupSession(&ssn);
    ssn.state = TCP_SYN_SENT;
    ssn.client.isn = 100;

    const uint64_t memuse0 = SC_ATOMIC_GET(st_memuse);
    TcpUrgHoles *h = StreamTcpUrgStateGet(&ssn, STREAM_TOSERVER, true);
    FAIL_IF_NULL(h);

    Packet *p = UTHBuildPacket(NULL, 0, IPPROTO_TCP);
    FAIL_IF_NULL(p);

    /* first resend: no handshake node yet, so the old SYN is prepended */
    FAIL_IF(StreamTcp3whsStoreSyn(&ssn, p) != 0);
    FAIL_IF(ssn.hs_count != 1);
    FAIL_IF(StreamTcpUrgStateGet(&ssn, STREAM_TOSERVER, false) != h);

    /* second resend: a different SYN, appended behind the first candidate */
    ssn.client.isn = 200;
    FAIL_IF(StreamTcp3whsStoreSyn(&ssn, p) != 0);
    FAIL_IF(ssn.hs_count != 2);
    /* the urgent node must still be reachable from the session */
    FAIL_IF(StreamTcpUrgStateGet(&ssn, STREAM_TOSERVER, false) != h);

    UTHFreePacket(p);
    StreamTcpUTClearSession(&ssn);
    /* and everything charged must have come back */
    FAIL_IF(SC_ATOMIC_GET(st_memuse) != memuse0);
    StreamTcpUTDeinit(ra_ctx);
    PASS;
}

/**
 *  \test   After a RST from the client, data from the server does not resume the
 *          session: a genuine RST is followed by the data the server had in flight.
 */
static int StreamTcpTest49Peer(void)
{
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    PacketQueueNoLock pq;
    uint8_t payload[] = { 0x41, 0x42, 0x43 };
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);

    memset(&pq, 0, sizeof(PacketQueueNoLock));
    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));

    StreamTcpUTInit(&stt.ra_ctx);

    FLOW_INITIALIZE(&f);
    UTHSetTCPHdr(p, &tcph);
    tcph.th_win = htons(5480);
    p->flow = &f;

    tcph.th_seq = htonl(100);
    tcph.th_flags = TH_SYN;
    p->flowflags = FLOW_PKT_TOSERVER;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    tcph.th_seq = htonl(500);
    tcph.th_ack = htonl(101);
    tcph.th_flags = TH_SYN | TH_ACK;
    p->flowflags = FLOW_PKT_TOCLIENT;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    tcph.th_seq = htonl(101);
    tcph.th_ack = htonl(501);
    tcph.th_flags = TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    TcpSession *ssn = (TcpSession *)f.protoctx;
    FAIL_IF_NULL(ssn);
    FAIL_IF(ssn->state != TCP_ESTABLISHED);

    tcph.th_flags = TH_RST | TH_ACK;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);
    FAIL_IF(ssn->state != TCP_CLOSED);

    /* the rest of a response the server had in flight */
    tcph.th_seq = htonl(501);
    tcph.th_ack = htonl(101);
    tcph.th_flags = TH_PUSH | TH_ACK;
    p->flowflags = FLOW_PKT_TOCLIENT;
    p->payload = payload;
    p->payload_len = sizeof(payload);
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);
    FAIL_IF(ssn->state != TCP_CLOSED);
    FAIL_IF(ssn->server.next_seq != 501);
    for (uint8_t i = 0; i < p->events.cnt; i++) {
        FAIL_IF(p->events.events[i] == STREAM_SUSPECTED_RST_INJECT);
    }
    FAIL_IF_NOT(ssn->server.flags & STREAMTCP_STREAM_FLAG_RST_RECV);

    StreamTcpSessionClear(p->flow->protoctx);
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    PASS;
}

/**
 *  \test   A RST that closes an established session has to arm the post-RST
 *          tracking, so that traffic from the peer that sent the RST resumes
 *          inspection and raises stream.suspected_rst_inject.
 *
 *  \retval On success it returns 1 and on failure 0.
 */
static int StreamTcpTest49(void)
{
    bool event_found = false;
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    PacketQueueNoLock pq;
    uint8_t payload[] = { 0x41, 0x42, 0x43 };
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    TcpSession *ssn;

    memset(&pq, 0, sizeof(PacketQueueNoLock));
    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));

    StreamTcpUTInit(&stt.ra_ctx);

    FLOW_INITIALIZE(&f);
    UTHSetTCPHdr(p, &tcph);
    tcph.th_win = htons(5480);
    p->flow = &f;

    /* SYN */
    tcph.th_seq = htonl(100);
    tcph.th_flags = TH_SYN;
    p->flowflags = FLOW_PKT_TOSERVER;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    /* SYN/ACK */
    tcph.th_seq = htonl(500);
    tcph.th_ack = htonl(101);
    tcph.th_flags = TH_SYN | TH_ACK;
    p->flowflags = FLOW_PKT_TOCLIENT;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    /* ACK */
    tcph.th_seq = htonl(101);
    tcph.th_ack = htonl(501);
    tcph.th_flags = TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    ssn = (TcpSession *)f.protoctx;
    FAIL_IF_NULL(ssn);                      // no session established
    FAIL_IF(ssn->state != TCP_ESTABLISHED); // state not TCP_ESTABLISHED

    /* a RST from the client: the engine accepts it and closes the session */
    tcph.th_seq = htonl(101);
    tcph.th_ack = htonl(501);
    tcph.th_flags = TH_RST | TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;
    p->payload = NULL;
    p->payload_len = 0;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    FAIL_IF(ssn->state != TCP_CLOSED);                      // RST did not close the session
    FAIL_IF_NOT(ssn->flags & STREAMTCP_FLAG_CLOSED_BY_RST); // CLOSED_BY_RST not set

    /* The stream that received the RST has to carry the marker; without it
     * neither StreamTcpPacketStateClosed() nor
     * StreamTcpPacketCheckPostRst() can act on this session. */
    FAIL_IF_NOT(ssn->server.flags & STREAMTCP_STREAM_FLAG_RST_RECV);

    /* ... but the client ignores the RST and keeps talking */
    tcph.th_seq = htonl(101);
    tcph.th_ack = htonl(501);
    tcph.th_flags = TH_PUSH | TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;
    p->payload = payload;
    p->payload_len = sizeof(payload);
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    /* inspection of the session resumes */
    FAIL_IF(ssn->state != TCP_ESTABLISHED);             // session not recovered
    FAIL_IF(ssn->flags & STREAMTCP_FLAG_CLOSED_BY_RST); // CLOSED_BY_RST still set

    for (uint8_t i = 0; i < p->events.cnt; i++) {
        if (p->events.events[i] == STREAM_SUSPECTED_RST_INJECT)
            event_found = true;
    }
    FAIL_IF_NOT(event_found); // stream.suspected_rst_inject event not set

    StreamTcpSessionClear(p->flow->protoctx);
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    PASS;
}

/**
 *  \test   A keep-alive from the peer that sent the RST must not disarm the
 *          post-RST tracking: the session has to stay recoverable so that the
 *          next packet with payload is inspected again.
 *
 *  \retval On success it returns 1 and on failure 0.
 */
static int StreamTcpTest50(void)
{
    bool event_found = false;
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    PacketQueueNoLock pq;
    uint8_t payload[] = { 0x41, 0x42, 0x43 };
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    TcpSession *ssn;

    memset(&pq, 0, sizeof(PacketQueueNoLock));
    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));

    StreamTcpUTInit(&stt.ra_ctx);

    FLOW_INITIALIZE(&f);
    UTHSetTCPHdr(p, &tcph);
    tcph.th_win = htons(5480);
    p->flow = &f;

    /* SYN */
    tcph.th_seq = htonl(100);
    tcph.th_flags = TH_SYN;
    p->flowflags = FLOW_PKT_TOSERVER;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    /* SYN/ACK */
    tcph.th_seq = htonl(500);
    tcph.th_ack = htonl(101);
    tcph.th_flags = TH_SYN | TH_ACK;
    p->flowflags = FLOW_PKT_TOCLIENT;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    /* ACK */
    tcph.th_seq = htonl(101);
    tcph.th_ack = htonl(501);
    tcph.th_flags = TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    ssn = (TcpSession *)f.protoctx;
    FAIL_IF_NULL(ssn);
    FAIL_IF(ssn->state != TCP_ESTABLISHED);

    /* RST from the client, accepted: session closed */
    tcph.th_seq = htonl(101);
    tcph.th_ack = htonl(501);
    tcph.th_flags = TH_RST | TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;
    p->payload = NULL;
    p->payload_len = 0;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);
    FAIL_IF(ssn->state != TCP_CLOSED);
    FAIL_IF_NOT(ssn->server.flags & STREAMTCP_STREAM_FLAG_RST_RECV);

    /* A keep-alive from the same sender: seq one before next_seq, ack the
     * peer's last_ack. It carries no data, so it takes a skip path and must
     * leave the session recoverable. */
    tcph.th_seq = htonl(100);
    tcph.th_ack = htonl(501);
    tcph.th_flags = TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;
    p->payload = NULL;
    p->payload_len = 0;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    FAIL_IF_NOT(
            ssn->server.flags & STREAMTCP_STREAM_FLAG_RST_RECV); // keep-alive disarmed the tracking

    for (uint8_t i = 0; i < p->events.cnt; i++) {
        if (p->events.events[i] == STREAM_SUSPECTED_RST_INJECT)
            event_found = true;
    }
    /* the keep-alive alone proves the peer survived the RST, so the event may
     * already be raised here; what must not happen is disarming the recovery. */

    /* the client keeps talking */
    tcph.th_seq = htonl(101);
    tcph.th_ack = htonl(501);
    tcph.th_flags = TH_PUSH | TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;
    p->payload = payload;
    p->payload_len = sizeof(payload);
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    FAIL_IF(ssn->state != TCP_ESTABLISHED); // session not recovered after keep-alive

    for (uint8_t i = 0; i < p->events.cnt; i++) {
        if (p->events.events[i] == STREAM_SUSPECTED_RST_INJECT)
            event_found = true;
    }
    FAIL_IF_NOT(event_found); // stream.suspected_rst_inject event not set

    StreamTcpSessionClear(p->flow->protoctx);
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    PASS;
}

/**
 *  \test   Resuming a session that a RST closed has to bring the flow state
 *          along, otherwise it keeps the closed timeout and reports closed.
 *
 *  \retval On success it returns 1 and on failure 0.
 */
static int StreamTcpTest51(void)
{
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    PacketQueueNoLock pq;
    uint8_t payload[] = { 0x41, 0x42, 0x43 };
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    TcpSession *ssn;

    memset(&pq, 0, sizeof(PacketQueueNoLock));
    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));

    StreamTcpUTInit(&stt.ra_ctx);

    FLOW_INITIALIZE(&f);
    UTHSetTCPHdr(p, &tcph);
    tcph.th_win = htons(5480);
    p->flow = &f;

    /* SYN */
    tcph.th_seq = htonl(100);
    tcph.th_flags = TH_SYN;
    p->flowflags = FLOW_PKT_TOSERVER;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    /* SYN/ACK */
    tcph.th_seq = htonl(500);
    tcph.th_ack = htonl(101);
    tcph.th_flags = TH_SYN | TH_ACK;
    p->flowflags = FLOW_PKT_TOCLIENT;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    /* ACK */
    tcph.th_seq = htonl(101);
    tcph.th_ack = htonl(501);
    tcph.th_flags = TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    ssn = (TcpSession *)f.protoctx;
    FAIL_IF_NULL(ssn);
    FAIL_IF(ssn->state != TCP_ESTABLISHED);
    FAIL_IF(f.flow_state != FLOW_STATE_ESTABLISHED); // flow not established before the RST

    /* RST from the client, accepted: session closed */
    tcph.th_seq = htonl(101);
    tcph.th_ack = htonl(501);
    tcph.th_flags = TH_RST | TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;
    p->payload = NULL;
    p->payload_len = 0;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);
    FAIL_IF(ssn->state != TCP_CLOSED);
    FAIL_IF(f.flow_state != FLOW_STATE_CLOSED); // flow state did not follow the RST

    /* the client ignores the RST and keeps talking: the session resumes */
    tcph.th_seq = htonl(101);
    tcph.th_ack = htonl(501);
    tcph.th_flags = TH_PUSH | TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;
    p->payload = payload;
    p->payload_len = sizeof(payload);
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    FAIL_IF(ssn->state != TCP_ESTABLISHED); // session not recovered
    FAIL_IF(f.flow_state !=
            FLOW_STATE_ESTABLISHED); // resumed session keeps the closed flow timeout

    StreamTcpSessionClear(p->flow->protoctx);
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    PASS;
}

/** \brief test session: 3WHS, linux policy on both streams */
static TcpSession *StreamTcpTest53Ssn(
        Packet *p, ThreadVars *tv, StreamTcpThread *stt, PacketQueueNoLock *pq, TCPHdr *tcph)
{
    tcph->th_win = htons(5480);
    tcph->th_flags = TH_SYN;
    UTHSetTCPHdr(p, tcph);
    p->flowflags = FLOW_PKT_TOSERVER;
    if (StreamTcpPacket(tv, p, stt, pq) == -1)
        return NULL;

    tcph->th_ack = htonl(1);
    tcph->th_flags = TH_SYN | TH_ACK;
    UTHSetTCPHdr(p, tcph);
    p->flowflags = FLOW_PKT_TOCLIENT;
    if (StreamTcpPacket(tv, p, stt, pq) == -1)
        return NULL;

    tcph->th_ack = htonl(1);
    tcph->th_seq = htonl(1);
    tcph->th_flags = TH_ACK;
    UTHSetTCPHdr(p, tcph);
    p->flowflags = FLOW_PKT_TOSERVER;
    if (StreamTcpPacket(tv, p, stt, pq) == -1)
        return NULL;

    TcpSession *ssn = (TcpSession *)p->flow->protoctx;
    if (ssn == NULL || ssn->state != TCP_ESTABLISHED || ssn->client.next_seq != 1 ||
            ssn->server.next_seq != 1) {
        return NULL;
    }
    ssn->client.os_policy = OS_POLICY_LINUX;
    ssn->server.os_policy = OS_POLICY_LINUX;
    return ssn;
}

/** \brief linux policy: a FIN from \a toserver's side, then RSTs from that side
 *         around it; \retval 1 if only the ones next to the FIN close the session */
static int StreamTcpTest53FinDirection(bool toserver)
{
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    PacketQueueNoLock pq;
    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));
    memset(&pq, 0, sizeof(PacketQueueNoLock));

    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    FLOW_INITIALIZE(&f);
    p->flow = &f;
    StreamTcpUTInit(&stt.ra_ctx);

    TcpSession *ssn = StreamTcpTest53Ssn(p, &tv, &stt, &pq, &tcph);
    FAIL_IF_NULL(ssn);
    const uint8_t flowflags = toserver ? FLOW_PKT_TOSERVER : FLOW_PKT_TOCLIENT;

    /* before a FIN, rcv_nxt - 1 is no RST a Linux host acts on */
    tcph.th_seq = htonl(0);
    tcph.th_ack = 0;
    tcph.th_flags = TH_RST;
    UTHSetTCPHdr(p, &tcph);
    p->flowflags = flowflags;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) != -1);
    FAIL_IF(ssn->state != TCP_ESTABLISHED);

    /* the FIN at 1: the receiver's rcv_nxt becomes 2 */
    tcph.th_seq = htonl(1);
    tcph.th_ack = htonl(1);
    tcph.th_flags = TH_FIN | TH_ACK;
    UTHSetTCPHdr(p, &tcph);
    p->flowflags = flowflags;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);
    FAIL_IF(ssn->state != (toserver ? TCP_CLOSE_WAIT : TCP_FIN_WAIT1));

    /* rcv_nxt + 1 still challenged */
    tcph.th_seq = htonl(3);
    tcph.th_ack = 0;
    tcph.th_flags = TH_RST;
    UTHSetTCPHdr(p, &tcph);
    p->flowflags = flowflags;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) != -1);
    FAIL_IF(ssn->state == TCP_CLOSED);

    /* a client FIN is not in next_seq until acked, a server FIN is: the RST at
     * rcv_nxt is one past next_seq for the client, at rcv_nxt - 1 one below for
     * the server */
    tcph.th_seq = htonl(toserver ? 2 : 1);
    UTHSetTCPHdr(p, &tcph);
    p->flowflags = flowflags;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) < 0);
    FAIL_IF(ssn->state != TCP_CLOSED);

    StreamTcpSessionClear(p->flow->protoctx);
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    PASS;
}

/** \test Linux takes a RST at rcv_nxt and, once it holds the sender's FIN, at
 *        rcv_nxt - 1 (tcp_reset_check()) */
static int StreamTcpTest53Fin(void)
{
    FAIL_IF_NOT(StreamTcpTest53FinDirection(true));
    FAIL_IF_NOT(StreamTcpTest53FinDirection(false));
    PASS;
}

/** \test once the server acks the client's FIN, next_seq counts it: a client RST
 *        at the FIN's own sequence number still resets, one past rcv_nxt does not */
static int StreamTcpTest53FinAcked(void)
{
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    PacketQueueNoLock pq;
    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));
    memset(&pq, 0, sizeof(PacketQueueNoLock));

    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    FLOW_INITIALIZE(&f);
    p->flow = &f;
    StreamTcpUTInit(&stt.ra_ctx);

    TcpSession *ssn = StreamTcpTest53Ssn(p, &tv, &stt, &pq, &tcph);
    FAIL_IF_NULL(ssn);

    tcph.th_seq = htonl(1);
    tcph.th_ack = htonl(1);
    tcph.th_flags = TH_FIN | TH_ACK;
    UTHSetTCPHdr(p, &tcph);
    p->flowflags = FLOW_PKT_TOSERVER;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);
    FAIL_IF(ssn->state != TCP_CLOSE_WAIT);

    /* the server acks the FIN */
    tcph.th_seq = htonl(1);
    tcph.th_ack = htonl(2);
    tcph.th_flags = TH_ACK;
    UTHSetTCPHdr(p, &tcph);
    p->flowflags = FLOW_PKT_TOCLIENT;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);
    FAIL_IF(ssn->client.next_seq != 2);

    tcph.th_seq = htonl(3);
    tcph.th_ack = 0;
    tcph.th_flags = TH_RST;
    UTHSetTCPHdr(p, &tcph);
    p->flowflags = FLOW_PKT_TOSERVER;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) != -1);
    FAIL_IF(ssn->state == TCP_CLOSED);

    tcph.th_seq = htonl(1);
    UTHSetTCPHdr(p, &tcph);
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) < 0);
    FAIL_IF(ssn->state != TCP_CLOSED);

    StreamTcpSessionClear(p->flow->protoctx);
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    PASS;
}

/** \test a midstream pickup on a client FIN starts in FIN_WAIT1: no server FIN
 *        there, so a server RST one below its next_seq stays challenged */
static int StreamTcpTest53FinMidstream(void)
{
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    PacketQueueNoLock pq;
    uint8_t payload[4] = { 'a', 'b', 'c', 'd' };
    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));
    memset(&pq, 0, sizeof(PacketQueueNoLock));

    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    FLOW_INITIALIZE(&f);
    p->flow = &f;
    StreamTcpUTInit(&stt.ra_ctx);
    stream_config.midstream = true;

    tcph.th_win = htons(5480);
    tcph.th_seq = htonl(10);
    tcph.th_ack = htonl(20);
    tcph.th_flags = TH_FIN | TH_ACK;
    UTHSetTCPHdr(p, &tcph);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->payload = payload;
    p->payload_len = sizeof(payload);
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);
    TcpSession *ssn = (TcpSession *)p->flow->protoctx;
    FAIL_IF_NULL(ssn);
    FAIL_IF(ssn->state != TCP_FIN_WAIT1);
    FAIL_IF(ssn->server.next_seq != 20);
    ssn->client.os_policy = OS_POLICY_LINUX;
    ssn->server.os_policy = OS_POLICY_LINUX;

    p->payload = NULL;
    p->payload_len = 0;
    tcph.th_seq = htonl(19);
    tcph.th_ack = 0;
    tcph.th_flags = TH_RST;
    UTHSetTCPHdr(p, &tcph);
    p->flowflags = FLOW_PKT_TOCLIENT;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) != -1);
    FAIL_IF(ssn->state == TCP_CLOSED);

    StreamTcpSessionClear(p->flow->protoctx);
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    PASS;
}

typedef struct StreamTcpTest53Pkt_ {
    uint8_t flowflags;
    uint8_t th_flags;
    uint32_t seq;
    uint32_t ack;
    uint8_t state; /**< state the packet leads to */
} StreamTcpTest53Pkt;

/** \brief linux policy: run \a pkts after the 3WHS, then a RST at \a seq from the
 *         \a flowflags side; \retval 1 if it closes the session exactly if \a valid */
static int StreamTcpTest53Close(const StreamTcpTest53Pkt *pkts, const size_t n,
        const uint8_t flowflags, const uint32_t seq, const bool valid)
{
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    PacketQueueNoLock pq;
    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));
    memset(&pq, 0, sizeof(PacketQueueNoLock));

    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    FLOW_INITIALIZE(&f);
    p->flow = &f;
    StreamTcpUTInit(&stt.ra_ctx);

    TcpSession *ssn = StreamTcpTest53Ssn(p, &tv, &stt, &pq, &tcph);
    FAIL_IF_NULL(ssn);
    for (size_t i = 0; i < n; i++) {
        tcph.th_seq = htonl(pkts[i].seq);
        tcph.th_ack = htonl(pkts[i].ack);
        tcph.th_flags = pkts[i].th_flags;
        UTHSetTCPHdr(p, &tcph);
        p->flowflags = pkts[i].flowflags;
        FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);
        FAIL_IF(ssn->state != pkts[i].state);
    }

    tcph.th_seq = htonl(seq);
    tcph.th_ack = 0;
    tcph.th_flags = TH_RST;
    UTHSetTCPHdr(p, &tcph);
    p->flowflags = flowflags;
    const int r = StreamTcpPacket(&tv, p, &stt, &pq);
    FAIL_IF(valid != (r == 0 && ssn->state == TCP_CLOSED));

    StreamTcpSessionClear(p->flow->protoctx);
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    PASS;
}

/** \test a server FIN+ACK in FIN_WAIT1 that acks a client FIN never seen leads to
 *        TIME_WAIT: the client gets the exact check only */
static int StreamTcpTest53FinInferred(void)
{
    const StreamTcpTest53Pkt pkts[] = {
        { FLOW_PKT_TOCLIENT, TH_FIN | TH_ACK, 1, 1, TCP_FIN_WAIT1 },
        { FLOW_PKT_TOCLIENT, TH_FIN | TH_ACK, 1, 2, TCP_TIME_WAIT },
    };
    const size_t n = ARRAY_SIZE(pkts);
    FAIL_IF_NOT(StreamTcpTest53Close(pkts, n, FLOW_PKT_TOSERVER, 1, false));
    FAIL_IF_NOT(StreamTcpTest53Close(pkts, n, FLOW_PKT_TOSERVER, 3, false));
    FAIL_IF_NOT(StreamTcpTest53Close(pkts, n, FLOW_PKT_TOSERVER, 2, true));
    PASS;
}

/** \test both sides sent a FIN at 1: Linux resets at 2, and at 1 only while the
 *        receiver's own FIN is not acked (LAST_ACK, CLOSING) */
static int StreamTcpTest53FinBoth(void)
{
    /* server first: the client is in LAST_ACK, the server in TIME_WAIT */
    const StreamTcpTest53Pkt srv[] = {
        { FLOW_PKT_TOCLIENT, TH_FIN | TH_ACK, 1, 1, TCP_FIN_WAIT1 },
        { FLOW_PKT_TOSERVER, TH_ACK, 1, 2, TCP_FIN_WAIT2 },
        { FLOW_PKT_TOSERVER, TH_FIN | TH_ACK, 1, 2, TCP_TIME_WAIT },
    };
    const size_t ns = ARRAY_SIZE(srv);
    FAIL_IF_NOT(StreamTcpTest53Close(srv, ns, FLOW_PKT_TOSERVER, 0, false));
    FAIL_IF_NOT(StreamTcpTest53Close(srv, ns, FLOW_PKT_TOSERVER, 1, false));
    FAIL_IF_NOT(StreamTcpTest53Close(srv, ns, FLOW_PKT_TOSERVER, 2, true));
    FAIL_IF_NOT(StreamTcpTest53Close(srv, ns, FLOW_PKT_TOCLIENT, 0, false));
    FAIL_IF_NOT(StreamTcpTest53Close(srv, ns, FLOW_PKT_TOCLIENT, 1, true));
    FAIL_IF_NOT(StreamTcpTest53Close(srv, ns, FLOW_PKT_TOCLIENT, 2, true));
    FAIL_IF_NOT(StreamTcpTest53Close(srv, ns, FLOW_PKT_TOCLIENT, 3, false));

    /* client first: the server is in LAST_ACK, the client in TIME_WAIT */
    const StreamTcpTest53Pkt cli[] = {
        { FLOW_PKT_TOSERVER, TH_FIN | TH_ACK, 1, 1, TCP_CLOSE_WAIT },
        { FLOW_PKT_TOCLIENT, TH_FIN | TH_ACK, 1, 2, TCP_LAST_ACK },
    };
    const size_t nc = ARRAY_SIZE(cli);
    FAIL_IF_NOT(StreamTcpTest53Close(cli, nc, FLOW_PKT_TOSERVER, 0, false));
    FAIL_IF_NOT(StreamTcpTest53Close(cli, nc, FLOW_PKT_TOSERVER, 1, true));
    FAIL_IF_NOT(StreamTcpTest53Close(cli, nc, FLOW_PKT_TOSERVER, 2, true));
    FAIL_IF_NOT(StreamTcpTest53Close(cli, nc, FLOW_PKT_TOSERVER, 3, false));
    FAIL_IF_NOT(StreamTcpTest53Close(cli, nc, FLOW_PKT_TOCLIENT, 1, false));
    FAIL_IF_NOT(StreamTcpTest53Close(cli, nc, FLOW_PKT_TOCLIENT, 2, true));
    FAIL_IF_NOT(StreamTcpTest53Close(cli, nc, FLOW_PKT_TOCLIENT, 3, false));
    PASS;
}

/** \test a FIN behind a hole is held, not consumed: the receiver's rcv_nxt stays at
 *        the hole, so a RST one past the FIN does not reset */
static int StreamTcpTest53FinHole(void)
{
    /* server FIN first, then a client FIN at 5 with 1-4 missing */
    const StreamTcpTest53Pkt fw1[] = {
        { FLOW_PKT_TOCLIENT, TH_FIN | TH_ACK, 1, 1, TCP_FIN_WAIT1 },
        { FLOW_PKT_TOSERVER, TH_FIN | TH_ACK, 5, 2, TCP_TIME_WAIT },
    };
    FAIL_IF_NOT(StreamTcpTest53Close(fw1, ARRAY_SIZE(fw1), FLOW_PKT_TOSERVER, 6, false));
    FAIL_IF_NOT(StreamTcpTest53Close(fw1, ARRAY_SIZE(fw1), FLOW_PKT_TOSERVER, 1, true));

    /* client FIN first, at 5 with 1-4 missing */
    const StreamTcpTest53Pkt cw[] = {
        { FLOW_PKT_TOSERVER, TH_FIN | TH_ACK, 5, 1, TCP_CLOSE_WAIT },
    };
    FAIL_IF_NOT(StreamTcpTest53Close(cw, ARRAY_SIZE(cw), FLOW_PKT_TOSERVER, 6, false));
    PASS;
}

/** \brief RST at rcv_nxt + 1 rejected in both directions, rcv_nxt closes */
static int StreamTcpTest53Direction(bool toserver)
{
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    PacketQueueNoLock pq;
    int ret = 0;

    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));
    memset(&pq, 0, sizeof(PacketQueueNoLock));

    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);

    FLOW_INITIALIZE(&f);
    p->flow = &f;

    StreamTcpUTInit(&stt.ra_ctx);

    TcpSession *ssn = StreamTcpTest53Ssn(p, &tv, &stt, &pq, &tcph);
    if (ssn == NULL) {
        printf("failed to set up the session\n");
        goto end;
    }

    /* one seq past rcv_nxt is not a RST a Linux host acts on */
    for (int dir = 0; dir < 2; dir++) {
        tcph.th_seq = htonl(2);
        tcph.th_flags = TH_RST;
        UTHSetTCPHdr(p, &tcph);
        p->flowflags = dir == 0 ? FLOW_PKT_TOSERVER : FLOW_PKT_TOCLIENT;
        if (StreamTcpPacket(&tv, p, &stt, &pq) != -1) {
            printf("RST at rcv_nxt + 1 was not rejected (dir %d)\n", dir);
            goto end;
        }
        if (ssn->state != TCP_ESTABLISHED) {
            printf("session closed by a RST at rcv_nxt + 1 (dir %d)\n", dir);
            goto end;
        }
    }

    /* an exact rcv_nxt is a valid RST */
    tcph.th_seq = htonl(1);
    UTHSetTCPHdr(p, &tcph);
    p->flowflags = toserver ? FLOW_PKT_TOSERVER : FLOW_PKT_TOCLIENT;
    if (StreamTcpPacket(&tv, p, &stt, &pq) < 0) {
        printf("failed in processing a RST at rcv_nxt\n");
        goto end;
    }
    if (ssn->state != TCP_CLOSED) {
        printf("session not closed by a RST at rcv_nxt\n");
        goto end;
    }

    ret = 1;
end:
    if (p->flow != NULL && p->flow->protoctx != NULL) {
        StreamTcpSessionClear(p->flow->protoctx);
    }
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    return ret;
}

/**
 * \test   Linux >= 3.6 only resets a connection for a RST that carries
 *          exactly rcv_nxt (RFC 5961 3.2). A RST inside the window but one
 *          seq past rcv_nxt is answered with a challenge ACK by the host and
 *          must not close the session here either, as that would stop
 *          reassembly for a connection the host still has open.
 */
static int StreamTcpTest53(void)
{
    if (!StreamTcpTest53Direction(true)) {
        printf("toserver direction failed\n");
        return 0;
    }
    if (!StreamTcpTest53Direction(false)) {
        printf("toclient direction failed\n");
        return 0;
    }
    return 1;
}

/**
 *  \brief  Redmine #9266: next_win must slide in CLOSE_WAIT
 *
 *  The client half-closes, the server keeps streaming. Each client ACK
 *  carries the window to apply along with the ack value, so the ACK bound has
 *  to be refreshed here as it is in ESTABLISHED and FIN_WAIT2. Without it
 *  next_win stays at the value the last pre-CLOSE_WAIT packet set, and once
 *  the server has sent beyond that edge the ACKs of data we did send are
 *  rejected as stream.closewait_invalid_ack.
 */
static int StreamTcpTest54(void)
{
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    static uint8_t payload[4000];
    TCPHdr tcph;
    TcpSession *ssn;
    int ret = 0;
    PacketQueueNoLock pq;

    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));
    memset(&pq, 0, sizeof(pq));
    FLOW_INITIALIZE(&f);
    p->flow = &f;
    StreamTcpUTInit(&stt.ra_ctx);
    UTHSetTCPHdr(p, &tcph);

#define TCPPKT(flags, s, a, w, dir)                                                                \
    do {                                                                                           \
        tcph.th_flags = (flags);                                                                   \
        tcph.th_seq = htonl(s);                                                                    \
        tcph.th_ack = htonl(a);                                                                    \
        tcph.th_win = htons(w);                                                                    \
        p->flowflags = (dir);                                                                      \
        if (StreamTcpPacket(&tv, p, &stt, &pq) == -1) {                                            \
            printf("packet rejected: flags %u seq %u ack %u\n", (unsigned)(flags), (unsigned)(s),  \
                    (unsigned)(a));                                                                \
            goto end;                                                                              \
        }                                                                                          \
    } while (0)

    TCPPKT(TH_SYN, 0, 0, 5480, FLOW_PKT_TOSERVER);
    TCPPKT(TH_SYN | TH_ACK, 0, 1, 5480, FLOW_PKT_TOCLIENT);
    TCPPKT(TH_ACK, 1, 1, 5480, FLOW_PKT_TOSERVER);

    ssn = (TcpSession *)p->flow->protoctx;
    if (ssn == NULL || ssn->state != TCP_ESTABLISHED) {
        printf("state should be TCP_ESTABLISHED\n");
        goto end;
    }

    /* request, then the server acks it */
    p->payload = payload;
    p->payload_len = 3;
    TCPPKT(TH_PUSH | TH_ACK, 1, 1, 5480, FLOW_PKT_TOSERVER);
    p->payload_len = 0;
    TCPPKT(TH_ACK, 1, 4, 5480, FLOW_PKT_TOCLIENT);

    /* client half closes and shrinks the window for server data to 4096 */
    TCPPKT(TH_FIN | TH_ACK, 4, 1, 4096, FLOW_PKT_TOSERVER);
    if (ssn->state != TCP_CLOSE_WAIT) {
        printf("state should be TCP_CLOSE_WAIT\n");
        goto end;
    }
    if (ssn->server.last_ack != 1) {
        printf("server last_ack should be 1\n");
        goto end;
    }

    /* response in bursts, one client ACK per burst */
    p->payload_len = 4000;
    TCPPKT(TH_PUSH | TH_ACK, 1, 4, 5480, FLOW_PKT_TOCLIENT);
    p->payload_len = 0;
    TCPPKT(TH_ACK, 4, 4001, 4096, FLOW_PKT_TOSERVER);
    if (ssn->server.last_ack != 4001 || ssn->server.next_win != 4001 + 4096) {
        printf("next_win not slid: last_ack %u next_win %u\n", ssn->server.last_ack,
                ssn->server.next_win);
        goto end;
    }

    p->payload_len = 4000;
    TCPPKT(TH_PUSH | TH_ACK, 4001, 4, 5480, FLOW_PKT_TOCLIENT);
    p->payload_len = 0;
    /* 8001 sits past the bound a non-updated next_win leaves behind */
    TCPPKT(TH_ACK, 4, 8001, 4096, FLOW_PKT_TOSERVER);
    if (ssn->server.last_ack != 8001 || p->events.cnt != 0) {
        printf("ack of sent data rejected: last_ack %u events %u\n", ssn->server.last_ack,
                p->events.cnt);
        goto end;
    }

#undef TCPPKT

    ret = 1;
end:
    if (p->flow->protoctx != NULL) {
        StreamTcpSessionClear(p->flow->protoctx);
    }
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    return ret;
}

/* Mirror of Test49: the server half closes, so the FIN carries the ack
 * advance for the uploading direction and is the only chance to slide
 * client.next_win before the next segment is judged. */
static int StreamTcpTest55(void)
{
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    static uint8_t payload[1000];
    TCPHdr tcph;
    TcpSession *ssn;
    int ret = 0;
    PacketQueueNoLock pq;

    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));
    memset(&pq, 0, sizeof(pq));
    FLOW_INITIALIZE(&f);
    p->flow = &f;
    StreamTcpUTInit(&stt.ra_ctx);
    UTHSetTCPHdr(p, &tcph);

#define TCPPKT(flags, s, a, w, dir)                                                                \
    do {                                                                                           \
        tcph.th_flags = (flags);                                                                   \
        tcph.th_seq = htonl(s);                                                                    \
        tcph.th_ack = htonl(a);                                                                    \
        tcph.th_win = htons(w);                                                                    \
        p->flowflags = (dir);                                                                      \
        if (StreamTcpPacket(&tv, p, &stt, &pq) == -1) {                                            \
            printf("packet rejected: flags %u seq %u ack %u\n", (unsigned)(flags), (unsigned)(s),  \
                    (unsigned)(a));                                                                \
            goto end;                                                                              \
        }                                                                                          \
    } while (0)

    TCPPKT(TH_SYN, 0, 0, 5480, FLOW_PKT_TOSERVER);
    TCPPKT(TH_SYN | TH_ACK, 0, 1, 4096, FLOW_PKT_TOCLIENT);
    TCPPKT(TH_ACK, 1, 1, 5480, FLOW_PKT_TOSERVER);

    ssn = (TcpSession *)p->flow->protoctx;
    if (ssn == NULL || ssn->state != TCP_ESTABLISHED) {
        printf("state should be TCP_ESTABLISHED\n");
        goto end;
    }
    if (ssn->client.next_win != 1 + 4096) {
        printf("client next_win after handshake: %u\n", ssn->client.next_win);
        goto end;
    }

    /* upload 4000 bytes, left unacked */
    for (uint8_t i = 0; i < 4; i++) {
        p->payload = payload;
        p->payload_len = 1000;
        TCPPKT(TH_PUSH | TH_ACK, 1 + i * 1000, 1, 5480, FLOW_PKT_TOSERVER);
    }
    p->payload_len = 0;

    /* server acks the whole burst and half closes; seq is past its SYN/ACK */
    TCPPKT(TH_FIN | TH_ACK, 1, 4001, 4096, FLOW_PKT_TOCLIENT);
    if (ssn->state != TCP_FIN_WAIT1) {
        printf("state should be TCP_FIN_WAIT1\n");
        goto end;
    }
    if (ssn->client.last_ack != 4001) {
        printf("client last_ack should be 4001, is %u\n", ssn->client.last_ack);
        goto end;
    }
    if (ssn->client.next_win != 4001 + 4096) {
        printf("next_win not slid by the FIN: last_ack %u next_win %u\n", ssn->client.last_ack,
                ssn->client.next_win);
        goto end;
    }

    /* client keeps uploading and acks the FIN */
    p->payload = payload;
    p->payload_len = 1000;
    TCPPKT(TH_PUSH | TH_ACK, 4001, 1, 5480, FLOW_PKT_TOSERVER);
    p->payload_len = 0;
    TCPPKT(TH_ACK, 2, 5001, 4096, FLOW_PKT_TOCLIENT);
    if (ssn->client.last_ack != 5001 || p->events.cnt != 0) {
        printf("ack of uploaded data rejected: last_ack %u events %u\n", ssn->client.last_ack,
                p->events.cnt);
        goto end;
    }

#undef TCPPKT

    ret = 1;
end:
    if (p->flow->protoctx != NULL) {
        StreamTcpSessionClear(p->flow->protoctx);
    }
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    return ret;
}

/**
 *  \test   A midstream pickup does not start from a FIN without ACK: an endpoint
 *          drops it, so the session starts from the real data.
 */
static int StreamTcpTest56Midstream(void)
{
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    PacketQueueNoLock pq;
    uint8_t fake[4] = { 'F', 'A', 'K', 'E' };
    uint8_t real[4] = { 'R', 'E', 'A', 'L' };
    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));
    memset(&pq, 0, sizeof(PacketQueueNoLock));

    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    FLOW_INITIALIZE(&f);
    p->flow = &f;
    StreamTcpUTInit(&stt.ra_ctx);
    stream_config.midstream = true;

    tcph.th_win = htons(5480);
    tcph.th_seq = htonl(10);
    tcph.th_flags = TH_FIN | TH_PUSH;
    UTHSetTCPHdr(p, &tcph);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->payload = fake;
    p->payload_len = sizeof(fake);
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) != -1);
    FAIL_IF_NOT_NULL(p->flow->protoctx);

    tcph.th_ack = htonl(20);
    tcph.th_flags = TH_PUSH | TH_ACK;
    p->payload = real;
    p->payload_len = sizeof(real);
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);
    TcpSession *ssn = (TcpSession *)p->flow->protoctx;
    FAIL_IF_NULL(ssn);
    FAIL_IF(ssn->state != TCP_ESTABLISHED);
    FAIL_IF(ssn->client.next_seq != 10 + sizeof(real));

    StreamTcpSessionClear(p->flow->protoctx);
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    PASS;
}

/**
 *  \test   A FIN without ACK on an established session must be rejected: an
 *          endpoint drops it, so its payload may not be reassembled in place of
 *          the data the real segment at the same sequence number carries.
 */
static int StreamTcpTest56(void)
{
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    uint8_t fake[4] = { 'F', 'A', 'K', 'E' };
    uint8_t real[4] = { 'R', 'E', 'A', 'L' };
    TCPHdr tcph;
    PacketQueueNoLock pq;
    memset(&pq, 0, sizeof(PacketQueueNoLock));
    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));

    FLOW_INITIALIZE(&f);
    p->flow = &f;
    tcph.th_win = htons(5480);

    StreamTcpUTInit(&stt.ra_ctx);

    tcph.th_flags = TH_SYN;
    UTHSetTCPHdr(p, &tcph);
    p->flowflags = FLOW_PKT_TOSERVER;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    tcph.th_ack = htonl(1);
    tcph.th_flags = TH_SYN | TH_ACK;
    p->flowflags = FLOW_PKT_TOCLIENT;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    tcph.th_ack = htonl(1);
    tcph.th_seq = htonl(1);
    tcph.th_flags = TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    TcpSession *ssn = p->flow->protoctx;
    FAIL_IF_NULL(ssn);
    FAIL_IF(ssn->state != TCP_ESTABLISHED);

    /* FIN without ACK carrying data: dropped, no state or seq progress */
    tcph.th_flags = TH_FIN;
    tcph.th_ack = 0;
    tcph.th_seq = htonl(1);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->payload = fake;
    p->payload_len = sizeof(fake);
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) != -1);
    FAIL_IF(ssn->state != TCP_ESTABLISHED);
    FAIL_IF(ssn->client.next_seq != 1);

    /* the real data at the same sequence number is accepted and reassembled */
    tcph.th_flags = TH_PUSH | TH_ACK;
    tcph.th_ack = htonl(1);
    p->payload = real;
    p->payload_len = sizeof(real);
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);
    FAIL_IF(ssn->client.next_seq != 1 + sizeof(real));

    StreamTcpSessionClear(p->flow->protoctx);
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    PASS;
}

static TcpSession *StreamTcpTestFinSetup(
        Packet *p, TCPHdr *tcph, ThreadVars *tv, StreamTcpThread *stt, PacketQueueNoLock *pq)
{
    tcph->th_win = htons(5480);
    tcph->th_flags = TH_SYN;
    UTHSetTCPHdr(p, tcph);
    p->flowflags = FLOW_PKT_TOSERVER;
    if (StreamTcpPacket(tv, p, stt, pq) == -1)
        return NULL;

    tcph->th_ack = htonl(1);
    tcph->th_flags = TH_SYN | TH_ACK;
    p->flowflags = FLOW_PKT_TOCLIENT;
    if (StreamTcpPacket(tv, p, stt, pq) == -1)
        return NULL;

    tcph->th_ack = htonl(1);
    tcph->th_seq = htonl(1);
    tcph->th_flags = TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;
    if (StreamTcpPacket(tv, p, stt, pq) == -1)
        return NULL;

    return p->flow->protoctx;
}

/**
 *  \test   ACK-less FIN with data on a CLOSE_WAIT session (client half-closed)
 *          must be rejected, so the server stream keeps the real data.
 */
static int StreamTcpTest57(void)
{
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    uint8_t fake[4] = { 'F', 'A', 'K', 'E' };
    uint8_t real[4] = { 'R', 'E', 'A', 'L' };
    TCPHdr tcph;
    PacketQueueNoLock pq;
    memset(&pq, 0, sizeof(pq));
    memset(&f, 0, sizeof(f));
    memset(&tv, 0, sizeof(tv));
    memset(&stt, 0, sizeof(stt));
    memset(&tcph, 0, sizeof(tcph));

    FLOW_INITIALIZE(&f);
    p->flow = &f;
    StreamTcpUTInit(&stt.ra_ctx);
    TcpSession *ssn = StreamTcpTestFinSetup(p, &tcph, &tv, &stt, &pq);
    FAIL_IF_NULL(ssn);
    FAIL_IF(ssn->state != TCP_ESTABLISHED);

    /* client half-closes */
    tcph.th_flags = TH_FIN | TH_ACK;
    tcph.th_ack = htonl(1);
    tcph.th_seq = htonl(1);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->payload = NULL;
    p->payload_len = 0;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);
    FAIL_IF(ssn->state != TCP_CLOSE_WAIT);

    const uint32_t before = ssn->server.next_seq;

    /* ACK-less FIN with data from the server: rejected */
    tcph.th_flags = TH_FIN;
    tcph.th_ack = 0;
    tcph.th_seq = htonl(1);
    p->flowflags = FLOW_PKT_TOCLIENT;
    p->payload = fake;
    p->payload_len = sizeof(fake);
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) != -1);
    FAIL_IF(ssn->state != TCP_CLOSE_WAIT);
    FAIL_IF(ssn->server.next_seq != before);

    /* the real segment at the same sequence number is accepted */
    tcph.th_flags = TH_PUSH | TH_ACK;
    tcph.th_ack = htonl(1);
    p->payload = real;
    p->payload_len = sizeof(real);
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);
    FAIL_IF(ssn->server.next_seq != before + sizeof(real));

    StreamTcpSessionClear(p->flow->protoctx);
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    PASS;
}

/**
 *  \test   ACK-less FIN with data on a FIN_WAIT1 session (server half-closed)
 *          must be rejected, so the client stream keeps the real data.
 */
static int StreamTcpTest58(void)
{
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    uint8_t fake[4] = { 'F', 'A', 'K', 'E' };
    uint8_t real[4] = { 'R', 'E', 'A', 'L' };
    TCPHdr tcph;
    PacketQueueNoLock pq;
    memset(&pq, 0, sizeof(pq));
    memset(&f, 0, sizeof(f));
    memset(&tv, 0, sizeof(tv));
    memset(&stt, 0, sizeof(stt));
    memset(&tcph, 0, sizeof(tcph));

    FLOW_INITIALIZE(&f);
    p->flow = &f;
    StreamTcpUTInit(&stt.ra_ctx);
    TcpSession *ssn = StreamTcpTestFinSetup(p, &tcph, &tv, &stt, &pq);
    FAIL_IF_NULL(ssn);
    FAIL_IF(ssn->state != TCP_ESTABLISHED);

    /* server half-closes */
    tcph.th_flags = TH_FIN | TH_ACK;
    tcph.th_ack = htonl(1);
    tcph.th_seq = htonl(1);
    p->flowflags = FLOW_PKT_TOCLIENT;
    p->payload = NULL;
    p->payload_len = 0;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);
    FAIL_IF(ssn->state != TCP_FIN_WAIT1);

    const uint32_t before = ssn->client.next_seq;

    /* ACK-less FIN with data from the client: rejected */
    tcph.th_flags = TH_FIN;
    tcph.th_ack = 0;
    tcph.th_seq = htonl(1);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->payload = fake;
    p->payload_len = sizeof(fake);
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) != -1);
    FAIL_IF(ssn->state != TCP_FIN_WAIT1);
    FAIL_IF(ssn->client.next_seq != before);

    /* the real segment at the same sequence number is accepted */
    tcph.th_flags = TH_PUSH | TH_ACK;
    tcph.th_ack = htonl(1);
    p->payload = real;
    p->payload_len = sizeof(real);
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);
    FAIL_IF(ssn->client.next_seq != before + sizeof(real));

    StreamTcpSessionClear(p->flow->protoctx);
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    PASS;
}

/**
 *  \test   RST|FIN without ACK on an established session is still a RST:
 *          it is handled by sequence number and closes the session.
 */
static int StreamTcpTest59(void)
{
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    PacketQueueNoLock pq;
    memset(&pq, 0, sizeof(pq));
    memset(&f, 0, sizeof(f));
    memset(&tv, 0, sizeof(tv));
    memset(&stt, 0, sizeof(stt));
    memset(&tcph, 0, sizeof(tcph));

    FLOW_INITIALIZE(&f);
    p->flow = &f;
    StreamTcpUTInit(&stt.ra_ctx);
    TcpSession *ssn = StreamTcpTestFinSetup(p, &tcph, &tv, &stt, &pq);
    FAIL_IF_NULL(ssn);
    FAIL_IF(ssn->state != TCP_ESTABLISHED);

    tcph.th_flags = TH_RST | TH_FIN;
    tcph.th_ack = 0;
    tcph.th_seq = htonl(1);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->payload = NULL;
    p->payload_len = 0;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);
    FAIL_IF(ssn->state != TCP_CLOSED);

    StreamTcpSessionClear(p->flow->protoctx);
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    PASS;
}

/**
 *  \test   ACK-less FIN with data on a SYN_RECV session must be rejected, so
 *          the real data at the same sequence number is reassembled.
 */
static int StreamTcpTest60(void)
{
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    uint8_t fake[4] = { 'F', 'A', 'K', 'E' };
    uint8_t real[4] = { 'R', 'E', 'A', 'L' };
    TCPHdr tcph;
    PacketQueueNoLock pq;
    memset(&pq, 0, sizeof(pq));
    memset(&f, 0, sizeof(f));
    memset(&tv, 0, sizeof(tv));
    memset(&stt, 0, sizeof(stt));
    memset(&tcph, 0, sizeof(tcph));

    FLOW_INITIALIZE(&f);
    p->flow = &f;
    tcph.th_win = htons(5480);

    StreamTcpUTInit(&stt.ra_ctx);

    tcph.th_flags = TH_SYN;
    UTHSetTCPHdr(p, &tcph);
    p->flowflags = FLOW_PKT_TOSERVER;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    /* SYN/ACK only: session stays in SYN_RECV */
    tcph.th_ack = htonl(1);
    tcph.th_flags = TH_SYN | TH_ACK;
    p->flowflags = FLOW_PKT_TOCLIENT;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    TcpSession *ssn = p->flow->protoctx;
    FAIL_IF_NULL(ssn);
    FAIL_IF(ssn->state != TCP_SYN_RECV);

    /* ACK-less FIN with data: rejected, no state progress */
    tcph.th_flags = TH_FIN;
    tcph.th_ack = 0;
    tcph.th_seq = htonl(1);
    p->flowflags = FLOW_PKT_TOSERVER;
    p->payload = fake;
    p->payload_len = sizeof(fake);
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) != -1);
    FAIL_IF(ssn->state != TCP_SYN_RECV);
    FAIL_IF(ssn->client.next_seq != 1);

    /* the real data at the same sequence number completes the handshake */
    tcph.th_flags = TH_PUSH | TH_ACK;
    tcph.th_ack = htonl(1);
    p->payload = real;
    p->payload_len = sizeof(real);
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);
    FAIL_IF(ssn->state != TCP_ESTABLISHED);
    FAIL_IF(ssn->client.next_seq != 1 + sizeof(real));

    StreamTcpSessionClear(p->flow->protoctx);
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    PASS;
}

/** \brief run a SYN, the given SYN/ACKs and a client ACK for \a acked through a
 *         new session with a queue of \a limit; window scale 7 on all of them.
 *         The first SYN/ACK has a TSval far ahead and a window of 512, the others
 *         TSval 50 and 5480.
 *  \param ack_tsval the ACK's timestamp, 0 for no timestamps; the SYN's is 10
 *  \param r the StreamTcpPacket result for the ACK
 *  \param client_ws the client's own scale (server.wscale), known from its SYN
 *  \retval 0 on a setup failure */
static int StreamTcpTestUnqueuedSynAck(uint8_t limit, const uint32_t *synacks, size_t n,
        uint32_t acked, bool inline_mode, uint32_t ack_tsval, int *r, uint32_t *isn, int *state,
        uint8_t *wscale, uint32_t *server_ts, uint32_t *client_win, uint8_t *client_ws)
{
    Flow f;
    ThreadVars tv;
    StreamTcpThread stt;
    TCPHdr tcph;
    PacketQueueNoLock pq;
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);

    memset(&pq, 0, sizeof(PacketQueueNoLock));
    memset(&f, 0, sizeof(Flow));
    memset(&tv, 0, sizeof(ThreadVars));
    memset(&stt, 0, sizeof(StreamTcpThread));
    memset(&tcph, 0, sizeof(TCPHdr));

    StreamTcpUTInit(&stt.ra_ctx);
    if (inline_mode)
        StreamTcpUTInitInline();
    stream_config.max_synack_queued = limit;

    FLOW_INITIALIZE(&f);
    UTHSetTCPHdr(p, &tcph);
    tcph.th_win = htons(5480);
    p->flow = &f;
    p->l4.vars.tcp.wscale_set = true;
    p->l4.vars.tcp.wscale = 7;
    p->l4.vars.tcp.ts_set = ack_tsval != 0;
    p->l4.vars.tcp.ts_val = 10;

    tcph.th_flags = TH_SYN;
    tcph.th_seq = htonl(100);
    p->flowflags = FLOW_PKT_TOSERVER;
    FAIL_IF(StreamTcpPacket(&tv, p, &stt, &pq) == -1);

    p->l4.vars.tcp.ts_ecr = 10;
    for (size_t i = 0; i < n; i++) {
        p->l4.vars.tcp.ts_val = i == 0 ? 0x70000000 : 50;
        tcph.th_win = htons(i == 0 ? 512 : 5480);
        tcph.th_seq = htonl(synacks[i]);
        tcph.th_ack = htonl(101);
        tcph.th_flags = TH_SYN | TH_ACK;
        p->flowflags = FLOW_PKT_TOCLIENT;
        (void)StreamTcpPacket(&tv, p, &stt, &pq);
    }

    p->l4.vars.tcp.ts_val = ack_tsval;
    p->l4.vars.tcp.ts_ecr = 50;
    tcph.th_seq = htonl(101);
    tcph.th_ack = htonl(acked + 1);
    tcph.th_flags = TH_ACK;
    p->flowflags = FLOW_PKT_TOSERVER;
    *r = StreamTcpPacket(&tv, p, &stt, &pq);

    TcpSession *ssn = p->flow->protoctx;
    *isn = ssn->server.isn;
    *state = ssn->state;
    *wscale = ssn->client.wscale;
    *server_ts = ssn->server.last_ts;
    *client_win = ssn->client.window;
    *client_ws = ssn->server.wscale;

    StreamTcpSessionClear(p->flow->protoctx);
    PacketFree(p);
    FLOW_DESTROY(&f);
    StreamTcpUTDeinit(stt.ra_ctx);
    return 1;
}

/** \test a limit of 0 refuses the first alternate SYN/ACK; its ACK completes the
 *        handshake with the ISN it names, the TSval it echoes and the widest window
 *        and scale, not those of the first SYN/ACK */
static int StreamTcpTest61(void)
{
    const uint32_t synacks[] = { 500, 1000 };
    int r = 0;
    uint32_t isn = 0;
    int state = 0;
    uint8_t wscale = 0;
    uint32_t ts = 0;
    uint32_t win = 0;
    uint8_t cws = 0;
    FAIL_IF_NOT(StreamTcpTestUnqueuedSynAck(
            0, synacks, 2, 1000, false, 0, &r, &isn, &state, &wscale, &ts, &win, &cws));
    FAIL_IF(r == -1);
    FAIL_IF_NOT(state == TCP_ESTABLISHED);
    FAIL_IF_NOT(isn == 1000);
    FAIL_IF_NOT(wscale == TCP_WSCALE_MAX);
    FAIL_IF_NOT(win == UINT16_MAX);
    FAIL_IF_NOT(cws == 7);
    PASS;
}

/** \test the candidate the client acks was rotated out of the queue */
static int StreamTcpTest62(void)
{
    /* 500 becomes the session state, 1000 is queued, 2000 rotates it out */
    const uint32_t synacks[] = { 500, 1000, 2000 };
    int r = 0;
    uint32_t isn = 0;
    int state = 0;
    uint8_t wscale = 0;
    uint32_t ts = 0;
    uint32_t win = 0;
    uint8_t cws = 0;
    FAIL_IF_NOT(StreamTcpTestUnqueuedSynAck(
            1, synacks, 3, 1000, false, 0, &r, &isn, &state, &wscale, &ts, &win, &cws));
    FAIL_IF(r == -1);
    FAIL_IF_NOT(state == TCP_ESTABLISHED);
    FAIL_IF_NOT(isn == 1000);
    FAIL_IF_NOT(win == UINT16_MAX);
    FAIL_IF_NOT(cws == 7);
    PASS;
}

/** \test inline, the ACK for an evicted candidate is still rejected */
static int StreamTcpTest63(void)
{
    const uint32_t synacks[] = { 500, 1000, 2000 };
    int r = 0;
    uint32_t isn = 0;
    int state = 0;
    uint8_t wscale = 0;
    uint32_t ts = 0;
    uint32_t win = 0;
    uint8_t cws = 0;
    FAIL_IF_NOT(StreamTcpTestUnqueuedSynAck(
            1, synacks, 3, 1000, true, 0, &r, &isn, &state, &wscale, &ts, &win, &cws));
    FAIL_IF(r != -1);
    FAIL_IF_NOT(state == TCP_SYN_RECV);
    FAIL_IF_NOT(isn == 500);
    FAIL_IF_NOT(cws == 7);
    PASS;
}

/** \test an ACK the timestamp check rejects leaves the handshake as it was; one
 *        it accepts still completes it */
static int StreamTcpTest64(void)
{
    const uint32_t synacks[] = { 500, 1000 };
    int r = 0;
    uint32_t isn = 0;
    int state = 0;
    uint8_t wscale = 0;
    uint32_t ts = 0;
    uint32_t win = 0;
    uint8_t cws = 0;
    /* timestamp 2 after the SYN's 10 */
    FAIL_IF_NOT(StreamTcpTestUnqueuedSynAck(
            0, synacks, 2, 1000, false, 2, &r, &isn, &state, &wscale, &ts, &win, &cws));
    FAIL_IF(r != -1);
    FAIL_IF_NOT(state == TCP_SYN_RECV);
    FAIL_IF_NOT(isn == 500);

    FAIL_IF_NOT(StreamTcpTestUnqueuedSynAck(
            0, synacks, 2, 1000, false, 11, &r, &isn, &state, &wscale, &ts, &win, &cws));
    FAIL_IF(r == -1);
    FAIL_IF_NOT(state == TCP_ESTABLISHED);
    FAIL_IF_NOT(isn == 1000);
    /* the TSval the ACK echoes, not the first SYN/ACK's */
    FAIL_IF_NOT(ts == 50);
    FAIL_IF_NOT(cws == 7);
    PASS;
}

void StreamTcpRegisterTests(void)
{
    UtRegisterTest("StreamTcpTest01 -- TCP session allocation", StreamTcpTest01);
    UtRegisterTest("StreamTcpTest02 -- TCP session deallocation", StreamTcpTest02);
    UtRegisterTest("StreamTcpTest03 -- SYN missed MidStream session", StreamTcpTest03);
    UtRegisterTest("StreamTcpTest04 -- SYN/ACK missed MidStream session", StreamTcpTest04);
    UtRegisterTest("StreamTcpTest05 -- 3WHS missed MidStream session", StreamTcpTest05);
    UtRegisterTest("StreamTcpTest06 -- FIN, RST message MidStream session", StreamTcpTest06);
    UtRegisterTest("StreamTcpTest07 -- PAWS invalid timestamp", StreamTcpTest07);
    UtRegisterTest("StreamTcpTest08 -- PAWS valid timestamp", StreamTcpTest08);
    UtRegisterTest("StreamTcpTest09 -- No Client Reassembly", StreamTcpTest09);
    UtRegisterTest("StreamTcpTest10 -- No missed packet Async stream", StreamTcpTest10);
    UtRegisterTest("StreamTcpTest11 -- SYN missed Async stream", StreamTcpTest11);
    UtRegisterTest("StreamTcpTest12 -- SYN/ACK missed Async stream", StreamTcpTest12);
    UtRegisterTest("StreamTcpTest13 -- opposite stream packets for Async "
                   "stream",
            StreamTcpTest13);
    UtRegisterTest("StreamTcp4WHSTest01", StreamTcp4WHSTest01);
    UtRegisterTest("StreamTcp4WHSTest02", StreamTcp4WHSTest02);
    UtRegisterTest("StreamTcp4WHSTest03", StreamTcp4WHSTest03);
    UtRegisterTest("StreamTcpTest14 -- setup OS policy", StreamTcpTest14);
    UtRegisterTest("StreamTcpTest15 -- setup OS policy", StreamTcpTest15);
    UtRegisterTest("StreamTcpTest16 -- setup OS policy", StreamTcpTest16);
    UtRegisterTest("StreamTcpTest17 -- setup OS policy", StreamTcpTest17);
    UtRegisterTest("StreamTcpTest18 -- setup OS policy", StreamTcpTest18);
    UtRegisterTest("StreamTcpTest19 -- setup OS policy", StreamTcpTest19);
    UtRegisterTest("StreamTcpTest20 -- setup OS policy", StreamTcpTest20);
    UtRegisterTest("StreamTcpTest21 -- setup OS policy", StreamTcpTest21);
    UtRegisterTest("StreamTcpTest22 -- setup OS policy", StreamTcpTest22);
    UtRegisterTest("StreamTcpTest23 -- stream memory leaks", StreamTcpTest23);
    UtRegisterTest("StreamTcpTest24 -- stream memory leaks", StreamTcpTest24);
    UtRegisterTest("StreamTcpTest25 -- test ecn/cwr sessions", StreamTcpTest25);
    UtRegisterTest("StreamTcpTest26 -- test ecn/cwr sessions", StreamTcpTest26);
    UtRegisterTest("StreamTcpTest27 -- test ecn/cwr sessions", StreamTcpTest27);
    UtRegisterTest("StreamTcpTest28 -- Memcap Test", StreamTcpTest28);

#if 0 /* VJ 2010/09/01 disabled since they blow up on Fedora and Fedora is                         \
       * right about blowing up. The checksum functions are not used properly                      \
       * in the tests. */
    UtRegisterTest("StreamTcpTest29 -- Badchecksum Reset Test", StreamTcpTest29, 1);
    UtRegisterTest("StreamTcpTest30 -- Badchecksum Overlap Test", StreamTcpTest30, 1);
    UtRegisterTest("StreamTcpTest31 -- MultipleSyns Test", StreamTcpTest31, 1);
    UtRegisterTest("StreamTcpTest32 -- Bogus CWR Test", StreamTcpTest32, 1);
    UtRegisterTest("StreamTcpTest33 -- RST-SYN Again Test", StreamTcpTest33, 1);
    UtRegisterTest("StreamTcpTest34 -- SYN-PUSH Test", StreamTcpTest34, 1);
    UtRegisterTest("StreamTcpTest35 -- SYN-URG Test", StreamTcpTest35, 1);
    UtRegisterTest("StreamTcpTest36 -- PUSH-URG Test", StreamTcpTest36, 1);
#endif
    UtRegisterTest("StreamTcpTest37 -- Out of order FIN Test", StreamTcpTest37);

    UtRegisterTest("StreamTcpTest38 -- validate ACK", StreamTcpTest38);
    UtRegisterTest("StreamTcpTest39 -- update next_seq", StreamTcpTest39);

    UtRegisterTest("StreamTcpTest42 -- SYN/ACK queue", StreamTcpTest42);
    UtRegisterTest("StreamTcpTest43 -- SYN/ACK queue", StreamTcpTest43);
    UtRegisterTest("StreamTcpTest44 -- SYN/ACK queue", StreamTcpTest44);
    UtRegisterTest("StreamTcpTest45 -- SYN/ACK queue", StreamTcpTest45);
    UtRegisterTest(
            "StreamTcpTest45b -- SYN/ACK queue rotation evicts the oldest", StreamTcpTest45b);
    UtRegisterTest("StreamTcpTest45c -- SYN/ACK queue freed on ESTABLISHED", StreamTcpTest45c);
    UtRegisterTest("StreamTcpTest45d -- SYN/ACK queue kept over an ignored RST", StreamTcpTest45d);
    UtRegisterTest(
            "StreamTcpTestEstSynResend -- SYN resend in ESTABLISHED", StreamTcpTestEstSynResend);

    UtRegisterTest("StreamTcpTest46 -- ACK tracking past a stale reassembly base", StreamTcpTest46);
    UtRegisterTest("StreamTcpTest47 -- ACK bound by base_seq while reassembling", StreamTcpTest47);
    UtRegisterTest("StreamTcpTest48 -- #6865 ack shape on a stopped direction", StreamTcpTest48);
    UtRegisterTest("StreamTcpTest52 -- queued SYN keeps urgent state", StreamTcpTest52);
    UtRegisterTest("StreamTcpTest49 -- RST in established state arms the "
                   "post-RST check",
            StreamTcpTest49);
    UtRegisterTest("StreamTcpTest49Peer -- data from the RST receiver does not resume the session",
            StreamTcpTest49Peer);
    UtRegisterTest("StreamTcpTest50 -- keep-alive from the RST sender must not "
                   "disarm the post-RST check",
            StreamTcpTest50);
    UtRegisterTest(
            "StreamTcpTest51 -- resuming after a RST restores the flow state", StreamTcpTest51);
    UtRegisterTest(
            "StreamTcpTest53Fin -- linux policy RST next to the sender's FIN", StreamTcpTest53Fin);
    UtRegisterTest("StreamTcpTest53FinInferred -- linux policy RST after an inferred client FIN",
            StreamTcpTest53FinInferred);
    UtRegisterTest("StreamTcpTest53FinBoth -- linux policy RST once both sides sent a FIN",
            StreamTcpTest53FinBoth);
    UtRegisterTest("StreamTcpTest53FinHole -- linux policy RST after a FIN behind a hole",
            StreamTcpTest53FinHole);
    UtRegisterTest("StreamTcpTest53FinAcked -- linux policy RST at an acked client FIN",
            StreamTcpTest53FinAcked);
    UtRegisterTest("StreamTcpTest53FinMidstream -- linux policy RST after a FIN pickup",
            StreamTcpTest53FinMidstream);
    UtRegisterTest("StreamTcpTest53 -- linux policy RST seq validation", StreamTcpTest53);
    UtRegisterTest("StreamTcpTest54 -- next_win slides in CLOSE_WAIT", StreamTcpTest54);
    UtRegisterTest("StreamTcpTest55 -- next_win slides on a FIN into FIN_WAIT1", StreamTcpTest55);
    UtRegisterTest("StreamTcpTest56 -- FIN without ACK on established session", StreamTcpTest56);
    UtRegisterTest("StreamTcpTest56Midstream -- no midstream pickup on a FIN without ACK",
            StreamTcpTest56Midstream);
    UtRegisterTest("StreamTcpTest57 -- FIN without ACK on CLOSE_WAIT session", StreamTcpTest57);
    UtRegisterTest("StreamTcpTest58 -- FIN without ACK on FIN_WAIT1 session", StreamTcpTest58);
    UtRegisterTest(
            "StreamTcpTest59 -- RST|FIN without ACK still closes the session", StreamTcpTest59);
    UtRegisterTest("StreamTcpTest60 -- FIN without ACK on SYN_RECV session", StreamTcpTest60);
    UtRegisterTest("StreamTcpTest61 -- ACK for a refused SYN/ACK", StreamTcpTest61);
    UtRegisterTest("StreamTcpTest62 -- ACK for an evicted SYN/ACK", StreamTcpTest62);
    UtRegisterTest(
            "StreamTcpTest63 -- inline rejects the ACK for an evicted SYN/ACK", StreamTcpTest63);
    UtRegisterTest("StreamTcpTest64 -- timestamp check before the ACK recovery", StreamTcpTest64);

    /* set up the reassembly tests as well */
    StreamTcpReassembleRegisterTests();

    StreamTcpSackRegisterTests();
}
