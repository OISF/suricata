/* Copyright (C) 2007-2020 Open Information Security Foundation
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
 * \author Anoop Saldanha <anoopsaldanha@gmail.com>
 *
 * Simple output queue handler that makes sure all packets of the same flow
 * are sent to the same queue. We support different kind of q handlers.  Have
 * a look at "autofp-scheduler" conf to further understand the various q
 * handlers we provide.
 */

#include "suricata.h"
#include "packet-queue.h"
#include "decode.h"
#include "threads.h"
#include "threadvars.h"
#include "tmqh-flow.h"
#include "flow-hash.h"

#include "tm-queuehandlers.h"

#include "conf.h"

Packet *TmqhInputFlow(ThreadVars *t);
void TmqhOutputFlowHash(ThreadVars *t, Packet *p);
void TmqhOutputFlowIPPair(ThreadVars *t, Packet *p);
static void TmqhOutputFlowFTPHash(ThreadVars *t, Packet *p);
void *TmqhOutputFlowSetupCtx(const char *queue_str);
void TmqhOutputFlowFreeCtx(void *ctx);
void TmqhFlowRegisterTests(void);

void TmqhFlowRegister(void)
{
    tmqh_table[TMQH_FLOW].name = "flow";
    tmqh_table[TMQH_FLOW].InHandler = TmqhInputFlow;
    tmqh_table[TMQH_FLOW].OutHandlerCtxSetup = TmqhOutputFlowSetupCtx;
    tmqh_table[TMQH_FLOW].OutHandlerCtxFree = TmqhOutputFlowFreeCtx;
    tmqh_table[TMQH_FLOW].RegisterTests = TmqhFlowRegisterTests;

    const char *scheduler = NULL;
    if (SCConfGetNonNull("autofp-scheduler", &scheduler) == 1) {
        if (strcasecmp(scheduler, "round-robin") == 0) {
            SCLogNotice("using flow hash instead of round robin");
            tmqh_table[TMQH_FLOW].OutHandler = TmqhOutputFlowHash;
        } else if (strcasecmp(scheduler, "active-packets") == 0) {
            SCLogNotice("using flow hash instead of active packets");
            tmqh_table[TMQH_FLOW].OutHandler = TmqhOutputFlowHash;
        } else if (strcasecmp(scheduler, "hash") == 0) {
            tmqh_table[TMQH_FLOW].OutHandler = TmqhOutputFlowHash;
        } else if (strcasecmp(scheduler, "ippair") == 0) {
            tmqh_table[TMQH_FLOW].OutHandler = TmqhOutputFlowIPPair;
        } else if (strcasecmp(scheduler, "ftp-hash") == 0) {
            tmqh_table[TMQH_FLOW].OutHandler = TmqhOutputFlowFTPHash;
        } else {
            SCLogError("Invalid entry \"%s\" "
                       "for autofp-scheduler in conf.  Killing engine.",
                    scheduler);
            exit(EXIT_FAILURE);
        }
    } else {
        tmqh_table[TMQH_FLOW].OutHandler = TmqhOutputFlowHash;
    }
}

void TmqhFlowPrintAutofpHandler(void)
{
#define PRINT_IF_FUNC(f, msg)                       \
    if (tmqh_table[TMQH_FLOW].OutHandler == (f))    \
        SCLogConfig("AutoFP mode using \"%s\" flow load balancer", (msg))

    PRINT_IF_FUNC(TmqhOutputFlowHash, "Hash");
    PRINT_IF_FUNC(TmqhOutputFlowIPPair, "IPPair");
    PRINT_IF_FUNC(TmqhOutputFlowFTPHash, "FTPHash");

#undef PRINT_IF_FUNC
}

/* same as 'simple' */
Packet *TmqhInputFlow(ThreadVars *tv)
{
    PacketQueue *q = tv->inq->pq;

    StatsSyncCountersIfSignalled(&tv->stats);

    SCMutexLock(&q->mutex_q);
    if (q->len == 0) {
        /* if we have no packets in queue, wait... */
        SCCondWait(&q->cond_q, &q->mutex_q);
    }

    if (q->len > 0) {
        Packet *p = PacketDequeue(q);
        SCMutexUnlock(&q->mutex_q);
        return p;
    } else {
        /* return NULL if we have no pkt. Should only happen on signals. */
        SCMutexUnlock(&q->mutex_q);
        return NULL;
    }
}

static int StoreQueueId(TmqhFlowCtx *ctx, char *name)
{
    void *ptmp;
    Tmq *tmq = TmqGetQueueByName(name);
    if (tmq == NULL) {
        tmq = TmqCreateQueue(name);
        if (tmq == NULL)
            return -1;
    }
    tmq->writer_cnt++;

    if (ctx->queues == NULL) {
        ctx->size = 1;
        ctx->queues = SCCalloc(1, ctx->size * sizeof(TmqhFlowMode));
        if (ctx->queues == NULL) {
            return -1;
        }
    } else {
        ctx->size++;
        ptmp = SCRealloc(ctx->queues, ctx->size * sizeof(TmqhFlowMode));
        if (ptmp == NULL) {
            SCFree(ctx->queues);
            ctx->queues = NULL;
            return -1;
        }
        ctx->queues = ptmp;

        memset(ctx->queues + (ctx->size - 1), 0, sizeof(TmqhFlowMode));
    }
    ctx->queues[ctx->size - 1].q = tmq->pq;

    return 0;
}

/**
 * \brief setup the queue handlers ctx
 *
 * Parses a comma separated string "queuename1,queuename2,etc"
 * and sets the ctx up to devide flows over these queue's.
 *
 * \param queue_str comma separated string with output queue names
 *
 * \retval ctx queues handlers ctx or NULL in error
 */
void *TmqhOutputFlowSetupCtx(const char *queue_str)
{
    if (queue_str == NULL || strlen(queue_str) == 0)
        return NULL;

    SCLogDebug("queue_str %s", queue_str);

    TmqhFlowCtx *ctx = SCCalloc(1, sizeof(TmqhFlowCtx));
    if (unlikely(ctx == NULL))
        return NULL;

    char *str = SCStrdup(queue_str);
    if (unlikely(str == NULL)) {
        goto error;
    }
    char *tstr = str;

    /* parse the comma separated string */
    do {
        char *comma = strchr(tstr,',');
        if (comma != NULL) {
            *comma = '\0';
            char *qname = tstr;
            int r = StoreQueueId(ctx,qname);
            if (r < 0)
                goto error;
        } else {
            char *qname = tstr;
            int r = StoreQueueId(ctx,qname);
            if (r < 0)
                goto error;
        }
        tstr = comma ? (comma + 1) : comma;
    } while (tstr != NULL);

    SCFree(str);
    return (void *)ctx;

error:
    SCFree(ctx);
    if (str != NULL)
        SCFree(str);
    return NULL;
}

void TmqhOutputFlowFreeCtx(void *ctx)
{
    TmqhFlowCtx *fctx = (TmqhFlowCtx *)ctx;

    SCLogPerf("AutoFP - Total flow handler queues - %" PRIu16,
              fctx->size);
    SCFree(fctx->queues);
    SCFree(fctx);
}

void TmqhOutputFlowHash(ThreadVars *tv, Packet *p)
{
    uint32_t qid;
    TmqhFlowCtx *ctx = (TmqhFlowCtx *)tv->outctx;

    if (p->flags & PKT_WANTS_FLOW) {
        uint32_t hash = p->flow_hash;
        qid = hash % ctx->size;
    } else {
        /* non-flow packet: keep the conversation on one worker, so
         * per-conversation order is preserved (pcap-log, Redmine #1881).
         * FlowGetIpPairHash: no proto, as p->proto changes on fragments */
        qid = FlowGetIpPairHash(p) % ctx->size;
    }

    PacketQueue *q = ctx->queues[qid].q;
    SCMutexLock(&q->mutex_q);
    PacketEnqueue(q, p);
    SCCondSignal(&q->cond_q);
    SCMutexUnlock(&q->mutex_q);
}

/**
 * \brief select the queue to output based on IP address pair.
 *
 * \param tv thread vars.
 * \param p packet.
 */
void TmqhOutputFlowIPPair(ThreadVars *tv, Packet *p)
{
    uint32_t addr_hash = 0;

    TmqhFlowCtx *ctx = (TmqhFlowCtx *)tv->outctx;

    if (p->src.family == AF_INET6) {
        for (int i = 0; i < 4; i++) {
            addr_hash += p->src.addr_data32[i] + p->dst.addr_data32[i];
        }
    } else {
        addr_hash = p->src.addr_data32[0] + p->dst.addr_data32[0];
    }

    uint32_t qid = addr_hash % ctx->size;
    PacketQueue *q = ctx->queues[qid].q;
    SCMutexLock(&q->mutex_q);
    PacketEnqueue(q, p);
    SCCondSignal(&q->cond_q);
    SCMutexUnlock(&q->mutex_q);
}

static void TmqhOutputFlowFTPHash(ThreadVars *tv, Packet *p)
{
    uint32_t qid;
    TmqhFlowCtx *ctx = (TmqhFlowCtx *)tv->outctx;

    if (p->flags & PKT_WANTS_FLOW) {
        uint32_t hash = p->flow_hash;
        if (PacketIsTCP(p) && ((p->sp >= 1024 && p->dp >= 1024) || p->dp == 21 || p->sp == 21 ||
                                      p->dp == 20 || p->sp == 20)) {
            hash = FlowGetIpPairProtoHash(p);
        }
        qid = hash % ctx->size;
    } else {
        /* non-flow packet: keep the conversation on one worker, so
         * per-conversation order is preserved (pcap-log, Redmine #1881).
         * FlowGetIpPairHash: no proto, as p->proto changes on fragments */
        qid = FlowGetIpPairHash(p) % ctx->size;
    }

    PacketQueue *q = ctx->queues[qid].q;
    SCMutexLock(&q->mutex_q);
    PacketEnqueue(q, p);
    SCCondSignal(&q->cond_q);
    SCMutexUnlock(&q->mutex_q);
}

#ifdef UNITTESTS

static int TmqhOutputFlowSetupCtxTest01(void)
{
    TmqResetQueues();

    Tmq *tmq1 = TmqCreateQueue("queue1");
    FAIL_IF_NULL(tmq1);
    Tmq *tmq2 = TmqCreateQueue("queue2");
    FAIL_IF_NULL(tmq2);
    Tmq *tmq3 = TmqCreateQueue("another");
    FAIL_IF_NULL(tmq3);
    Tmq *tmq4 = TmqCreateQueue("yetanother");
    FAIL_IF_NULL(tmq4);

    const char *str = "queue1,queue2,another,yetanother";
    void *ctx = TmqhOutputFlowSetupCtx(str);
    FAIL_IF_NULL(ctx);

    TmqhFlowCtx *fctx = (TmqhFlowCtx *)ctx;

    FAIL_IF_NOT(fctx->size == 4);

    FAIL_IF_NULL(fctx->queues);

    FAIL_IF_NOT(fctx->queues[0].q == tmq1->pq);
    FAIL_IF_NOT(fctx->queues[1].q == tmq2->pq);
    FAIL_IF_NOT(fctx->queues[2].q == tmq3->pq);
    FAIL_IF_NOT(fctx->queues[3].q == tmq4->pq);

    TmqhOutputFlowFreeCtx(fctx);
    TmqResetQueues();
    PASS;
}

static int TmqhOutputFlowSetupCtxTest02(void)
{
    TmqResetQueues();

    Tmq *tmq1 = TmqCreateQueue("queue1");
    FAIL_IF_NULL(tmq1);
    Tmq *tmq2 = TmqCreateQueue("queue2");
    FAIL_IF_NULL(tmq2);
    Tmq *tmq3 = TmqCreateQueue("another");
    FAIL_IF_NULL(tmq3);
    Tmq *tmq4 = TmqCreateQueue("yetanother");
    FAIL_IF_NULL(tmq4);

    const char *str = "queue1";
    void *ctx = TmqhOutputFlowSetupCtx(str);
    FAIL_IF_NULL(ctx);

    TmqhFlowCtx *fctx = (TmqhFlowCtx *)ctx;

    FAIL_IF_NOT(fctx->size == 1);

    FAIL_IF_NULL(fctx->queues);

    FAIL_IF_NOT(fctx->queues[0].q == tmq1->pq);
    TmqhOutputFlowFreeCtx(fctx);
    TmqResetQueues();

    PASS;
}

static int TmqhOutputFlowSetupCtxTest03(void)
{
    TmqResetQueues();

    const char *str = "queue1,queue2,another,yetanother";
    void *ctx = TmqhOutputFlowSetupCtx(str);
    FAIL_IF_NULL(ctx);

    TmqhFlowCtx *fctx = (TmqhFlowCtx *)ctx;

    FAIL_IF_NOT(fctx->size == 4);

    FAIL_IF_NULL(fctx->queues);

    Tmq *tmq1 = TmqGetQueueByName("queue1");
    FAIL_IF_NULL(tmq1);
    Tmq *tmq2 = TmqGetQueueByName("queue2");
    FAIL_IF_NULL(tmq2);
    Tmq *tmq3 = TmqGetQueueByName("another");
    FAIL_IF_NULL(tmq3);
    Tmq *tmq4 = TmqGetQueueByName("yetanother");
    FAIL_IF_NULL(tmq4);

    FAIL_IF_NOT(fctx->queues[0].q == tmq1->pq);
    FAIL_IF_NOT(fctx->queues[1].q == tmq2->pq);
    FAIL_IF_NOT(fctx->queues[2].q == tmq3->pq);
    FAIL_IF_NOT(fctx->queues[3].q == tmq4->pq);

    TmqhOutputFlowFreeCtx(fctx);
    TmqResetQueues();
    PASS;
}

static int TmqhOutputFlowHashTest01(void)
{
    TmqResetQueues();

    Tmq *tmq1 = TmqCreateQueue("queue1");
    Tmq *tmq2 = TmqCreateQueue("queue2");
    FAIL_IF_NULL(tmq1);
    FAIL_IF_NULL(tmq2);

    void *ctx = TmqhOutputFlowSetupCtx("queue1,queue2");
    FAIL_IF_NULL(ctx);

    ThreadVars tv = {};
    tv.outctx = ctx;

    /* both directions of one non-flow conversation */
    Packet p1 = {};
    p1.l3.type = PACKET_L3_IPV4;
    p1.proto = IPPROTO_GRE;
    p1.src.family = AF_INET;
    p1.src.addr_data32[0] = 0x01020304;
    p1.dst.family = AF_INET;
    p1.dst.addr_data32[0] = 0x05060708;

    Packet p2 = p1;
    p2.src.addr_data32[0] = 0x05060708;
    p2.dst.addr_data32[0] = 0x01020304;

    /* both directions must dispatch to the same queue */
    FAIL_IF_NOT(FlowGetIpPairHash(&p1) == FlowGetIpPairHash(&p2));

    TmqhOutputFlowHash(&tv, &p1);
    TmqhOutputFlowHash(&tv, &p2);

    FAIL_IF_NOT(tmq1->pq->len + tmq2->pq->len == 2);
    /* both packets must be in the same queue, whichever it is */
    FAIL_IF_NOT((tmq1->pq->len == 2 && tmq2->pq->len == 0) ||
                (tmq1->pq->len == 0 && tmq2->pq->len == 2));

    TmqhOutputFlowFreeCtx(ctx);
    TmqResetQueues();
    PASS;
}

static int TmqhOutputFlowHashTest02(void)
{
    TmqResetQueues();

    Tmq *tmq1 = TmqCreateQueue("queue1");
    Tmq *tmq2 = TmqCreateQueue("queue2");
    FAIL_IF_NULL(tmq1);
    FAIL_IF_NULL(tmq2);

    void *ctx = TmqhOutputFlowSetupCtx("queue1,queue2");
    FAIL_IF_NULL(ctx);

    ThreadVars tv = {};
    tv.outctx = ctx;

    /* flow packets keep using p->flow_hash */
    Packet p1 = {};
    p1.flags = PKT_WANTS_FLOW;
    p1.flow_hash = 0;
    TmqhOutputFlowHash(&tv, &p1);

    Packet p2 = {};
    p2.flags = PKT_WANTS_FLOW;
    p2.flow_hash = 1;
    TmqhOutputFlowHash(&tv, &p2);

    FAIL_IF_NOT(tmq1->pq->len == 1);
    FAIL_IF_NOT(tmq2->pq->len == 1);

    TmqhOutputFlowFreeCtx(ctx);
    TmqResetQueues();
    PASS;
}

static int TmqhOutputFlowHashTest03(void)
{
    TmqResetQueues();

    Tmq *tmq1 = TmqCreateQueue("queue1");
    Tmq *tmq2 = TmqCreateQueue("queue2");
    FAIL_IF_NULL(tmq1);
    FAIL_IF_NULL(tmq2);

    void *ctx = TmqhOutputFlowSetupCtx("queue1,queue2");
    FAIL_IF_NULL(ctx);

    ThreadVars tv = {};
    tv.outctx = ctx;

    /* IPv6 GRE: an unfragmented packet (proto GRE) and a fragment
     * (proto FRAG, set by DecodeIPV6ExtHdrs) of the same conversation
     * must land on the same queue */
    Packet p1 = {};
    p1.l3.type = PACKET_L3_IPV6;
    p1.proto = IPPROTO_GRE;
    p1.src.family = AF_INET6;
    p1.src.addr_data32[0] = 0x20010db8;
    p1.dst.family = AF_INET6;
    p1.dst.addr_data32[0] = 0x20010db8;

    Packet p2 = p1;
    p2.proto = IPPROTO_FRAGMENT;

    /* the dispatch hash must ignore the proto difference */
    FAIL_IF_NOT(FlowGetIpPairHash(&p1) == FlowGetIpPairHash(&p2));

    TmqhOutputFlowHash(&tv, &p1);
    TmqhOutputFlowHash(&tv, &p2);

    FAIL_IF_NOT(tmq1->pq->len + tmq2->pq->len == 2);
    /* both packets must be in the same queue, whichever it is */
    FAIL_IF_NOT((tmq1->pq->len == 2 && tmq2->pq->len == 0) ||
                (tmq1->pq->len == 0 && tmq2->pq->len == 2));

    TmqhOutputFlowFreeCtx(ctx);
    TmqResetQueues();
    PASS;
}

static int TmqhOutputFlowFTPHashTest01(void)
{
    TmqResetQueues();

    Tmq *tmq1 = TmqCreateQueue("queue1");
    Tmq *tmq2 = TmqCreateQueue("queue2");
    FAIL_IF_NULL(tmq1);
    FAIL_IF_NULL(tmq2);

    void *ctx = TmqhOutputFlowSetupCtx("queue1,queue2");
    FAIL_IF_NULL(ctx);

    ThreadVars tv = {};
    tv.outctx = ctx;

    /* both directions of one non-flow conversation */
    Packet p1 = {};
    p1.l3.type = PACKET_L3_IPV4;
    p1.proto = IPPROTO_GRE;
    p1.src.family = AF_INET;
    p1.src.addr_data32[0] = 0x01020304;
    p1.dst.family = AF_INET;
    p1.dst.addr_data32[0] = 0x05060708;

    Packet p2 = p1;
    p2.src.addr_data32[0] = 0x05060708;
    p2.dst.addr_data32[0] = 0x01020304;

    TmqhOutputFlowFTPHash(&tv, &p1);
    TmqhOutputFlowFTPHash(&tv, &p2);

    FAIL_IF_NOT(tmq1->pq->len + tmq2->pq->len == 2);
    /* both packets must be in the same queue, whichever it is */
    FAIL_IF_NOT((tmq1->pq->len == 2 && tmq2->pq->len == 0) ||
                (tmq1->pq->len == 0 && tmq2->pq->len == 2));

    TmqhOutputFlowFreeCtx(ctx);
    TmqResetQueues();
    PASS;
}

#endif /* UNITTESTS */

void TmqhFlowRegisterTests(void)
{
#ifdef UNITTESTS
    UtRegisterTest("TmqhOutputFlowSetupCtxTest01",
                   TmqhOutputFlowSetupCtxTest01);
    UtRegisterTest("TmqhOutputFlowSetupCtxTest02",
                   TmqhOutputFlowSetupCtxTest02);
    UtRegisterTest("TmqhOutputFlowSetupCtxTest03",
                   TmqhOutputFlowSetupCtxTest03);
    UtRegisterTest("TmqhOutputFlowHashTest01", TmqhOutputFlowHashTest01);
    UtRegisterTest("TmqhOutputFlowHashTest02", TmqhOutputFlowHashTest02);
    UtRegisterTest("TmqhOutputFlowHashTest03", TmqhOutputFlowHashTest03);
    UtRegisterTest("TmqhOutputFlowFTPHashTest01", TmqhOutputFlowFTPHashTest01);
#endif
}
