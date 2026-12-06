/* Copyright (C) 2007-2022 Open Information Security Foundation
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
 * Packetpool queue handlers. Packet pool is implemented as a stack.
 */

#include "suricata-common.h"
#include "tmqh-packetpool.h"
#include "tm-queuehandlers.h"
#include "tm-threads.h"
#include "threads.h"
#include "decode.h"
#include "tm-modules.h"
#include "packet.h"
#include "util-profiling.h"
#include "util-validate.h"
#include "action-globals.h"

extern uint32_t max_pending_packets;

/* Marker stored in an empty return stack while the worker sleeps in
 * PacketPoolWait(). A releasing thread that replaces it must wake the
 * worker. Never a valid packet pointer. */
#define PKT_POOL_WAITING ((Packet *)1)

/**
 * \brief TmqhPacketpoolRegister
 * \initonly
 */
void TmqhPacketpoolRegister (void)
{
    tmqh_table[TMQH_PACKETPOOL].name = "packetpool";
    tmqh_table[TMQH_PACKETPOOL].InHandler = TmqhInputPacketpool;
    tmqh_table[TMQH_PACKETPOOL].OutHandler = TmqhOutputPacketpool;
}

void PacketPoolWait(ThreadVars *tv)
{
    PktPool *my_pool = tv->pkt_pool;
    PktPoolReturnStack *rs = &my_pool->return_stack;

    if (my_pool->head != NULL)
        return;

    SCMutexLock(&rs->mutex);
    /* Mark the empty return stack as having a waiter. If it is not empty,
     * a packet was returned already and there is no need to wait. */
    Packet *expected = NULL;
    if (SC_ATOMIC_CAS(&rs->head, expected, PKT_POOL_WAITING)) {
        int rc = 0;
        while (SC_ATOMIC_GET(rs->head) == PKT_POOL_WAITING && rc == 0) {
            rc = SCCondWait(&rs->cond, &rs->mutex);
        }
        if (rc != 0) {
            /* Remove the marker, unless a packet replaced it meanwhile. */
            expected = PKT_POOL_WAITING;
            (void)SC_ATOMIC_CAS(&rs->head, expected, NULL);
        }
    }
    SCMutexUnlock(&rs->mutex);
}

/** \brief a initialized packet
 *
 *  \warning Use *only* at init, not at packet runtime
 */
static void PacketPoolStorePacket(ThreadVars *tv, Packet *p)
{
    p->pool = tv->pkt_pool;
    p->ReleasePacket = PacketPoolReturnPacket;
    PacketPoolReturnPacket(p);
}

static void PacketPoolGetReturnedPackets(PktPool *pool)
{
    /* Take all the packets from the return stack. Only the consumer removes
     * from the return stack, and it always takes the whole list, so a plain
     * compare-and-swap loop is ABA safe. */
    Packet *head;
    for (;;) {
        head = SC_ATOMIC_GET(pool->return_stack.head);
        /* The marker is only set while the worker waits, and the worker is
         * the only caller. */
        DEBUG_VALIDATE_BUG_ON(head == PKT_POOL_WAITING);
        if (head == NULL || head == PKT_POOL_WAITING)
            return;
        if (SC_ATOMIC_CAS(&pool->return_stack.head, head, NULL))
            break;
    }

    /* Put them in front of the local stack, so the most recently returned
     * packets, likely still in cache, are used first. */
    if (pool->head != NULL) {
        Packet *tail = head;
        while (tail->next != NULL)
            tail = tail->next;
        tail->next = pool->head;
    }
    pool->head = head;
}

/** \brief Get a new packet from the packet pool
 *
 * Take a packet from the local stack, after moving any packets from the
 * return stack in front of it. An empty pool returns NULL; this function
 * never allocates.
 *  \retval Packet pointer, or NULL on failure.
 */
Packet *PacketPoolGetPacket(ThreadVars *tv)
{
    PktPool *pool = tv->pkt_pool;
    /* All releases, including those by this thread, go to the return stack,
     * so check it on every get to keep reusing recently released packets.
     * The relaxed load is only a hint, the take is properly ordered. */
    if (SC_ATOMIC_LOAD_EXPLICIT(pool->return_stack.head, SC_ATOMIC_MEMORY_ORDER_RELAXED) != NULL) {
        PacketPoolGetReturnedPackets(pool);
    }
    if (pool->head == NULL)
        return NULL;

    Packet *p = pool->head;
    pool->head = p->next;
    PacketReinit(p);
    return p;
}

/** \brief Return packet to Packet pool
 *
 */
void PacketPoolReturnPacket(Packet *p)
{
    PktPool *pool = p->pool;
    if (pool == NULL) {
        PacketFree(p);
        return;
    }

    PacketReleaseRefs(p);

    /* Push onto the return stack of the pool that owns this packet. This
     * works from any thread, including the one running the pool's worker,
     * so the pool does not depend on the identity of the calling thread. */
    PktPoolReturnStack *rs = &pool->return_stack;
    for (;;) {
        Packet *head = SC_ATOMIC_GET(rs->head);
        if (head != PKT_POOL_WAITING) {
            /* Once the packet is visible the worker may take it and, if it
             * has all its packets back, destroy the pool. So the pool must
             * not be touched after a successful push. */
            p->next = head;
            if (SC_ATOMIC_CAS(&rs->head, head, p))
                return;
            continue;
        }

        /* The worker is sleeping in PacketPoolWait(). Replace the marker
         * while holding the mutex: the worker cannot leave the wait, and so
         * cannot destroy the pool, before we have signaled it and released
         * the mutex. */
        SCMutexLock(&rs->mutex);
        p->next = NULL;
        if (SC_ATOMIC_CAS(&rs->head, head, p)) {
            SCCondSignal(&rs->cond);
            SCMutexUnlock(&rs->mutex);
            return;
        }
        /* Another thread replaced the marker first, retry. */
        SCMutexUnlock(&rs->mutex);
    }
}

void PacketPoolInit(ThreadVars *tv)
{
    DEBUG_VALIDATE_BUG_ON(tv->pkt_pool != NULL);
    PktPool *pool = SCMallocAligned(sizeof(*pool), CLS);
    if (pool == NULL)
        FatalError("Failed to allocate packet pool");
    memset(pool, 0, sizeof(*pool));
    SC_ATOMIC_INITPTR(pool->return_stack.head);
    tv->pkt_pool = pool;

    SCMutexInit(&pool->return_stack.mutex, NULL);
    SCCondInit(&pool->return_stack.cond, NULL);

    /* pre allocate packets */
    SCLogDebug("preallocating packets... packet size %" PRIuMAX "",
               (uintmax_t)SIZE_OF_PACKET);
    for (uint32_t i = 0; i < max_pending_packets; i++) {
        Packet *p = PacketGetFromAlloc();
        if (unlikely(p == NULL)) {
            FatalError("Fatal error encountered while allocating a packet. Exiting...");
        }
        PacketPoolStorePacket(tv, p);
    }

    //SCLogInfo("preallocated %"PRIiMAX" packets. Total memory %"PRIuMAX"",
    //        max_pending_packets, (uintmax_t)(max_pending_packets*SIZE_OF_PACKET));
}

void PacketPoolDestroy(ThreadVars *tv)
{
    PktPool *pool = tv->pkt_pool;
    Packet *p;
    while ((p = PacketPoolGetPacket(tv)) != NULL) {
        PacketFree(p);
    }
    SCMutexDestroy(&pool->return_stack.mutex);
    SCCondDestroy(&pool->return_stack.cond);
    SCFreeAligned(pool);
    tv->pkt_pool = NULL;
}

Packet *TmqhInputPacketpool(ThreadVars *tv)
{
    return PacketPoolGetPacket(tv);
}

void TmqhOutputPacketpool(ThreadVars *t, Packet *p)
{
    bool proot = false;

    SCEnter();
    SCLogDebug("Packet %p, p->root %p, alloced %s", p, p->root, BOOL2STR(p->pool == NULL));

    if (PacketIsTunnel(p)) {
        SCLogDebug("Packet %p is a tunnel packet: %s",
            p,p->root ? "upper layer" : "tunnel root");

        /* get a lock to access root packet fields */
        SCSpinlock *lock = p->root ? &p->root->persistent.tunnel_lock : &p->persistent.tunnel_lock;
        SCSpinLock(lock);

        if (PacketIsTunnelRoot(p)) {
            SCLogDebug("IS_TUNNEL_ROOT_PKT == TRUE");
            CaptureStatsUpdate(t, p); // TODO move out of lock

            const uint16_t outstanding = TUNNEL_PKT_TPR(p) - TUNNEL_PKT_RTV(p);
            SCLogDebug("root pkt: outstanding %u", outstanding);
            if (outstanding == 0) {
                SCLogDebug("no tunnel packets outstanding, no more tunnel "
                        "packet(s) depending on this root");
                /* if this packet is the root and there are no
                 * more tunnel packets to consider
                 *
                 * return it to the pool */
            } else {
                SCLogDebug("tunnel root Packet %p: outstanding > 0, so "
                        "packets are still depending on this root, setting "
                        "SET_TUNNEL_PKT_VERDICTED", p);
                /* if this is the root and there are more tunnel
                 * packets, return this to the pool. It's still referenced
                 * by the tunnel packets, and we will return it
                 * when we handle them */
                PacketTunnelSetVerdicted(p);

                PACKET_PROFILING_END(p);
                SCSpinUnlock(lock);
                SCReturn;
            }
        } else {
            SCLogDebug("NOT IS_TUNNEL_ROOT_PKT, so tunnel pkt");

            TUNNEL_INCR_PKT_RTV_NOLOCK(p);
            const uint16_t outstanding = TUNNEL_PKT_TPR(p) - TUNNEL_PKT_RTV(p);
            SCLogDebug("tunnel pkt: outstanding %u", outstanding);
            /* all tunnel packets are processed except us. Root already
             * processed. So return tunnel pkt and root packet to the
             * pool. */
            if (outstanding == 0 && p->root && PacketTunnelIsVerdicted(p->root)) {
                SCLogDebug("root verdicted == true && no outstanding");

                /* handle freeing the root as well*/
                SCLogDebug("setting proot = 1 for root pkt, p->root %p "
                        "(tunnel packet %p)", p->root, p);
                proot = true;

                /* fall through */

            } else {
                /* root not ready yet, or not the last tunnel packet,
                 * so get rid of the tunnel pkt only */

                SCLogDebug("NOT IS_TUNNEL_PKT_VERDICTED (%s) || "
                           "outstanding > 0 (%u)",
                        (p->root && PacketTunnelIsVerdicted(p->root)) ? "true" : "false",
                        outstanding);

                /* fall through */
            }
        }
        SCSpinUnlock(lock);

        SCLogDebug("tunnel stuff done, move on (proot %d)", proot);

    } else {
        CaptureStatsUpdate(t, p);
    }

    SCLogDebug("[packet %p][%s] %s", p,
            PacketIsTunnel(p) ? PacketIsTunnelRoot(p) ? "tunnel::root" : "tunnel::leaf"
                              : "no tunnel",
            (p->action & ACTION_DROP) ? "DROP" : "no drop");

    /* we're done with the tunnel root now as well */
    if (proot) {
        SCLogDebug("getting rid of root pkt... alloc'd %s", BOOL2STR(p->root->pool == NULL));

        PacketReleaseRefs(p->root);
        p->root->ReleasePacket(p->root);
        p->root = NULL;
    }

    PACKET_PROFILING_END(p);

    PacketReleaseRefs(p);
    p->ReleasePacket(p);

    SCReturn;
}

/**
 *  \brief Release all the packets in the queue back to the packetpool.  Mainly
 *         used by threads that have failed, and wants to return the packets back
 *         to the packetpool.
 *
 *  \param pq Pointer to the packetqueue from which the packets have to be
 *            returned back to the packetpool
 *
 *  \warning this function assumes that the pq does not use locking
 */
void TmqhReleasePacketsToPacketPool(PacketQueue *pq)
{
    Packet *p = NULL;

    if (pq == NULL)
        return;

    while ((p = PacketDequeue(pq)) != NULL) {
        DEBUG_VALIDATE_BUG_ON(p->flow != NULL);
        TmqhOutputPacketpool(NULL, p);
    }
}

/* Keep the existing lower bound on the configured packet pool size. */
void PacketPoolPostRunmodes(void)
{
    if (max_pending_packets < 10)
        FatalError("'max-pending-packets' setting must be at least 10");
}

#ifdef UNITTESTS
#include "util-unittest.h"

static void *ReturnPacketFromThread(void *arg)
{
    PacketPoolReturnPacket(arg);
    return NULL;
}

static int PacketPoolWorkerIsolationTest(void)
{
    /* Two library workers can be initialized on the same host thread. */
    ThreadVars a = { 0 }, b = { 0 };
    PacketPoolInit(&a);
    PacketPoolInit(&b);
    Packet *pa = PacketPoolGetPacket(&a);
    Packet *pb = PacketPoolGetPacket(&b);
    FAIL_IF_NULL(pa);
    FAIL_IF_NULL(pb);
    FAIL_IF(pa->pool == pb->pool);
    PacketPoolReturnPacket(pa);
    FAIL_IF(SC_ATOMIC_GET(a.pkt_pool->return_stack.head) != pa);
    PacketPoolDestroy(&a);

    /* Another thread returns to the surviving worker's return stack. */
    pthread_t thread;
    FAIL_IF(pthread_create(&thread, NULL, ReturnPacketFromThread, pb) != 0);
    FAIL_IF(pthread_join(thread, NULL) != 0);
    FAIL_IF(SC_ATOMIC_GET(b.pkt_pool->return_stack.head) != pb);
    PacketPoolDestroy(&b);
    PASS;
}

typedef struct PacketPoolMigrateCtx_ {
    ThreadVars *tv;
    Packet *p;
    SC_ATOMIC_DECLARE(int, done);
} PacketPoolMigrateCtx;

static void *WaitAndGetPacketThread(void *arg)
{
    PacketPoolMigrateCtx *ctx = arg;
    PacketPoolWait(ctx->tv);
    ctx->p = PacketPoolGetPacket(ctx->tv);
    SC_ATOMIC_SET(ctx->done, 1);
    return NULL;
}

/* Wait up to 10 seconds for an atomic condition, polling every ms. */
#define WAIT_FOR(cond)                                                                             \
    do {                                                                                           \
        for (int _i = 0; _i < 10000 && !(cond); _i++)                                              \
            SleepMsec(1);                                                                          \
    } while (0)

static int PacketPoolWorkerMigrationTest(void)
{
    /* A worker initialized on this thread, then run on another thread. */
    ThreadVars tv = { 0 };
    PacketPoolInit(&tv);
    PktPoolReturnStack *rs = &tv.pkt_pool->return_stack;

    /* Drain the pool so the other thread has to wait for a return. */
    Packet *taken = NULL;
    Packet *p;
    while ((p = PacketPoolGetPacket(&tv)) != NULL) {
        p->next = taken;
        taken = p;
    }
    FAIL_IF_NULL(taken);

    PacketPoolMigrateCtx ctx = { .tv = &tv, .p = NULL };
    SC_ATOMIC_INIT(ctx.done);
    pthread_t thread;
    FAIL_IF(pthread_create(&thread, NULL, WaitAndGetPacketThread, &ctx) != 0);

    /* Only return a packet once the worker is waiting for one. */
    WAIT_FOR(SC_ATOMIC_GET(rs->head) == PKT_POOL_WAITING);
    FAIL_IF(SC_ATOMIC_GET(rs->head) != PKT_POOL_WAITING);

    /* The initializing thread returning a packet must not touch the local
     * stack of the migrated worker, and must wake it. */
    Packet *ret = taken;
    taken = taken->next;
    PacketPoolReturnPacket(ret);
    WAIT_FOR(SC_ATOMIC_GET(ctx.done) == 1);
    /* On a lost wake up the thread is left blocked. */
    FAIL_IF(SC_ATOMIC_GET(ctx.done) != 1);
    FAIL_IF(pthread_join(thread, NULL) != 0);
    FAIL_IF(ctx.p != ret);

    PacketPoolReturnPacket(ctx.p);
    while (taken != NULL) {
        p = taken;
        taken = taken->next;
        PacketPoolReturnPacket(p);
    }
    PacketPoolDestroy(&tv);
    PASS;
}

void PacketPoolRegisterTests(void)
{
    UtRegisterTest("PacketPoolWorkerIsolationTest", PacketPoolWorkerIsolationTest);
    UtRegisterTest("PacketPoolWorkerMigrationTest", PacketPoolWorkerMigrationTest);
}
#endif
