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

    if (my_pool->head == NULL) {
        SCMutexLock(&my_pool->return_stack.mutex);
        int rc = 0;
        while (my_pool->return_stack.head == NULL && rc == 0) {
            rc = SCCondWait(&my_pool->return_stack.cond, &my_pool->return_stack.mutex);
        }
        SCMutexUnlock(&my_pool->return_stack.mutex);
    }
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
    SCMutexLock(&pool->return_stack.mutex);
    /* Move all the packets from the locked return stack to the local stack. */
    pool->head = pool->return_stack.head;
    pool->return_stack.head = NULL;
    SCMutexUnlock(&pool->return_stack.mutex);
}

/** \brief Get a new packet from the packet pool
 *
 * Take a packet from the local stack, refilling it from the return stack
 * if necessary. An empty pool returns NULL; this function never allocates.
 *  \retval Packet pointer, or NULL on failure.
 */
Packet *PacketPoolGetPacket(ThreadVars *tv)
{
    PktPool *pool = tv->pkt_pool;
    if (pool->head == NULL) {
        PacketPoolGetReturnedPackets(pool);
        if (pool->head == NULL)
            return NULL;
    }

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

    /* The initializing thread owns the local stack. Other threads return
     * directly to the locked stack; there is no thread-local batch. */
    if (pthread_equal(pthread_self(), pool->owner)) {
        p->next = pool->head;
        pool->head = p;
        return;
    }

    /* Push onto the return stack of pool that owns this packet,
     * requires locking. The owner only waits on an empty return stack. */
    SCMutexLock(&pool->return_stack.mutex);
    p->next = pool->return_stack.head;
    pool->return_stack.head = p;
    if (p->next == NULL)
        SCCondSignal(&pool->return_stack.cond);
    SCMutexUnlock(&pool->return_stack.mutex);
}

void PacketPoolInit(ThreadVars *tv)
{
    DEBUG_VALIDATE_BUG_ON(tv->pkt_pool != NULL);
    PktPool *pool = SCMallocAligned(sizeof(*pool), CLS);
    if (pool == NULL)
        FatalError("Failed to allocate packet pool");
    memset(pool, 0, sizeof(*pool));
    pool->owner = pthread_self();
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
    FAIL_IF(PacketPoolGetPacket(&a) != pa);
    PacketPoolReturnPacket(pa);
    PacketPoolDestroy(&a);

    /* A foreign thread must return to the surviving worker's locked stack. */
    pthread_t thread;
    FAIL_IF(pthread_create(&thread, NULL, ReturnPacketFromThread, pb) != 0);
    FAIL_IF(pthread_join(thread, NULL) != 0);
    FAIL_IF(b.pkt_pool->return_stack.head != pb);
    PacketPoolDestroy(&b);
    PASS;
}

void PacketPoolRegisterTests(void)
{
    UtRegisterTest("PacketPoolWorkerIsolationTest", PacketPoolWorkerIsolationTest);
}
#endif
