/* Copyright (C) 2007-2014 Open Information Security Foundation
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

#ifndef SURICATA_TMQH_PACKETPOOL_H
#define SURICATA_TMQH_PACKETPOOL_H

#include "decode.h"
#include "threads.h"

    /* Return stack, onto which other threads free packets. */
typedef struct PktPoolLockedStack_{
    /* linked list of free packets. */
    SCMutex mutex;
    SCCondT cond;
    Packet *head;
} __attribute__((aligned(CLS))) PktPoolLockedStack;

typedef struct PktPool_ {
    /* Thread that initialized the pool. It owns the local stack, and is the
     * only thread that may take packets from the pool. Written once at init
     * and read by every thread returning a packet, so it lives on its own
     * read-mostly cache line, away from the owner's hot head.
     */
    pthread_t owner;

    /* link listed of free packets local to this thread.
     * No mutex is needed. Accessed only by the owner thread, so it starts
     * its own cache line.
     */
    Packet *head __attribute__((aligned(CLS)));

    /* Return stack, where other threads put packets that they free that belong
     * to this thread. Aligned to its own cache line.
     */
    PktPoolLockedStack return_stack;
} __attribute__((aligned(CLS))) PktPool;

Packet *TmqhInputPacketpool(ThreadVars *);
void TmqhOutputPacketpool(ThreadVars *, Packet *);
void TmqhReleasePacketsToPacketPool(PacketQueue *);
void TmqhPacketpoolRegister(void);
Packet *PacketPoolGetPacket(ThreadVars *);
void PacketPoolWait(ThreadVars *);
void PacketPoolReturnPacket(Packet *p);
void PacketPoolInit(ThreadVars *);
void PacketPoolDestroy(ThreadVars *);
void PacketPoolPostRunmodes(void);
#ifdef UNITTESTS
void PacketPoolRegisterTests(void);
#endif

#endif /* SURICATA_TMQH_PACKETPOOL_H */
