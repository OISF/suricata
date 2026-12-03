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

/* Return stack: every released packet is pushed here, from any thread.
 *
 * This is a lock-free multi-producer stack. Producers push single packets
 * with a compare-and-swap. The consumer, the thread running the pool's
 * worker, only ever takes the whole list at once, so the stack is not
 * subject to ABA problems.
 *
 * The mutex and condition are only used to sleep and wake the consumer in
 * PacketPoolWait(). While it sleeps, the empty stack holds a marker value
 * instead of NULL. A producer replaces the marker while holding the mutex,
 * and signals the consumer. Other producers never take the mutex. */
typedef struct PktPoolReturnStack_ {
    SC_ATOMIC_DECLARE(Packet *, head);
    SCMutex mutex;
    SCCondT cond;
} __attribute__((aligned(CLS))) PktPoolReturnStack;

/* Packet pool owned by a worker's ThreadVars.
 *
 * The pool is not bound to an OS thread. It may be used by whichever thread
 * runs its worker, provided only one thread at a time does so. Any thread may
 * return packets to it. */
typedef struct PktPool_ {
    /* Linked list of free packets, only accessed by the thread currently
     * running the pool's worker. No locking needed. */
    Packet *head;

    /* Return stack, written by all threads releasing packets of this pool.
     * Aligned to its own cache line, away from the worker's local head. */
    PktPoolReturnStack return_stack;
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
