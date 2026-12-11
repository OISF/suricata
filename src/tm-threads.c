/* Copyright (C) 2007-2024 Open Information Security Foundation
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
 * \author Eric Leblond <eric@regit.org>
 *
 * Thread management functions.
 */

#include "suricata-common.h"
#include "suricata.h"
#include "stream.h"
#include "runmodes.h"
#include "thread-callbacks.h"
#include "threadvars.h"
#include "thread-storage.h"
#include "tm-queues.h"
#include "tm-queuehandlers.h"
#include "tm-threads.h"
#include "capture-hooks.h"
#include "tmqh-packetpool.h"
#include "threads.h"
#include "util-affinity.h"
#include "util-debug.h"
#include "util-privs.h"
#include "util-cpu.h"
#include "util-profiling.h"
#include "util-signal.h"
#include "queue.h"
#include "util-validate.h"
#include "source-pcap-file-helper.h"

#ifdef PROFILE_LOCKING
thread_local uint64_t mutex_lock_contention;
thread_local uint64_t mutex_lock_wait_ticks;
thread_local uint64_t mutex_lock_cnt;

thread_local uint64_t spin_lock_contention;
thread_local uint64_t spin_lock_wait_ticks;
thread_local uint64_t spin_lock_cnt;

thread_local uint64_t rww_lock_contention;
thread_local uint64_t rww_lock_wait_ticks;
thread_local uint64_t rww_lock_cnt;

thread_local uint64_t rwr_lock_contention;
thread_local uint64_t rwr_lock_wait_ticks;
thread_local uint64_t rwr_lock_cnt;
#endif

#ifdef OS_FREEBSD
#include <sched.h>
#include <sys/param.h>
#include <sys/resource.h>
#include <sys/cpuset.h>
#include <sys/thr.h>
#define cpu_set_t cpuset_t
#endif /* OS_FREEBSD */

/* prototypes */
static int SetCPUAffinity(uint16_t cpu);
static void TmThreadDeinitMC(ThreadVars *tv);

/* root of the threadvars list */
ThreadVars *tv_root[TVT_MAX] = { NULL };

/* lock to protect tv_root */
SCMutex tv_root_lock = SCMUTEX_INITIALIZER;

/**
 * \brief Check if a thread flag is set.
 *
 * \retval 1 flag is set.
 * \retval 0 flag is not set.
 */
int TmThreadsCheckFlag(ThreadVars *tv, uint32_t flag)
{
    return (SC_ATOMIC_GET(tv->flags) & flag) ? 1 : 0;
}

/**
 * \brief Set a thread flag.
 */
void TmThreadsSetFlag(ThreadVars *tv, uint32_t flag)
{
    SC_ATOMIC_OR(tv->flags, flag);
}

/**
 * \brief Unset a thread flag.
 */
void TmThreadsUnsetFlag(ThreadVars *tv, uint32_t flag)
{
    SC_ATOMIC_AND(tv->flags, ~flag);
}

TmEcode TmThreadsProcessDecodePseudoPackets(
        ThreadVars *tv, PacketQueueNoLock *decode_pq, TmSlot *slot)
{
    while (decode_pq->top != NULL) {
        Packet *extra_p = PacketDequeueNoLock(decode_pq);
        if (unlikely(extra_p == NULL))
            continue;
        DEBUG_VALIDATE_BUG_ON(extra_p->flow != NULL);

        if (TmThreadsSlotProcessPkt(tv, slot, extra_p) != TM_ECODE_OK) {
            SCReturnInt(TM_ECODE_FAILED);
        }
    }
    SCReturnInt(TM_ECODE_OK);
}

/**
 * \brief Separate run function so we can call it recursively.
 */
TmEcode TmThreadsSlotVarRun(ThreadVars *tv, Packet *p, TmSlot *slot)
{
    for (TmSlot *s = slot; s != NULL; s = s->slot_next) {
        PACKET_PROFILING_TMM_START(p, s->tm_id);
        TmEcode r = s->SlotFunc(tv, p, SC_ATOMIC_GET(s->slot_data));
        PACKET_PROFILING_TMM_END(p, s->tm_id);
        DEBUG_VALIDATE_BUG_ON(p->flow != NULL);

        /* handle error */
        if (unlikely(r == TM_ECODE_FAILED)) {
            /* Encountered error.  Return packets to packetpool and return */
            TmThreadsSlotProcessPktFail(tv, NULL);
            return TM_ECODE_FAILED;
        }
        if (s->tm_flags & TM_FLAG_DECODE_TM) {
            if (TmThreadsProcessDecodePseudoPackets(tv, &tv->decode_pq, s->slot_next) !=
                    TM_ECODE_OK) {
                return TM_ECODE_FAILED;
            }
        }
    }

    return TM_ECODE_OK;
}

/** \internal
 *
 *  \brief Process flow timeout packets
 *
 *  Process flow timeout pseudo packets. During shutdown this loop
 *  is run until the flow engine kills the thread and the queue is
 *  empty.
 */
int TmThreadTimeoutLoop(ThreadVars *tv, TmSlot *s)
{
    TmSlot *fw_slot = tv->tm_flowworker;
    int r = TM_ECODE_OK;

    if (tv->stream_pq == NULL || fw_slot == NULL) {
        SCLogDebug("not running TmThreadTimeoutLoop %p/%p", tv->stream_pq, fw_slot);
        return r;
    }

    SCLogDebug("flow end loop starting");
    while (1) {
        SCMutexLock(&tv->stream_pq->mutex_q);
        uint32_t len = tv->stream_pq->len;
        SCMutexUnlock(&tv->stream_pq->mutex_q);
        if (len > 0) {
            while (len--) {
                SCMutexLock(&tv->stream_pq->mutex_q);
                Packet *p = PacketDequeue(tv->stream_pq);
                SCMutexUnlock(&tv->stream_pq->mutex_q);
                if (likely(p)) {
                    DEBUG_VALIDATE_BUG_ON(p->flow != NULL);
                    r = TmThreadsSlotProcessPkt(tv, fw_slot, p);
                    if (r == TM_ECODE_FAILED) {
                        break;
                    }
                }
            }
        } else {
            if (TmThreadsCheckFlag(tv, THV_KILL)) {
                break;
            }
            /* Wait for a packet or THV_KILL. The timed wait turns a missed
             * signal into a re-check after 100 ms instead of a hang. */
            struct timespec abstime;
#ifdef SCCOND_MONOTONIC
            clock_gettime(CLOCK_MONOTONIC, &abstime);
#else
            clock_gettime(CLOCK_REALTIME, &abstime);
#endif
            abstime.tv_nsec += 100000000; /* 100 ms backstop */
            if (abstime.tv_nsec >= 1000000000) {
                abstime.tv_sec++;
                abstime.tv_nsec -= 1000000000;
            }
            SCMutexLock(&tv->stream_pq->mutex_q);
            while (tv->stream_pq->len == 0 && !TmThreadsCheckFlag(tv, THV_KILL)) {
                int wrc =
                        SCCondTimedwait(&tv->stream_pq->cond_q, &tv->stream_pq->mutex_q, &abstime);
                if (wrc != 0) {
                    break;
                }
            }
            SCMutexUnlock(&tv->stream_pq->mutex_q);
            SCLogDebug("flow end loop: timed wait on stream queue done");
        }
    }
    SCLogDebug("flow end loop complete");
    StatsSyncCounters(&tv->stats);

    return r;
}

static bool TmThreadsSlotPktAcqLoopInit(ThreadVars *tv)
{
    TmSlot *s = tv->tm_slots;

    SCSetThreadName(tv->name);

    if (tv->thread_setup_flags != 0)
        TmThreadSetupOptions(tv);

    CaptureStatsSetup(tv);
    PacketPoolInit();

    for (TmSlot *slot = s; slot != NULL; slot = slot->slot_next) {
        if (slot->SlotThreadInit != NULL) {
            void *slot_data = NULL;
            TmEcode r = slot->SlotThreadInit(tv, slot->slot_initdata, &slot_data);
            if (r != TM_ECODE_OK) {
                if (r == TM_ECODE_DONE) {
                    EngineDone();
                    TmThreadsSetFlag(tv, THV_CLOSED | THV_INIT_DONE | THV_RUNNING_DONE);
                    goto error;
                } else {
                    TmThreadsSetFlag(tv, THV_CLOSED | THV_RUNNING_DONE);
                    goto error;
                }
            }
            (void)SC_ATOMIC_SET(slot->slot_data, slot_data);
        }

        /* if the flowworker module is the first, get the threads input queue */
        if (slot == (TmSlot *)tv->tm_slots && (slot->tm_id == TMM_FLOWWORKER)) {
            tv->stream_pq = tv->inq->pq;
            tv->tm_flowworker = slot;
            SCLogDebug("pre-stream packetqueue %p (inq)", tv->stream_pq);
            tv->flow_queue = FlowQueueNew();
            if (tv->flow_queue == NULL) {
                TmThreadsSetFlag(tv, THV_CLOSED | THV_RUNNING_DONE);
                goto error;
            }
        /* setup a queue */
        } else if (slot->tm_id == TMM_FLOWWORKER) {
            tv->stream_pq_local = SCCalloc(1, sizeof(PacketQueue));
            if (tv->stream_pq_local == NULL)
                FatalError("failed to alloc PacketQueue");
            SCMutexInit(&tv->stream_pq_local->mutex_q, NULL);
            SCCondInitMonotonic(&tv->stream_pq_local->cond_q);
            tv->stream_pq = tv->stream_pq_local;
            tv->tm_flowworker = slot;
            SCLogDebug("pre-stream packetqueue %p (local)", tv->stream_pq);
            tv->flow_queue = FlowQueueNew();
            if (tv->flow_queue == NULL) {
                TmThreadsSetFlag(tv, THV_CLOSED | THV_RUNNING_DONE);
                goto error;
            }
        }
    }

    StatsSetupPrivate(&tv->stats, tv->printable_name ? tv->printable_name : tv->name);

    TmThreadsSetFlag(tv, THV_INIT_DONE);

    return true;

error:
    return false;
}

bool SCTmThreadsSlotPacketLoopFinish(ThreadVars *tv)
{
    TmSlot *s = tv->tm_slots;
    bool rc = true;

    StatsSyncCounters(&tv->stats);

    TmThreadsSetFlag(tv, THV_FLOW_LOOP);

    /* process all pseudo packets the flow timeout may throw at us */
    TmThreadTimeoutLoop(tv, s);

    TmThreadsSetFlag(tv, THV_RUNNING_DONE);
    TmThreadWaitForFlag(tv, THV_DEINIT);

    PacketPoolDestroy();

    for (TmSlot *slot = s; slot != NULL; slot = slot->slot_next) {
        if (slot->SlotThreadExitPrintStats != NULL) {
            slot->SlotThreadExitPrintStats(tv, SC_ATOMIC_GET(slot->slot_data));
        }

        if (slot->SlotThreadDeinit != NULL) {
            TmEcode r = slot->SlotThreadDeinit(tv, SC_ATOMIC_GET(slot->slot_data));
            if (r != TM_ECODE_OK) {
                TmThreadsSetFlag(tv, THV_CLOSED);
                rc = false;
                break;
            }
        }
    }

    tv->stream_pq = NULL;
    TmThreadsSetFlag(tv, THV_CLOSED);
    return rc;
}

static void *TmThreadsSlotPktAcqLoop(void *td)
{
    ThreadVars *tv = (ThreadVars *)td;
    TmSlot *s = tv->tm_slots;
    TmEcode r = TM_ECODE_OK;

    /* check if we are setup properly */
    if (s == NULL || s->PktAcqLoop == NULL || tv->tmqh_in == NULL || tv->tmqh_out == NULL) {
        SCLogError("TmSlot or ThreadVars badly setup: s=%p,"
                   " PktAcqLoop=%p, tmqh_in=%p,"
                   " tmqh_out=%p",
                s, s ? s->PktAcqLoop : NULL, tv->tmqh_in, tv->tmqh_out);
        TmThreadsSetFlag(tv, THV_CLOSED | THV_RUNNING_DONE);
        pthread_exit(NULL);
        return NULL;
    }

    if (!TmThreadsSlotPktAcqLoopInit(td)) {
        goto error;
    }

    bool run = TmThreadsWaitForUnpause(tv);

    while (run) {
        r = s->PktAcqLoop(tv, SC_ATOMIC_GET(s->slot_data), s);

        if (r == TM_ECODE_FAILED) {
            TmThreadsSetFlag(tv, THV_FAILED);
            run = false;
        }
        if (TmThreadsCheckFlag(tv, THV_REQ_FLOW_LOOP) || suricata_ctl_flags) {
            run = false;
        }
        if (r == TM_ECODE_DONE) {
            run = false;
        }
    }
    if (!SCTmThreadsSlotPacketLoopFinish(tv)) {
        goto error;
    }

    SCLogDebug("%s ending", tv->name);
    pthread_exit((void *) 0);
    return NULL;

error:
    pthread_exit(NULL);
    return NULL;
}

/**
 * Wait for the thread to be unpaused.
 *
 * A thread killed while still in the initial pause skips its main loop,
 * except mgmt threads (TVT_MGMT): they run one pass to do final work
 * (e.g. the last stats output) - their loops test THV_KILL and exit
 * after the pass. RX/worker loops have no top KILL test and would do
 * real work during teardown (a pcap-file pass dispatches into a pipeline
 * being torn down), so they keep skipping.
 */
bool TmThreadsWaitForUnpause(ThreadVars *tv)
{
    if (TmThreadsCheckFlag(tv, THV_PAUSE)) {
        TmThreadsSetFlag(tv, THV_PAUSED);

        while (TmThreadsCheckFlag(tv, THV_PAUSE)) {
            SleepUsec(100);

            if (TmThreadsCheckFlag(tv, THV_KILL)) {
                TmThreadsUnsetFlag(tv, THV_PAUSED);
                return tv->type == TVT_MGMT;
            }
        }

        TmThreadsUnsetFlag(tv, THV_PAUSED);
    }

    return true;
}

static void *TmThreadsLib(void *td)
{
    ThreadVars *tv = (ThreadVars *)td;
    TmSlot *s = tv->tm_slots;

    /* check if we are setup properly */
    if (s == NULL || tv->tmqh_in == NULL || tv->tmqh_out == NULL) {
        SCLogError("TmSlot or ThreadVars badly setup: s=%p, tmqh_in=%p,"
                   " tmqh_out=%p",
                s, tv->tmqh_in, tv->tmqh_out);
        TmThreadsSetFlag(tv, THV_CLOSED | THV_RUNNING_DONE);
        return NULL;
    }

    if (!TmThreadsSlotPktAcqLoopInit(tv)) {
        goto error;
    }

    if (!TmThreadsWaitForUnpause(tv)) {
        goto error;
    }

    return NULL;

error:
    tv->stream_pq = NULL;
    return (void *)-1;
}

static void *TmThreadsSlotVar(void *td)
{
    ThreadVars *tv = (ThreadVars *)td;
    TmSlot *s = (TmSlot *)tv->tm_slots;
    Packet *p = NULL;
    TmEcode r = TM_ECODE_OK;

    CaptureStatsSetup(tv);
    PacketPoolInit();//Empty();

    SCSetThreadName(tv->name);

    if (tv->thread_setup_flags != 0)
        TmThreadSetupOptions(tv);

    /* Drop the capabilities for this thread */
    SCDropCaps(tv);

    /* check if we are setup properly */
    if (s == NULL || tv->tmqh_in == NULL || tv->tmqh_out == NULL) {
        TmThreadsSetFlag(tv, THV_CLOSED | THV_RUNNING_DONE);
        pthread_exit(NULL);
        return NULL;
    }

    for (; s != NULL; s = s->slot_next) {
        if (s->SlotThreadInit != NULL) {
            void *slot_data = NULL;
            r = s->SlotThreadInit(tv, s->slot_initdata, &slot_data);
            if (r != TM_ECODE_OK) {
                TmThreadsSetFlag(tv, THV_CLOSED | THV_RUNNING_DONE);
                goto error;
            }
            (void)SC_ATOMIC_SET(s->slot_data, slot_data);
        }

        /* special case: we need to access the stream queue
         * from the flow timeout code */

        /* if the flowworker module is the first, get the threads input queue */
        if (s == (TmSlot *)tv->tm_slots && (s->tm_id == TMM_FLOWWORKER)) {
            tv->stream_pq = tv->inq->pq;
            tv->tm_flowworker = s;
            SCLogDebug("pre-stream packetqueue %p (inq)", tv->stream_pq);
            tv->flow_queue = FlowQueueNew();
            if (tv->flow_queue == NULL) {
                TmThreadsSetFlag(tv, THV_CLOSED | THV_RUNNING_DONE);
                pthread_exit(NULL);
                return NULL;
            }
        /* setup a queue */
        } else if (s->tm_id == TMM_FLOWWORKER) {
            tv->stream_pq_local = SCCalloc(1, sizeof(PacketQueue));
            if (tv->stream_pq_local == NULL)
                FatalError("failed to alloc PacketQueue");
            SCMutexInit(&tv->stream_pq_local->mutex_q, NULL);
            SCCondInitMonotonic(&tv->stream_pq_local->cond_q);
            tv->stream_pq = tv->stream_pq_local;
            tv->tm_flowworker = s;
            SCLogDebug("pre-stream packetqueue %p (local)", tv->stream_pq);
            tv->flow_queue = FlowQueueNew();
            if (tv->flow_queue == NULL) {
                TmThreadsSetFlag(tv, THV_CLOSED | THV_RUNNING_DONE);
                pthread_exit(NULL);
                return NULL;
            }
        }
    }

    StatsSetupPrivate(&tv->stats, tv->printable_name ? tv->printable_name : tv->name);

    // Each 'worker' thread uses this func to process/decode the packet read.
    // Each decode method is different to receive methods in that they do not
    // enter infinite loops. They use this as the core loop. As a result, at this
    // point the worker threads can be considered both initialized and running.
    TmThreadsSetFlag(tv, THV_INIT_DONE | THV_RUNNING);
    bool run = TmThreadsWaitForUnpause(tv);

    s = (TmSlot *)tv->tm_slots;

    while (run) {
        /* input a packet */
        p = tv->tmqh_in(tv);

        /* if we didn't get a packet see if we need to do some housekeeping */
        if (unlikely(p == NULL)) {
            if (tv->flow_queue && SC_ATOMIC_GET(tv->flow_queue->non_empty)) {
                p = PacketGetFromQueueOrAlloc();
                if (p != NULL) {
                    p->flags |= PKT_PSEUDO_STREAM_END;
                    PKT_SET_SRC(p, PKT_SRC_CAPTURE_TIMEOUT);
                }
            }
        }

        if (p != NULL) {
            /* run the thread module(s) */
            r = TmThreadsSlotVarRun(tv, p, s);
            if (r == TM_ECODE_FAILED) {
                TmqhOutputPacketpool(tv, p);
                TmThreadsSetFlag(tv, THV_FAILED);
                break;
            }

            /* output the packet */
            tv->tmqh_out(tv, p);

            /* now handle the stream pq packets */
            TmThreadsHandleInjectedPackets(tv);
        }

        if (TmThreadsCheckFlag(tv, (THV_KILL | THV_REQ_FLOW_LOOP))) {
            run = false;
        }
    }
    if (!SCTmThreadsSlotPacketLoopFinish(tv)) {
        goto error;
    }
    StatsSyncCounters(&tv->stats);

    pthread_exit(NULL);
    return NULL;

error:
    tv->stream_pq = NULL;
    pthread_exit(NULL);
    return NULL;
}

static void *TmThreadsManagement(void *td)
{
    ThreadVars *tv = (ThreadVars *)td;
    TmSlot *s = (TmSlot *)tv->tm_slots;
    TmEcode r = TM_ECODE_OK;

    BUG_ON(s == NULL);

    SCSetThreadName(tv->name);

    if (tv->thread_setup_flags != 0)
        TmThreadSetupOptions(tv);

    /* Drop the capabilities for this thread */
    SCDropCaps(tv);

    SCLogDebug("%s starting", tv->name);

    if (s->SlotThreadInit != NULL) {
        void *slot_data = NULL;
        r = s->SlotThreadInit(tv, s->slot_initdata, &slot_data);
        if (r != TM_ECODE_OK) {
            TmThreadsSetFlag(tv, THV_CLOSED | THV_RUNNING_DONE);
            pthread_exit(NULL);
            return NULL;
        }
        (void)SC_ATOMIC_SET(s->slot_data, slot_data);
    }

    StatsSetupPrivate(&tv->stats, tv->printable_name ? tv->printable_name : tv->name);

    TmThreadsSetFlag(tv, THV_INIT_DONE);

    r = s->Management(tv, SC_ATOMIC_GET(s->slot_data));
    /* handle error */
    if (r == TM_ECODE_FAILED) {
        TmThreadsSetFlag(tv, THV_FAILED);
    }

    if (TmThreadsCheckFlag(tv, THV_KILL)) {
        StatsSyncCounters(&tv->stats);
    }

    TmThreadsSetFlag(tv, THV_RUNNING_DONE);
    TmThreadWaitForFlag(tv, THV_DEINIT);

    if (s->SlotThreadExitPrintStats != NULL) {
        s->SlotThreadExitPrintStats(tv, SC_ATOMIC_GET(s->slot_data));
    }

    if (s->SlotThreadDeinit != NULL) {
        r = s->SlotThreadDeinit(tv, SC_ATOMIC_GET(s->slot_data));
        if (r != TM_ECODE_OK) {
            TmThreadsSetFlag(tv, THV_CLOSED);
            pthread_exit(NULL);
            return NULL;
        }
    }

    TmThreadsSetFlag(tv, THV_CLOSED);
    pthread_exit((void *) 0);
    return NULL;
}

/**
 * \brief We set the slot functions.
 *
 * \param tv   Pointer to the TV to set the slot function for.
 * \param name Name of the slot variant.
 * \param fn_p Pointer to a custom slot function.  Used only if slot variant
 *             "name" is "custom".
 *
 * \retval TmEcode TM_ECODE_OK on success; TM_ECODE_FAILED on failure.
 */
static TmEcode TmThreadSetSlots(ThreadVars *tv, const char *name, void *(*fn_p)(void *))
{
    if (name == NULL) {
        if (fn_p == NULL) {
            printf("Both slot name and function pointer can't be NULL inside "
                   "TmThreadSetSlots\n");
            goto error;
        } else {
            name = "custom";
        }
    }

    if (strcmp(name, "varslot") == 0) {
        tv->tm_func = TmThreadsSlotVar;
    } else if (strcmp(name, "pktacqloop") == 0) {
        tv->tm_func = TmThreadsSlotPktAcqLoop;
    } else if (strcmp(name, "management") == 0) {
        tv->tm_func = TmThreadsManagement;
    } else if (strcmp(name, "command") == 0) {
        tv->tm_func = TmThreadsManagement;
    } else if (strcmp(name, "lib") == 0) {
        tv->tm_func = TmThreadsLib;
    } else if (strcmp(name, "custom") == 0) {
        if (fn_p == NULL)
            goto error;
        tv->tm_func = fn_p;
    } else {
        printf("Error: Slot \"%s\" not supported\n", name);
        goto error;
    }

    return TM_ECODE_OK;

error:
    return TM_ECODE_FAILED;
}

/**
 * \brief Appends a new entry to the slots.
 *
 * \param tv   TV the slot is attached to.
 * \param tm   TM to append.
 * \param data Data to be passed on to the slot init function.
 *
 * \retval The allocated TmSlot or NULL if there is an error
 */
void TmSlotSetFuncAppend(ThreadVars *tv, TmModule *tm, const void *data)
{
    TmSlot *slot = SCCalloc(1, sizeof(TmSlot));
    if (unlikely(slot == NULL))
        return;
    SC_ATOMIC_INITPTR(slot->slot_data);
    slot->SlotThreadInit = tm->ThreadInit;
    slot->slot_initdata = data;
    if (tm->Func) {
        slot->SlotFunc = tm->Func;
    } else if (tm->PktAcqLoop) {
        slot->PktAcqLoop = tm->PktAcqLoop;
        if (tm->PktAcqBreakLoop) {
            tv->break_loop = true;
        }
    } else if (tm->Management) {
        slot->Management = tm->Management;
    }
    slot->SlotThreadExitPrintStats = tm->ThreadExitPrintStats;
    slot->SlotThreadDeinit = tm->ThreadDeinit;
    /* we don't have to check for the return value "-1".  We wouldn't have
     * received a TM as arg, if it didn't exist */
    slot->tm_id = TmModuleGetIDForTM(tm);
    slot->tm_flags |= tm->flags;

    tv->tmm_flags |= tm->flags;
    tv->cap_flags |= tm->cap_flags;

    if (tv->tm_slots == NULL) {
        tv->tm_slots = slot;
    } else {
        TmSlot *a = (TmSlot *)tv->tm_slots, *b = NULL;

        /* get the last slot */
        for ( ; a != NULL; a = a->slot_next) {
             b = a;
        }
        /* append the new slot */
        if (b != NULL) {
            b->slot_next = slot;
        }
    }
}

#if !defined __CYGWIN__ && !defined OS_WIN32 && !defined __OpenBSD__ && !defined __sun
static int SetCPUAffinitySet(cpu_set_t *cs)
{
#if defined OS_FREEBSD
    int r = cpuset_setaffinity(CPU_LEVEL_WHICH, CPU_WHICH_TID,
                               SCGetThreadIdLong(), sizeof(cpu_set_t),cs);
#elif OS_DARWIN
    int r = thread_policy_set(mach_thread_self(), THREAD_AFFINITY_POLICY,
                              (void*)cs, THREAD_AFFINITY_POLICY_COUNT);
#else
    pid_t tid = (pid_t)syscall(SYS_gettid);
    int r = sched_setaffinity(tid, sizeof(cpu_set_t), cs);
#endif /* OS_FREEBSD */

    if (r != 0) {
        printf("Warning: sched_setaffinity failed (%" PRId32 "): %s\n", r,
               strerror(errno));
        return -1;
    }

    return 0;
}
#endif


/**
 * \brief Set the thread affinity on the calling thread.
 *
 * \param cpuid Id of the core/cpu to setup the affinity.
 *
 * \retval 0 If all goes well; -1 if something is wrong.
 */
static int SetCPUAffinity(uint16_t cpuid)
{
#if defined __OpenBSD__ || defined __sun
    return 0;
#else
    int cpu = (int)cpuid;

#if defined OS_WIN32 || defined __CYGWIN__
    DWORD cs = 1 << cpu;

    int r = (0 == SetThreadAffinityMask(GetCurrentThread(), cs));
    if (r != 0) {
        printf("Warning: sched_setaffinity failed (%" PRId32 "): %s\n", r,
               strerror(errno));
        return -1;
    }
    SCLogDebug("CPU Affinity for thread %lu set to CPU %" PRId32,
               SCGetThreadIdLong(), cpu);

    return 0;

#else
    cpu_set_t cs;
    memset(&cs, 0, sizeof(cs));

    CPU_ZERO(&cs);
    CPU_SET(cpu, &cs);
    return SetCPUAffinitySet(&cs);
#endif /* windows */
#endif /* not supported */
}


/**
 * \brief Set the thread options (thread priority).
 *
 * \param tv Pointer to the ThreadVars to setup the thread priority.
 *
 * \retval TM_ECODE_OK.
 */
TmEcode TmThreadSetThreadPriority(ThreadVars *tv, int prio)
{
    tv->thread_setup_flags |= THREAD_SET_PRIORITY;
    tv->thread_priority = prio;

    return TM_ECODE_OK;
}

/**
 * \brief Adjusting nice value for threads.
 */
void TmThreadSetPrio(ThreadVars *tv)
{
    SCEnter();
#ifndef __CYGWIN__
#ifdef OS_WIN32
	if (0 == SetThreadPriority(GetCurrentThread(), tv->thread_priority)) {
            SCLogError("Error setting priority for "
                       "thread %s: %s",
                    tv->name, strerror(errno));
    } else {
        SCLogDebug("Priority set to %"PRId32" for thread %s",
                   tv->thread_priority, tv->name);
    }
#else
    int ret = nice(tv->thread_priority);
    if (ret == -1) {
        SCLogError("Error setting nice value %d "
                   "for thread %s: %s",
                tv->thread_priority, tv->name, strerror(errno));
    } else {
        SCLogDebug("Nice value set to %"PRId32" for thread %s",
                   tv->thread_priority, tv->name);
    }
#endif /* OS_WIN32 */
#endif
    SCReturn;
}


/**
 * \brief Set the thread options (cpu affinity).
 *
 * \param tv pointer to the ThreadVars to setup the affinity.
 * \param cpu cpu on which affinity is set.
 *
 * \retval TM_ECODE_OK
 */
TmEcode TmThreadSetCPUAffinity(ThreadVars *tv, uint16_t cpu)
{
    tv->thread_setup_flags |= THREAD_SET_AFFINITY;
    tv->cpu_affinity = cpu;

    return TM_ECODE_OK;
}


TmEcode TmThreadSetCPU(ThreadVars *tv, uint8_t type)
{
    if (!threading_set_cpu_affinity)
        return TM_ECODE_OK;

    if (type > MAX_CPU_SET) {
        SCLogError("invalid cpu type family");
        return TM_ECODE_FAILED;
    }

    tv->thread_setup_flags |= THREAD_SET_AFFTYPE;
    tv->cpu_affinity = type;

    return TM_ECODE_OK;
}

int TmThreadGetNbThreads(uint8_t type)
{
    if (type >= MAX_CPU_SET) {
        SCLogError("invalid cpu type family");
        return 0;
    }

    return thread_affinity[type].nb_threads;
}

/**
 * \brief Set the thread options (cpu affinitythread).
 *        Priority should be already set by pthread_create.
 *
 * \param tv pointer to the ThreadVars of the calling thread.
 */
TmEcode TmThreadSetupOptions(ThreadVars *tv)
{
    if (tv->thread_setup_flags & THREAD_SET_AFFINITY) {
        SCLogPerf("Setting affinity for thread \"%s\"to cpu/core "
                  "%"PRIu16", thread id %lu", tv->name, tv->cpu_affinity,
                  SCGetThreadIdLong());
        SetCPUAffinity(tv->cpu_affinity);
    }

#if !defined __CYGWIN__ && !defined OS_WIN32 && !defined __OpenBSD__ && !defined __sun
    if (tv->thread_setup_flags & THREAD_SET_PRIORITY)
        TmThreadSetPrio(tv);
    if (tv->thread_setup_flags & THREAD_SET_AFFTYPE) {
        ThreadsAffinityType *taf = &thread_affinity[tv->cpu_affinity];
        bool use_iface_affinity = RunmodeIsAutofp() && tv->cpu_affinity == RECEIVE_CPU_SET &&
                                  FindAffinityByInterface(taf, tv->iface_name) != NULL;
        use_iface_affinity |= RunmodeIsWorkers() && tv->cpu_affinity == WORKER_CPU_SET &&
                              FindAffinityByInterface(taf, tv->iface_name) != NULL;

        if (use_iface_affinity) {
            taf = FindAffinityByInterface(taf, tv->iface_name);
        }

        if (UtilAffinityGetAffinedCPUNum(taf) == 0) {
            if (!taf->nocpu_warned) {
                SCLogWarning("No CPU affinity set for %s", AffinityGetYamlPath(taf));
                taf->nocpu_warned = true;
            }
        }

        if (taf->mode_flag == EXCLUSIVE_AFFINITY) {
            uint16_t cpu = AffinityGetNextCPU(tv, taf);
            SetCPUAffinity(cpu);
            /* If CPU is in a set overwrite the default thread prio */
            if (CPU_ISSET(cpu, &taf->lowprio_cpu)) {
                tv->thread_priority = PRIO_LOW;
            } else if (CPU_ISSET(cpu, &taf->medprio_cpu)) {
                tv->thread_priority = PRIO_MEDIUM;
            } else if (CPU_ISSET(cpu, &taf->hiprio_cpu)) {
                tv->thread_priority = PRIO_HIGH;
            } else {
                tv->thread_priority = taf->prio;
            }
            SCLogPerf("Setting prio %d for thread \"%s\" to cpu/core "
                      "%d, thread id %lu", tv->thread_priority,
                      tv->name, cpu, SCGetThreadIdLong());
        } else {
            SetCPUAffinitySet(&taf->cpu_set);
            tv->thread_priority = taf->prio;
            SCLogPerf("Setting prio %d for thread \"%s\", "
                      "thread id %lu", tv->thread_priority,
                      tv->name, SCGetThreadIdLong());
        }
        TmThreadSetPrio(tv);
    }
#endif

    return TM_ECODE_OK;
}

/**
 * \brief Creates and returns the TV instance for a new thread.
 *
 * \param name       Name of this TV instance
 * \param inq_name   Incoming queue name
 * \param inqh_name  Incoming queue handler name as set by TmqhSetup()
 * \param outq_name  Outgoing queue name
 * \param outqh_name Outgoing queue handler as set by TmqhSetup()
 * \param slots      String representation for the slot function to be used
 * \param fn_p       Pointer to function when \"slots\" is of type \"custom\"
 * \param mucond     Flag to indicate whether to initialize the condition
 *                   and the mutex variables for this newly created TV.
 *
 * \retval the newly created TV instance, or NULL on error
 */
ThreadVars *TmThreadCreate(const char *name, const char *inq_name, const char *inqh_name,
                           const char *outq_name, const char *outqh_name, const char *slots,
                           void * (*fn_p)(void *), int mucond)
{
    Tmq *tmq = NULL;
    Tmqh *tmqh = NULL;

    SCLogDebug("creating thread \"%s\"...", name);

    ThreadVars *tv = ThreadVarsAlloc();
    if (unlikely(tv == NULL))
        goto error;

    StatsThreadInit(&tv->stats);

    strlcpy(tv->name, name, sizeof(tv->name));

    /* default state for every newly created thread */
    TmThreadsSetFlag(tv, THV_PAUSE);

    /* set the incoming queue */
    if (inq_name != NULL && strcmp(inq_name, "packetpool") != 0) {
        SCLogDebug("inq_name \"%s\"", inq_name);

        tmq = TmqGetQueueByName(inq_name);
        if (tmq == NULL) {
            tmq = TmqCreateQueue(inq_name);
            if (tmq == NULL)
                goto error;
        }
        SCLogDebug("tmq %p", tmq);

        tv->inq = tmq;
        tv->inq->reader_cnt++;
        SCLogDebug("tv->inq %p", tv->inq);
    }
    if (inqh_name != NULL) {
        SCLogDebug("inqh_name \"%s\"", inqh_name);

        int id = TmqhNameToID(inqh_name);
        if (id <= 0) {
            goto error;
        }
        tmqh = TmqhGetQueueHandlerByName(inqh_name);
        if (tmqh == NULL)
            goto error;

        tv->tmqh_in = tmqh->InHandler;
        tv->inq_id = (uint8_t)id;
        SCLogDebug("tv->tmqh_in %p", tv->tmqh_in);
    }

    /* set the outgoing queue */
    if (outqh_name != NULL) {
        SCLogDebug("outqh_name \"%s\"", outqh_name);

        int id = TmqhNameToID(outqh_name);
        if (id <= 0) {
            goto error;
        }

        tmqh = TmqhGetQueueHandlerByName(outqh_name);
        if (tmqh == NULL)
            goto error;

        tv->tmqh_out = tmqh->OutHandler;
        tv->outq_id = (uint8_t)id;

        if (outq_name != NULL && strcmp(outq_name, "packetpool") != 0) {
            SCLogDebug("outq_name \"%s\"", outq_name);

            if (tmqh->OutHandlerCtxSetup != NULL) {
                tv->outctx = tmqh->OutHandlerCtxSetup(outq_name);
                if (tv->outctx == NULL)
                    goto error;
                tv->outq = NULL;
            } else {
                tmq = TmqGetQueueByName(outq_name);
                if (tmq == NULL) {
                    tmq = TmqCreateQueue(outq_name);
                    if (tmq == NULL)
                        goto error;
                }
                SCLogDebug("tmq %p", tmq);

                tv->outq = tmq;
                tv->outctx = NULL;
                tv->outq->writer_cnt++;
            }
        }
    }

    if (TmThreadSetSlots(tv, slots, fn_p) != TM_ECODE_OK) {
        goto error;
    }

    if (mucond != 0)
        TmThreadInitMC(tv);

    SCThreadRunInitCallbacks(tv);

    return tv;

error:
    SCLogError("failed to setup a thread");

    ThreadVarsFree(tv);
    return NULL;
}

/**
 * \brief Creates and returns a TV instance for a Packet Processing Thread.
 *        This function doesn't support custom slots, and hence shouldn't be
 *        supplied \"custom\" as its slot type.  All PPT threads are created
 *        with a mucond(see TmThreadCreate declaration) of 0. Hence the tv
 *        conditional variables are not used to kill the thread.
 *
 * \param name       Name of this TV instance
 * \param inq_name   Incoming queue name
 * \param inqh_name  Incoming queue handler name as set by TmqhSetup()
 * \param outq_name  Outgoing queue name
 * \param outqh_name Outgoing queue handler as set by TmqhSetup()
 * \param slots      String representation for the slot function to be used
 *
 * \retval the newly created TV instance, or NULL on error
 */
ThreadVars *TmThreadCreatePacketHandler(const char *name, const char *inq_name,
                                        const char *inqh_name, const char *outq_name,
                                        const char *outqh_name, const char *slots)
{
    ThreadVars *tv = NULL;

    tv = TmThreadCreate(name, inq_name, inqh_name, outq_name, outqh_name,
                        slots, NULL, 0);

    if (tv != NULL) {
        tv->type = TVT_PPT;
        tv->id = TmThreadsRegisterThread(tv, tv->type);
    }

    return tv;
}

/**
 * \brief Creates and returns the TV instance for a Management thread(MGMT).
 *        This function supports only custom slot functions and hence a
 *        function pointer should be sent as an argument.
 *
 * \param name       Name of this TV instance
 * \param fn_p       Pointer to function when \"slots\" is of type \"custom\"
 * \param mucond     Flag to indicate whether to initialize the condition
 *                   and the mutex variables for this newly created TV.
 *
 * \retval the newly created TV instance, or NULL on error
 */
ThreadVars *TmThreadCreateMgmtThread(const char *name, void *(fn_p)(void *),
                                     int mucond)
{
    ThreadVars *tv = NULL;

    tv = TmThreadCreate(name, NULL, NULL, NULL, NULL, "custom", fn_p, mucond);

    if (tv != NULL) {
        tv->type = TVT_MGMT;
        tv->id = TmThreadsRegisterThread(tv, tv->type);
        TmThreadSetCPU(tv, MANAGEMENT_CPU_SET);
    }

    return tv;
}

/**
 * \brief Creates and returns the TV instance for a Management thread(MGMT).
 *        This function supports only custom slot functions and hence a
 *        function pointer should be sent as an argument.
 *
 * \param name       Name of this TV instance
 * \param module     Name of TmModule with MANAGEMENT flag set.
 * \param mucond     Flag to indicate whether to initialize the condition
 *                   and the mutex variables for this newly created TV.
 *
 * \retval the newly created TV instance, or NULL on error
 */
ThreadVars *TmThreadCreateMgmtThreadByName(const char *name, const char *module,
                                     int mucond)
{
    ThreadVars *tv = NULL;

    tv = TmThreadCreate(name, NULL, NULL, NULL, NULL, "management", NULL, mucond);

    if (tv != NULL) {
        tv->type = TVT_MGMT;
        tv->id = TmThreadsRegisterThread(tv, tv->type);
        TmThreadSetCPU(tv, MANAGEMENT_CPU_SET);

        TmModule *m = TmModuleGetByName(module);
        if (m) {
            TmSlotSetFuncAppend(tv, m, NULL);
        }
    }

    return tv;
}

/**
 * \brief Creates and returns the TV instance for a Command thread (CMD).
 *        This function supports only custom slot functions and hence a
 *        function pointer should be sent as an argument.
 *
 * \param name       Name of this TV instance
 * \param module     Name of TmModule with COMMAND flag set.
 * \param mucond     Flag to indicate whether to initialize the condition
 *                   and the mutex variables for this newly created TV.
 *
 * \retval the newly created TV instance, or NULL on error
 */
ThreadVars *TmThreadCreateCmdThreadByName(const char *name, const char *module,
                                     int mucond)
{
    ThreadVars *tv = NULL;

    tv = TmThreadCreate(name, NULL, NULL, NULL, NULL, "command", NULL, mucond);

    if (tv != NULL) {
        tv->type = TVT_CMD;
        tv->id = TmThreadsRegisterThread(tv, tv->type);
        TmThreadSetCPU(tv, MANAGEMENT_CPU_SET);

        TmModule *m = TmModuleGetByName(module);
        if (m) {
            TmSlotSetFuncAppend(tv, m, NULL);
        }
    }

    return tv;
}

/**
 * \brief Appends this TV to tv_root based on its type
 *
 * \param type holds the type this TV belongs to.
 */
void TmThreadAppend(ThreadVars *tv, int type)
{
    SCMutexLock(&tv_root_lock);

    if (tv_root[type] == NULL) {
        tv_root[type] = tv;
        tv->next = NULL;

        SCMutexUnlock(&tv_root_lock);

        return;
    }

    ThreadVars *t = tv_root[type];

    while (t) {
        if (t->next == NULL) {
            t->next = tv;
            tv->next = NULL;
            break;
        }

        t = t->next;
    }

    SCMutexUnlock(&tv_root_lock);
}

static bool ThreadStillHasPackets(ThreadVars *tv)
{
    if (tv->inq != NULL && !tv->inq->is_packet_pool) {
        /* we wait till we dry out all the inq packets, before we
         * kill this thread.  Do note that you should have disabled
         * packet acquire by now using TmThreadDisableReceiveThreads()*/
        PacketQueue *q = tv->inq->pq;
        SCMutexLock(&q->mutex_q);
        uint32_t len = q->len;
        SCMutexUnlock(&q->mutex_q);
        if (len != 0) {
            return true;
        }
    }

    if (tv->stream_pq != NULL) {
        SCMutexLock(&tv->stream_pq->mutex_q);
        uint32_t len = tv->stream_pq->len;
        SCMutexUnlock(&tv->stream_pq->mutex_q);

        if (len != 0) {
            return true;
        }
    }
    return false;
}

/**
 * \brief Kill a thread.
 *
 * \param tv A ThreadVars instance corresponding to the thread that has to be
 *           killed.
 *
 * \retval r 1 killed successfully
 *           0 not yet ready, needs another look
 */
static int TmThreadKillThread(ThreadVars *tv)
{
    BUG_ON(tv == NULL);

    /* kill only once :) */
    if (TmThreadsCheckFlag(tv, THV_DEAD)) {
        return 1;
    }

    /* set the thread flag informing the thread that it needs to be
     * terminated */
    TmThreadsSetFlag(tv, THV_KILL);
    TmThreadsSetFlag(tv, THV_DEINIT);

    /* to be sure, signal more */
    if (!(TmThreadsCheckFlag(tv, THV_CLOSED))) {
        if (tv->inq_id != TMQH_NOT_SET) {
            Tmqh *qh = TmqhGetQueueHandlerByID(tv->inq_id);
            if (qh != NULL && qh->InShutdownHandler != NULL) {
                qh->InShutdownHandler(tv);
            }
        }
        if (tv->inq != NULL) {
            for (int i = 0; i < (tv->inq->reader_cnt + tv->inq->writer_cnt); i++) {
                SCMutexLock(&tv->inq->pq->mutex_q);
                SCCondSignal(&tv->inq->pq->cond_q);
                SCMutexUnlock(&tv->inq->pq->mutex_q);
            }
            SCLogDebug("signalled tv->inq->id %" PRIu32 "", tv->inq->id);
        }

        /* the flow end loop of a thread without an input queue waits on
         * its local stream queue: wake it so it sees THV_KILL now rather
         * than at the end of its timed wait */
        if (tv->stream_pq_local != NULL) {
            SCMutexLock(&tv->stream_pq_local->mutex_q);
            SCCondSignal(&tv->stream_pq_local->cond_q);
            SCMutexUnlock(&tv->stream_pq_local->mutex_q);
        }

        if (tv->ctrl_cond != NULL ) {
            SCCtrlMutexLock(tv->ctrl_mutex);
            pthread_cond_broadcast(tv->ctrl_cond);
            SCCtrlMutexUnlock(tv->ctrl_mutex);
        }
        return 0;
    }

    if (tv->outctx != NULL) {
        if (tv->outq_id != TMQH_NOT_SET) {
            Tmqh *qh = TmqhGetQueueHandlerByID(tv->outq_id);
            if (qh != NULL && qh->OutHandlerCtxFree != NULL) {
                qh->OutHandlerCtxFree(tv->outctx);
                tv->outctx = NULL;
            }
        }
    }

    /* Join the thread and flag as dead, unless the thread ID is 0 as
     * its not a thread created by Suricata. */
    if (tv->t) {
        pthread_join(tv->t, NULL);
        SCLogDebug("thread %s stopped", tv->name);
    }
    TmThreadsSetFlag(tv, THV_DEAD);
    return 1;
}

static bool ThreadBusy(ThreadVars *tv)
{
    for (TmSlot *s = tv->tm_slots; s != NULL; s = s->slot_next) {
        TmModule *tm = TmModuleGetById(s->tm_id);
        if (tm && tm->ThreadBusy != NULL) {
            if (tm->ThreadBusy(tv, SC_ATOMIC_GET(s->slot_data)))
                return true;
        }
    }
    return false;
}

/** \internal
 *
 *  \brief make sure that all packet threads are done processing their
 *         in-flight packets, including 'injected' flow packets.
 */
static void TmThreadDrainPacketThreads(void)
{
    ThreadVars *tv = NULL;
    struct timeval start_ts;
    struct timeval cur_ts;
    gettimeofday(&start_ts, NULL);

again:
    gettimeofday(&cur_ts, NULL);
    if ((cur_ts.tv_sec - start_ts.tv_sec) > 60) {
        SCLogWarning("unable to get all packet threads "
                     "to process their packets in time");
        return;
    }

    SCMutexLock(&tv_root_lock);

    /* all receive threads are part of packet processing threads */
    tv = tv_root[TVT_PPT];
    while (tv) {
        if (ThreadStillHasPackets(tv)) {
            /* we wait till we dry out all the inq packets, before we
             * kill this thread.  Do note that you should have disabled
             * packet acquire by now using TmThreadDisableReceiveThreads()*/
            SCMutexUnlock(&tv_root_lock);

            /* sleep outside lock */
            SleepMsec(1);
            goto again;
        }
        if (ThreadBusy(tv)) {
            SCMutexUnlock(&tv_root_lock);

            Packet *p = PacketGetFromAlloc();
            if (p != NULL) {
                p->flags |= PKT_PSEUDO_STREAM_END;
                PKT_SET_SRC(p, PKT_SRC_SHUTDOWN_FLUSH);
                CaptureHooksOnPseudoPacketCreated(p);
                PacketQueue *q = tv->stream_pq;
                SCMutexLock(&q->mutex_q);
                PacketEnqueue(q, p);
                SCCondSignal(&q->cond_q);
                SCMutexUnlock(&q->mutex_q);
            }

            /* don't sleep while holding a lock */
            SleepMsec(1);
            goto again;
        }
        tv = tv->next;
    }

    SCMutexUnlock(&tv_root_lock);
}

/**
 *  \brief Disable all threads having the specified TMs.
 *
 *  Breaks out of the packet acquisition loop, and bumps
 *  into the 'flow loop', where it will process packets
 *  from the flow engine's shutdown handling.
 */
void TmThreadDisableReceiveThreads(void)
{
    ThreadVars *tv = NULL;
    struct timeval start_ts;
    struct timeval cur_ts;
    gettimeofday(&start_ts, NULL);

again:
    gettimeofday(&cur_ts, NULL);
    if ((cur_ts.tv_sec - start_ts.tv_sec) > 60) {
        FatalError("Engine unable to disable detect "
                   "thread - \"%s\". Killing engine",
                tv->name);
    }

    SCMutexLock(&tv_root_lock);

    /* all receive threads are part of packet processing threads */
    tv = tv_root[TVT_PPT];

    /* we do have to keep in mind that TVs are arranged in the order
     * right from receive to log.  The moment we fail to find a
     * receive TM amongst the slots in a tv, it indicates we are done
     * with all receive threads */
    while (tv) {
        int disable = 0;
        TmModule *tm = NULL;
        /* obtain the slots for this TV */
        TmSlot *slots = tv->tm_slots;
        while (slots != NULL) {
            tm = TmModuleGetById(slots->tm_id);

            if (tm->flags & TM_FLAG_RECEIVE_TM) {
                disable = 1;
                break;
            }

            slots = slots->slot_next;
            continue;
        }

        if (disable) {
            if (ThreadStillHasPackets(tv)) {
                /* we wait till we dry out all the inq packets, before we
                 * kill this thread.  Do note that you should have disabled
                 * packet acquire by now using TmThreadDisableReceiveThreads()*/
                SCMutexUnlock(&tv_root_lock);
                /* don't sleep while holding a lock */
                SleepMsec(1);
                goto again;
            }

            if (ThreadBusy(tv)) {
                SCMutexUnlock(&tv_root_lock);

                Packet *p = PacketGetFromAlloc();
                if (p != NULL) {
                    p->flags |= PKT_PSEUDO_STREAM_END;
                    PKT_SET_SRC(p, PKT_SRC_SHUTDOWN_FLUSH);
                    CaptureHooksOnPseudoPacketCreated(p);
                    PacketQueue *q = tv->stream_pq;
                    SCMutexLock(&q->mutex_q);
                    PacketEnqueue(q, p);
                    SCCondSignal(&q->cond_q);
                    SCMutexUnlock(&q->mutex_q);
                }

                /* don't sleep while holding a lock */
                SleepMsec(1);
                goto again;
            }

            /* we found a receive TV. Send it a KILL_PKTACQ signal. */
            if (tm && tm->PktAcqBreakLoop != NULL) {
                tm->PktAcqBreakLoop(tv, SC_ATOMIC_GET(slots->slot_data));
            }
            TmThreadsSetFlag(tv, THV_REQ_FLOW_LOOP);

            if (tv->inq != NULL) {
                for (int i = 0; i < (tv->inq->reader_cnt + tv->inq->writer_cnt); i++) {
                    SCMutexLock(&tv->inq->pq->mutex_q);
                    SCCondSignal(&tv->inq->pq->cond_q);
                    SCMutexUnlock(&tv->inq->pq->mutex_q);
                }
                SCLogDebug("signalled tv->inq->id %" PRIu32 "", tv->inq->id);
            }

            /* wait for it to enter the 'flow loop' stage */
            while (!TmThreadsCheckFlag(tv, THV_FLOW_LOOP)) {
                SCMutexUnlock(&tv_root_lock);

                SleepMsec(1);
                goto again;
            }
        }

        tv = tv->next;
    }

    SCMutexUnlock(&tv_root_lock);

    /* finally wait for all packet threads to have
     * processed all of their 'live' packets so we
     * don't process the last live packets together
     * with FFR packets */
    TmThreadDrainPacketThreads();
}

#ifdef DEBUG_VALIDATION
static void TmThreadDumpThreads(void);
#endif

static void TmThreadDebugValidateNoMorePackets(void)
{
#ifdef DEBUG_VALIDATION
    SCMutexLock(&tv_root_lock);
    for (ThreadVars *tv = tv_root[TVT_PPT]; tv != NULL; tv = tv->next) {
        if (ThreadStillHasPackets(tv)) {
            SCMutexUnlock(&tv_root_lock);
            TmThreadDumpThreads();
            DEBUG_VALIDATE_BUG_ON(1);
        }
    }
    SCMutexUnlock(&tv_root_lock);
#endif
}

/** \internal
 *  \brief check if a thread has any of the modules indicated by TM_FLAG_*
 *  \param tv thread
 *  \param flags TM_FLAG_*'s
 *  \retval bool true if at least on of the flags is present */
static inline bool CheckModuleFlags(const ThreadVars *tv, const uint8_t flags)
{
    return (tv->tmm_flags & flags) != 0;
}

/**
 * \brief Disable all packet threads
 * \param set flag to set
 * \param check flag to check
 * \param module_flags bitflags of TmModule's to apply the `set` flag to.
 *
 * Support 2 stages in shutting down the packet threads:
 * 1. set THV_REQ_FLOW_LOOP and wait for THV_FLOW_LOOP
 * 2. set THV_KILL and wait for THV_RUNNING_DONE
 *
 * During step 1 the main loop is exited, and the flow loop logic is entered.
 * During step 2, the flow loop logic is done and the thread closes.
 *
 * `module_flags` limits which threads are disabled
 */
void TmThreadDisablePacketThreads(
        const uint16_t set, const uint16_t check, const uint8_t module_flags)
{
    struct timeval start_ts;
    struct timeval cur_ts;

    /* first drain all packet threads of their packets */
    TmThreadDrainPacketThreads();

    /* since all the threads possibly able to produce more packets
     * are now gone or inactive, we should see no packets anywhere
     * anymore. */
    TmThreadDebugValidateNoMorePackets();

    gettimeofday(&start_ts, NULL);
again:
    gettimeofday(&cur_ts, NULL);
    if ((cur_ts.tv_sec - start_ts.tv_sec) > 60) {
        FatalError("Engine unable to disable packet  "
                   "threads. Killing engine");
    }

    /* loop through the packet threads and kill them */
    SCMutexLock(&tv_root_lock);
    for (ThreadVars *tv = tv_root[TVT_PPT]; tv != NULL; tv = tv->next) {
        /* only set flow worker threads to THV_REQ_FLOW_LOOP */
        if (!CheckModuleFlags(tv, module_flags)) {
            SCLogDebug("%s does not have any of the modules %02x, skip", tv->name, module_flags);
            continue;
        }
        TmThreadsSetFlag(tv, set);

        /* separate worker threads (autofp) will still wait at their
         * input queues. So nudge them here so they will observe the
         * THV_KILL flag. */
        if (tv->inq != NULL) {
            for (int i = 0; i < (tv->inq->reader_cnt + tv->inq->writer_cnt); i++) {
                SCMutexLock(&tv->inq->pq->mutex_q);
                SCCondSignal(&tv->inq->pq->cond_q);
                SCMutexUnlock(&tv->inq->pq->mutex_q);
            }
            SCLogDebug("signalled tv->inq->id %" PRIu32 "", tv->inq->id);
        }

        /* the flow end loop of a thread without an input queue waits on
         * its local stream queue: wake it so it sees THV_KILL now rather
         * than at the end of its timed wait */
        if (tv->stream_pq_local != NULL) {
            SCMutexLock(&tv->stream_pq_local->mutex_q);
            SCCondSignal(&tv->stream_pq_local->cond_q);
            SCMutexUnlock(&tv->stream_pq_local->mutex_q);
        }

        /* wait for it to reach the expected state */
        if (!TmThreadsCheckFlag(tv, check)) {
            SCMutexUnlock(&tv_root_lock);
            SCLogDebug("%s did not reach state %u, again", tv->name, check);

            SleepMsec(1);
            goto again;
        }
    }
    SCMutexUnlock(&tv_root_lock);
}

#define MIN_WAIT_TIME 100
#define MAX_WAIT_TIME 999999
void TmThreadKillThreadsFamily(int family)
{
    ThreadVars *tv = NULL;
    unsigned int sleep_usec = MIN_WAIT_TIME;

    BUG_ON((family < 0) || (family >= TVT_MAX));

again:
    SCMutexLock(&tv_root_lock);
    tv = tv_root[family];

    while (tv) {
        int r = TmThreadKillThread(tv);
        if (r == 0) {
            SCMutexUnlock(&tv_root_lock);
            SleepUsec(sleep_usec);
            sleep_usec *= 2; /* slowly back off */
            sleep_usec = MIN(sleep_usec, MAX_WAIT_TIME);
            goto again;
        }
        sleep_usec = MIN_WAIT_TIME; /* reset */

        tv = tv->next;
    }
    SCMutexUnlock(&tv_root_lock);
}
#undef MIN_WAIT_TIME
#undef MAX_WAIT_TIME

void TmThreadKillThreads(void)
{
    int i = 0;

    for (i = 0; i < TVT_MAX; i++) {
        TmThreadKillThreadsFamily(i);
    }
}

static void TmThreadFree(ThreadVars *tv)
{
    TmSlot *s;
    TmSlot *ps;
    if (tv == NULL)
        return;

    SCLogDebug("Freeing thread '%s'.", tv->name);

    SCThreadFreeStorage(tv);

    if (tv->flow_queue) {
        BUG_ON(tv->flow_queue->qlen != 0);
        SCFree(tv->flow_queue);
    }

    StatsThreadCleanup(&tv->stats);

    TmThreadDeinitMC(tv);

    if (tv->printable_name) {
        SCFree(tv->printable_name);
    }

    if (tv->iface_name) {
        SCFree(tv->iface_name);
    }

    if (tv->stream_pq_local) {
        BUG_ON(tv->stream_pq_local->len);
        SCCondDestroy(&tv->stream_pq_local->cond_q);
        SCMutexDestroy(&tv->stream_pq_local->mutex_q);
        SCFree(tv->stream_pq_local);
    }

    s = (TmSlot *)tv->tm_slots;
    while (s) {
        ps = s;
        s = s->slot_next;
        SCFree(ps);
    }

    TmThreadsUnregisterThread(tv->id);
    ThreadVarsFree(tv);
}

void TmThreadClearThreadsFamily(int family)
{
    ThreadVars *tv = NULL;
    ThreadVars *ptv = NULL;

    if ((family < 0) || (family >= TVT_MAX))
        return;

    SCMutexLock(&tv_root_lock);
    tv = tv_root[family];

    while (tv) {
        ptv = tv;
        tv = tv->next;
        TmThreadFree(ptv);
    }
    tv_root[family] = NULL;
    SCMutexUnlock(&tv_root_lock);
}

/**
 * \brief Spawns a thread associated with the ThreadVars instance tv
 *
 * \retval TM_ECODE_OK on success and TM_ECODE_FAILED on failure
 */
TmEcode TmThreadSpawn(ThreadVars *tv)
{
    pthread_attr_t attr;
    if (tv->tm_func == NULL) {
        FatalError("No thread function set");
    }

    /* Initialize and set thread detached attribute */
    pthread_attr_init(&attr);

    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_JOINABLE);

    /* Adjust thread stack size if configured */
    if (threading_set_stack_size) {
        SCLogDebug("Setting per-thread stack size to %" PRIu64, threading_set_stack_size);
        if (pthread_attr_setstacksize(&attr, (size_t)threading_set_stack_size)) {
            FatalError("Unable to increase stack size to %" PRIu64 " in thread attributes",
                    threading_set_stack_size);
        }
    }

    int rc = pthread_create(&tv->t, &attr, tv->tm_func, (void *)tv);
    pthread_attr_destroy(&attr);
    if (rc) {
        FatalError("Unable to create thread %s with pthread_create(): retval %d: %s", tv->name, rc,
                strerror(errno));
    }

#if DEBUG && HAVE_PTHREAD_GETATTR_NP
    if (threading_set_stack_size) {
        if (pthread_getattr_np(tv->t, &attr) == 0) {
            size_t stack_size;
            void *stack_addr;
            pthread_attr_getstack(&attr, &stack_addr, &stack_size);
            SCLogDebug("stack: %p;  size %" PRIu64, stack_addr, (uintmax_t)stack_size);
            pthread_attr_destroy(&attr);
        } else {
            SCLogDebug("Unable to retrieve current stack-size for display; return code from "
                       "pthread_getattr_np() is %" PRId32,
                    rc);
        }
    }
#endif

    TmThreadWaitForFlag(tv, THV_INIT_DONE | THV_RUNNING_DONE);

    TmThreadAppend(tv, tv->type);
    return TM_ECODE_OK;
}

/**
 * \brief Spawns a "fake" lib thread associated with the ThreadVars instance tv
 *
 * \retval TM_ECODE_OK on success and TM_ECODE_FAILED on failure
 */
TmEcode TmThreadLibSpawn(ThreadVars *tv)
{
    if (tv->tm_func == NULL) {
        printf("ERROR: no thread function set\n");
        return TM_ECODE_FAILED;
    }

    if (tv->tm_func((void *)tv) == (void *)-1) {
        return TM_ECODE_FAILED;
    }

    TmThreadWaitForFlag(tv, THV_INIT_DONE | THV_RUNNING_DONE);

    return TM_ECODE_OK;
}

/**
 * \brief Initializes the mutex and condition variables for this TV
 *
 * It can be used by a thread to control a wait loop that can also be
 * influenced by other threads.
 *
 * \param tv Pointer to a TV instance
 */
void TmThreadInitMC(ThreadVars *tv)
{
    if ( (tv->ctrl_mutex = SCMalloc(sizeof(*tv->ctrl_mutex))) == NULL) {
        FatalError("Fatal error encountered in TmThreadInitMC.  "
                   "Exiting...");
    }

    if (SCCtrlMutexInit(tv->ctrl_mutex, NULL) != 0) {
        printf("Error initializing the tv->m mutex\n");
        exit(EXIT_FAILURE);
    }

    if ( (tv->ctrl_cond = SCMalloc(sizeof(*tv->ctrl_cond))) == NULL) {
        FatalError("Fatal error encountered in TmThreadInitMC.  "
                   "Exiting...");
    }

    if (SCCtrlCondInit(tv->ctrl_cond, NULL) != 0) {
        FatalError("Error initializing the tv->cond condition "
                   "variable");
    }
}

static void TmThreadDeinitMC(ThreadVars *tv)
{
    if (tv->ctrl_mutex) {
        SCCtrlMutexDestroy(tv->ctrl_mutex);
        SCFree(tv->ctrl_mutex);
    }
    if (tv->ctrl_cond) {
        SCCtrlCondDestroy(tv->ctrl_cond);
        SCFree(tv->ctrl_cond);
    }
}

/**
 * \brief Waits till the specified flag(s) is(are) set.  We don't bother if
 *        the kill flag has been set or not on the thread.
 *
 * \param tv Pointer to the TV instance.
 */
void TmThreadWaitForFlag(ThreadVars *tv, uint32_t flags)
{
    while (!TmThreadsCheckFlag(tv, flags)) {
        SleepUsec(100);
    }
}

/**
 * \brief Unpauses a thread
 *
 * \param tv Pointer to a TV instance that has to be unpaused
 */
void TmThreadContinue(ThreadVars *tv)
{
    TmThreadsUnsetFlag(tv, THV_PAUSE);
}

static TmEcode WaitOnThreadsRunningByType(const int t)
{
    struct timeval start_ts;
    struct timeval cur_ts;
    uint32_t thread_cnt = 0;

    /* on retries, this will init to the last thread that started up already */
    ThreadVars *tv_start = tv_root[t];
    SCMutexLock(&tv_root_lock);
    for (ThreadVars *tv = tv_start; tv != NULL; tv = tv->next) {
        thread_cnt++;
    }
    SCMutexUnlock(&tv_root_lock);

    /* give threads a second each to start up, plus a margin of a minute. */
    uint32_t time_budget = 60 + thread_cnt;

    gettimeofday(&start_ts, NULL);
again:
    SCMutexLock(&tv_root_lock);
    ThreadVars *tv = tv_start;
    while (tv != NULL) {
        if (TmThreadsCheckFlag(tv, (THV_FAILED | THV_CLOSED | THV_DEAD))) {
            SCMutexUnlock(&tv_root_lock);

            SCLogError("thread \"%s\" failed to "
                       "start: flags %04x",
                    tv->name, SC_ATOMIC_GET(tv->flags));
            return TM_ECODE_FAILED;
        }

        if (!(TmThreadsCheckFlag(tv, THV_RUNNING | THV_RUNNING_DONE))) {
            SCMutexUnlock(&tv_root_lock);

            /* 60 seconds provided for the thread to transition from
             * THV_INIT_DONE to THV_RUNNING */
            gettimeofday(&cur_ts, NULL);
            if (((uint32_t)cur_ts.tv_sec - (uint32_t)start_ts.tv_sec) > time_budget) {
                SCLogError("thread \"%s\" failed to "
                           "start in time: flags %04x. Total threads: %u. Time budget %us",
                        tv->name, SC_ATOMIC_GET(tv->flags), thread_cnt, time_budget);
                return TM_ECODE_FAILED;
            }

            /* sleep a little to give the thread some
             * time to start running */
            SleepUsec(100);
            goto again;
        }
        tv_start = tv;

        tv = tv->next;
    }
    SCMutexUnlock(&tv_root_lock);
    return TM_ECODE_OK;
}

/**
 * \brief Waits for all threads to be in a running state
 *
 * \retval TM_ECODE_OK if all are running or error if a thread failed
 */
TmEcode TmThreadWaitOnThreadRunning(void)
{
    uint16_t RX_num = 0;
    uint16_t W_num = 0;
    uint16_t FM_num = 0;
    uint16_t FR_num = 0;
    uint16_t TX_num = 0;

    for (int i = 0; i < TVT_MAX; i++) {
        if (WaitOnThreadsRunningByType(i) != TM_ECODE_OK)
            return TM_ECODE_FAILED;
    }

    SCMutexLock(&tv_root_lock);
    for (int i = 0; i < TVT_MAX; i++) {
        for (ThreadVars *tv = tv_root[i]; tv != NULL; tv = tv->next) {
            if (strncmp(thread_name_autofp, tv->name, strlen(thread_name_autofp)) == 0)
                RX_num++;
            else if (strncmp(thread_name_workers, tv->name, strlen(thread_name_workers)) == 0)
                W_num++;
            else if (strncmp(thread_name_verdict, tv->name, strlen(thread_name_verdict)) == 0)
                TX_num++;
            else if (strncmp(thread_name_flow_mgr, tv->name, strlen(thread_name_flow_mgr)) == 0)
                FM_num++;
            else if (strncmp(thread_name_flow_rec, tv->name, strlen(thread_name_flow_rec)) == 0)
                FR_num++;
        }
    }
    SCMutexUnlock(&tv_root_lock);

    /* Construct a welcome string displaying
     * initialized thread types and counts */
    uint16_t app_len = 32;
    uint16_t buf_len = 256;

    char append_str[app_len];
    char thread_counts[buf_len];

    strlcpy(thread_counts, "Threads created -> ", strlen("Threads created -> ") + 1);
    if (RX_num > 0) {
        snprintf(append_str, app_len, "RX: %u ", RX_num);
        strlcat(thread_counts, append_str, buf_len);
    }
    if (W_num > 0) {
        snprintf(append_str, app_len, "W: %u ", W_num);
        strlcat(thread_counts, append_str, buf_len);
    }
    if (TX_num > 0) {
        snprintf(append_str, app_len, "TX: %u ", TX_num);
        strlcat(thread_counts, append_str, buf_len);
    }
    if (FM_num > 0) {
        snprintf(append_str, app_len, "FM: %u ", FM_num);
        strlcat(thread_counts, append_str, buf_len);
    }
    if (FR_num > 0) {
        snprintf(append_str, app_len, "FR: %u ", FR_num);
        strlcat(thread_counts, append_str, buf_len);
    }
    snprintf(append_str, app_len, "  Engine started.");
    strlcat(thread_counts, append_str, buf_len);
    SCLogNotice("%s", thread_counts);

    return TM_ECODE_OK;
}

/**
 * \brief Unpauses all threads present in tv_root
 */
void TmThreadContinueThreads(void)
{
    SCMutexLock(&tv_root_lock);
    for (int i = 0; i < TVT_MAX; i++) {
        ThreadVars *tv = tv_root[i];
        while (tv != NULL) {
            TmThreadContinue(tv);
            tv = tv->next;
        }
    }
    SCMutexUnlock(&tv_root_lock);
}

/**
 * \brief Used to check the thread for certain conditions of failure.
 */
void TmThreadCheckThreadState(void)
{
    SCMutexLock(&tv_root_lock);
    for (int i = 0; i < TVT_MAX; i++) {
        ThreadVars *tv = tv_root[i];
        while (tv) {
            if (TmThreadsCheckFlag(tv, THV_FAILED)) {
                FatalError("thread %s failed", tv->name);
            }
            tv = tv->next;
        }
    }
    SCMutexUnlock(&tv_root_lock);
}

/**
 *  \brief Used to check if all threads have finished their initialization.  On
 *         finding an un-initialized thread, it waits till that thread completes
 *         its initialization, before proceeding to the next thread.
 *
 *  \retval TM_ECODE_OK all initialized properly
 *  \retval TM_ECODE_FAILED failure
 */
TmEcode TmThreadWaitOnThreadInit(void)
{
    struct timeval start_ts;
    struct timeval cur_ts;
    gettimeofday(&start_ts, NULL);

again:
    SCMutexLock(&tv_root_lock);
    for (int i = 0; i < TVT_MAX; i++) {
        ThreadVars *tv = tv_root[i];
        while (tv != NULL) {
            if (TmThreadsCheckFlag(tv, (THV_CLOSED|THV_DEAD))) {
                SCMutexUnlock(&tv_root_lock);

                SCLogError("thread \"%s\" failed to "
                           "initialize: flags %04x",
                        tv->name, SC_ATOMIC_GET(tv->flags));
                return TM_ECODE_FAILED;
            }

            if (!(TmThreadsCheckFlag(tv, THV_INIT_DONE))) {
                SCMutexUnlock(&tv_root_lock);

                gettimeofday(&cur_ts, NULL);
                if ((cur_ts.tv_sec - start_ts.tv_sec) > 120) {
                    SCLogError("thread \"%s\" failed to "
                               "initialize in time: flags %04x",
                            tv->name, SC_ATOMIC_GET(tv->flags));
                    return TM_ECODE_FAILED;
                }

                /* sleep a little to give the thread some
                 * time to finish initialization */
                SleepUsec(100);
                goto again;
            }

            if (TmThreadsCheckFlag(tv, THV_FAILED)) {
                SCMutexUnlock(&tv_root_lock);
                SCLogError("thread \"%s\" failed to "
                           "initialize.",
                        tv->name);
                return TM_ECODE_FAILED;
            }
            if (TmThreadsCheckFlag(tv, THV_CLOSED)) {
                SCMutexUnlock(&tv_root_lock);
                SCLogError("thread \"%s\" closed on "
                           "initialization.",
                        tv->name);
                return TM_ECODE_FAILED;
            }

            tv = tv->next;
        }
    }
    SCMutexUnlock(&tv_root_lock);

    return TM_ECODE_OK;
}

/**
 * \brief returns a count of all the threads that match the flag
 */
uint32_t TmThreadCountThreadsByTmmFlags(uint8_t flags)
{
    uint32_t cnt = 0;
    SCMutexLock(&tv_root_lock);
    for (int i = 0; i < TVT_MAX; i++) {
        ThreadVars *tv = tv_root[i];
        while (tv != NULL) {
            if ((tv->tmm_flags & flags) == flags)
                cnt++;

            tv = tv->next;
        }
    }
    SCMutexUnlock(&tv_root_lock);
    return cnt;
}

#ifdef DEBUG_VALIDATION
static void TmThreadDoDumpSlots(const ThreadVars *tv)
{
    for (TmSlot *s = tv->tm_slots; s != NULL; s = s->slot_next) {
        TmModule *m = TmModuleGetById(s->tm_id);
        SCLogNotice("tv %p: -> slot %p tm_id %d name %s",
            tv, s, s->tm_id, m->name);
    }
}

static void TmThreadDumpThreads(void)
{
    SCMutexLock(&tv_root_lock);
    for (int i = 0; i < TVT_MAX; i++) {
        ThreadVars *tv = tv_root[i];
        while (tv != NULL) {
            const uint32_t flags = SC_ATOMIC_GET(tv->flags);
            SCLogNotice("tv %p: type %u name %s tmm_flags %02X flags %X stream_pq %p",
                    tv, tv->type, tv->name, tv->tmm_flags, flags, tv->stream_pq);
            if (tv->inq && tv->stream_pq == tv->inq->pq) {
                SCLogNotice("tv %p: stream_pq at tv->inq %u", tv, tv->inq->id);
            } else if (tv->stream_pq_local != NULL) {
                for (Packet *xp = tv->stream_pq_local->top; xp != NULL; xp = xp->next) {
                    SCLogNotice("tv %p: ==> stream_pq_local: pq.len %u packet src %s",
                            tv, tv->stream_pq_local->len, PktSrcToString(xp->pkt_src));
                }
            }
            for (Packet *xp = tv->decode_pq.top; xp != NULL; xp = xp->next) {
                SCLogNotice("tv %p: ==> decode_pq: decode_pq.len %u packet src %s",
                        tv, tv->decode_pq.len, PktSrcToString(xp->pkt_src));
            }
            TmThreadDoDumpSlots(tv);
            tv = tv->next;
        }
    }
    SCMutexUnlock(&tv_root_lock);
    TmThreadsListThreads();
}
#endif

/* Aligned to CLS to avoid false sharing between atomic ops. */
typedef struct Thread_ {
    ThreadVars *tv;     /**< threadvars structure */
    const char *name;
    int type;
    int in_use;         /**< bool to indicate this is in use */

    SC_ATOMIC_DECLARE(SCTime_t, pktts); /**< current packet time of this thread
                                         *   (offline mode) */
    /* Only bumped in the offline modes: TimeSetByThread() returns early when
     * live, which is also the only caller of TmThreadsGetMinimalTimestamp().
     * So 0 means pktts is still the stamp from the init pass. */
    uint64_t npkts;         /**< packets this thread ran through FlowWorker */
    SCTime_t sys_sec_stamp; /**< timestamp in real system
                             *   time when the pktts was last updated. */
    SCSpinlock spin;
} __attribute__((aligned(CLS))) Thread;

/* Slots are allocated once and never freed, and the tables that hold the
 * pointers are never freed either. Readers other than the registration code
 * walk this store without thread_store_lock: the offline clock and
 * TmThreadsSetThreadTimestamp(), which runs once per packet. Freeing a slot
 * would turn any of those into a use after free, so a slot that is no longer
 * used is only marked free in Thread::in_use and handed to the next thread.
 * Growth appends a bigger table and leaves the old one reachable, so a reader
 * that loaded it keeps a valid view. */
typedef struct Threads_ {
    size_t size;           /**< slots in this table, never changes */
    struct Threads_ *prev; /**< superseded tables, kept for lock-free readers */
    Thread *slots[];       /**< slot pointers, set before the table is published */
} Threads;

static bool thread_store_sealed = false;
static SC_ATOMIC_DECLARE(Threads *, thread_store);
static SCMutex thread_store_lock = SCMUTEX_INITIALIZER;
/* Last clock handed out by TmThreadsGetMinimalTimestamp(). Used when no packet
 * thread is left to read, see the comment there. Zero until the first stamp. */
static SC_ATOMIC_DECLARE(SCTime_t, last_min_ts);

void TmThreadsSealThreads(void)
{
    SCMutexLock(&thread_store_lock);
    DEBUG_VALIDATE_BUG_ON(thread_store_sealed);
    thread_store_sealed = true;
    SCMutexUnlock(&thread_store_lock);
}

void TmThreadsUnsealThreads(void)
{
    SCMutexLock(&thread_store_lock);
    DEBUG_VALIDATE_BUG_ON(!thread_store_sealed);
    thread_store_sealed = false;
    SCMutexUnlock(&thread_store_lock);
}

void TmThreadsListThreads(void)
{
    SCMutexLock(&thread_store_lock);
    Threads *store = SC_ATOMIC_GET(thread_store);
    for (size_t s = 0; store != NULL && s < store->size; s++) {
        Thread *t = store->slots[s];
        if (t == NULL || t->in_use == 0)
            continue;

        SCLogNotice("Thread %"PRIuMAX", %s type %d, tv %p in_use %d",
                (uintmax_t)s+1, t->name, t->type, t->tv, t->in_use);
        if (t->tv) {
            ThreadVars *tv = t->tv;
            const uint32_t flags = SC_ATOMIC_GET(tv->flags);
            SCLogNotice("tv %p type %u name %s tmm_flags %02X flags %X",
                    tv, tv->type, tv->name, tv->tmm_flags, flags);
        }
    }
    SCMutexUnlock(&thread_store_lock);
}

#define STEP 32

/**
 * \brief Append STEP slots to the store and publish it.
 *
 * The table is published with the slot pointer for the thread that triggered
 * the growth already set, so a lock-free reader never sees a slot pointer
 * change. Readers that loaded the previous table keep it: it stays allocated.
 */
static Threads *ThreadStoreGrow(void)
{
    Threads *old = SC_ATOMIC_GET(thread_store);
    const size_t old_size = old != NULL ? old->size : 0;
    const size_t new_size = old_size + STEP;

    Threads *nt = SCCalloc(1, sizeof(*nt) + (new_size * sizeof(Thread *)));
    BUG_ON(nt == NULL);
    nt->size = new_size;
    nt->prev = old;
    if (old != NULL) {
        memcpy(nt->slots, old->slots, old_size * sizeof(Thread *));
    }
    for (size_t s = old_size; s < new_size; s++) {
        /* the type asks for CLS alignment, and the per-packet stamps of
         * neighbouring workers must not share a cache line */
        Thread *t = SCMallocAligned(sizeof(*t), CLS);
        BUG_ON(t == NULL);
        memset(t, 0, sizeof(*t));
        /* the lock lives as long as the slot: a lock-free reader can hold it
         * while the slot changes owner, so registration must not re-init it */
        SCSpinInit(&t->spin, 0);
        nt->slots[s] = t;
    }

    SC_ATOMIC_SET(thread_store, nt);
    return nt;
}

/**
 *  \retval id thread id, or 0 if not found
 */
int TmThreadsRegisterThread(ThreadVars *tv, const int type)
{
    static SCTime_t nullts = SCTIME_INITIALIZER;
    SCMutexLock(&thread_store_lock);
    DEBUG_VALIDATE_BUG_ON(thread_store_sealed);

    Threads *store = SC_ATOMIC_GET(thread_store);
    size_t s = 0;
    Thread *t = NULL;
    for (; store != NULL && s < store->size; s++) {
        Thread *cand = store->slots[s];
        if (cand != NULL && cand->in_use == 0) {
            t = cand;
            break;
        }
    }
    if (t == NULL) {
        store = ThreadStoreGrow();
        s = store->size - STEP;
        t = store->slots[s];
    }

    SCSpinLock(&t->spin);
    t->name = tv->name;
    t->type = type;
    t->tv = tv;
    /* unregister only clears in_use, so drop the state of a previous
     * owner of this slot: else the new thread looks like one that has
     * already run packets in this file, and, worse, like one whose clock
     * is already known. The clock fields are what TimeModeIsReady() and
     * the offline minimum read. */
    t->npkts = 0;
    SC_ATOMIC_SET(t->pktts, nullts);
    t->sys_sec_stamp = nullts;
    t->in_use = 1;
    SCSpinUnlock(&t->spin);

    SCMutexUnlock(&thread_store_lock);
    return (int)(s + 1);
}
#undef STEP

void TmThreadsUnregisterThread(const int id)
{
    SCMutexLock(&thread_store_lock);
    DEBUG_VALIDATE_BUG_ON(thread_store_sealed);
    Threads *store = SC_ATOMIC_GET(thread_store);
    if (store == NULL || id <= 0 || (size_t)id > store->size) {
        SCMutexUnlock(&thread_store_lock);
        return;
    }

    /* id is one higher than index */
    Thread *t = store->slots[id - 1];
    if (t != NULL) {
        /* injectors stop before packet threads are freed, so this does not
         * close a race: it makes a late injection trip the BUG_ON in
         * TmThreadsInjectFlowById() instead of using freed memory */
        t->tv = NULL;
        t->in_use = 0;
    }

    SCMutexUnlock(&thread_store_lock);
}

void TmThreadsSetThreadTimestamp(const int id, const SCTime_t ts)
{
    SCTime_t now = SCTimeGetTime();
    Threads *store = SC_ATOMIC_GET(thread_store);
    if (store == NULL || id <= 0 || (size_t)id > store->size) {
        return;
    }
    Thread *t = store->slots[id - 1];
    if (t == NULL) {
        return;
    }
    SCSpinLock(&t->spin);
    SC_ATOMIC_SET(t->pktts, ts);
    t->npkts++;

#ifdef DEBUG
    if (t->sys_sec_stamp.secs != 0) {
        SCTime_t tmpts = SCTIME_ADD_SECS(t->sys_sec_stamp, 3);
        if (SCTIME_CMP_LT(tmpts, now)) {
            SCLogDebug("%s: thread slept for %u secs", t->name, (uint32_t)(now.secs - tmpts.secs));
        }
    }
#endif

    t->sys_sec_stamp = now;
    SCSpinUnlock(&t->spin);
}

bool TmThreadsTimeSubsysIsReady(void)
{
    static SCTime_t nullts = SCTIME_INITIALIZER;
    bool ready = true;
    Threads *store = SC_ATOMIC_GET(thread_store);
    for (size_t s = 0; store != NULL && s < store->size; s++) {
        Thread *t = store->slots[s];
        /* an unregistering thread leaves its slot behind, so a free slot says
         * nothing about the entries after it */
        if (t == NULL || !t->in_use) {
            continue;
        }
        SCSpinLock(&t->spin);
        if (t->type != TVT_PPT) {
            SCSpinUnlock(&t->spin);
            continue;
        }
        if (SCTIME_CMP_EQ(t->sys_sec_stamp, nullts)) {
            ready = false;
            SCSpinUnlock(&t->spin);
            break;
        }
        SCSpinUnlock(&t->spin);
    }
    return ready;
}

void TmThreadsInitThreadsTimestamp(const SCTime_t ts)
{
    SCTime_t now = SCTimeGetTime();
    /* re-anchor per file, so a new pcap cannot inherit the tail of the last one
     * through the remembered clock */
    SC_ATOMIC_SET(last_min_ts, ts);
    Threads *store = SC_ATOMIC_GET(thread_store);
    for (size_t s = 0; store != NULL && s < store->size; s++) {
        Thread *t = store->slots[s];
        if (t == NULL || !t->in_use) {
            continue;
        }
        SCSpinLock(&t->spin);
        if (t->type != TVT_PPT) {
            SCSpinUnlock(&t->spin);
            continue;
        }
        SC_ATOMIC_SET(t->pktts, ts);
        /* the stamp is again the one from this pass, whatever the thread did
         * in an earlier pcap of a directory or of a unix-socket run */
        t->npkts = 0;
        t->sys_sec_stamp = now;
        SCSpinUnlock(&t->spin);
    }
}

SCTime_t TmThreadsGetThreadTime(const int idx)
{
    DEBUG_VALIDATE_BUG_ON(idx == 0);
    Threads *store = SC_ATOMIC_GET(thread_store);
    if (store == NULL || idx <= 0 || (size_t)idx > store->size) {
        return SCTIME_INITIALIZER;
    }
    Thread *t = store->slots[idx - 1];
    if (t == NULL) {
        return SCTIME_INITIALIZER;
    }
    return SC_ATOMIC_GET(t->pktts);
}

/* How far behind a packet thread may be before it stops holding the clock back.
 * For a thread that has never run a packet the window is measured in *packet*
 * time: its stamp came from the init pass and cannot move, and in file replay a
 * whole run can finish inside 5 s of host time (see TimeModeSetOffline), so a
 * host-time window would leave the result down to the speed of the machine. For
 * a thread that did run packets the window stays in host time as before: a
 * worker that keeps consuming packets must keep global expiry from running
 * ahead of its packets. Freshness moves per packet, so a worker stuck inside
 * one packet past the window reads as sleeping and is dropped; telling that
 * apart needs a mid-packet flag. When no thread passes its window at all, see
 * the fallback at the end of TmThreadsGetMinimalTimestamp(). */
#define TIME_STALE_THRESHOLD_SECS 5

void TmThreadsGetMinimalTimestamp(struct timeval *ts)
{
    struct timeval local = { 0 };
    static SCTime_t nullts = SCTIME_INITIALIZER;
    bool set = false;
    /* oldest stamp still allowed by the packet time rule, used when no thread
     * is fresh in host time, see the fallback below */
    SCTime_t fallback = nullts;
    bool fallback_set = false;
    SCTime_t now = SCTimeGetTime();
    /* one snapshot for both passes, so the two see the same slots */
    Threads *store = SC_ATOMIC_GET(thread_store);

    /* Newest packet time of any thread. No locking: only the stamp is read
     * here, and it is written atomically. No type check either: only packet
     * threads are ever given a stamp, so a management thread cannot raise the
     * maximum and its slot type needs no lock-free read. A stamp read
     * mid-update can only make this pass see a newer max. */
    SCTime_t maxts = nullts;
    for (size_t s = 0; store != NULL && s < store->size; s++) {
        Thread *t = store->slots[s];
        /* unregistering clears a slot in place, so a hole tells us nothing
         * about the entries after it */
        if (t == NULL || t->in_use == 0) {
            continue;
        }
        SCTime_t pktts = SC_ATOMIC_GET(t->pktts);
        if (SCTIME_CMP_GT(pktts, maxts)) {
            maxts = pktts;
        }
    }

    for (size_t s = 0; store != NULL && s < store->size; s++) {
        Thread *t = store->slots[s];
        if (t == NULL || t->in_use == 0) {
            continue;
        }
        SCSpinLock(&t->spin);
        /* only packet threads set timestamps based on packets */
        if (t->type != TVT_PPT) {
            SCSpinUnlock(&t->spin);
            continue;
        }
        SCTime_t pktts = SC_ATOMIC_GET(t->pktts);
        if (SCTIME_CMP_NEQ(pktts, nullts)) {
            /* out of the min and out of the fallback */
            bool never_used_and_behind = false;
            /* out of the min only */
            bool sleeping = false;
            if (t->npkts == 0) {
                /* Never ran a packet, so pktts is the value the init pass gave
                 * every thread and it will never move. In offline mode a whole
                 * run can finish inside the host-time window, which would let
                 * such a thread pin time for the run: measure the window in
                 * packet time instead. */
                SCTime_t win = SCTIME_ADD_SECS(pktts, TIME_STALE_THRESHOLD_SECS);
                never_used_and_behind = SCTIME_CMP_LT(win, maxts);
            } else {
                /* The thread did process packets, but has not touched one for
                 * 5s of host time: treat it as sleeping as before. A worker
                 * that keeps consuming packets stays in the min: dropping it
                 * would let global expiry (thresholds, defrag, hosts,
                 * ipports) run ahead of its packets. The stamp moves per
                 * packet, so one stuck inside a single packet past the window
                 * reads as sleeping and is dropped, busy or not. */
                SCTime_t stale = SCTIME_ADD_SECS(t->sys_sec_stamp, TIME_STALE_THRESHOLD_SECS);
                sleeping = SCTIME_CMP_LT(stale, now);
            }
            if (!never_used_and_behind && (!fallback_set || SCTIME_CMP_LT(pktts, fallback))) {
                fallback = pktts;
                fallback_set = true;
            }
            if (never_used_and_behind || sleeping) {
                SCSpinUnlock(&t->spin);
                continue;
            }
            if (!set) {
                SCTIME_TO_TIMEVAL(&local, pktts);
                set = true;
            } else {
                if (SCTIME_CMP_LT(pktts, SCTIME_FROM_TIMEVAL(&local))) {
                    SCTIME_TO_TIMEVAL(&local, pktts);
                }
            }
        }
        SCSpinUnlock(&t->spin);
    }
    if (!set && fallback_set) {
        /* No packet thread is fresh: nothing has touched a packet for the whole
         * window. That is normal at the end of a file replay, where the flows
         * are closed by pseudo packets and those never set a thread timestamp
         * (see FlowWorker), so the drain runs on a clock of its own. Returning
         * 0 there leaves the tail of the replay stamped 1970, and where the
         * drain starts relative to the window is a function of the host: seen
         * as flow events stamped 1970-01-01 on a slow FreeBSD runner. Hold the
         * clock at the oldest stamp the packet time rule still allows instead:
         * that is never ahead of what the fresh set would have given, since it
         * is a minimum over a superset. */
        SCTIME_TO_TIMEVAL(&local, fallback);
    }
    if (!set && !fallback_set) {
        /* No packet thread registered at all: the workers unregister on their
         * way out while the flow manager is still writing the last flow
         * records. 0 there stamps that tail 1970, and whether a host gets there
         * before the sweep finishes is a race. Repeat the last clock instead: it
         * is a packet time from this run, so it cannot be ahead of any packet. */
        SCTime_t last = SC_ATOMIC_GET(last_min_ts);
        if (SCTIME_CMP_NEQ(last, nullts)) {
            SCTIME_TO_TIMEVAL(&local, last);
        }
    }
    if (set || fallback_set) {
        SC_ATOMIC_SET(last_min_ts, SCTIME_FROM_TIMEVAL(&local));
    }
    *ts = local;
    SCLogDebug("ts->tv_sec %"PRIuMAX, (uintmax_t)ts->tv_sec);
}

uint16_t TmThreadsGetWorkerThreadMax(void)
{
    uint16_t ncpus = UtilCpuGetNumProcessorsOnline();
    int thread_max = TmThreadGetNbThreads(WORKER_CPU_SET);
    /* always create at least one thread */
    if (thread_max == 0)
        thread_max = ncpus * threading_detect_ratio;
    if (thread_max < 1)
        thread_max = 1;
    if (thread_max > 1024) {
        SCLogWarning("limited number of 'worker' threads to 1024. Wanted %d", thread_max);
        thread_max = 1024;
    }
    return (uint16_t)thread_max;
}

/** \brief inject a flow into a threads flow queue
 */
void TmThreadsInjectFlowById(Flow *f, const int id)
{
    Threads *store = SC_ATOMIC_GET(thread_store);
    if (store != NULL && id > 0 && (size_t)id <= store->size) {
        Thread *t = store->slots[id - 1];
        ThreadVars *tv = t != NULL ? t->tv : NULL;
        if (tv != NULL && tv->flow_queue != NULL) {
            FlowEnqueue(tv->flow_queue, f);

            /* wake up listening thread(s) if necessary */
            if (tv->inq != NULL) {
                SCMutexLock(&tv->inq->pq->mutex_q);
                SCCondSignal(&tv->inq->pq->cond_q);
                SCMutexUnlock(&tv->inq->pq->mutex_q);
            } else if (tv->break_loop) {
                TmThreadsCaptureBreakLoop(tv);
            }
            return;
        }
    }
    BUG_ON(1);
}

#ifdef UNITTESTS
#include "util-unittest-helper.h"
#include <pthread.h>

static void *UnpauseHelper(void *arg)
{
    ThreadVars *tv = (ThreadVars *)arg;
    /* only unpause once the caller is in the pause wait: THV_PAUSED is
     * set by the caller on entry, so the fixed-delay race where the
     * caller is descheduled past the unpause window cannot happen */
    while (!TmThreadsCheckFlag(tv, THV_PAUSED)) {
        SleepUsec(100);
    }
    TmThreadsUnsetFlag(tv, THV_PAUSE);
    return NULL;
}

static int TmThreadsTestWaitForUnpause01(void)
{
    ThreadVars th_v;
    memset(&th_v, 0, sizeof(th_v));
    th_v.type = TVT_MGMT;

    /* killed while still in the initial pause: mgmt threads must still
     * run their main loop once to do final work */
    TmThreadsSetFlag(&th_v, THV_PAUSE);
    TmThreadsSetFlag(&th_v, THV_KILL);
    FAIL_IF(!TmThreadsWaitForUnpause(&th_v));
    FAIL_IF(TmThreadsCheckFlag(&th_v, THV_PAUSED));

    memset(&th_v, 0, sizeof(th_v));
    th_v.type = TVT_PPT;

    /* non-mgmt threads keep skipping the main loop */
    TmThreadsSetFlag(&th_v, THV_PAUSE);
    TmThreadsSetFlag(&th_v, THV_KILL);
    FAIL_IF(TmThreadsWaitForUnpause(&th_v));
    FAIL_IF(TmThreadsCheckFlag(&th_v, THV_PAUSED));

    PASS;
}

static int TmThreadsTestWaitForUnpause02(void)
{
    /* unpause arrives while the thread spins in the pause wait */
    ThreadVars th_v;
    memset(&th_v, 0, sizeof(th_v));

    TmThreadsSetFlag(&th_v, THV_PAUSE);
    pthread_t th;
    /* a failed create would leave THV_PAUSE set forever: fail the test
     * instead of spinning in the pause wait */
    int rc = pthread_create(&th, NULL, UnpauseHelper, &th_v);
    FAIL_IF(rc != 0);

    FAIL_IF(!TmThreadsWaitForUnpause(&th_v));
    pthread_join(th, NULL);
    FAIL_IF(TmThreadsCheckFlag(&th_v, THV_PAUSED));

    PASS;
}

static int TmThreadsTestMinimalTimestamp01(void)
{
    ThreadVars th_v[3];
    int ids[3];
    SCTime_t base = SCTIME_FROM_SECS(1000);

    /* all threads within the stale window: the oldest one sets the time */
    for (int i = 0; i < 3; i++) {
        memset(&th_v[i], 0, sizeof(th_v[i]));
        th_v[i].type = TVT_PPT;
        strlcpy(th_v[i].name, "W#0t", sizeof(th_v[i].name));
        ids[i] = TmThreadsRegisterThread(&th_v[i], TVT_PPT);
        FAIL_IF(ids[i] <= 0);
        TmThreadsSetThreadTimestamp(ids[i], SCTIME_ADD_SECS(base, i * 2));
    }

    struct timeval ts;
    TmThreadsGetMinimalTimestamp(&ts);
    FAIL_IF_NOT(ts.tv_sec == 1000);

    for (int i = 0; i < 3; i++)
        TmThreadsUnregisterThread(ids[i]);
    PASS;
}

static int TmThreadsTestMinimalTimestamp02(void)
{
    ThreadVars th_v[3];
    int ids[3];
    SCTime_t base = SCTIME_FROM_SECS(1000);
    /* seconds behind the newest thread. All three have run packets, so all
     * three hold the clock back: a worker with a backlog must not be dropped
     * just because the file moved on without it. */
    const int lag[3] = { 30, 3, 0 };

    for (int i = 0; i < 3; i++) {
        memset(&th_v[i], 0, sizeof(th_v[i]));
        th_v[i].type = TVT_PPT;
        strlcpy(th_v[i].name, "W#0t", sizeof(th_v[i].name));
        ids[i] = TmThreadsRegisterThread(&th_v[i], TVT_PPT);
        FAIL_IF(ids[i] <= 0);
        TmThreadsSetThreadTimestamp(ids[i], SCTIME_ADD_SECS(base, 30 - lag[i]));
    }

    struct timeval ts;
    TmThreadsGetMinimalTimestamp(&ts);
    FAIL_IF_NOT(ts.tv_sec == 1000);

    for (int i = 0; i < 3; i++)
        TmThreadsUnregisterThread(ids[i]);
    PASS;
}

static int TmThreadsTestMinimalTimestamp03(void)
{
    ThreadVars th_v[2];
    int ids[2];
    SCTime_t base = SCTIME_FROM_SECS(1000);

    /* exactly on the window boundary still counts, so the comparison is
     * inclusive: only a thread further behind than the window is dropped */
    for (int i = 0; i < 2; i++) {
        memset(&th_v[i], 0, sizeof(th_v[i]));
        th_v[i].type = TVT_PPT;
        strlcpy(th_v[i].name, "W#0t", sizeof(th_v[i].name));
        ids[i] = TmThreadsRegisterThread(&th_v[i], TVT_PPT);
        FAIL_IF(ids[i] <= 0);
    }
    TmThreadsInitThreadsTimestamp(base);
    TmThreadsSetThreadTimestamp(ids[1], SCTIME_ADD_SECS(base, TIME_STALE_THRESHOLD_SECS));

    struct timeval ts;
    TmThreadsGetMinimalTimestamp(&ts);
    FAIL_IF_NOT(ts.tv_sec == 1000);

    for (int i = 0; i < 2; i++)
        TmThreadsUnregisterThread(ids[i]);
    PASS;
}

static int TmThreadsTestMinimalTimestamp04(void)
{
    ThreadVars th_v[3];
    int ids[3];
    SCTime_t base = SCTIME_FROM_SECS(1000);

    /* The offline case: every thread gets the first packet's stamp, then the
     * scheduler hands the file to one of them. The two that never get work
     * must stop holding the clock back once the file is past the window,
     * no matter how fast the host replays. */
    for (int i = 0; i < 3; i++) {
        memset(&th_v[i], 0, sizeof(th_v[i]));
        th_v[i].type = TVT_PPT;
        strlcpy(th_v[i].name, "W#0t", sizeof(th_v[i].name));
        ids[i] = TmThreadsRegisterThread(&th_v[i], TVT_PPT);
        FAIL_IF(ids[i] <= 0);
    }
    TmThreadsInitThreadsTimestamp(base);
    TmThreadsSetThreadTimestamp(ids[2], SCTIME_ADD_SECS(base, 30));

    struct timeval ts;
    TmThreadsGetMinimalTimestamp(&ts);
    FAIL_IF_NOT(ts.tv_sec == 1030);

    for (int i = 0; i < 3; i++)
        TmThreadsUnregisterThread(ids[i]);
    PASS;
}

static int TmThreadsTestMinimalTimestamp05(void)
{
    ThreadVars th_v[2];
    int ids[2], reuse_id;
    SCTime_t base = SCTIME_FROM_SECS(1000);

    /* A slot is recycled while the store stays alive, as between the pcaps of
     * a unix-socket run. The thread taking it over has run no packets, so it
     * must not inherit the clock-holding of whoever used the slot before. */
    for (int i = 0; i < 2; i++) {
        memset(&th_v[i], 0, sizeof(th_v[i]));
        th_v[i].type = TVT_PPT;
        strlcpy(th_v[i].name, "W#0t", sizeof(th_v[i].name));
        ids[i] = TmThreadsRegisterThread(&th_v[i], TVT_PPT);
        FAIL_IF(ids[i] <= 0);
    }

    TmThreadsSetThreadTimestamp(ids[0], base);
    TmThreadsUnregisterThread(ids[0]);
    reuse_id = TmThreadsRegisterThread(&th_v[0], TVT_PPT);
    FAIL_IF_NOT(reuse_id == ids[0]);

    TmThreadsSetThreadTimestamp(ids[1], SCTIME_ADD_SECS(base, 30));

    struct timeval ts;
    TmThreadsGetMinimalTimestamp(&ts);
    FAIL_IF_NOT(ts.tv_sec == 1030);

    TmThreadsUnregisterThread(ids[0]);
    TmThreadsUnregisterThread(ids[1]);
    PASS;
}

static int TmThreadsTestMinimalTimestamp06(void)
{
    ThreadVars th_v[2];
    int ids[2];
    SCTime_t base = SCTIME_FROM_SECS(1000);

    /* The tail of a file replay: the flows are closed by pseudo packets, which
     * set no thread timestamp, so a drain slower than the window leaves every
     * thread stale in host time. The clock must then stay in the file instead
     * of falling back to 0, and a thread that never ran a packet must not get
     * to pin it at the start of the file either. */
    for (int i = 0; i < 2; i++) {
        memset(&th_v[i], 0, sizeof(th_v[i]));
        th_v[i].type = TVT_PPT;
        strlcpy(th_v[i].name, "W#0t", sizeof(th_v[i].name));
        ids[i] = TmThreadsRegisterThread(&th_v[i], TVT_PPT);
        FAIL_IF(ids[i] <= 0);
    }
    TmThreadsInitThreadsTimestamp(base);
    TmThreadsSetThreadTimestamp(ids[1], SCTIME_ADD_SECS(base, 30));

    /* the one thread that ran packets has not touched one for a whole window */
    Threads *store = SC_ATOMIC_GET(thread_store);
    FAIL_IF(store == NULL || (size_t)ids[1] > store->size);
    Thread *t = store->slots[ids[1] - 1];
    FAIL_IF(t == NULL);
    SCSpinLock(&t->spin);
    t->sys_sec_stamp.secs = SCTIME_SECS(SCTimeGetTime()) - (TIME_STALE_THRESHOLD_SECS + 1);
    SCSpinUnlock(&t->spin);

    struct timeval ts;
    TmThreadsGetMinimalTimestamp(&ts);
    FAIL_IF_NOT(ts.tv_sec == 1030);

    for (int i = 0; i < 2; i++)
        TmThreadsUnregisterThread(ids[i]);
    PASS;
}

static int TmThreadsTestMinimalTimestamp07(void)
{
    ThreadVars th_v_ppt, th_v_mgmt;
    SCTime_t nullts = SCTIME_INITIALIZER;
    SCTime_t base = SCTIME_FROM_SECS(1000);

    /* The very end of a run: the last worker unregisters while the flow manager
     * is still writing flow records, so there is no packet thread left to take a
     * minimum of. The clock has to repeat what it last handed out. */
    memset(&th_v_ppt, 0, sizeof(th_v_ppt));
    memset(&th_v_mgmt, 0, sizeof(th_v_mgmt));
    th_v_ppt.type = TVT_PPT;
    th_v_mgmt.type = TVT_MGMT;
    strlcpy(th_v_ppt.name, "W#0t", sizeof(th_v_ppt.name));
    strlcpy(th_v_mgmt.name, "FM", sizeof(th_v_mgmt.name));
    int id_ppt = TmThreadsRegisterThread(&th_v_ppt, TVT_PPT);
    FAIL_IF(id_ppt <= 0);
    int id_mgmt = TmThreadsRegisterThread(&th_v_mgmt, TVT_MGMT);
    FAIL_IF(id_mgmt <= 0);
    /* the mgmt thread has to sit after the hole the worker leaves */
    FAIL_IF_NOT(id_ppt < id_mgmt);

    TmThreadsSetThreadTimestamp(id_ppt, base);
    struct timeval ts;
    TmThreadsGetMinimalTimestamp(&ts);
    FAIL_IF_NOT(ts.tv_sec == 1000);

    TmThreadsUnregisterThread(id_ppt);
    memset(&ts, 0, sizeof(ts));
    TmThreadsGetMinimalTimestamp(&ts);
    FAIL_IF_NOT(ts.tv_sec == 1000);

    TmThreadsUnregisterThread(id_mgmt);
    memset(&ts, 0, sizeof(ts));
    TmThreadsGetMinimalTimestamp(&ts);
    FAIL_IF_NOT(ts.tv_sec == 1000);

    /* do not leave the mark set for the tests that follow */
    TmThreadsInitThreadsTimestamp(nullts);
    PASS;
}

static int TmThreadsTestMinimalTimestamp08(void)
{
    ThreadVars th_v[2];
    SCTime_t nullts = SCTIME_INITIALIZER;
    int ids[2], reuse_id;

    /* A unix-socket session outlives each pcap it replays: the threads are torn
     * down and recreated into slots that still hold the clock fields of the
     * previous run, and while that is going on the store has holes in it. The
     * flow manager waits on TimeModeIsReady() before it prunes anything, so a
     * recycled slot must not look like a thread that has timed a packet, and a
     * hole must not hide the threads after it. */
    for (int i = 0; i < 2; i++) {
        memset(&th_v[i], 0, sizeof(th_v[i]));
        th_v[i].type = TVT_PPT;
        strlcpy(th_v[i].name, "W#0t", sizeof(th_v[i].name));
        ids[i] = TmThreadsRegisterThread(&th_v[i], TVT_PPT);
        FAIL_IF(ids[i] <= 0);
    }
    TmThreadsSetThreadTimestamp(ids[0], SCTIME_FROM_SECS(1000));
    FAIL_IF_NOT(TmThreadsTimeSubsysIsReady() == false);

    /* slot 0 freed, so the check has to look past the hole to the thread that
     * has timed nothing yet */
    TmThreadsUnregisterThread(ids[0]);
    FAIL_IF(TmThreadsTimeSubsysIsReady());

    TmThreadsSetThreadTimestamp(ids[1], SCTIME_FROM_SECS(1000));
    FAIL_IF_NOT(TmThreadsTimeSubsysIsReady());

    /* a thread taking slot 0 over has to start out as one that knows no time */
    reuse_id = TmThreadsRegisterThread(&th_v[0], TVT_PPT);
    FAIL_IF(reuse_id != ids[0]);
    FAIL_IF(TmThreadsTimeSubsysIsReady());

    /* the first packet of the new file anchors time for everyone again */
    TmThreadsInitThreadsTimestamp(SCTIME_FROM_SECS(2000));
    FAIL_IF_NOT(TmThreadsTimeSubsysIsReady());
    struct timeval ts;
    TmThreadsGetMinimalTimestamp(&ts);
    FAIL_IF(ts.tv_sec != 2000);

    TmThreadsUnregisterThread(reuse_id);
    TmThreadsUnregisterThread(ids[1]);
    TmThreadsInitThreadsTimestamp(nullts);
    PASS;
}

static void *TmThreadsTestClockReader(void *arg)
{
    const int iters = *(const int *)arg;
    for (int i = 0; i < iters; i++) {
        struct timeval ts;
        TmThreadsGetMinimalTimestamp(&ts);
    }
    return NULL;
}

/** The clock and the per-packet stamp walk the store without thread_store_lock,
 *  so the store has to outlive its readers: a slot that is unregistered is kept
 *  and handed to the next thread instead of being freed. Freeing it (as the
 *  store did while a run was still winding down) makes the reader below read
 *  freed memory. */
static int TmThreadsTestMinimalTimestamp09(void)
{
    ThreadVars th_v;
    SCTime_t nullts = SCTIME_INITIALIZER;
    const int reader_iters = 200000;
    int first_id;

    memset(&th_v, 0, sizeof(th_v));
    th_v.type = TVT_PPT;
    strlcpy(th_v.name, "W#0t", sizeof(th_v.name));

    first_id = TmThreadsRegisterThread(&th_v, TVT_PPT);
    FAIL_IF(first_id <= 0);
    TmThreadsUnregisterThread(first_id);

    pthread_t reader;
    if (pthread_create(&reader, NULL, TmThreadsTestClockReader, (void *)&reader_iters) != 0) {
        printf("reader thread failed to start\n");
        return 0;
    }
    for (int i = 0; i < 20000; i++) {
        const int id = TmThreadsRegisterThread(&th_v, TVT_PPT);
        if (id <= 0) {
            printf("register failed at iteration %d\n", i);
            pthread_join(reader, NULL);
            return 0;
        }
        TmThreadsSetThreadTimestamp(id, SCTIME_FROM_SECS(1000 + i));
        TmThreadsUnregisterThread(id);
    }
    pthread_join(reader, NULL);

    /* all slots are free again, so the next thread takes the first one over */
    const int reused = TmThreadsRegisterThread(&th_v, TVT_PPT);
    FAIL_IF(reused != first_id);
    TmThreadsUnregisterThread(reused);
    TmThreadsInitThreadsTimestamp(nullts);
    PASS;
}

typedef struct TmThreadsTestGrowCtx_ {
    SC_ATOMIC_DECLARE(int, started);
    SC_ATOMIC_DECLARE(int, stop);
} TmThreadsTestGrowCtx;

static void *TmThreadsTestGrowReader(void *arg)
{
    TmThreadsTestGrowCtx *ctx = arg;
    SC_ATOMIC_SET(ctx->started, 1);
    while (SC_ATOMIC_GET(ctx->stop) == 0) {
        struct timeval ts;
        TmThreadsGetMinimalTimestamp(&ts);
        (void)TmThreadsTimeSubsysIsReady();
    }
    return NULL;
}

/** Growth must not move the store under a lock-free reader either: the flow
 *  manager asks TmThreadsTimeSubsysIsReady() while the main thread is still
 *  registering threads at startup. One thread stays registered for the whole
 *  test so the store never empties: only growth can move it. */
static int TmThreadsTestMinimalTimestamp10(void)
{
    ThreadVars th_v;
    SCTime_t nullts = SCTIME_INITIALIZER;
    static int ids[32 * 12 + 1];
    const int nthreads = (int)ARRAY_SIZE(ids);
    TmThreadsTestGrowCtx ctx;
    bool reg_failed = false;

    memset(&th_v, 0, sizeof(th_v));
    th_v.type = TVT_PPT;
    strlcpy(th_v.name, "W#0g", sizeof(th_v.name));
    memset(ids, 0, sizeof(ids));
    SC_ATOMIC_INIT(ctx.started);
    SC_ATOMIC_INIT(ctx.stop);

    const int anchor = TmThreadsRegisterThread(&th_v, TVT_PPT);
    FAIL_IF(anchor <= 0);
    TmThreadsSetThreadTimestamp(anchor, SCTIME_FROM_SECS(1000));

    pthread_t reader;
    if (pthread_create(&reader, NULL, TmThreadsTestGrowReader, &ctx) != 0) {
        TmThreadsUnregisterThread(anchor);
        FAIL;
    }
    while (SC_ATOMIC_GET(ctx.started) == 0) {
    }
    for (int i = 0; i < nthreads; i++) {
        ids[i] = TmThreadsRegisterThread(&th_v, TVT_PPT);
        if (ids[i] <= 0) {
            reg_failed = true;
            break;
        }
        TmThreadsSetThreadTimestamp(ids[i], SCTIME_FROM_SECS(1000 + i));
    }
    SC_ATOMIC_SET(ctx.stop, 1);
    pthread_join(reader, NULL);

    for (int i = 0; i < nthreads; i++) {
        if (ids[i] > 0)
            TmThreadsUnregisterThread(ids[i]);
    }
    TmThreadsUnregisterThread(anchor);
    TmThreadsInitThreadsTimestamp(nullts);
    FAIL_IF(reg_failed);
    PASS;
}

typedef struct TmThreadsTestHoldCtx_ {
    Thread *t;
    SC_ATOMIC_DECLARE(int, held);
    SC_ATOMIC_DECLARE(int, released);
} TmThreadsTestHoldCtx;

static void *TmThreadsTestSlotHolder(void *arg)
{
    TmThreadsTestHoldCtx *ctx = arg;
    /* what the second pass of TmThreadsGetMinimalTimestamp() does with a slot
     * it saw in use */
    SCSpinLock(&ctx->t->spin);
    SC_ATOMIC_SET(ctx->held, 1);
    SleepUsec(200 * 1000);
    SC_ATOMIC_SET(ctx->released, 1);
    SCSpinUnlock(&ctx->t->spin);
    return NULL;
}

/** A lock-free reader can hold a slot's lock while the slot changes owner, so
 *  registration must wait for it instead of re-initialising the lock. */
static int TmThreadsTestMinimalTimestamp11(void)
{
    ThreadVars th_v;
    TmThreadsTestHoldCtx ctx;

    memset(&th_v, 0, sizeof(th_v));
    th_v.type = TVT_PPT;
    strlcpy(th_v.name, "W#0h", sizeof(th_v.name));
    memset(&ctx, 0, sizeof(ctx));
    SC_ATOMIC_INIT(ctx.held);
    SC_ATOMIC_INIT(ctx.released);

    const int id = TmThreadsRegisterThread(&th_v, TVT_PPT);
    FAIL_IF(id <= 0);
    Threads *store = SC_ATOMIC_GET(thread_store);
    FAIL_IF(store == NULL || (size_t)id > store->size);
    ctx.t = store->slots[id - 1];

    pthread_t holder;
    FAIL_IF(pthread_create(&holder, NULL, TmThreadsTestSlotHolder, &ctx) != 0);
    while (SC_ATOMIC_GET(ctx.held) == 0) {
    }
    /* the slot changes owner while the reader still holds its lock */
    TmThreadsUnregisterThread(id);
    const int reused = TmThreadsRegisterThread(&th_v, TVT_PPT);
    /* registration takes the slot lock, so it can only return once the
     * reader has let go of it */
    const int released = SC_ATOMIC_GET(ctx.released);
    pthread_join(holder, NULL);
    TmThreadsUnregisterThread(reused);
    FAIL_IF(reused != id);
    FAIL_IF(released == 0);
    PASS;
}

void TmThreadsRegisterTests(void)
{
    UtRegisterTest("TmThreadsTestWaitForUnpause01", TmThreadsTestWaitForUnpause01);
    UtRegisterTest("TmThreadsTestWaitForUnpause02", TmThreadsTestWaitForUnpause02);
    UtRegisterTest("TmThreadsTestMinimalTimestamp01", TmThreadsTestMinimalTimestamp01);
    UtRegisterTest("TmThreadsTestMinimalTimestamp02", TmThreadsTestMinimalTimestamp02);
    UtRegisterTest("TmThreadsTestMinimalTimestamp03", TmThreadsTestMinimalTimestamp03);
    UtRegisterTest("TmThreadsTestMinimalTimestamp04", TmThreadsTestMinimalTimestamp04);
    UtRegisterTest("TmThreadsTestMinimalTimestamp05", TmThreadsTestMinimalTimestamp05);
    UtRegisterTest("TmThreadsTestMinimalTimestamp06", TmThreadsTestMinimalTimestamp06);
    UtRegisterTest("TmThreadsTestMinimalTimestamp07", TmThreadsTestMinimalTimestamp07);
    UtRegisterTest("TmThreadsTestMinimalTimestamp08", TmThreadsTestMinimalTimestamp08);
    UtRegisterTest("TmThreadsTestMinimalTimestamp09", TmThreadsTestMinimalTimestamp09);
    UtRegisterTest("TmThreadsTestMinimalTimestamp10", TmThreadsTestMinimalTimestamp10);
    UtRegisterTest("TmThreadsTestMinimalTimestamp11", TmThreadsTestMinimalTimestamp11);
}

#endif /* UNITTESTS */
