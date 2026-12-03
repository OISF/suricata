/* Copyright (C) 2011-2022 Open Information Security Foundation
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
 *  \defgroup afxdppacket AF_XDP running mode
 *
 *  @{
 */

/**
 * \file
 *
 * \author Richard McConnell <richard_mcconnell@rapid7.com>
 *
 * AF_XDP socket acquisition support
 *
 */
#define SC_PCAP_DONT_INCLUDE_PCAP_H 1
#include "suricata-common.h"
#include "suricata.h"
#include "decode.h"
#include "packet-queue.h"
#include "packet.h"
#include "threads.h"
#include "threadvars.h"
#include "tm-queuehandlers.h"
#include "tm-modules.h"
#include "tm-threads.h"
#include "conf.h"
#include "util-cpu.h"
#include "util-datalink.h"
#include "util-debug.h"
#include "util-device-private.h"
#include "util-ebpf.h"
#include "util-error.h"
#include "util-privs.h"
#include "util-checksum.h"
#include "util-ioctl.h"
#include "util-host-info.h"
#include "util-sysfs.h"
#include "tmqh-packetpool.h"
#include "source-af-xdp.h"
#include "runmodes.h"
#include "flow-storage.h"
#include "util-validate.h"
#include "action-globals.h"

#ifdef HAVE_AF_XDP
#include <net/if.h>
#include <bpf/libbpf.h>
#include <xdp/xsk.h>
#include <xdp/libxdp.h>
#endif

#if HAVE_LINUX_IF_ETHER_H
#include <linux/if_ether.h>
#endif

#ifndef HAVE_AF_XDP

TmEcode NoAFXDPSupportExit(ThreadVars *, const void *, void **);

void TmModuleReceiveAFXDPRegister(void)
{
    tmm_modules[TMM_RECEIVEAFXDP].name = "ReceiveAFXDP";
    tmm_modules[TMM_RECEIVEAFXDP].ThreadInit = NoAFXDPSupportExit;
    tmm_modules[TMM_RECEIVEAFXDP].Func = NULL;
    tmm_modules[TMM_RECEIVEAFXDP].ThreadExitPrintStats = NULL;
    tmm_modules[TMM_RECEIVEAFXDP].ThreadDeinit = NULL;
    tmm_modules[TMM_RECEIVEAFXDP].cap_flags = 0;
    tmm_modules[TMM_RECEIVEAFXDP].flags = TM_FLAG_RECEIVE_TM;
}

/**
 * \brief Registration Function for DecodeAFXDP.
 */
void TmModuleDecodeAFXDPRegister(void)
{
    tmm_modules[TMM_DECODEAFXDP].name = "DecodeAFXDP";
    tmm_modules[TMM_DECODEAFXDP].ThreadInit = NoAFXDPSupportExit;
    tmm_modules[TMM_DECODEAFXDP].Func = NULL;
    tmm_modules[TMM_DECODEAFXDP].ThreadExitPrintStats = NULL;
    tmm_modules[TMM_DECODEAFXDP].ThreadDeinit = NULL;
    tmm_modules[TMM_DECODEAFXDP].cap_flags = 0;
    tmm_modules[TMM_DECODEAFXDP].flags = TM_FLAG_DECODE_TM;
}

/**
 * \brief this function prints an error message and exits.
 */
TmEcode NoAFXDPSupportExit(ThreadVars *tv, const void *initdata, void **data)
{
    SCLogError("Error creating thread %s: you do not have "
               "support for AF_XDP enabled, on Linux host please recompile "
               "with --enable-af-xdp",
            tv->name);
    exit(EXIT_FAILURE);
}

#else /* We have AF_XDP support */

#define POLL_TIMEOUT      100
/* tx descriptors batched before a ring submit. The UMEM geometry is no longer
 * compile-time: umem-frames/frame-size are config, mirrored per thread into
 * ptv->{frame_size,num_frames_rx,num_frames_tx,tx_max_len}. For IPS the upper
 * half of the UMEM is the verdict pool, the lower half stays in the fill ring. */
#define TX_BATCH          16
#define RECONNECT_TIMEOUT 500000

/* Interface state */
enum state { AFXDP_STATE_DOWN, AFXDP_STATE_UP };

struct XskInitProtect {
    /* serialises xsk_socket__create() across threads */
    SCMutex socket_protect;
} xsk_protect;

struct UmemInfo {
    void *buf;
    struct xsk_umem *umem;
    struct xsk_ring_prod fq;
    struct xsk_ring_cons cq;
    struct xsk_umem_config cfg;
    int mmap_alignment_flag;
    uint64_t mem_bytes;
    /* size of the mapping, >= mem_bytes: a MAP_HUGETLB mapping is rounded up
     * to the hugepage size by the kernel and has to be unmapped as such */
    uint64_t mmap_bytes;
};

struct QueueAssignment {
    uint32_t queue_num;
};

/* UMEM frame index free list; guarded by ptv->lock */
typedef struct AFXDPFreeList_ {
    uint32_t *idx;
    uint32_t head;
    uint32_t tail;
    uint32_t cap_mask; /* power of two - 1 */
} AFXDPFreeList;

static bool AFXDPFreeListPop(AFXDPFreeList *fl, uint32_t *i);

struct XskSockInfo {
    struct xsk_ring_cons rx;
    /* verdict tx ring: created and used only in IPS copy-mode; capture-only
     * sockets bind with a NULL tx ring (af-xdp needs no tx path in IDS) */
    struct xsk_ring_prod tx;
    struct xsk_socket *xsk;

    /* Queue assignment structure */
    struct QueueAssignment queue;

    /* Configuration items */
    struct xsk_socket_config cfg;
    bool enable_busy_poll;
    uint32_t busy_poll_time;
    uint32_t busy_poll_budget;

    struct pollfd fd;
};

/**
 * \brief Structure to hold thread specific variables.
 */
typedef struct AFXDPThreadVars_ {
    ThreadVars *tv;
    TmSlot *slot;
    LiveDevice *livedev;

    /* thread specific socket */
    int promisc;
    int threads;

    char iface[AFXDP_IFACE_NAME_LENGTH];
    uint32_t ifindex;

    /* AF_XDP structure */
    struct UmemInfo umem;
    struct XskSockInfo xsk;
    uint32_t gro_flush_timeout;
    uint32_t napi_defer_hard_irqs;
    uint32_t prog_id;

    /* Handle state */
    uint8_t afxdp_state;

    /* Stats parameters */
    uint64_t pkts;
    uint64_t bytes;
    /* last kernel counter values, for the delta to add: they restart at 0
     * when the socket is reopened */
    uint64_t kernel_drops;
    uint64_t kernel_rx_dropped;
    uint64_t kernel_rx_invalid_descs;
    uint64_t kernel_rx_ring_full;
    uint64_t kernel_fill_ring_empty;
    StatsCounterId capture_afxdp_packets;
    StatsCounterId capture_kernel_drops;
    StatsCounterId capture_afxdp_poll;
    StatsCounterId capture_afxdp_poll_timeout;
    StatsCounterId capture_afxdp_poll_failed;
    StatsCounterId capture_afxdp_empty_reads;
    StatsCounterId capture_afxdp_failed_reads;
    StatsCounterId capture_afxdp_acquire_pkt_failed;
    StatsCounterId capture_afxdp_rx_dropped;
    StatsCounterId capture_afxdp_rx_invalid_descs;
    StatsCounterId capture_afxdp_rx_ring_full;
    StatsCounterId capture_afxdp_fill_ring_empty;

    /* UMEM geometry, per thread: the config's frame counts/size replace the
     * old compile-time NUM_FRAMES/FRAME_SIZE macros, so every user of the
     * split pools reads these instead. */
    uint32_t frame_size;
    uint32_t frame_headroom;
    /* IPS: the upper half of the UMEM is the verdict (tx) pool */
    uint32_t num_frames_rx;
    uint32_t num_frames_tx;
    /* max payload a tx frame can carry: frame minus headroom */
    uint32_t tx_max_len;

    /* IPS verdict state */
    enum AFXDPCopyMode copy_mode;
    StatsCounterId capture_afxdp_tx_published;
    StatsCounterId capture_afxdp_tx_completions;
    StatsCounterId capture_afxdp_tx_dropped;
    StatsCounterId capture_afxdp_fill_short;
    StatsCounterId capture_afxdp_tx_peer_published;
    StatsCounterId capture_afxdp_tx_peer_dropped;
    /* guards tx ring, cq reclaim and both free lists */
    SCMutex lock;
    AFXDPFreeList rx_free;
    AFXDPFreeList tx_free;
    uint32_t tx_pending; /* reserved but unsubmitted tx descriptors */
    /* byte offset of data within a umem frame (aligned headroom vs 0) */
    uint32_t tx_data_off;
    /* cross-port verdict egress: peer thread vars (same queue number),
     * resolved from the global registry */
    char copy_iface[AFXDP_IFACE_NAME_LENGTH];
    struct AFXDPThreadVars_ *peer_ptv;
    bool peer_warned;
    /* this thread counted in the registry pending counter */
    bool peer_pending;
    /* time-gated peer resolution: ~1 attempt/s for 10 s */
    time_t peer_last_try;
    uint8_t peer_tries;
} AFXDPThreadVars;

#define AFXDP_PEER_REG_MAX 256

/* cross-port verdict tx: (device, queue) -> thread vars registry, used to
 * resolve the copy-iface peer of a thread. Sized from the configured
 * thread counts; pending counts copy-iface threads without a resolved peer. */
struct AFXDPPeerReg {
    SCMutex protect;
    struct {
        char dev[AFXDP_IFACE_NAME_LENGTH];
        uint32_t queue;
        AFXDPThreadVars *ptv;
    } reg[AFXDP_PEER_REG_MAX];
    uint32_t reg_count;
    uint32_t capacity;
    uint32_t pending;
};
static struct AFXDPPeerReg afxdp_peer_reg;

static void AFXDPIPSSetupAllFrames(AFXDPThreadVars *ptv);

static TmEcode ReceiveAFXDPThreadInit(ThreadVars *, const void *, void **);
static void ReceiveAFXDPThreadExitStats(ThreadVars *, void *);
static TmEcode ReceiveAFXDPThreadDeinit(ThreadVars *, void *);
static TmEcode ReceiveAFXDPLoop(ThreadVars *tv, void *data, void *slot);

static void AFXDPDetectHugepageSize(void);

static TmEcode DecodeAFXDPThreadInit(ThreadVars *, const void *, void **);
static TmEcode DecodeAFXDPThreadDeinit(ThreadVars *tv, void *data);
static TmEcode DecodeAFXDP(ThreadVars *, Packet *, void *);

/**
 * \brief Registration Function for RecieveAFXDP.
 * \todo Unit tests are needed for this module.
 */
void TmModuleReceiveAFXDPRegister(void)
{
    tmm_modules[TMM_RECEIVEAFXDP].name = "ReceiveAFXDP";
    tmm_modules[TMM_RECEIVEAFXDP].ThreadInit = ReceiveAFXDPThreadInit;
    tmm_modules[TMM_RECEIVEAFXDP].Func = NULL;
    tmm_modules[TMM_RECEIVEAFXDP].PktAcqLoop = ReceiveAFXDPLoop;
    tmm_modules[TMM_RECEIVEAFXDP].PktAcqBreakLoop = NULL;
    tmm_modules[TMM_RECEIVEAFXDP].ThreadExitPrintStats = ReceiveAFXDPThreadExitStats;
    tmm_modules[TMM_RECEIVEAFXDP].ThreadDeinit = ReceiveAFXDPThreadDeinit;
    tmm_modules[TMM_RECEIVEAFXDP].cap_flags = SC_CAP_NET_RAW;
    tmm_modules[TMM_RECEIVEAFXDP].flags = TM_FLAG_RECEIVE_TM;
}

/**
 * \brief Registration Function for DecodeAFXDP.
 * \todo Unit tests are needed for this module.
 */
void TmModuleDecodeAFXDPRegister(void)
{
    tmm_modules[TMM_DECODEAFXDP].name = "DecodeAFXDP";
    tmm_modules[TMM_DECODEAFXDP].ThreadInit = DecodeAFXDPThreadInit;
    tmm_modules[TMM_DECODEAFXDP].Func = DecodeAFXDP;
    tmm_modules[TMM_DECODEAFXDP].ThreadExitPrintStats = NULL;
    tmm_modules[TMM_DECODEAFXDP].ThreadDeinit = DecodeAFXDPThreadDeinit;
    tmm_modules[TMM_DECODEAFXDP].cap_flags = 0;
    tmm_modules[TMM_DECODEAFXDP].flags = TM_FLAG_DECODE_TM;
}

/**
 * \brief add the delta of a kernel counter to a stats counter.
 * The kernel counters restart at 0 when the socket is reopened, so a value
 * below the previous one is a restart, not a negative delta.
 */
static inline uint64_t AFXDPKernelCounterDelta(
        AFXDPThreadVars *ptv, StatsCounterId id, uint64_t *prev, uint64_t value)
{
    if (value < *prev) {
        *prev = 0;
    }
    const uint64_t delta = value - *prev;
    StatsCounterAddI64(&ptv->tv->stats, id, delta);
    *prev = value;
    return delta;
}

static inline void AFXDPDumpCounters(AFXDPThreadVars *ptv)
{
    /* kernels before 5.9 report only the first three counters and shorten len,
     * so start from zero: what the kernel did not report stays 0 */
    struct xdp_statistics stats = { 0 };
    socklen_t len = sizeof(struct xdp_statistics);
    int fd = xsk_socket__fd(ptv->xsk.xsk);

    if (getsockopt(fd, SOL_XDP, XDP_STATISTICS, &stats, &len) >= 0) {
        const uint64_t rx_dropped = stats.rx_dropped + stats.rx_invalid_descs + stats.rx_ring_full;

        const uint64_t kernel_drop_delta = AFXDPKernelCounterDelta(
                ptv, ptv->capture_kernel_drops, &ptv->kernel_drops, rx_dropped);
        StatsCounterAddI64(&ptv->tv->stats, ptv->capture_afxdp_packets, ptv->pkts);

        AFXDPKernelCounterDelta(
                ptv, ptv->capture_afxdp_rx_dropped, &ptv->kernel_rx_dropped, stats.rx_dropped);
        AFXDPKernelCounterDelta(ptv, ptv->capture_afxdp_rx_invalid_descs,
                &ptv->kernel_rx_invalid_descs, stats.rx_invalid_descs);
        AFXDPKernelCounterDelta(ptv, ptv->capture_afxdp_rx_ring_full, &ptv->kernel_rx_ring_full,
                stats.rx_ring_full);
        AFXDPKernelCounterDelta(ptv, ptv->capture_afxdp_fill_ring_empty,
                &ptv->kernel_fill_ring_empty, stats.rx_fill_ring_empty_descs);

        /* every thread adds its own delta: a set would leave only one queue's
         * count in the device total */
        (void)SC_ATOMIC_ADD(ptv->livedev->drop, kernel_drop_delta);
        (void)SC_ATOMIC_ADD(ptv->livedev->pkts, ptv->pkts);

        SCLogDebug("(%s) Kernel: Packets %" PRIu64 ", bytes %" PRIu64 ", dropped %" PRIu64
                   " (rx_dropped %" PRIu64 ", rx_ring_full %" PRIu64 ", fill_ring_empty %" PRIu64
                   ", rx_invalid_descs %" PRIu64 ")",
                ptv->tv->name,
                StatsCounterGetLocalValue(&ptv->tv->stats, ptv->capture_afxdp_packets), ptv->bytes,
                StatsCounterGetLocalValue(&ptv->tv->stats, ptv->capture_kernel_drops),
                (uint64_t)stats.rx_dropped, (uint64_t)stats.rx_ring_full,
                (uint64_t)stats.rx_fill_ring_empty_descs, (uint64_t)stats.rx_invalid_descs);

        ptv->pkts = 0;
    }
}

/**
 * \brief Init function for socket creation.
 *
 * Initialise the mutex that serialises xsk_socket__create() and the
 * cross-port peer registry.
 */
TmEcode AFXDPQueueProtectionInit(void)
{
    SCEnter();

    AFXDPDetectHugepageSize();
    SCMutexInit(&xsk_protect.socket_protect, NULL);
    SCMutexInit(&afxdp_peer_reg.protect, NULL);
    afxdp_peer_reg.reg_count = 0;
    afxdp_peer_reg.capacity = 0;
    afxdp_peer_reg.pending = 0;
    SCReturnInt(TM_ECODE_OK);
}

void AFXDPCrossPortRegistrySize(uint32_t capacity)
{
    SCMutexLock(&afxdp_peer_reg.protect);
    if (capacity > AFXDP_PEER_REG_MAX) {
        capacity = AFXDP_PEER_REG_MAX;
    }
    if (capacity > afxdp_peer_reg.capacity) {
        afxdp_peer_reg.capacity = capacity;
    }
    SCMutexUnlock(&afxdp_peer_reg.protect);
}

bool AFXDPCrossPortPeersPending(void)
{
    bool pending;
    SCMutexLock(&afxdp_peer_reg.protect);
    pending = afxdp_peer_reg.pending > 0;
    SCMutexUnlock(&afxdp_peer_reg.protect);
    return pending;
}

static void AFXDPAllThreadsRunning(AFXDPThreadVars *ptv)
{
    SCMutexLock(&xsk_protect.socket_protect);
    if ((ptv->threads - 1) == (int)ptv->xsk.queue.queue_num) {
        SCLogDebug("All AF_XDP capture threads are running.");
    }
    SCMutexUnlock(&xsk_protect.socket_protect);
}

/* Default hugepage size, set before the threads start. A MAP_HUGETLB mapping
 * is rounded up to it by the kernel, so munmap() needs the rounded size. */
static uint64_t afxdp_hugepage_size;

static void AFXDPDetectHugepageSize(void)
{
    afxdp_hugepage_size = 2 * 1024 * 1024;

    FILE *fp = fopen("/proc/meminfo", "r");
    if (fp == NULL) {
        return;
    }
    char line[128];
    while (fgets(line, sizeof(line), fp) != NULL) {
        uint64_t kb = 0;
        if (sscanf(line, "Hugepagesize: %" SCNu64 " kB", &kb) == 1 && kb > 0) {
            afxdp_hugepage_size = kb * 1024;
            break;
        }
    }
    fclose(fp);
}

static TmEcode AcquireBuffer(AFXDPThreadVars *ptv)
{
    int mmap_flags = MAP_PRIVATE | MAP_ANONYMOUS | ptv->umem.mmap_alignment_flag;

    ptv->umem.mmap_bytes = ptv->umem.mem_bytes;
    if (ptv->umem.mmap_alignment_flag == MAP_HUGETLB) {
        const uint64_t hpage = afxdp_hugepage_size > 0 ? afxdp_hugepage_size : 2 * 1024 * 1024;
        ptv->umem.mmap_bytes = (ptv->umem.mem_bytes + hpage - 1) / hpage * hpage;
    }

    ptv->umem.buf = mmap(NULL, ptv->umem.mmap_bytes, PROT_READ | PROT_WRITE, mmap_flags, -1, 0);
    if (ptv->umem.buf == MAP_FAILED) {
        SCLogError("mmap: failed to acquire %" PRIu64 " bytes%s: %s", ptv->umem.mmap_bytes,
                ptv->umem.mmap_alignment_flag == MAP_HUGETLB
                        ? " of hugepage memory (see HugePages_Free in /proc/meminfo)"
                        : "",
                strerror(errno));
        SCReturnInt(TM_ECODE_FAILED);
    }

    SCReturnInt(TM_ECODE_OK);
}

static TmEcode ConfigureXSKUmem(AFXDPThreadVars *ptv)
{
    if (xsk_umem__create(&ptv->umem.umem, ptv->umem.buf, ptv->umem.mem_bytes, &ptv->umem.fq,
                &ptv->umem.cq, &ptv->umem.cfg)) {
        SCLogError("failed to create umem: %s", strerror(errno));
        SCReturnInt(TM_ECODE_FAILED);
    }

    SCReturnInt(TM_ECODE_OK);
}

static TmEcode InitFillRing(AFXDPThreadVars *ptv, const uint32_t cnt)
{
    uint32_t idx_fq = 0;

    uint32_t ret = xsk_ring_prod__reserve(&ptv->umem.fq, cnt, &idx_fq);
    if (ret != cnt) {
        SCLogError("Failed to initialise the fill ring.");
        SCReturnInt(TM_ECODE_FAILED);
    }

    for (uint32_t i = 0; i < cnt; i++) {
        if (ptv->copy_mode == AFXDP_COPY_MODE_IPS) {
            /* IPS: post only rx-pool frames, and post the ones the free list
             * owns, so the tx half never reaches the kernel */
            uint32_t fidx = 0;
            if (!AFXDPFreeListPop(&ptv->rx_free, &fidx)) {
                SCLogError("IPS: not enough umem frames to initialise the fill ring");
                SCReturnInt(TM_ECODE_FAILED);
            }
            *xsk_ring_prod__fill_addr(&ptv->umem.fq, idx_fq + i) = (uint64_t)fidx * ptv->frame_size;
        } else {
            *xsk_ring_prod__fill_addr(&ptv->umem.fq, idx_fq++) = (uint64_t)i * ptv->frame_size;
        }
    }

    xsk_ring_prod__submit(&ptv->umem.fq, cnt);
    SCReturnInt(TM_ECODE_OK);
}

/**
 * \brief Linux knobs are tuned to enable a NAPI polling context
 *
 * \param tv pointer to AFXDPThreadVars
 */
static TmEcode WriteLinuxTunables(AFXDPThreadVars *ptv)
{
    char fname[SYSFS_MAX_FILENAME_SIZE];
    char ifname[IF_NAMESIZE];

    /* The configured interface may be an alternative name (e.g. "mon0"), but
     * sysfs only exposes a directory for the real netdev name. */
    if (if_indextoname(ptv->ifindex, ifname) == NULL) {
        SCLogError("Could not resolve interface name for %s (ifindex %u): %s", ptv->iface,
                ptv->ifindex, strerror(errno));
        SCReturnInt(TM_ECODE_FAILED);
    }

    if (snprintf(fname, SYSFS_MAX_FILENAME_SIZE, "class/net/%s/gro_flush_timeout", ifname) < 0) {
        SCReturnInt(TM_ECODE_FAILED);
    }

    if (SysFsWriteValue(fname, ptv->gro_flush_timeout) != TM_ECODE_OK) {
        SCReturnInt(TM_ECODE_FAILED);
    }

    if (snprintf(fname, SYSFS_MAX_FILENAME_SIZE, "class/net/%s/napi_defer_hard_irqs", ifname) < 0) {
        SCReturnInt(TM_ECODE_FAILED);
    }

    if (SysFsWriteValue(fname, ptv->napi_defer_hard_irqs) != TM_ECODE_OK) {
        SCReturnInt(TM_ECODE_FAILED);
    }

    SCReturnInt(TM_ECODE_OK);
}

static TmEcode ConfigureBusyPolling(AFXDPThreadVars *ptv)
{
    if (!ptv->xsk.enable_busy_poll) {
        SCReturnInt(TM_ECODE_OK);
    }

    /* Kernel version must be >= 5.11 to avail of SO_PREFER_BUSY_POLL
     * see linux commit: 7fd3253a7de6a317a0683f83739479fb880bffc8
     */
    if (!SCKernelVersionIsAtLeast(5, 11)) {
        SCLogWarning("Kernel version older than required: v5.11,"
                     " upgrade kernel version to use 'enable-busy-poll' option.");
        SCReturnInt(TM_ECODE_FAILED);
    }

#if defined SO_PREFER_BUSY_POLL && defined SO_BUSY_POLL && defined SO_BUSY_POLL_BUDGET
    const int fd = xsk_socket__fd(ptv->xsk.xsk);
    int sock_opt = 1;

    if (WriteLinuxTunables(ptv) != TM_ECODE_OK) {
        SCReturnInt(TM_ECODE_FAILED);
    }

    if (setsockopt(fd, SOL_SOCKET, SO_PREFER_BUSY_POLL, (void *)&sock_opt, sizeof(sock_opt)) < 0) {
        SCReturnInt(TM_ECODE_FAILED);
    }

    sock_opt = ptv->xsk.busy_poll_time;
    if (setsockopt(fd, SOL_SOCKET, SO_BUSY_POLL, (void *)&sock_opt, sizeof(sock_opt)) < 0) {
        SCReturnInt(TM_ECODE_FAILED);
    }

    sock_opt = ptv->xsk.busy_poll_budget;
    if (setsockopt(fd, SOL_SOCKET, SO_BUSY_POLL_BUDGET, (void *)&sock_opt, sizeof(sock_opt)) < 0) {
        SCReturnInt(TM_ECODE_FAILED);
    }

    SCReturnInt(TM_ECODE_OK);
#else
    SCLogWarning(
            "Kernel does not support busy poll, upgrade kernel or disable \"enable-busy-poll\".");
    SCReturnInt(TM_ECODE_FAILED);
#endif
}

static void AFXDPSwitchState(AFXDPThreadVars *ptv, int state)
{
    ptv->afxdp_state = (uint8_t)state;
}

static TmEcode OpenXSKSocket(AFXDPThreadVars *ptv)
{
    int ret;

    SCMutexLock(&xsk_protect.socket_protect);

    if ((ret = xsk_socket__create(&ptv->xsk.xsk, ptv->livedev->dev, ptv->xsk.queue.queue_num,
                 ptv->umem.umem, &ptv->xsk.rx,
                 ptv->copy_mode == AFXDP_COPY_MODE_IPS ? &ptv->xsk.tx : NULL, &ptv->xsk.cfg))) {
        SCLogError("Failed to create socket: %s", strerror(-ret));
        SCMutexUnlock(&xsk_protect.socket_protect);
        SCReturnInt(TM_ECODE_FAILED);
    }
    SCLogDebug("bind to %s on queue %u", ptv->iface, ptv->xsk.queue.queue_num);

    /* For polling and socket options */
    ptv->xsk.fd.fd = xsk_socket__fd(ptv->xsk.xsk);
    ptv->xsk.fd.events = POLLIN;

    SCMutexUnlock(&xsk_protect.socket_protect);
    SCReturnInt(TM_ECODE_OK);
}

static void AFXDPCloseSocket(AFXDPThreadVars *ptv)
{
    if (ptv->xsk.xsk) {
        xsk_socket__delete(ptv->xsk.xsk);
        ptv->xsk.xsk = NULL;
    }

    if (ptv->umem.umem) {
        xsk_umem__delete(ptv->umem.umem);
        ptv->umem.umem = NULL;
    }

    memset(&ptv->umem.fq, 0, sizeof(struct xsk_ring_prod));
    memset(&ptv->umem.cq, 0, sizeof(struct xsk_ring_cons));
    memset(&ptv->xsk.tx, 0, sizeof(struct xsk_ring_prod));
}

static TmEcode AFXDPSocketCreation(AFXDPThreadVars *ptv)
{
    if (ConfigureXSKUmem(ptv) != TM_ECODE_OK) {
        SCReturnInt(TM_ECODE_FAILED);
    }

    /* IPS keeps the upper half of the UMEM for verdict frames, so only the rx
     * pool goes into the fill ring; capture-only posts the whole UMEM. */
    if (InitFillRing(ptv, ptv->copy_mode == AFXDP_COPY_MODE_IPS
                                  ? ptv->num_frames_rx
                                  : ptv->umem.cfg.fill_size) != TM_ECODE_OK) {
        SCReturnInt(TM_ECODE_FAILED);
    }

    /* Open AF_XDP socket */
    if (OpenXSKSocket(ptv) != TM_ECODE_OK) {
        SCReturnInt(TM_ECODE_FAILED);
    }

    if (ConfigureBusyPolling(ptv) != TM_ECODE_OK) {
        if (ptv->copy_mode == AFXDP_COPY_MODE_IPS) {
            /* the verdict path wakes the socket through the busy-poll recv; on
             * kernels without it the empty-read wakeup fails and the loop
             * reopens the socket in a spin */
            SCLogError("%s: copy-mode ips requires busy polling (kernel 5.11+)", ptv->iface);
            SCReturnInt(TM_ECODE_FAILED);
        }
        SCLogWarning("Failed to configure busy polling"
                     " performance may be reduced.");
    }

    /* Has the eBPF program successfully bound? */
#ifdef HAVE_BPF_XDP_QUERY_ID
    if (bpf_xdp_query_id(ptv->ifindex, ptv->xsk.cfg.xdp_flags, &ptv->prog_id)) {
        SCLogError("Failed to attach eBPF program to interface: %s", ptv->livedev->dev);
        SCReturnInt(TM_ECODE_FAILED);
    }
#else
    if (bpf_get_link_xdp_id(ptv->ifindex, &ptv->prog_id, ptv->xsk.cfg.xdp_flags)) {
        SCLogError("Failed to attach eBPF program to interface: %s", ptv->livedev->dev);
        SCReturnInt(TM_ECODE_FAILED);
    }
#endif

    /* Publish the new rings before flipping the state, under ptv->lock:
     * cross-port publishers read afxdp_state and the tx ring under that
     * lock, so the ring pointers must be visible before the state change. */
    SCMutexLock(&ptv->lock);
    AFXDPSwitchState(ptv, AFXDP_STATE_UP);
    SCMutexUnlock(&ptv->lock);

    SCReturnInt(TM_ECODE_OK);
}

/**
 * \brief Try to reopen AF_XDP socket
 *
 * \retval: TM_ECODE_OK in case of success
 * TM_ECODE_FAILED if error occurs or a condition is not met.
 */
static TmEcode AFXDPTryReopen(AFXDPThreadVars *ptv)
{
    /* close + pool rebuild under ptv->lock: cross-port publishers take the
     * same lock and check afxdp_state, so they never reserve on a ring
     * that is being torn down or use a half-rebuilt pool. */
    SCMutexLock(&ptv->lock);
    AFXDPCloseSocket(ptv);
    /* the kernel counters restart with the new socket */
    ptv->kernel_drops = 0;
    ptv->kernel_rx_dropped = 0;
    ptv->kernel_rx_invalid_descs = 0;
    ptv->kernel_rx_ring_full = 0;
    ptv->kernel_fill_ring_empty = 0;
    if (ptv->copy_mode == AFXDP_COPY_MODE_IPS) {
        /* The umem is recreated: every frame is free again and the old
         * tx ring's pending descriptors are gone. */
        ptv->tx_pending = 0;
        AFXDPIPSSetupAllFrames(ptv);
    }
    SCMutexUnlock(&ptv->lock);
    usleep(RECONNECT_TIMEOUT);

    int if_flags = GetIfaceFlags(ptv->iface);
    if (if_flags == -1) {
        SCLogDebug("Couldn't get flags for interface '%s'", ptv->iface);
        goto sock_err;
    } else if ((if_flags & (IFF_UP | IFF_RUNNING)) == 0) {
        SCLogDebug("Interface '%s' is down", ptv->iface);
        goto sock_err;
    }

    if (AFXDPSocketCreation(ptv) != TM_ECODE_OK) {
        SCReturnInt(TM_ECODE_FAILED);
    }

    SCLogInfo("Interface '%s' is back", ptv->iface);
    SCReturnInt(TM_ECODE_OK);

sock_err:
    SCReturnInt(TM_ECODE_FAILED);
}

/**
 * \brief IPS verdict state helpers.
 * The release hook runs in worker threads while the capture thread owns
 * the fill ring, so tx ring, completion reclaim and free lists share one
 * spinlock. Critical sections are a handful of ring word writes.
 */
static inline void AFXDPFreeListSetup(AFXDPFreeList *fl, uint32_t *idx, uint32_t cap_mask)
{
    fl->idx = idx;
    fl->head = 0;
    fl->tail = 0;
    fl->cap_mask = cap_mask;
}

static inline bool AFXDPFreeListPush(AFXDPFreeList *fl, uint32_t i)
{
    if ((fl->tail - fl->head) > fl->cap_mask) {
        return false;
    }
    fl->idx[fl->tail++ & fl->cap_mask] = i;
    return true;
}

static inline bool AFXDPFreeListPop(AFXDPFreeList *fl, uint32_t *i)
{
    if (fl->head == fl->tail) {
        return false;
    }
    *i = fl->idx[fl->head++ & fl->cap_mask];
    return true;
}

/**
 * \brief reset both free lists and make every frame free again.
 * Called at init and after a socket reopen (the umem is recreated, so
 * in-flight frames are gone). Caller holds ptv->lock.
 */
static void AFXDPIPSSetupAllFrames(AFXDPThreadVars *ptv)
{
    AFXDPFreeListSetup(&ptv->rx_free, ptv->rx_free.idx, ptv->num_frames_rx * 2 - 1);
    AFXDPFreeListSetup(&ptv->tx_free, ptv->tx_free.idx, ptv->num_frames_tx * 2 - 1);
    for (uint32_t i = 0; i < ptv->num_frames_rx; i++) {
        AFXDPFreeListPush(&ptv->rx_free, i);
    }
    for (uint32_t i = 0; i < ptv->num_frames_tx; i++) {
        AFXDPFreeListPush(&ptv->tx_free, i);
    }
}

/**
 * \brief return completed tx frames to the free lists.
 * Caller holds ptv->lock.
 */
static uint32_t AFXDPReclaimCompletions(AFXDPThreadVars *ptv)
{
    uint32_t idx_cq = 0;
    /* nb=0 would peek zero entries; request the full ring */
    const uint32_t rcvd = xsk_ring_cons__peek(&ptv->umem.cq, ptv->umem.cfg.comp_size, &idx_cq);

    if (rcvd == 0) {
        return 0;
    }

    for (uint32_t i = 0; i < rcvd; i++) {
        const uint64_t addr = *xsk_ring_cons__comp_addr(&ptv->umem.cq, idx_cq + i);
        const uint32_t fidx = (uint32_t)(xsk_umem__extract_addr(addr) / ptv->frame_size);
        if (fidx < ptv->num_frames_rx) {
            AFXDPFreeListPush(&ptv->rx_free, fidx);
        } else {
            AFXDPFreeListPush(&ptv->tx_free, fidx - ptv->num_frames_rx);
        }
    }

    xsk_ring_cons__release(&ptv->umem.cq, rcvd);
    StatsCounterAddI64(&ptv->tv->stats, ptv->capture_afxdp_tx_completions, rcvd);
    return rcvd;
}

/**
 * \brief post every free rx-pool frame to the fill ring.
 * A refill capped at the batch size makes a short refill permanent: frames
 * that come back late would never be posted again, and the fill depth can
 * only fall. The fill ring is sized for the whole UMEM, so the rx pool
 * always fits. Caller holds ptv->lock; returns how many were posted.
 */
static uint32_t AFXDPRefillFillRing(AFXDPThreadVars *ptv)
{
    const uint32_t avail = ptv->rx_free.tail - ptv->rx_free.head;
    if (avail == 0) {
        return 0;
    }
    uint32_t base = 0;
    const uint32_t posted = xsk_ring_prod__reserve(&ptv->umem.fq, avail, &base);
    for (uint32_t i = 0; i < posted; i++) {
        uint32_t fidx = 0;
        /* avail is the free-list depth under this lock and reserve() is
         * all-or-nothing, so the pop cannot fail; the submit below has to
         * cover the whole reservation, libxdp publishes from its producer
         * and does not give an unfilled tail back */
        const bool popped = AFXDPFreeListPop(&ptv->rx_free, &fidx);
        DEBUG_VALIDATE_BUG_ON(!popped);
        (void)popped;
        *xsk_ring_prod__fill_addr(&ptv->umem.fq, base + i) = (uint64_t)fidx * ptv->frame_size;
    }
    xsk_ring_prod__submit(&ptv->umem.fq, posted);
    return posted;
}

/**
 * \brief notify the kernel of published tx descriptors.
 * AF_XDP tx is application driven: without this the descriptors are only
 * drained when the xsk NAPI happens to run for another reason.
 * Caller holds ptv->lock.
 */
static inline void AFXDPKickTx(AFXDPThreadVars *ptv)
{
    if (xsk_ring_prod__needs_wakeup(&ptv->xsk.tx)) {
        (void)sendto(xsk_socket__fd(ptv->xsk.xsk), NULL, 0, MSG_DONTWAIT, NULL, 0);
    }
}

/**
 * \brief submit pending tx descriptors and kick.
 * Called after verdict publishes and at the end of receive batches / on
 * the idle path so a lone verdict is not held for a full TX_BATCH.
 * Caller holds ptv->lock.
 */
static inline void AFXDPFlushTxBatch(AFXDPThreadVars *ptv)
{
    if (ptv->tx_pending > 0) {
        xsk_ring_prod__submit(&ptv->xsk.tx, ptv->tx_pending);
        ptv->tx_pending = 0;
        AFXDPKickTx(ptv);
    }
}

/**
 * \brief reserve one tx descriptor; a batch of TX_BATCH triggers submit.
 * cross: publishing on a peer thread's socket from this thread (peer
 * lock held); no stats bump and no completion reclaim here, the peer's
 * own idle path reclaims and counts its completions. Owner-thread
 * publishes reclaim on ring full and bump tx_published.
 * Returns false when the tx ring stays full.
 */
static bool AFXDPTxPublish(AFXDPThreadVars *ptv, uint64_t raw_addr, uint32_t len, bool cross)
{
    uint32_t idx_tx = 0;

    if (xsk_ring_prod__reserve(&ptv->xsk.tx, 1, &idx_tx) != 1) {
        if (ptv->tx_pending > 0) {
            xsk_ring_prod__submit(&ptv->xsk.tx, ptv->tx_pending);
            ptv->tx_pending = 0;
            AFXDPKickTx(ptv);
        }
        if (!cross) {
            AFXDPReclaimCompletions(ptv);
        }
        if (xsk_ring_prod__reserve(&ptv->xsk.tx, 1, &idx_tx) != 1) {
            return false;
        }
    }

    xsk_ring_prod__tx_desc(&ptv->xsk.tx, idx_tx)->addr = raw_addr;
    xsk_ring_prod__tx_desc(&ptv->xsk.tx, idx_tx)->len = len;
    if (!cross) {
        StatsCounterIncr(&ptv->tv->stats, ptv->capture_afxdp_tx_published);
    }
    ptv->tx_pending++;

    if (ptv->tx_pending >= TX_BATCH) {
        xsk_ring_prod__submit(&ptv->xsk.tx, ptv->tx_pending);
        ptv->tx_pending = 0;
        AFXDPKickTx(ptv);
    }
    return true;
}

/**
 * \brief Write packet entry to the fill ring, freeing
 * this slot for re/fill with inbound packet descriptor
 * \param pointer to Packet
 * \retval: None
 */
static void AFXDPReleasePacket(Packet *p)
{
    AFXDPThreadVars *ptv = (AFXDPThreadVars *)p->afxdp_v.ptv;

    if (ptv->copy_mode == AFXDP_COPY_MODE_IPS) {
        const uint32_t fidx = (uint32_t)(p->afxdp_v.orig / ptv->frame_size);

        if (PacketCheckAction(p, ACTION_DROP)) {
            /* drop: return the frame for rx reuse */
            SCMutexLock(&ptv->lock);
            AFXDPFreeListPush(&ptv->rx_free, fidx);
            SCMutexUnlock(&ptv->lock);
            PacketFreeOrRelease(p);
            return;
        }

        if (ptv->copy_iface[0] != '\0' && ptv->peer_ptv == NULL) {
            /* configured for cross-port egress but no peer resolved:
             * drop the verdict, never reflect it back out the ingress
             * port. Misconfigurations are caught at startup. */
            SCMutexLock(&ptv->lock);
            AFXDPFreeListPush(&ptv->rx_free, fidx);
            SCMutexUnlock(&ptv->lock);
            StatsCounterIncr(&ptv->tv->stats, ptv->capture_afxdp_tx_peer_dropped);
            PacketFreeOrRelease(p);
            return;
        }

        if (ptv->peer_ptv != NULL) {
            /* cross-port: a descriptor address is only valid inside the
             * socket's own umem, so the verdict is copied into the peer's
             * tx pool and published on the peer's socket; the local rx
             * frame is returned for reuse either way. */
            const uint32_t len = GET_PKT_LEN(p);
            bool sent = false;
            SCMutexLock(&ptv->lock);
            AFXDPFreeListPush(&ptv->rx_free, fidx);
            SCMutexUnlock(&ptv->lock);
            /* peer-> is used before the declaration inside the block, so the
             * bound test goes through ptv->peer_ptv */
            if (len <= ptv->peer_ptv->tx_max_len) {
                AFXDPThreadVars *peer = ptv->peer_ptv;
                /* peer lock only, never nested with the local one */
                SCMutexLock(&peer->lock);
                /* DOWN: the peer is closing or reopening its socket, the
                 * rings are being torn down */
                if (peer->afxdp_state != AFXDP_STATE_UP) {
                    sent = false;
                } else {
                    uint32_t tidx = 0;
                    if (AFXDPFreeListPop(&peer->tx_free, &tidx)) {
                        const uint32_t xfidx = peer->num_frames_rx + tidx;
                        memcpy(((uint8_t *)peer->umem.buf) + (uint64_t)xfidx * peer->frame_size +
                                        peer->tx_data_off,
                                GET_PKT_DATA(p), len);
                        sent = AFXDPTxPublish(peer,
                                (uint64_t)xfidx * peer->frame_size + peer->tx_data_off, len, true);
                        if (!sent) {
                            AFXDPFreeListPush(&peer->tx_free, tidx);
                        }
                    }
                }
                SCMutexUnlock(&peer->lock);
            }
            if (sent) {
                StatsCounterIncr(&ptv->tv->stats, ptv->capture_afxdp_tx_peer_published);
            } else {
                StatsCounterIncr(&ptv->tv->stats, ptv->capture_afxdp_tx_peer_dropped);
            }
            PacketFreeOrRelease(p);
            return;
        }

        if (GET_PKT_DATA(p) == p->afxdp_v.orig_ptr && GET_PKT_LEN(p) == p->afxdp_v.orig_len) {
            /* unmodified (or edited in place within the umem frame):
             * zero-copy tx of the rx frame; held until the completion
             * arrives on the cq ring */
            bool sent;
            SCMutexLock(&ptv->lock);
            /* raw_addr is the driver's handle: it already points at the
             * packet data (xp_get_handle), so no headroom offset here */
            sent = AFXDPTxPublish(ptv, p->afxdp_v.raw_addr, p->afxdp_v.orig_len, false);
            if (!sent) {
                AFXDPFreeListPush(&ptv->rx_free, fidx);
            }
            SCMutexUnlock(&ptv->lock);
            if (!sent) {
                StatsCounterIncr(&ptv->tv->stats, ptv->capture_afxdp_tx_dropped);
            }
        } else {
            /* rewritten: copy into a tx frame, rx frame is free either way */
            const uint32_t len = GET_PKT_LEN(p);
            bool sent = false;
            if (len > ptv->tx_max_len) {
                /* no tx frame can carry it: the rx frame goes back to the pool here,
                 * or the pool leaks one frame per oversized verdict */
                SCMutexLock(&ptv->lock);
                AFXDPFreeListPush(&ptv->rx_free, fidx);
                SCMutexUnlock(&ptv->lock);
                StatsCounterIncr(&ptv->tv->stats, ptv->capture_afxdp_tx_dropped);
                PacketFreeOrRelease(p);
                return;
            }
            SCMutexLock(&ptv->lock);
            uint32_t tidx = 0;
            bool have_tx = AFXDPFreeListPop(&ptv->tx_free, &tidx);
            if (!have_tx) {
                AFXDPReclaimCompletions(ptv);
                have_tx = AFXDPFreeListPop(&ptv->tx_free, &tidx);
            }
            if (have_tx) {
                const uint32_t xfidx = ptv->num_frames_rx + tidx;
                memcpy(((uint8_t *)ptv->umem.buf) + (uint64_t)xfidx * ptv->frame_size +
                                ptv->tx_data_off,
                        GET_PKT_DATA(p), len);
                sent = AFXDPTxPublish(
                        ptv, (uint64_t)xfidx * ptv->frame_size + ptv->tx_data_off, len, false);
                if (!sent) {
                    AFXDPFreeListPush(&ptv->tx_free, tidx);
                }
            }
            AFXDPFreeListPush(&ptv->rx_free, fidx);
            SCMutexUnlock(&ptv->lock);
            if (!sent) {
                StatsCounterIncr(&ptv->tv->stats, ptv->capture_afxdp_tx_dropped);
            }
        }

        PacketFreeOrRelease(p);
        return;
    }

    *xsk_ring_prod__fill_addr((struct xsk_ring_prod *)p->afxdp_v.fq, p->afxdp_v.fq_idx) =
            p->afxdp_v.orig;

    PacketFreeOrRelease(p);
}

static inline int DumpStatsEverySecond(AFXDPThreadVars *ptv, time_t *last_dump)
{
    int stats_dumped = 0;
    time_t current_time = time(NULL);

    if (current_time != *last_dump) {
        AFXDPDumpCounters(ptv);
        *last_dump = current_time;
        stats_dumped = 1;
    }

    StatsSyncCountersIfSignalled(&ptv->tv->stats);

    return stats_dumped;
}

static inline ssize_t WakeupSocket(void *data)
{
    ssize_t res = 0;
    AFXDPThreadVars *ptv = (AFXDPThreadVars *)data;

    /* Assuming kernel >= 5.11 in use if xdp_busy_poll is enabled */
    if (ptv->xsk.enable_busy_poll || xsk_ring_prod__needs_wakeup(&ptv->umem.fq)) {
        // cppcheck-suppress nullPointer
        res = recvfrom(xsk_socket__fd(ptv->xsk.xsk), NULL, 0, MSG_DONTWAIT, NULL, NULL);
    }

    return res;
}

/**
 * \brief Init function for ReceiveAFXDP.
 *
 * \param tv pointer to ThreadVars
 * \param initdata pointer to the interface passed from the user
 * \param data pointer gets populated with AFPThreadVars
 *
 * \todo Create a general AFP setup function.
 */
static TmEcode ReceiveAFXDPThreadInit(ThreadVars *tv, const void *initdata, void **data)
{
    SCEnter();

    AFXDPIfaceConfig *afxdpconfig = (AFXDPIfaceConfig *)initdata;

    if (initdata == NULL) {
        SCLogError("initdata == NULL");
        SCReturnInt(TM_ECODE_FAILED);
    }

    AFXDPThreadVars *ptv = SCCalloc(1, sizeof(AFXDPThreadVars));
    if (unlikely(ptv == NULL)) {
        afxdpconfig->DerefFunc(afxdpconfig);
        SCReturnInt(TM_ECODE_FAILED);
    }

    ptv->tv = tv;

    strlcpy(ptv->iface, afxdpconfig->iface, AFXDP_IFACE_NAME_LENGTH);
    ptv->iface[AFXDP_IFACE_NAME_LENGTH - 1] = '\0';
    ptv->ifindex = if_nametoindex(ptv->iface);

    ptv->livedev = LiveGetDevice(ptv->iface);
    if (ptv->livedev == NULL) {
        SCLogError("Unable to find Live device");
        SCFree(ptv);
        SCReturnInt(TM_ECODE_FAILED);
    }

    ptv->promisc = afxdpconfig->promisc;
    if (ptv->promisc != 0) {
        /* Force promiscuous mode */
        if (SetIfaceFlags(ptv->iface, IFF_PROMISC | IFF_UP) != 0) {
            SCLogError("Failed to switch interface (%s) to promiscuous, error %s", ptv->iface,
                    strerror(errno));
            SCFree(ptv);
            SCReturnInt(TM_ECODE_FAILED);
        }
    }

    ptv->threads = afxdpconfig->threads;

    /* Socket configuration. Capture is receive only, so it binds with a NULL TX
     * ring and tx_size stays 0; only copy-mode: ips creates one. */
    ptv->xsk.cfg.rx_size = afxdpconfig->rx_ring_size;
    ptv->xsk.cfg.xdp_flags = afxdpconfig->mode;
    ptv->xsk.cfg.bind_flags = afxdpconfig->bind_flags;
    if (afxdpconfig->copy_mode == AFXDP_COPY_MODE_IPS) {
        /* app-driven tx: makes xsk_ring_prod__needs_wakeup() meaningful */
        ptv->xsk.cfg.bind_flags |= XDP_USE_NEED_WAKEUP;
        /* capture never transmits, so only the IPS socket gets a tx ring -
         * deep enough to hold every verdict frame in flight at once */
        ptv->xsk.cfg.tx_size = afxdpconfig->umem_frames / 2;
    }

    /* UMEM configuration, the fill ring is sized to hold the whole UMEM so
     * every frame can be handed to the kernel at once. */
    ptv->umem.mem_bytes = (uint64_t)afxdpconfig->umem_frames * afxdpconfig->frame_size;
    ptv->umem.cfg.fill_size = afxdpconfig->umem_frames;
    ptv->umem.cfg.comp_size = XSK_RING_CONS__DEFAULT_NUM_DESCS;
    if (afxdpconfig->copy_mode == AFXDP_COPY_MODE_IPS &&
            afxdpconfig->umem_frames / 2 > ptv->umem.cfg.comp_size) {
        /* the kernel reserves one cq entry per tx descriptor, so a cq smaller than the
         * verdict ring caps how many frames can be in flight - the knob would then
         * measure the cq, not the UMEM */
        ptv->umem.cfg.comp_size = afxdpconfig->umem_frames / 2;
    }
    ptv->umem.cfg.frame_size = afxdpconfig->frame_size;
    ptv->umem.cfg.frame_headroom = XSK_UMEM__DEFAULT_FRAME_HEADROOM;
    ptv->umem.cfg.flags = afxdpconfig->mem_alignment;

    /* Use hugepages if unaligned chunk mode */
    if (ptv->umem.cfg.flags == XDP_UMEM_UNALIGNED_CHUNK_FLAG) {
        ptv->umem.mmap_alignment_flag = MAP_HUGETLB;
    }

    /* Busy polling configuration */
    ptv->xsk.enable_busy_poll = afxdpconfig->enable_busy_poll;
    ptv->xsk.busy_poll_budget = afxdpconfig->busy_poll_budget;
    ptv->xsk.busy_poll_time = afxdpconfig->busy_poll_time;
    ptv->gro_flush_timeout = afxdpconfig->gro_flush_timeout;
    ptv->napi_defer_hard_irqs = afxdpconfig->napi_defer_hard_irqs;

    /* threads of an interface init in parallel, claim a queue index atomically */
    ptv->xsk.queue.queue_num = SC_ATOMIC_ADD(afxdpconfig->queue_idx, 1);

    /* UMEM geometry for this thread, from the (now configurable) UMEM size */
    ptv->frame_size = afxdpconfig->frame_size;
    ptv->frame_headroom = XSK_UMEM__DEFAULT_FRAME_HEADROOM;
    ptv->num_frames_rx = afxdpconfig->umem_frames / 2;
    ptv->num_frames_tx = afxdpconfig->umem_frames / 2;
    ptv->tx_max_len = ptv->frame_size - ptv->frame_headroom;

    /* IPS verdict state */
    ptv->copy_mode = afxdpconfig->copy_mode;
    ptv->tx_data_off =
            (afxdpconfig->mem_alignment == XDP_UMEM_UNALIGNED_CHUNK_FLAG) ? 0 : ptv->frame_headroom;
    if (ptv->copy_mode == AFXDP_COPY_MODE_IPS && afxdpconfig->umem_frames < 4) {
        SCLogError("%s: af-xdp IPS copy-mode needs at least 4 umem frames", ptv->iface);
        SCFree(ptv);
        SCReturnInt(TM_ECODE_FAILED);
    }
    /* socket reopen and the UP-state publish lock this in every mode */
    SCMutexInit(&ptv->lock, NULL);
    if (ptv->copy_mode == AFXDP_COPY_MODE_IPS) {
        ptv->rx_free.idx = SCMalloc((ptv->num_frames_rx * 2 + 1) * sizeof(uint32_t));
        if (unlikely(ptv->rx_free.idx == NULL)) {
            SCMutexDestroy(&ptv->lock);
            SCFree(ptv);
            SCReturnInt(TM_ECODE_FAILED);
        }
        ptv->tx_free.idx = SCMalloc((ptv->num_frames_tx * 2 + 1) * sizeof(uint32_t));
        if (unlikely(ptv->tx_free.idx == NULL)) {
            SCFree(ptv->rx_free.idx);
            SCMutexDestroy(&ptv->lock);
            SCFree(ptv);
            SCReturnInt(TM_ECODE_FAILED);
        }
        AFXDPIPSSetupAllFrames(ptv);
        strlcpy(ptv->copy_iface, afxdpconfig->copy_iface, AFXDP_IFACE_NAME_LENGTH);
    }

    /* Stats registration */
    ptv->capture_afxdp_packets = StatsRegisterCounter("capture.afxdp_packets", &ptv->tv->stats);
    ptv->capture_kernel_drops = StatsRegisterCounter("capture.kernel_drops", &ptv->tv->stats);
    ptv->capture_afxdp_poll = StatsRegisterCounter("capture.afxdp.poll", &ptv->tv->stats);
    ptv->capture_afxdp_poll_timeout =
            StatsRegisterCounter("capture.afxdp.poll_timeout", &ptv->tv->stats);
    ptv->capture_afxdp_poll_failed =
            StatsRegisterCounter("capture.afxdp.poll_failed", &ptv->tv->stats);
    ptv->capture_afxdp_empty_reads =
            StatsRegisterCounter("capture.afxdp.empty_reads", &ptv->tv->stats);
    ptv->capture_afxdp_failed_reads =
            StatsRegisterCounter("capture.afxdp.failed_reads", &ptv->tv->stats);
    ptv->capture_afxdp_acquire_pkt_failed =
            StatsRegisterCounter("capture.afxdp.acquire_pkt_failed", &ptv->tv->stats);
    ptv->capture_afxdp_rx_dropped =
            StatsRegisterCounter("capture.afxdp.rx_dropped", &ptv->tv->stats);
    ptv->capture_afxdp_rx_invalid_descs =
            StatsRegisterCounter("capture.afxdp.rx_invalid_descs", &ptv->tv->stats);
    ptv->capture_afxdp_rx_ring_full =
            StatsRegisterCounter("capture.afxdp.rx_ring_full", &ptv->tv->stats);
    ptv->capture_afxdp_fill_ring_empty =
            StatsRegisterCounter("capture.afxdp.fill_ring_empty", &ptv->tv->stats);
    ptv->capture_afxdp_tx_published =
            StatsRegisterCounter("capture.afxdp.tx_published", &ptv->tv->stats);
    ptv->capture_afxdp_tx_completions =
            StatsRegisterCounter("capture.afxdp.tx_completions", &ptv->tv->stats);
    ptv->capture_afxdp_tx_dropped =
            StatsRegisterCounter("capture.afxdp.tx_dropped", &ptv->tv->stats);
    ptv->capture_afxdp_fill_short =
            StatsRegisterCounter("capture.afxdp.fill_short", &ptv->tv->stats);
    ptv->capture_afxdp_tx_peer_published =
            StatsRegisterCounter("capture.afxdp.tx_peer_published", &ptv->tv->stats);
    ptv->capture_afxdp_tx_peer_dropped =
            StatsRegisterCounter("capture.afxdp.tx_peer_dropped", &ptv->tv->stats);

    SCLogPerf("%s: (%s) umem params: frame_size=%u frame_nr=%u rx_ring=%u (mem: %" PRIu64
              ", %.1f MiB)",
            ptv->iface, tv->name, ptv->umem.cfg.frame_size, ptv->umem.cfg.fill_size,
            ptv->xsk.cfg.rx_size, ptv->umem.mem_bytes, (double)ptv->umem.mem_bytes / (1024 * 1024));
    if (ptv->copy_mode == AFXDP_COPY_MODE_IPS) {
        /* capture mode puts the whole UMEM on the fill ring, so the split is IPS only */
        SCLogPerf("%s: (%s) umem split: rx pool %u frames, tx pool %u frames", ptv->iface, tv->name,
                ptv->num_frames_rx, ptv->num_frames_tx);
    }

    /* Reserve memory for umem  */
    if (AcquireBuffer(ptv) != TM_ECODE_OK) {
        if (ptv->copy_mode == AFXDP_COPY_MODE_IPS) {
            SCFree(ptv->rx_free.idx);
            SCFree(ptv->tx_free.idx);
        }
        SCMutexDestroy(&ptv->lock);
        SCFree(ptv);
        SCReturnInt(TM_ECODE_FAILED);
    }

    if (AFXDPSocketCreation(ptv) != TM_ECODE_OK) {
        ReceiveAFXDPThreadDeinit(tv, ptv);
        SCReturnInt(TM_ECODE_FAILED);
    }

    /* cross-port verdict egress: every IPS thread registers in the
     * (dev, queue) table after the queue id is assigned (AF_PACKET
     * registers every IPS thread); a copy-iface thread resolves its peer
     * here and counts as pending until resolved */
    if (ptv->copy_mode == AFXDP_COPY_MODE_IPS) {
        SCMutexLock(&afxdp_peer_reg.protect);
        if (ptv->copy_iface[0] != '\0') {
            for (uint32_t i = 0; i < afxdp_peer_reg.reg_count; i++) {
                if (!strcmp(afxdp_peer_reg.reg[i].dev, ptv->copy_iface) &&
                        afxdp_peer_reg.reg[i].queue == ptv->xsk.queue.queue_num) {
                    ptv->peer_ptv = afxdp_peer_reg.reg[i].ptv;
                    break;
                }
            }
            if (ptv->peer_ptv == NULL) {
                ptv->peer_pending = true;
                afxdp_peer_reg.pending++;
            }
        }
        if (afxdp_peer_reg.reg_count < afxdp_peer_reg.capacity) {
            strlcpy(afxdp_peer_reg.reg[afxdp_peer_reg.reg_count].dev, ptv->livedev->dev,
                    AFXDP_IFACE_NAME_LENGTH);
            afxdp_peer_reg.reg[afxdp_peer_reg.reg_count].queue = ptv->xsk.queue.queue_num;
            afxdp_peer_reg.reg[afxdp_peer_reg.reg_count].ptv = ptv;
            afxdp_peer_reg.reg_count++;
        } else {
            SCLogError(
                    "af-xdp: cross-port peer registry full (%u entries)", afxdp_peer_reg.capacity);
        }
        /* AF_PACKET parity: the later registration completes both sides,
         * backfilling an earlier thread that was waiting for this peer. */
        for (uint32_t i = 0; i < afxdp_peer_reg.reg_count; i++) {
            AFXDPThreadVars *other = afxdp_peer_reg.reg[i].ptv;
            if (other == NULL || other == ptv) {
                continue;
            }
            if (other->copy_mode != AFXDP_COPY_MODE_IPS || other->copy_iface[0] == '\0' ||
                    other->peer_ptv != NULL) {
                continue;
            }
            if (strcmp(other->copy_iface, ptv->livedev->dev) != 0 ||
                    other->xsk.queue.queue_num != ptv->xsk.queue.queue_num) {
                continue;
            }
            other->peer_ptv = ptv;
            if (other->peer_pending) {
                other->peer_pending = false;
                afxdp_peer_reg.pending--;
            }
        }
        SCMutexUnlock(&afxdp_peer_reg.protect);
    }

    *data = (void *)ptv;
    afxdpconfig->DerefFunc(afxdpconfig);
    SCReturnInt(TM_ECODE_OK);
}

/**
 *  \brief Main AF_XDP reading Loop function
 */
static TmEcode ReceiveAFXDPLoop(ThreadVars *tv, void *data, void *slot)
{
    SCEnter();

    Packet *p;
    time_t last_dump = 0;
    struct timeval ts;
    uint32_t idx_rx = 0, idx_fq = 0, rcvd;
    int r;
    AFXDPThreadVars *ptv = (AFXDPThreadVars *)data;
    TmSlot *s = (TmSlot *)slot;

    ptv->slot = s->slot_next;

    AFXDPAllThreadsRunning(ptv);

    // Indicate that the thread is actually running its application level code (i.e., it can poll
    // packets)
    TmThreadsSetFlag(tv, THV_RUNNING);

    PacketPoolWait();
    while (1) {
        /* Start by checking the state of our interface */
        if (unlikely(ptv->afxdp_state == AFXDP_STATE_DOWN)) {
            do {
                usleep(RECONNECT_TIMEOUT);
                if (unlikely(suricata_ctl_flags != 0)) {
                    break;
                }
                r = AFXDPTryReopen(ptv);
            } while (r != TM_ECODE_OK);
        }

        if (unlikely(suricata_ctl_flags != 0)) {
            SCLogDebug("Stopping Suricata!");
            AFXDPDumpCounters(ptv);
            break;
        }

        /* cross-port: resolve the copy-iface peer once the peer thread has
         * registered (it may start later); must run on every iteration
         * (including empty reads) so pairing completes without traffic;
         * time-gated ~1/s for 10 s, persistent misconfiguration is caught
         * by the startup check */
        if (ptv->copy_mode == AFXDP_COPY_MODE_IPS && ptv->copy_iface[0] != '\0' &&
                ptv->peer_ptv == NULL && ptv->peer_tries < 10) {
            const time_t now = time(NULL);
            if (now != ptv->peer_last_try) {
                ptv->peer_last_try = now;
                ptv->peer_tries++;
                SCMutexLock(&afxdp_peer_reg.protect);
                for (uint32_t i = 0; i < afxdp_peer_reg.reg_count; i++) {
                    if (!strcmp(afxdp_peer_reg.reg[i].dev, ptv->copy_iface) &&
                            afxdp_peer_reg.reg[i].queue == ptv->xsk.queue.queue_num &&
                            afxdp_peer_reg.reg[i].ptv != NULL) {
                        ptv->peer_ptv = afxdp_peer_reg.reg[i].ptv;
                        break;
                    }
                }
                if (ptv->peer_ptv != NULL && ptv->peer_pending) {
                    ptv->peer_pending = false;
                    afxdp_peer_reg.pending--;
                }
                SCMutexUnlock(&afxdp_peer_reg.protect);
            }
        }
        if (ptv->copy_mode == AFXDP_COPY_MODE_IPS && ptv->copy_iface[0] != '\0' &&
                ptv->peer_ptv == NULL && ptv->peer_tries >= 10 && !ptv->peer_warned) {
            SCLogWarning("af-xdp: %s: copy-iface %s has no thread on queue %u; "
                         "verdicts will be dropped",
                    ptv->livedev->dev, ptv->copy_iface, ptv->xsk.queue.queue_num);
            ptv->peer_warned = true;
        }

        /* Busy polling is not set, using poll() to maintain (relatively) decent
         * performance. xdp_busy_poll must be disabled for kernels < 5.11
         */
        if (!ptv->xsk.enable_busy_poll) {
            StatsCounterIncr(&ptv->tv->stats, ptv->capture_afxdp_poll);

            r = poll(&ptv->xsk.fd, 1, POLL_TIMEOUT);

            /* Report poll results */
            if (r <= 0) {
                if (r == 0) {
                    StatsCounterIncr(&ptv->tv->stats, ptv->capture_afxdp_poll_timeout);
                } else if (r < 0) {
                    StatsCounterIncr(&ptv->tv->stats, ptv->capture_afxdp_poll_failed);
                    SCLogWarning("poll failed with retval %d", r);
                    AFXDPSwitchState(ptv, AFXDP_STATE_DOWN);
                }

                DumpStatsEverySecond(ptv, &last_dump);
                continue;
            }
        }

        rcvd = xsk_ring_cons__peek(&ptv->xsk.rx, ptv->xsk.busy_poll_budget, &idx_rx);
        if (!rcvd) {
            StatsCounterIncr(&ptv->tv->stats, ptv->capture_afxdp_empty_reads);
            ssize_t ret = WakeupSocket(ptv);
            if (ret < 0) {
                SCLogWarning("recv failed with retval %ld", ret);
                AFXDPSwitchState(ptv, AFXDP_STATE_DOWN);
            }
            if (ptv->copy_mode == AFXDP_COPY_MODE_IPS) {
                SCMutexLock(&ptv->lock);
                AFXDPReclaimCompletions(ptv);
                (void)AFXDPRefillFillRing(ptv);
                AFXDPFlushTxBatch(ptv);
                AFXDPKickTx(ptv);
                SCMutexUnlock(&ptv->lock);
            }
            DumpStatsEverySecond(ptv, &last_dump);
            continue;
        }

        if (ptv->copy_mode != AFXDP_COPY_MODE_IPS) {
            uint32_t res = xsk_ring_prod__reserve(&ptv->umem.fq, rcvd, &idx_fq);
            while (res != rcvd) {
                StatsCounterIncr(&ptv->tv->stats, ptv->capture_afxdp_failed_reads);
                ssize_t ret = WakeupSocket(ptv);
                if (ret < 0) {
                    SCLogWarning("recv failed with retval %ld", ret);
                    AFXDPSwitchState(ptv, AFXDP_STATE_DOWN);
                    continue;
                }
                res = xsk_ring_prod__reserve(&ptv->umem.fq, rcvd, &idx_fq);
            }
        }

        gettimeofday(&ts, NULL);
        ptv->pkts += rcvd;
        for (uint32_t i = 0; i < rcvd; i++) {
            uint64_t raw_addr = xsk_ring_cons__rx_desc(&ptv->xsk.rx, idx_rx)->addr;
            uint32_t len = xsk_ring_cons__rx_desc(&ptv->xsk.rx, idx_rx++)->len;
            uint64_t orig = xsk_umem__extract_addr(raw_addr);
            uint64_t addr = xsk_umem__add_offset_to_addr(raw_addr);

            uint8_t *pkt_data = xsk_umem__get_data(ptv->umem.buf, addr);

            p = PacketGetFromQueueOrAlloc();
            if (unlikely(p == NULL)) {
                StatsCounterIncr(&ptv->tv->stats, ptv->capture_afxdp_acquire_pkt_failed);
                /* return the frame, the fill ring must not starve */
                if (ptv->copy_mode == AFXDP_COPY_MODE_IPS) {
                    SCMutexLock(&ptv->lock);
                    AFXDPFreeListPush(&ptv->rx_free, (uint32_t)(orig / ptv->frame_size));
                    SCMutexUnlock(&ptv->lock);
                } else {
                    *xsk_ring_prod__fill_addr(&ptv->umem.fq, idx_fq + i) = orig;
                }
                continue;
            }

            PKT_SET_SRC(p, PKT_SRC_WIRE);
            p->datalink = LINKTYPE_ETHERNET;
            p->livedev_id = ptv->livedev->id;
            p->ReleasePacket = AFXDPReleasePacket;
            p->flags |= PKT_IGNORE_CHECKSUM;

            p->ts = SCTIME_FROM_TIMEVAL(&ts);

            ptv->bytes += len;

            if (ptv->copy_mode != AFXDP_COPY_MODE_IPS) {
                p->afxdp_v.fq_idx = idx_fq + i;
            }
            p->afxdp_v.orig = orig;
            p->afxdp_v.fq = &ptv->umem.fq;
            p->afxdp_v.ptv = ptv;
            p->afxdp_v.orig_ptr = pkt_data;
            p->afxdp_v.orig_len = len;
            p->afxdp_v.raw_addr = raw_addr;

            PacketSetData(p, pkt_data, len);

            if (TmThreadsSlotProcessPkt(ptv->tv, ptv->slot, p) != TM_ECODE_OK) {
                TmqhOutputPacketpool(ptv->tv, p);
                SCReturnInt(EXIT_FAILURE);
            }
        }

        if (ptv->copy_mode == AFXDP_COPY_MODE_IPS) {
            SCMutexLock(&ptv->lock);
            /* reclaim first: a verdict held from this batch is refilled by it */
            AFXDPReclaimCompletions(ptv);
            if (AFXDPRefillFillRing(ptv) < rcvd) {
                StatsCounterIncr(&ptv->tv->stats, ptv->capture_afxdp_fill_short);
            }
            AFXDPFlushTxBatch(ptv);
            SCMutexUnlock(&ptv->lock);
        } else {
            xsk_ring_prod__submit(&ptv->umem.fq, rcvd);
        }
        xsk_ring_cons__release(&ptv->xsk.rx, rcvd);

        /* Trigger one dump of stats every second */
        DumpStatsEverySecond(ptv, &last_dump);
    }

    SCReturnInt(TM_ECODE_OK);
}

/**
 * \brief function to unload an AF_XDP program
 *
 */
static void RunModeAFXDPRemoveProg(char *iface_name)
{
    unsigned int ifindex = if_nametoindex(iface_name);

    struct xdp_multiprog *progs = xdp_multiprog__get_from_ifindex(ifindex);
    if (progs == NULL) {
        return;
    }
    enum xdp_attach_mode mode = xdp_multiprog__attach_mode(progs);

    struct xdp_program *prog = NULL;

    // loop through the multiprogram struct, removing all the programs
    for (prog = xdp_multiprog__next_prog(NULL, progs); prog;
            prog = xdp_multiprog__next_prog(prog, progs)) {
        int ret = xdp_program__detach(prog, ifindex, mode, 0);
        if (ret) {
            SCLogDebug("Error: cannot detatch XDP program: %s\n", strerror(errno));
        }
    }

    prog = xdp_multiprog__main_prog(progs);
    if (xdp_program__is_attached(prog, ifindex) != XDP_MODE_UNSPEC) {
        int ret = xdp_program__detach(prog, ifindex, mode, 0);
        if (ret) {
            SCLogDebug("Error: cannot detatch XDP program: %s\n", strerror(errno));
        }
    }
}

/**
 * \brief DeInit function closes af-xdp socket at exit.
 * \param tv pointer to ThreadVars
 * \param data pointer that gets cast into AFXDPPThreadVars for ptv
 */
static SCMutex sync_deinit = SCMUTEX_INITIALIZER;

static TmEcode ReceiveAFXDPThreadDeinit(ThreadVars *tv, void *data)
{
    AFXDPThreadVars *ptv = (AFXDPThreadVars *)data;

    if (ptv->copy_mode == AFXDP_COPY_MODE_IPS && ptv->tx_pending > 0) {
        /* flush pending verdict descriptors before the socket goes away */
        SCMutexLock(&ptv->lock);
        xsk_ring_prod__submit(&ptv->xsk.tx, ptv->tx_pending);
        ptv->tx_pending = 0;
        AFXDPKickTx(ptv);
        SCMutexUnlock(&ptv->lock);
    }

    /*
     * If AF_XDP is enabled, the program must be detached before the AF_XDP sockets
     * are closed to mitigate a bug that causes an IO_PAGEFAULT in linux kernel
     * version 5.19, unknown as of now what other versions this affects.
     */
    SCMutexLock(&sync_deinit);
    RunModeAFXDPRemoveProg(ptv->iface);
    SCMutexUnlock(&sync_deinit);

    if (ptv->xsk.xsk) {
        xsk_socket__delete(ptv->xsk.xsk);
        ptv->xsk.xsk = NULL;
    }

    if (ptv->umem.umem) {
        xsk_umem__delete(ptv->umem.umem);
        ptv->umem.umem = NULL;
    }
    if (munmap(ptv->umem.buf, ptv->umem.mmap_bytes) != 0) {
        SCLogWarning(
                "munmap of %" PRIu64 " bytes failed: %s", ptv->umem.mmap_bytes, strerror(errno));
    }
    SCMutexDestroy(&ptv->lock);
    if (ptv->copy_mode == AFXDP_COPY_MODE_IPS) {
        SCFree(ptv->rx_free.idx);
        SCFree(ptv->tx_free.idx);
        /* un-register from the peer resolution table: every IPS thread
         * registers, so every IPS thread must clear its entry */
        SCMutexLock(&afxdp_peer_reg.protect);
        for (uint32_t r = 0; r < afxdp_peer_reg.reg_count; r++) {
            if (afxdp_peer_reg.reg[r].ptv == ptv) {
                afxdp_peer_reg.reg[r].ptv = NULL;
                break;
            }
        }
        SCMutexUnlock(&afxdp_peer_reg.protect);
    }
    SCFree(ptv);
    SCReturnInt(TM_ECODE_OK);
}

/**
 * \brief detach the XDP program from every live device.
 * Used on a startup failure after the capture threads created their sockets:
 * without it the dispatcher stays attached to the device after the exit.
 */
void AFXDPDetachPrograms(void)
{
    SCMutexLock(&sync_deinit);
    for (int ldev = 0; ldev < LiveGetDeviceCount(); ldev++) {
        const char *dev = LiveGetDeviceName(ldev);
        if (dev != NULL) {
            RunModeAFXDPRemoveProg((char *)dev);
        }
    }
    SCMutexUnlock(&sync_deinit);
}

/**
 * \brief This function prints stats to the screen at exit.
 * \param tv pointer to ThreadVars
 * \param data pointer that gets cast into AFXDPThreadVars for ptv
 */
static void ReceiveAFXDPThreadExitStats(ThreadVars *tv, void *data)
{
    SCEnter();
    AFXDPThreadVars *ptv = (AFXDPThreadVars *)data;

    AFXDPDumpCounters(ptv);

    SCLogPerf("(%s) Kernel: Packets %" PRIu64 ", bytes %" PRIu64 ", dropped %" PRIu64 "", tv->name,
            StatsCounterGetLocalValue(&tv->stats, ptv->capture_afxdp_packets), ptv->bytes,
            StatsCounterGetLocalValue(&tv->stats, ptv->capture_kernel_drops));
}

/**
 * \brief This function passes off to link type decoders.
 *
 * DecodeAFXDP decodes packets from AF_XDP and passes
 * them off to the proper link type decoder.
 *
 * \param t pointer to ThreadVars
 * \param p pointer to the current packet
 * \param data pointer that gets cast into AFXDPThreadVars for ptv
 */
static TmEcode DecodeAFXDP(ThreadVars *tv, Packet *p, void *data)
{
    SCEnter();

    DecodeThreadVars *dtv = (DecodeThreadVars *)data;

    DEBUG_VALIDATE_BUG_ON(PKT_IS_PSEUDOPKT(p));

    /* update counters */
    DecodeUpdatePacketCounters(tv, dtv, p);

    /* If suri has set vlan during reading, we increase vlan counter */
    if (p->vlan_idx) {
        StatsCounterIncr(&tv->stats, dtv->counter_vlan);
    }

    /* call the decoder */
    DecodeLinkLayer(tv, dtv, p->datalink, p, GET_PKT_DATA(p), GET_PKT_LEN(p));

    PacketDecodeFinalize(tv, dtv, p);

    SCReturnInt(TM_ECODE_OK);
}

static TmEcode DecodeAFXDPThreadInit(ThreadVars *tv, const void *initdata, void **data)
{
    SCEnter();
    DecodeThreadVars *dtv = DecodeThreadVarsAlloc(tv);
    if (dtv == NULL)
        SCReturnInt(TM_ECODE_FAILED);

    DecodeRegisterPerfCounters(dtv, tv);

    *data = (void *)dtv;

    SCReturnInt(TM_ECODE_OK);
}

static TmEcode DecodeAFXDPThreadDeinit(ThreadVars *tv, void *data)
{
    if (data != NULL)
        DecodeThreadVarsFree(tv, data);
    SCReturnInt(TM_ECODE_OK);
}

#endif /* HAVE_AF_XDP */
/* eof */
/**
 * @}
 */
