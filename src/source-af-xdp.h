/* Copyright (C) 2022 Open Information Security Foundation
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
 * \author Richard McConnell <richard_mcconnell@rapid7.com>
 */

#ifndef SURICATA_SOURCE_AFXDP_H
#define SURICATA_SOURCE_AFXDP_H

#define AFXDP_IFACE_NAME_LENGTH 48

/* Verdict copy mode. IPS re-injects the (possibly rewritten) frame via the
 * per-queue AF_XDP tx ring; NONE is capture-only (current behavior). */
enum AFXDPCopyMode {
    AFXDP_COPY_MODE_NONE,
    AFXDP_COPY_MODE_IPS,
    AFXDP_COPY_MODE_TAP,
};

typedef struct AFXDPIfaceConfig {
    char iface[AFXDP_IFACE_NAME_LENGTH];
    /* number of threads */
    uint16_t threads;
    int promisc;

    /* misc use flags */
    uint32_t mode;
    uint16_t bind_flags;
    int mem_alignment;
    bool enable_busy_poll;
    uint32_t busy_poll_time;
    uint32_t busy_poll_budget;
    uint32_t gro_flush_timeout;
    uint32_t napi_defer_hard_irqs;

    /* UMEM size in frames and derived RX ring depth, per thread */
    uint32_t umem_frames;
    uint32_t rx_ring_size;
    /* Size of one UMEM frame in bytes */
    uint32_t frame_size;

    SC_ATOMIC_DECLARE(uint32_t, queue_idx);

    /* verdict copy mode */
    enum AFXDPCopyMode copy_mode;
    /* cross-port verdict egress interface (af-packet copy-iface parity);
     * empty = local interface (hairpin) */
    char copy_iface[AFXDP_IFACE_NAME_LENGTH];

    SC_ATOMIC_DECLARE(unsigned int, ref);
    void (*DerefFunc)(void *);
} AFXDPIfaceConfig;

/**
 * \brief per packet AF_XDP vars
 *
 * This structure is used by the release data system
 */
typedef struct AFXDPPacketVars_ {
    /* Fill queue used by kernel for inbound packets */
    void *fq;
    /* Indexed location within queue to release */
    uint32_t fq_idx;
    /* Origin address of packet */
    uint64_t orig;
    /* IPS: owning thread vars; the release hook runs in worker threads */
    void *ptv;
    /* IPS: umem data pointer and length as captured */
    uint8_t *orig_ptr;
    uint32_t orig_len;
    /* IPS: raw umem chunk addr (incl. offset bits) for zero-copy tx */
    uint64_t raw_addr;
} AFXDPPacketVars;

void TmModuleReceiveAFXDPRegister(void);
void TmModuleDecodeAFXDPRegister(void);

TmEcode AFXDPQueueProtectionInit(void);

/** cross-port registry: table capacity (called once before thread start) */
void AFXDPCrossPortRegistrySize(uint32_t capacity);
/** true while at least one copy-iface thread has no resolved peer */
bool AFXDPCrossPortPeersPending(void);
/** detach the XDP program from every live device (failed startup) */
void AFXDPDetachPrograms(void);

#endif /* SURICATA_SOURCE_AFXDP_H */
