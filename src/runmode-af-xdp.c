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
 * \ingroup afxdppacket
 *
 * @{
 */

/**
 * \file
 *
 * \author Richard McConnell <richard_mcconnell@rapid7.com>
 *
 * AF_XDP socket runmode
 *
 */
#define SC_PCAP_DONT_INCLUDE_PCAP_H 1
#include "suricata-common.h"
#include "suricata.h"
#include "tm-threads.h"
#include "conf.h"
#include "runmodes.h"
#include "runmode-af-xdp.h"
#include "output.h"
#include "detect-engine-mpm.h"

#include "alert-fastlog.h"
#include "alert-debuglog.h"

#include "flow-bypass.h"

#include "decode-ethernet.h"

#include "util-conf.h"
#include "util-debug.h"
#include "util-cpu.h"
#include "util-affinity.h"
#include "util-device-private.h"
#include "util-runmodes.h"
#include "util-ioctl.h"
#include "util-ebpf.h"
#include "util-byte.h"

#include "source-af-xdp.h"

#ifdef HAVE_AF_XDP
#include <linux/bpf.h>
#include <linux/if_xdp.h>
#include <linux/if_link.h>
#include <xdp/xsk.h>
#endif

const char *RunModeAFXDPGetDefaultMode(void)
{
    return "workers";
}

/* All live devices must agree on IPS (or none); a mix of IPS and
 * capture-only sources is undefined behavior. See ticket #5588. */
static bool AFXDPRunModeIsIPS(void)
{
    int nlive = LiveGetDeviceCount();
    bool has_ips = false;
    bool has_ids = false;

    SCConfNode *af_xdp_node = SCConfGetNode("af-xdp");
    if (af_xdp_node == NULL) {
        SCLogConfig("no 'af-xdp' section in the yaml, default to IDS");
        return false;
    }

    SCConfNode *if_default = SCConfNodeLookupKeyValue(af_xdp_node, "interface", "default");

    for (int ldev = 0; ldev < nlive; ldev++) {
        const char *live_dev = LiveGetDeviceName(ldev);
        if (live_dev == NULL) {
            SCLogConfig("invalid livedev at index %d, default to IDS", ldev);
            return false;
        }
        SCConfNode *if_root = ConfFindDeviceConfig(af_xdp_node, live_dev);
        if (if_root == NULL) {
            if (if_default == NULL) {
                /* no section for this device: capture-only, like an
                 * explicit copy-mode none */
                SCLogConfig("no 'af-xdp' section for '%s' or 'default' in the yaml, "
                            "default to IDS",
                        live_dev);
                has_ids = true;
                continue;
            }
            if_root = if_default;
        }

        const char *copymodestr = NULL;
        if (SCConfGetChildValueWithDefault(if_root, if_default, "copy-mode", &copymodestr) == 1) {
            if (strcmp(copymodestr, "ips") == 0) {
                has_ips = true;

                /* cross-port verdict egress: the peer must be an af-xdp
                 * interface in ips mode */
                const char *copy_ifacestr = NULL;
                if (SCConfGetChildValue(if_root, "copy-iface", &copy_ifacestr) == 1 &&
                        copy_ifacestr != NULL && strlen(copy_ifacestr) > 0) {
                    SCConfNode *peer_root = ConfFindDeviceConfig(af_xdp_node, copy_ifacestr);
                    if (peer_root == NULL) {
                        peer_root = if_default;
                    }
                    bool peer_ips = false;
                    if (peer_root != NULL) {
                        const char *peer_copymodestr = NULL;
                        if (SCConfGetChildValueWithDefault(
                                    peer_root, if_default, "copy-mode", &peer_copymodestr) == 1 &&
                                strcmp(peer_copymodestr, "ips") == 0) {
                            peer_ips = true;
                        }
                    }
                    if (!peer_ips) {
                        FatalError("af-xdp copy-iface (%s) of interface %s is not an "
                                   "af-xdp interface with copy-mode: ips",
                                copy_ifacestr, live_dev);
                    }
                }
            } else {
                has_ids = true;
            }
        } else {
            has_ids = true;
        }
    }

    if (has_ids && has_ips) {
        /* in IDS mode the ips sockets still forward verdicts, and
         * stream.inline stays off: fail instead of shipping that */
        FatalError("mixing copy-mode: ips and capture-only interfaces is not supported. "
                   "See ticket #5588.");
    }

    return has_ips;
}

static int AFXDPRunModeEnableIPS(void)
{
    bool r = AFXDPRunModeIsIPS();
    if (r) {
        SCLogInfo("Setting IPS mode");
        EngineModeSetIPS(ENGINE_HOST_IS_BRIDGE);
    }
    return r;
}

void RunModeIdsAFXDPRegister(void)
{
    RunModeRegisterNewRunMode(RUNMODE_AFXDP_DEV, "single", "Single threaded af-xdp mode",
            RunModeIdsAFXDPSingle, AFXDPRunModeEnableIPS);
    RunModeRegisterNewRunMode(RUNMODE_AFXDP_DEV, "workers",
            "Workers af-xdp mode, each thread does all"
            " tasks from acquisition to logging",
            RunModeIdsAFXDPWorkers, AFXDPRunModeEnableIPS);
}

#ifdef HAVE_AF_XDP

#define DEFAULT_BUSY_POLL_TIME    20
#define DEFAULT_BUSY_POLL_BUDGET  64
#define DEFAULT_GRO_FLUSH_TIMEOUT 2000000
#define DEFAULT_NAPI_HARD_IRQS    2
#define DEFAULT_RX_RING_SIZE      XSK_RING_CONS__DEFAULT_NUM_DESCS
#define DEFAULT_UMEM_FRAMES       (XSK_RING_PROD__DEFAULT_NUM_DESCS * 2)
#define DEFAULT_FRAME_SIZE        XSK_UMEM__DEFAULT_FRAME_SIZE
/* below this the rx ring (umem-frames / 2) is too small to receive */
#define UMEM_FRAMES_MIN 4
/* smallest chunk size the kernel accepts, the upper bound is the page size */
#define FRAME_SIZE_MIN 2048

/* Frames and bytes: both have to be a power of two for the kernel. */
static bool IsPowerOfTwo(uint32_t x)
{
    return x && (!(x & (x - 1)));
}

static void AFXDPDerefConfig(void *conf)
{
    AFXDPIfaceConfig *pfp = (AFXDPIfaceConfig *)conf;
    /* Pcap config is used only once but cost of this low. */
    if (SC_ATOMIC_SUB(pfp->ref, 1) <= 1) {
        SCFree(pfp);
    }
}

static TmEcode ConfigSetThreads(AFXDPIfaceConfig *aconf, const char *entry_str)
{
    SCEnter();
    const char *active_runmode = RunmodeGetActive();

    if (active_runmode && !strcmp("single", active_runmode)) {
        aconf->threads = 1;
        SCReturnInt(0);
    }

    if (entry_str == NULL) {
        SCLogError("Number of threads for interface \"%s\" not specified", aconf->iface);
        SCReturnInt(TM_ECODE_FAILED);
    }

    const uint16_t nr_queues = (uint16_t)GetIfaceRSSQueuesNum(aconf->iface);

    if (strcmp(entry_str, "auto") == 0) {

        const uint16_t nr_cores = UtilCpuGetNumProcessorsOnline();

        /* Threads limited to MIN(cores vs queues) */
        aconf->threads = (nr_cores <= nr_queues) ? nr_cores : nr_queues;
        const char *sys_type = nr_cores <= nr_queues ? "cores" : "queues";

        SCLogPerf("%u %s, so using %u threads", aconf->threads, sys_type, aconf->threads);
        SCReturnInt(TM_ECODE_OK);
    }

    if (StringParseUint16(&aconf->threads, 10, 0, entry_str) < 0) {
        SCLogError("Threads entry for interface %s contain non-numerical characters - \"%s\"",
                aconf->iface, entry_str);
        SCReturnInt(TM_ECODE_FAILED);
    }

    if (aconf->threads > nr_queues) {
        SCLogWarning(
                "Selected threads greater than configured queues, using: %u thread(s)", nr_queues);
        aconf->threads = nr_queues;
    }

    SCReturnInt(TM_ECODE_OK);
}

/**
 * \brief extract information from config file
 *
 * The returned structure will be freed by the thread init function.
 * This is thus necessary to copy the structure before giving it
 * to thread or to reparse the file for each thread (and thus have
 * new structure.
 *
 * \return a AFXDPIfaceConfig corresponding to the interface name
 */
static void *ParseAFXDPConfig(const char *iface)
{
    const char *confstr = NULL;
    SCConfNode *if_root;
    SCConfNode *if_default = NULL;
    SCConfNode *af_xdp_node = NULL;
    int conf_val = 0;
    intmax_t conf_val_int = 0;
    int boolval = 0;

    if (iface == NULL) {
        return NULL;
    }

    AFXDPIfaceConfig *aconf = SCCalloc(1, sizeof(*aconf));
    if (unlikely(aconf == NULL)) {
        return NULL;
    }

    /* default/basic config setup */
    strlcpy(aconf->iface, iface, sizeof(aconf->iface));
    aconf->DerefFunc = AFXDPDerefConfig;
    aconf->threads = 1;
    aconf->promisc = 1;
    aconf->enable_busy_poll = true;
    aconf->busy_poll_time = DEFAULT_BUSY_POLL_TIME;
    aconf->busy_poll_budget = DEFAULT_BUSY_POLL_BUDGET;
    aconf->mode = XDP_FLAGS_UPDATE_IF_NOEXIST;
    aconf->gro_flush_timeout = DEFAULT_GRO_FLUSH_TIMEOUT;
    aconf->napi_defer_hard_irqs = DEFAULT_NAPI_HARD_IRQS;
    aconf->mem_alignment = XSK_UMEM__DEFAULT_FLAGS;
    SC_ATOMIC_INIT(aconf->queue_idx);
    aconf->rx_ring_size = DEFAULT_RX_RING_SIZE;
    aconf->umem_frames = DEFAULT_UMEM_FRAMES;
    aconf->frame_size = DEFAULT_FRAME_SIZE;
    aconf->copy_mode = AFXDP_COPY_MODE_NONE;

    /* Find initial node */
    af_xdp_node = SCConfGetNode("af-xdp");
    if (af_xdp_node == NULL) {
        SCLogInfo("unable to find af-xdp config using default values");
        goto finalize;
    }

    if_root = ConfFindDeviceConfig(af_xdp_node, iface);
    if_default = ConfFindDeviceConfig(af_xdp_node, "default");

    if (if_root == NULL && if_default == NULL) {
        SCLogInfo("unable to find af-xdp config for "
                  "interface \"%s\" or \"default\", using default values",
                iface);
        goto finalize;
    }

    /* If there is no setting for current interface use default one as main iface */
    if (if_root == NULL) {
        if_root = if_default;
        if_default = NULL;
    }

    /* Threading */
    confstr = "auto";
    (void)SCConfGetChildValueWithDefault(if_root, if_default, "threads", &confstr);
    if (ConfigSetThreads(aconf, confstr) != TM_ECODE_OK) {
        aconf->DerefFunc(aconf);
        return NULL;
    }

    SC_ATOMIC_RESET(aconf->ref);
    (void)SC_ATOMIC_ADD(aconf->ref, aconf->threads);

    /* Promisc Mode */
    (void)SCConfGetChildValueBoolWithDefault(if_root, if_default, "disable-promisc", &boolval);
    if (boolval) {
        SCLogConfig("Disabling promiscuous mode on iface %s", aconf->iface);
        aconf->promisc = 0;
    }

#ifdef HAVE_AF_XDP
    /* Verdict copy mode */
    if (SCConfGetChildValueWithDefault(if_root, if_default, "copy-mode", &confstr) == 1) {
        if (strcmp(confstr, "ips") == 0) {
            aconf->copy_mode = AFXDP_COPY_MODE_IPS;
        } else if (strcmp(confstr, "tap") == 0) {
            aconf->copy_mode = AFXDP_COPY_MODE_TAP;
        } else if (strcmp(confstr, "none") == 0) {
            aconf->copy_mode = AFXDP_COPY_MODE_NONE;
        } else {
            SCLogWarning("Incorrect af-xdp copy-mode setting '%s', "
                         "default (none) shall be applied",
                    confstr);
        }
    }

    /* Cross-port verdict egress (af-packet copy-iface parity) */
    {
        const char *copy_ifacestr = NULL;
        if (SCConfGetChildValue(if_root, "copy-iface", &copy_ifacestr) == 1) {
            if (copy_ifacestr == NULL || strlen(copy_ifacestr) == 0) {
                SCLogWarning(
                        "copy-iface corresponding to %s interface cannot be NULL", aconf->iface);
            } else if (strcmp(iface, copy_ifacestr) == 0) {
                FatalError("Invalid config: interface (%s) and copy-iface (%s) can't be the same",
                        iface, copy_ifacestr);
            } else if (strlen(copy_ifacestr) >= AFXDP_IFACE_NAME_LENGTH) {
                SCLogWarning("copy-iface name too long for %s, ignored", aconf->iface);
            } else {
                strlcpy(aconf->copy_iface, copy_ifacestr, AFXDP_IFACE_NAME_LENGTH);
                if (aconf->copy_mode == AFXDP_COPY_MODE_IPS) {
                    /* the peer has to send its verdicts back to this interface:
                     * without that, its side of the bridge leaves on its own
                     * port instead of being forwarded */
                    SCConfNode *peer_root = ConfFindDeviceConfig(af_xdp_node, copy_ifacestr);
                    if (peer_root == NULL) {
                        peer_root = if_default;
                    }
                    const char *peer_copy_iface = NULL;
                    if (peer_root == NULL ||
                            SCConfGetChildValue(peer_root, "copy-iface", &peer_copy_iface) != 1 ||
                            peer_copy_iface == NULL || strcmp(peer_copy_iface, iface) != 0) {
                        FatalError("%s: copy-iface %s has to name %s as its own copy-iface, "
                                   "otherwise its verdicts leave on its own port instead of "
                                   "being forwarded here",
                                iface, copy_ifacestr, iface);
                    }
                    SCLogConfig(
                            "%s: verdicts will be transmitted on %s", aconf->iface, copy_ifacestr);
                }
            }
        }
    }

    /* AF_XDP socket mode options */
    if (SCConfGetChildValueWithDefault(if_root, if_default, "force-xdp-mode", &confstr) == 1) {
        if (strncasecmp(confstr, "drv", 3) == 0) {
            aconf->mode |= XDP_FLAGS_DRV_MODE;
        } else if (strncasecmp(confstr, "skb", 3) == 0) {
            aconf->mode |= XDP_FLAGS_SKB_MODE;
        } else if (strncasecmp(confstr, "none", 4) == 0) {
        } else {
            SCLogWarning("Incorrect af-xdp xdp-mode setting, default (none) shall be applied");
        }
    }

    /* copy and zerocopy binding options */
    if (SCConfGetChildValueWithDefault(if_root, if_default, "force-bind-mode", &confstr) == 1) {
        if (strncasecmp(confstr, "zero", 4) == 0) {
            aconf->bind_flags |= XDP_ZEROCOPY;
        } else if (strncasecmp(confstr, "copy", 4) == 0) {
            aconf->bind_flags |= XDP_COPY;
        } else if (strncasecmp(confstr, "none", 4) == 0) {
        } else {
            SCLogWarning("Incorrect af-xdp copy-mode setting, default (none) shall be applied");
        }
    }

    /* memory alignment mode selection */
    if (SCConfGetChildValueWithDefault(if_root, if_default, "mem-unaligned", &confstr) == 1) {
        if (strncasecmp(confstr, "yes", 3) == 0) {
            aconf->mem_alignment = XDP_UMEM_UNALIGNED_CHUNK_FLAG;
        }
    }

    /* UMEM count of frames. Read the string: the int getter clamps values
     * above INT_MAX to the minimum instead of failing. */
    const char *numstr = NULL;
    if (SCConfGetChildValueWithDefault(if_root, if_default, "umem-frames", &numstr) == 1) {
        if (StringParseUint32(&aconf->umem_frames, 10, 0, numstr) < 0) {
            FatalError(
                    "%s: af-xdp umem-frames '%s' is not a valid frame count", aconf->iface, numstr);
        }
    }
    if (!IsPowerOfTwo(aconf->umem_frames)) {
        FatalError("%s: af-xdp umem-frames (%u) must be a power of two", aconf->iface,
                aconf->umem_frames);
    }
    if (aconf->umem_frames < UMEM_FRAMES_MIN) {
        FatalError("%s: af-xdp umem-frames (%u) must be at least %u", aconf->iface,
                aconf->umem_frames, UMEM_FRAMES_MIN);
    }
    aconf->rx_ring_size = aconf->umem_frames / 2;

    /* Size of one UMEM frame in bytes: a power of two, and large enough for
     * the largest packet. xdp_umem_reg() rejects chunk sizes below 2048 and
     * above the page size, so fail here with the option name instead. */
    if (SCConfGetChildValueWithDefault(if_root, if_default, "frame-size", &numstr) == 1) {
        if (StringParseUint32(&aconf->frame_size, 10, 0, numstr) < 0) {
            FatalError(
                    "%s: af-xdp frame-size '%s' is not a valid byte count", aconf->iface, numstr);
        }
    }
    if (!IsPowerOfTwo(aconf->frame_size)) {
        FatalError("%s: af-xdp frame-size (%u) must be a power of two", aconf->iface,
                aconf->frame_size);
    }
    const uint32_t page_size = (uint32_t)sysconf(_SC_PAGESIZE);
    if (aconf->frame_size < FRAME_SIZE_MIN || aconf->frame_size > page_size) {
        FatalError("%s: af-xdp frame-size (%u) must be a power of two from %u to %u", aconf->iface,
                aconf->frame_size, FRAME_SIZE_MIN, page_size);
    }
    /* the kernel stores a received frame past its own headroom and the umem
     * headroom, see xsk_pool_get_rx_frame_size() */
    const uint32_t frame_capacity =
            aconf->frame_size - XDP_PACKET_HEADROOM - XSK_UMEM__DEFAULT_FRAME_HEADROOM;
    const int mtu = GetIfaceMTU(aconf->iface);
    if (mtu > 0 && (uint32_t)mtu + ETHERNET_HEADER_LEN > frame_capacity) {
        SCLogWarning("%s: af-xdp frame-size (%u) holds frames of up to %u bytes, a %d byte MTU "
                     "needs %u; full-size frames are dropped by the kernel and counted in "
                     "capture.afxdp.rx_dropped",
                aconf->iface, aconf->frame_size, frame_capacity, mtu,
                (uint32_t)mtu + ETHERNET_HEADER_LEN);
    }

    SCLogConfig("%s: af-xdp: rx-ring-size %u, umem %u frames of %u bytes: %" PRIu64
                " bytes (%.1f MiB) per thread, %" PRIu64 " bytes (%.1f MiB) over %d threads",
            aconf->iface, aconf->rx_ring_size, aconf->umem_frames, aconf->frame_size,
            (uint64_t)aconf->umem_frames * aconf->frame_size,
            (double)aconf->umem_frames * aconf->frame_size / (1024 * 1024),
            (uint64_t)aconf->umem_frames * aconf->frame_size * aconf->threads,
            (double)aconf->umem_frames * aconf->frame_size * aconf->threads / (1024 * 1024),
            aconf->threads);

    /* Busy polling options */
    if (SCConfGetChildValueBoolWithDefault(if_root, if_default, "enable-busy-poll", &conf_val) ==
            1) {
        if (conf_val == 0) {
            aconf->enable_busy_poll = false;
        }
    }

    if (aconf->enable_busy_poll) {
        if (SCConfGetChildValueIntWithDefault(
                    if_root, if_default, "busy-poll-time", &conf_val_int) == 1) {
            if (conf_val_int) {
                aconf->busy_poll_time = (uint32_t)conf_val_int;
            }
        }

        if (SCConfGetChildValueIntWithDefault(
                    if_root, if_default, "busy-poll-budget", &conf_val_int) == 1) {
            if (conf_val_int) {
                aconf->busy_poll_budget = (uint32_t)conf_val_int;
            }
        }

        /* 0 value is valid for these Linux tunable's */
        if (SCConfGetChildValueIntWithDefault(
                    if_root, if_default, "gro-flush-timeout", &conf_val_int) == 1) {
            aconf->gro_flush_timeout = (uint32_t)conf_val_int;
        }

        if (SCConfGetChildValueIntWithDefault(
                    if_root, if_default, "napi-defer-hard-irq", &conf_val_int) == 1) {
            aconf->napi_defer_hard_irqs = (uint32_t)conf_val_int;
        }
    }

    /* IPS verdict TX needs the non-blocking receive loop: with busy-poll
     * off the loop parks in poll() and verdicts would stall. Busy-poll
     * setsockopt needs kernel 5.11+; the loop keys on the config flag,
     * so on older kernels it spins on a non-blocking recvfrom. */
    if (aconf->copy_mode == AFXDP_COPY_MODE_IPS && !aconf->enable_busy_poll) {
        FatalError("%s: copy-mode ips requires enable-busy-poll yes (kernel 5.11+)", aconf->iface);
    }

    /* IPS binds queues 0..threads-1, and the default XDP program passes frames
     * from every queue without a socket to the host stack: those flows would be
     * neither inspected nor forwarded. The runmode clamps the configured count
     * to its worker limit, so compare the count it will spawn. */
    if (aconf->copy_mode == AFXDP_COPY_MODE_IPS) {
        /* the XDP path sees the frame after the NIC stripped its 802.1Q tag and
         * AF_XDP descriptors carry no VLAN metadata: a verdict would leave
         * untagged */
        if (GetIfaceRxVlanOffload(aconf->iface) == 1) {
            FatalError("%s: copy-mode ips would transmit frames without their 802.1Q tag: RX "
                       "VLAN offload is on. Turn it off with 'ethtool -K %s rxvlan off'",
                    aconf->iface, aconf->iface);
        }
        const int queues = GetIfaceRSSQueuesNum(aconf->iface);
        const uint32_t spawned = MIN(aconf->threads, TmThreadsGetWorkerThreadMax());
        if (queues <= 0) {
            FatalError("%s: copy-mode ips needs the interface's RSS queue count, but the driver "
                       "does not report its channels; every queue has to be bound",
                    aconf->iface);
        }
        if (spawned != (uint32_t)queues) {
            /* point at the setting that actually limits the count: the
             * configured threads or the worker clamp */
            if (aconf->threads < (uint32_t)queues) {
                FatalError("%s: copy-mode ips needs one capture thread per RSS queue, %u will be "
                           "started for %d queues: set 'threads: %d' or reduce the queues with "
                           "'ethtool -L %s combined %u'",
                        aconf->iface, spawned, queues, queues, aconf->iface, spawned);
            } else {
                FatalError("%s: copy-mode ips needs one capture thread per RSS queue, %u will be "
                           "started for %d queues: raise the worker limit "
                           "(threading.cpu-affinity.worker-cpu-set or "
                           "threading.detect-thread-ratio) or reduce the queues with "
                           "'ethtool -L %s combined %u'",
                        aconf->iface, spawned, queues, aconf->iface, spawned);
            }
        }
    }
#endif

finalize:
    if (aconf->copy_mode == AFXDP_COPY_MODE_TAP) {
        SCLogError("%s: af-xdp copy-mode 'tap' is not supported yet, use 'ips' or 'none'", iface);
        aconf->DerefFunc(aconf);
        return NULL;
    }

    if (LiveGetOffload() == 0) {
        if (GetIfaceOffloading(iface, 0, 1) == 1) {
            SCLogWarning("Using AF_XDP with offloading activated leads to capture problems");
        }
    } else {
        DisableIfaceOffloading(LiveGetDevice(iface), 0, 1);
    }

    return aconf;
}

static uint16_t AFXDPConfigGetThreadsCount(void *conf)
{
    if (conf == NULL)
        FatalError("Configuration file is NULL");

    AFXDPIfaceConfig *afxdp_conf = (AFXDPIfaceConfig *)conf;
    return afxdp_conf->threads;
}

/* size the cross-port peer registry from the configured thread counts
 * (over-provisioned per live device; the table is capped) */
static void AFXDPCrossPortRegistrySizeFromConfig(void)
{
    uint32_t total = 0;
    const int nlive = LiveGetDeviceCount();
    for (int ldev = 0; ldev < nlive; ldev++) {
        const char *d = LiveGetDeviceName(ldev);
        /* lo and veth have no channels: GetIfaceRSSQueuesNum() returns 0, but
         * their single thread still registers one entry */
        const int queues = (d != NULL) ? GetIfaceRSSQueuesNum(d) : 0;
        total += (queues > 0) ? (uint32_t)queues : 1;
    }
    AFXDPCrossPortRegistrySize(total);
}

/* AF_PACKET parity: abort when a copy-iface thread has no peer on its
 * queue. Threads resolve at start; wait up to 10s for stragglers. */
static void AFXDPCrossPortCheckPeered(void)
{
    int tries = 100;
    while (AFXDPCrossPortPeersPending() && tries-- > 0) {
        usleep(100 * 1000);
    }
    if (AFXDPCrossPortPeersPending()) {
        /* the sockets are up: detach before exiting or the dispatcher stays
         * on the interface */
        AFXDPDetachPrograms();
        FatalError("Some af-xdp IPS capture threads did not peer.");
    }
}

#endif /* HAVE_AF_XDP */

/**
 * \brief Single thread version of the AF_XDP processing.
 */
int RunModeIdsAFXDPSingle(void)
{
    SCEnter();

#ifdef HAVE_AF_XDP
    int ret;
    const char *live_dev = NULL;

    TimeModeSetLive();

    (void)SCConfGet("af-xdp.live-interface", &live_dev);

    if (AFXDPQueueProtectionInit() != TM_ECODE_OK) {
        FatalError("Unable to init AF_XDP queue protection.");
    }
    AFXDPCrossPortRegistrySizeFromConfig();

    ret = RunModeSetLiveCaptureSingle(ParseAFXDPConfig, AFXDPConfigGetThreadsCount, "ReceiveAFXDP",
            "DecodeAFXDP", thread_name_single, live_dev);
    if (ret != 0) {
        FatalError("Unable to start runmode");
    }
    AFXDPCrossPortCheckPeered();

    SCLogDebug("RunModeIdsAFXDPSingle initialised");

#endif /* HAVE_AF_XDP */
    SCReturnInt(0);
}

/**
 * \brief Workers version of the AF_XDP processing.
 *
 * Start N threads with each thread doing all the work.
 *
 */
int RunModeIdsAFXDPWorkers(void)
{
    SCEnter();

#ifdef HAVE_AF_XDP
    int ret;
    const char *live_dev = NULL;

    TimeModeSetLive();

    (void)SCConfGet("af-xdp.live-interface", &live_dev);

    if (AFXDPQueueProtectionInit() != TM_ECODE_OK) {
        FatalError("Unable to init AF_XDP queue protection.");
    }
    AFXDPCrossPortRegistrySizeFromConfig();

    ret = RunModeSetLiveCaptureWorkers(ParseAFXDPConfig, AFXDPConfigGetThreadsCount, "ReceiveAFXDP",
            "DecodeAFXDP", thread_name_workers, live_dev);
    if (ret != 0) {
        FatalError("Unable to start runmode");
    }
    AFXDPCrossPortCheckPeered();

    SCLogDebug("RunModeIdsAFXDPWorkers initialised");

#endif /* HAVE_AF_XDP */
    SCReturnInt(0);
}
/**
 * @}
 */
