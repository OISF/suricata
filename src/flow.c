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
 *  \file
 *
 *  \author Victor Julien <victor@inliniac.net>
 *
 *  Flow implementation.
 */

#include "suricata-common.h"
#include "suricata.h"

#include "action-globals.h"
#include "packet.h"
#include "decode.h"
#include "conf.h"
#include "threadvars.h"

#include "util-random.h"

#include "flow.h"
#include "flow-queue.h"
#include "flow-hash.h"
#include "flow-util.h"
#include "flow-private.h"
#include "flow-manager.h"
#include "flow-storage.h"
#include "flow-bypass.h"
#include "flow-spare-pool.h"
#include "flow-callbacks.h"

#include "stream-tcp-private.h"

#include "util-unittest-helper.h"
#include "util-byte.h"
#include "util-misc.h"
#include "util-macset.h"
#include "util-flow-rate.h"

#include "util-debug.h"
#include "util-device-private.h"

#include "rust.h"
#include "app-layer-parser.h"
#include "app-layer-expectation.h"

#define FLOW_DEFAULT_EMERGENCY_RECOVERY 30

//#define FLOW_DEFAULT_HASHSIZE    262144
#define FLOW_DEFAULT_HASHSIZE    65536
//#define FLOW_DEFAULT_MEMCAP      128 * 1024 * 1024 /* 128 MB */
#define FLOW_DEFAULT_MEMCAP      (32 * 1024 * 1024) /* 32 MB */

#define FLOW_DEFAULT_PREALLOC    10000

SC_ATOMIC_DECLARE(FlowProtoTimeoutPtr, flow_timeouts);

/** atomic int that is used when freeing a flow from the hash. In this
 *  case we walk the hash to find a flow to free. This var records where
 *  we left off in the hash. Without this only the top rows of the hash
 *  are freed. This isn't just about fairness. Under severe pressure, the
 *  hash rows on top would be all freed and the time to find a flow to
 *  free increased with every run. */
SC_ATOMIC_DECLARE(unsigned int, flow_prune_idx);

/** atomic flags */
SC_ATOMIC_DECLARE(unsigned int, flow_flags);

/** FlowProto specific timeouts and free/state functions */

FlowProtoTimeout flow_timeouts_normal[FLOW_PROTO_MAX];
FlowProtoTimeout flow_timeouts_emerg[FLOW_PROTO_MAX];
FlowProtoTimeout flow_timeouts_delta[FLOW_PROTO_MAX];
FlowProtoFreeFunc flow_freefuncs[FLOW_PROTO_MAX];

FlowConfig flow_config;

/** flow memuse counter (atomic), for enforcing memcap limit */
SC_ATOMIC_DECLARE(uint64_t, flow_memuse);

void FlowRegisterTests(void);
void FlowInitFlowProto(void);
int FlowSetProtoFreeFunc(uint8_t, void (*Free)(void *));

/**
 *  \brief Update memcap value
 *
 *  \param size new memcap value
 */
int FlowSetMemcap(uint64_t size)
{
    if ((uint64_t)SC_ATOMIC_GET(flow_memuse) < size) {
        SC_ATOMIC_SET(flow_config.memcap, size);
        return 1;
    }

    return 0;
}

/**
 *  \brief Return memcap value
 *
 *  \retval memcap value
 */
uint64_t FlowGetMemcap(void)
{
    uint64_t memcapcopy = SC_ATOMIC_GET(flow_config.memcap);
    return memcapcopy;
}

uint64_t FlowGetMemuse(void)
{
    uint64_t memusecopy = SC_ATOMIC_GET(flow_memuse);
    return memusecopy;
}

enum ExceptionPolicy FlowGetMemcapExceptionPolicy(void)
{
    return flow_config.memcap_policy;
}

void FlowCleanupAppLayer(Flow *f)
{
    if (f == NULL || f->proto == 0)
        return;

    AppLayerParserStateCleanup(f, f->alstate, f->alparser);
    f->alstate = NULL;
    f->alparser = NULL;
}

/** \brief Set flag to indicate that flow has alerts
 *
 * \param f flow
 */
void FlowSetHasAlertsFlag(Flow *f)
{
    f->flags |= FLOW_HAS_ALERTS;
}

/** \brief Check if flow has alerts
 *
 * \param f flow
 * \retval 1 has alerts
 * \retval 0 has not alerts
 */
int FlowHasAlerts(const Flow *f)
{
    if (f->flags & FLOW_HAS_ALERTS) {
        return 1;
    }

    return 0;
}

/** \brief Set flag to indicate to change proto for the flow
 *
 * \param f flow
 */
void FlowSetChangeProtoFlag(Flow *f)
{
    f->flags |= FLOW_CHANGE_PROTO;
}

/** \brief Unset flag to indicate to change proto for the flow
 *
 * \param f flow
 */
void FlowUnsetChangeProtoFlag(Flow *f)
{
    f->flags &= ~FLOW_CHANGE_PROTO;
}

/** \brief Check if change proto flag is set for flow
 * \param f flow
 * \retval 1 change proto flag is set
 * \retval 0 change proto flag is not set
 */
int FlowChangeProto(Flow *f)
{
    if (f->flags & FLOW_CHANGE_PROTO) {
        return 1;
    }

    return 0;
}

static inline void FlowSwapFlags(Flow *f)
{
    SWAP_FLAGS(f->flags, FLOW_TO_SRC_SEEN, FLOW_TO_DST_SEEN);
    SWAP_FLAGS(f->flags, FLOW_SGH_TOSERVER, FLOW_SGH_TOCLIENT);

    SWAP_FLAGS(f->flags, FLOW_TOSERVER_DROP_LOGGED, FLOW_TOCLIENT_DROP_LOGGED);
    SWAP_FLAGS(f->flags, FLOW_TS_PM_ALPROTO_DETECT_DONE, FLOW_TC_PM_ALPROTO_DETECT_DONE);
    SWAP_FLAGS(f->flags, FLOW_TS_PP_ALPROTO_DETECT_DONE, FLOW_TC_PP_ALPROTO_DETECT_DONE);
    SWAP_FLAGS(f->flags, FLOW_TS_PE_ALPROTO_DETECT_DONE, FLOW_TC_PE_ALPROTO_DETECT_DONE);

    SWAP_FLAGS(f->flags, FLOW_PROTO_DETECT_TS_DONE, FLOW_PROTO_DETECT_TC_DONE);
}

static inline void FlowSwapFileFlags(Flow *f)
{
    SWAP_FLAGS(f->file_flags, FLOWFILE_NO_MAGIC_TS, FLOWFILE_NO_MAGIC_TC);
    SWAP_FLAGS(f->file_flags, FLOWFILE_NO_STORE_TS, FLOWFILE_NO_STORE_TC);
    SWAP_FLAGS(f->file_flags, FLOWFILE_NO_MD5_TS, FLOWFILE_NO_MD5_TC);
    SWAP_FLAGS(f->file_flags, FLOWFILE_NO_SHA1_TS, FLOWFILE_NO_SHA1_TC);
    SWAP_FLAGS(f->file_flags, FLOWFILE_NO_SHA256_TS, FLOWFILE_NO_SHA256_TC);
}

static inline void TcpStreamFlowSwap(Flow *f)
{
    TcpSession *ssn = f->protoctx;
    SWAP_VARS(TcpStream, ssn->server, ssn->client);
    SWAP_VARS(uint16_t, ssn->max_regions.server, ssn->max_regions.client);
    StreamTcpUrgSessionSwapped(ssn);
    if (ssn->data_first_seen_dir & STREAM_TOSERVER) {
        ssn->data_first_seen_dir = STREAM_TOCLIENT;
    } else if (ssn->data_first_seen_dir & STREAM_TOCLIENT) {
        ssn->data_first_seen_dir = STREAM_TOSERVER;
    }
}

/** \brief swap the flow's direction
 *  \note leaves the 'header' untouched. Interpret that based
 *        on FLOW_DIR_REVERSED flag.
 *  \warning: only valid before applayer parsing started. This
 *            function doesn't swap anything in Flow::alparser,
 *            Flow::alstate
 */
void FlowSwap(Flow *f)
{
    f->flags |= FLOW_DIR_REVERSED;

    SWAP_VARS(uint32_t, f->probing_parser_toserver_alproto_masks,
                   f->probing_parser_toclient_alproto_masks);

    FlowSwapFlags(f);
    FlowSwapFileFlags(f);

    SWAP_VARS(FlowThreadId, f->thread_id[0], f->thread_id[1]);

    if (f->proto == IPPROTO_TCP) {
        TcpStreamFlowSwap(f);
    }

    SWAP_VARS(AppProto, f->alproto_ts, f->alproto_tc);
    SWAP_VARS(uint8_t, f->min_ttl_toserver, f->max_ttl_toserver);
    SWAP_VARS(uint8_t, f->min_ttl_toclient, f->max_ttl_toclient);

    /* not touching Flow::alparser and Flow::alstate */

    SWAP_VARS(const void *, f->sgh_toclient, f->sgh_toserver);

    SWAP_VARS(uint32_t, f->todstpktcnt, f->tosrcpktcnt);
    SWAP_VARS(uint64_t, f->todstbytecnt, f->tosrcbytecnt);

    if (MacSetFlowStorageEnabled()) {
        MacSet *ms = SCFlowGetStorageById(f, MacSetGetFlowStorageID());
        if (ms != NULL) {
            MacSetSwap(ms);
        }
    }
}

/**
 *  \brief determine the direction of the packet compared to the flow
 *  \retval 0 to_server
 *  \retval 1 to_client
 */
int FlowGetPacketDirection(const Flow *f, const Packet *p)
{
    const int reverse = (f->flags & FLOW_DIR_REVERSED) != 0;

    if (p->proto == IPPROTO_TCP || p->proto == IPPROTO_UDP || p->proto == IPPROTO_SCTP) {
        if (!(CMP_PORT(p->sp,p->dp))) {
            /* update flags and counters */
            if (CMP_PORT(f->sp,p->sp)) {
                return TOSERVER ^ reverse;
            } else {
                return TOCLIENT ^ reverse;
            }
        } else {
            if (CMP_ADDR(&f->src,&p->src)) {
                return TOSERVER ^ reverse;
            } else {
                return TOCLIENT ^ reverse;
            }
        }
    } else if (p->proto == IPPROTO_ICMP || p->proto == IPPROTO_ICMPV6) {
        if (CMP_ADDR(&f->src,&p->src)) {
            return TOSERVER  ^ reverse;
        } else {
            return TOCLIENT ^ reverse;
        }
    }

    /* default to toserver */
    return TOSERVER;
}

/**
 *  \brief Check to update "seen" flags
 *
 *  \param p packet
 *
 *  \retval 1 true
 *  \retval 0 false
 */
static inline int FlowUpdateSeenFlag(const Packet *p)
{
    if (PacketIsICMPv4(p)) {
        if (ICMPV4_IS_ERROR_MSG(p->icmp_s.type)) {
            return 0;
        }
    }

    return 1;
}

static inline void FlowUpdateTtlTS(Flow *f, uint8_t ttl)
{
    if (f->min_ttl_toserver == 0) {
        f->min_ttl_toserver = ttl;
    } else {
        f->min_ttl_toserver = MIN(f->min_ttl_toserver, ttl);
    }
    f->max_ttl_toserver = MAX(f->max_ttl_toserver, ttl);
}

static inline void FlowUpdateTtlTC(Flow *f, uint8_t ttl)
{
    if (f->min_ttl_toclient == 0) {
        f->min_ttl_toclient = ttl;
    } else {
        f->min_ttl_toclient = MIN(f->min_ttl_toclient, ttl);
    }
    f->max_ttl_toclient = MAX(f->max_ttl_toclient, ttl);
}

static inline void FlowUpdateFlowRate(
        ThreadVars *tv, DecodeThreadVars *dtv, Flow *f, const Packet *p, int dir)
{
    if (FlowRateStorageEnabled()) {
        /* No need to update the struct if flow is already marked as elephant flow */
        if ((dir == TOSERVER) && (f->flags & FLOW_IS_ELEPHANT_TOSERVER))
            return;
        if ((dir == TOCLIENT) && (f->flags & FLOW_IS_ELEPHANT_TOCLIENT))
            return;
        FlowRateStore *frs = SCFlowGetStorageById(f, FlowRateGetStorageID());
        if (frs != NULL) {
            FlowRateStoreUpdate(frs, p->ts, GET_PKT_LEN(p), dir);
            bool fr_exceeds = FlowRateIsExceeding(frs, dir);
            if (fr_exceeds) {
                SCLogDebug("Flow rate for flow %p exceeds the configured values, marking it as an "
                           "elephant flow",
                        f);
                if (dir == TOSERVER) {
                    f->flags |= FLOW_IS_ELEPHANT_TOSERVER;
                    if (tv != NULL) {
                        if ((f->flags & FLOW_IS_ELEPHANT_TOCLIENT) == 0) {
                            StatsCounterIncr(&tv->stats, dtv->counter_flow_elephant);
                        }
                        StatsCounterIncr(&tv->stats, dtv->counter_flow_elephant_toserver);
                    }
                } else {
                    f->flags |= FLOW_IS_ELEPHANT_TOCLIENT;
                    if (tv != NULL) {
                        if ((f->flags & FLOW_IS_ELEPHANT_TOSERVER) == 0) {
                            StatsCounterIncr(&tv->stats, dtv->counter_flow_elephant);
                        }
                        StatsCounterIncr(&tv->stats, dtv->counter_flow_elephant_toclient);
                    }
                }
            }
        }
    }
}

static inline void FlowUpdateEthernet(
        ThreadVars *tv, DecodeThreadVars *dtv, Flow *f, const Packet *p, bool toserver)
{
    if (PacketIsEthernet(p) && MacSetFlowStorageEnabled()) {
        const EthernetHdr *ethh = PacketGetEthernet(p);
        MacSet *ms = SCFlowGetStorageById(f, MacSetGetFlowStorageID());
        if (ms != NULL) {
            if (toserver) {
                MacSetAddWithCtr(ms, ethh->eth_src, ethh->eth_dst, tv,
                                 dtv->counter_max_mac_addrs_src,
                                 dtv->counter_max_mac_addrs_dst);
            } else {
                MacSetAddWithCtr(ms, ethh->eth_dst, ethh->eth_src, tv,
                                 dtv->counter_max_mac_addrs_dst,
                                 dtv->counter_max_mac_addrs_src);
            }
        }
    }
}

#ifdef CAPTURE_OFFLOAD
/** \brief Register end of capture bypass for a flow
 *
 *  \param f locked flow
 *  \param fc bypass info of the flow
 *
 *  \retval true the capture bypass was ended
 *  \retval false the flow was not polled: nothing to end
 */
bool FlowCaptureBypassEnd(Flow *f, FlowBypassInfo *fc)
{
    if (fc->BypassUpdate == NULL) {
        return false;
    }
    fc->BypassUpdate = NULL;
    LiveDevice *dev = LiveDeviceGetById(f->livedev_id);
    if (dev) {
        if (FLOW_IS_IPV4(f)) {
            LiveDevSubBypassStats(dev, 1, AF_INET);
        } else if (FLOW_IS_IPV6(f)) {
            LiveDevSubBypassStats(dev, 1, AF_INET6);
        }
    }
    return true;
}

/** \brief Release a flow downgraded to local bypass from the capture method
 *
 *  \param f locked flow, already in local bypass
 */
static void FlowCaptureBypassDowngrade(ThreadVars *tv, DecodeThreadVars *dtv, Flow *f)
{
    StatsCounterIncr(&tv->stats, dtv->counter_flow_bypassed_downgraded);
    FlowBypassInfo *fc = SCFlowGetStorageById(f, GetFlowBypassInfoID());
    if (fc == NULL) {
        return;
    }
    const uint64_t pkts = fc->todstpktcnt + fc->tosrcpktcnt;
    const uint64_t bytes = fc->todstbytecnt + fc->tosrcbytecnt;
    if (fc->BypassDowngrade != NULL) {
        fc->BypassDowngrade(f, fc->bypass_data);
    }
    const uint64_t new_pkts = fc->todstpktcnt + fc->tosrcpktcnt - pkts;
    const uint64_t new_bytes = fc->todstbytecnt + fc->tosrcbytecnt - bytes;
    if (new_pkts > 0) {
        LiveDevice *dev = LiveDeviceGetById(f->livedev_id);
        if (dev) {
            SC_ATOMIC_ADD(dev->bypassed, new_pkts);
        }
        StatsCounterAddI64(&tv->stats, dtv->counter_flow_bypassed_pkts, (int64_t)new_pkts);
        StatsCounterAddI64(&tv->stats, dtv->counter_flow_bypassed_bytes, (int64_t)new_bytes);
    }
    FlowCaptureBypassEnd(f, fc);
}
#endif

/** \brief Update Packet and Flow
 *
 *  Updates packet and flow based on the new packet.
 *
 *  \param f locked flow
 *  \param p packet
 *
 *  \note overwrites p::flowflags
 */
void FlowHandlePacketUpdate(Flow *f, Packet *p, ThreadVars *tv, DecodeThreadVars *dtv)
{
    SCLogDebug("packet %" PRIu64 " -- flow %p", PcapPacketCntGet(p), f);

    const int pkt_dir = FlowGetPacketDirection(f, p);
#ifdef CAPTURE_OFFLOAD
    int state = f->flow_state;

    if (state != FLOW_STATE_CAPTURE_BYPASSED) {
#endif
        /* update the last seen timestamp of this flow */
        if (SCTIME_CMP_GT(p->ts, f->lastts)) {
            f->lastts = p->ts;
        }
#ifdef CAPTURE_OFFLOAD
    } else {
        FlowProtoTimeoutPtr flow_timeouts = SC_ATOMIC_GET(flow_timeouts);
        /* still seeing packet, we downgrade to local bypass */
        if (SCTIME_SECS(p->ts) - SCTIME_SECS(f->lastts) >
                flow_timeouts[f->protomap].bypassed_timeout / 2) {
            SCLogDebug("Downgrading flow to local bypass");
            f->lastts = p->ts;
            FlowUpdateState(f, FLOW_STATE_LOCAL_BYPASSED);
            FlowCaptureBypassDowngrade(tv, dtv, f);
        } else {
            /* In IPS mode the packet could come from the other interface so it would
             * need to be bypassed */
            if (EngineModeIsIPS()) {
                BypassedFlowUpdate(f, p);
            }
        }
    }
#endif
    /* update flags and counters */
    if (pkt_dir == TOSERVER) {
        f->todstpktcnt++;
        f->todstbytecnt += GET_PKT_LEN(p);
        FlowUpdateFlowRate(tv, dtv, f, p, TOSERVER);
        p->flowflags = FLOW_PKT_TOSERVER;
        if (!(f->flags & FLOW_TO_DST_SEEN)) {
            if (FlowUpdateSeenFlag(p)) {
                f->flags |= FLOW_TO_DST_SEEN;
                p->flowflags |= FLOW_PKT_TOSERVER_FIRST;
                p->pkt_hooks |= BIT_U16(SIGNATURE_HOOK_PKT_FLOW_START);
            }
        }
        /* xfer proto detect ts flag to first packet in ts dir */
        if (f->flags & FLOW_PROTO_DETECT_TS_DONE) {
            f->flags &= ~FLOW_PROTO_DETECT_TS_DONE;
            p->flags |= PKT_PROTO_DETECT_TS_DONE;
        }
        FlowUpdateEthernet(tv, dtv, f, p, true);
        /* update flow's ttl fields if needed */
        if (PacketIsIPv4(p)) {
            const IPV4Hdr *ip4h = PacketGetIPv4(p);
            FlowUpdateTtlTS(f, IPV4_GET_RAW_IPTTL(ip4h));
        } else if (PacketIsIPv6(p)) {
            const IPV6Hdr *ip6h = PacketGetIPv6(p);
            FlowUpdateTtlTS(f, IPV6_GET_RAW_HLIM(ip6h));
        }
    } else {
        f->tosrcpktcnt++;
        f->tosrcbytecnt += GET_PKT_LEN(p);
        FlowUpdateFlowRate(tv, dtv, f, p, TOCLIENT);
        p->flowflags = FLOW_PKT_TOCLIENT;
        if (!(f->flags & FLOW_TO_SRC_SEEN)) {
            if (FlowUpdateSeenFlag(p)) {
                f->flags |= FLOW_TO_SRC_SEEN;
                p->flowflags |= FLOW_PKT_TOCLIENT_FIRST;
                p->pkt_hooks |= BIT_U16(SIGNATURE_HOOK_PKT_FLOW_START);
            }
        }
        /* xfer proto detect tc flag to first packet in tc dir */
        if (f->flags & FLOW_PROTO_DETECT_TC_DONE) {
            f->flags &= ~FLOW_PROTO_DETECT_TC_DONE;
            p->flags |= PKT_PROTO_DETECT_TC_DONE;
        }
        FlowUpdateEthernet(tv, dtv, f, p, false);
        /* update flow's ttl fields if needed */
        if (PacketIsIPv4(p)) {
            const IPV4Hdr *ip4h = PacketGetIPv4(p);
            FlowUpdateTtlTC(f, IPV4_GET_RAW_IPTTL(ip4h));
        } else if (PacketIsIPv6(p)) {
            const IPV6Hdr *ip6h = PacketGetIPv6(p);
            FlowUpdateTtlTC(f, IPV6_GET_RAW_HLIM(ip6h));
        }
    }
    if (f->thread_id[pkt_dir] == 0) {
        f->thread_id[pkt_dir] = (FlowThreadId)tv->id;
    }

    if (f->flow_state == FLOW_STATE_ESTABLISHED) {
        SCLogDebug("pkt %p FLOW_PKT_ESTABLISHED", p);
        p->flowflags |= FLOW_PKT_ESTABLISHED;

    } else if (f->proto == IPPROTO_TCP) {
        TcpSession *ssn = (TcpSession *)f->protoctx;
        if (ssn != NULL && ssn->state >= TCP_ESTABLISHED) {
            p->flowflags |= FLOW_PKT_ESTABLISHED;
        }
    } else if ((f->flags & (FLOW_TO_DST_SEEN|FLOW_TO_SRC_SEEN)) ==
            (FLOW_TO_DST_SEEN|FLOW_TO_SRC_SEEN)) {
        SCLogDebug("pkt %p FLOW_PKT_ESTABLISHED", p);
        p->flowflags |= FLOW_PKT_ESTABLISHED;

        if (
#ifdef CAPTURE_OFFLOAD
                (f->flow_state != FLOW_STATE_CAPTURE_BYPASSED) &&
#endif
                (f->flow_state != FLOW_STATE_LOCAL_BYPASSED)) {
            FlowUpdateState(f, FLOW_STATE_ESTABLISHED);
        }
    }

    if (f->flags & FLOW_ACTION_DROP) {
        if (f->flags & FLOW_ACTION_BY_FIREWALL) {
            PacketDrop(p, ACTION_DROP, PKT_DROP_REASON_FW_FLOW_DROP);
        } else if (f->flags & FLOW_ACTION_BY_EXCEPTION_POLICY) {
            PacketDrop(p, ACTION_DROP, PKT_DROP_REASON_EP_FLOW_DROP);
        } else {
            PacketDrop(p, ACTION_DROP, PKT_DROP_REASON_FLOW_DROP);
        }
    }

    if (f->flags & FLOW_NOPAYLOAD_INSPECTION) {
        SCLogDebug("setting FLOW_NOPAYLOAD_INSPECTION flag on flow %p", f);
        DecodeSetNoPayloadInspectionFlag(p);
    }

    SCFlowRunUpdateCallbacks(tv, f, p);
}

/** \brief Entry point for packet flow handling
 *
 * This is called for every packet.
 *
 *  \param tv threadvars
 *  \param dtv decode thread vars (for flow output api thread data)
 *  \param p packet to handle flow for
 */
void FlowHandlePacket(ThreadVars *tv, FlowLookupStruct *fls, Packet *p)
{
    /* Get this packet's flow from the hash. FlowHandlePacket() will setup
     * a new flow if necessary. If we get NULL, we're out of flow memory.
     * The returned flow is locked. */
    Flow *f = FlowGetFlowFromHash(tv, fls, p, &p->flow);
    if (f != NULL) {
        /* set the flow in the packet */
        p->flags |= PKT_HAS_FLOW;
    }
}

/** \brief initialize the configuration
 *  \warning Not thread safe */
void FlowInitConfig(bool quiet)
{
    SCLogDebug("initializing flow engine...");

    memset(&flow_config,  0, sizeof(flow_config));
    SC_ATOMIC_INIT(flow_flags);
    SC_ATOMIC_INIT(flow_memuse);
    SC_ATOMIC_INIT(flow_prune_idx);
    SC_ATOMIC_INIT(flow_config.memcap);
    FlowQueueInit(&flow_recycle_q);

    /* set defaults */
    flow_config.hash_rand   = (uint32_t)RandomGet();
    flow_config.hash_size   = FLOW_DEFAULT_HASHSIZE;
    flow_config.prealloc    = FLOW_DEFAULT_PREALLOC;
    SC_ATOMIC_SET(flow_config.memcap, FLOW_DEFAULT_MEMCAP);

    /* If we have specific config, overwrite the defaults with them,
     * otherwise, leave the default values */
    intmax_t val = 0;
    if (SCConfGetInt("flow.emergency-recovery", &val) == 1) {
        if (val <= 100 && val >= 1) {
            flow_config.emergency_recovery = (uint8_t)val;
        } else {
            SCLogError("flow.emergency-recovery must be in the range of "
                       "1 and 100 (as percentage)");
            flow_config.emergency_recovery = FLOW_DEFAULT_EMERGENCY_RECOVERY;
        }
    } else {
        SCLogDebug("flow.emergency-recovery, using default value");
        flow_config.emergency_recovery = FLOW_DEFAULT_EMERGENCY_RECOVERY;
    }

    /* Check if we have memcap and hash_size defined at config */
    const char *conf_val;
    uint32_t configval = 0;

    /** set config values for memcap, prealloc and hash_size */
    uint64_t flow_memcap_copy = 0;
    if ((SCConfGet("flow.memcap", &conf_val)) == 1) {
        if (conf_val == NULL) {
            FatalError("Invalid value for flow.memcap: NULL");
        }

        if (ParseSizeStringU64(conf_val, &flow_memcap_copy) < 0) {
            SCLogError("Error parsing flow.memcap "
                       "from conf file - %s.  Killing engine",
                    conf_val);
            exit(EXIT_FAILURE);
        } else {
            SC_ATOMIC_SET(flow_config.memcap, flow_memcap_copy);
        }
    }
    if ((SCConfGet("flow.hash-size", &conf_val)) == 1) {
        if (conf_val == NULL) {
            FatalError("Invalid value for flow.hash-size: NULL");
        }

        if (StringParseUint32(&configval, 10, strlen(conf_val), conf_val) && configval != 0) {
            flow_config.hash_size = configval;
        } else {
            FatalError("Invalid value for flow.hash-size. Must be a numeric value in the range "
                       "1-4294967295");
        }
    }
    if ((SCConfGet("flow.prealloc", &conf_val)) == 1) {
        if (conf_val == NULL) {
            FatalError("Invalid value for flow.prealloc: NULL");
        }

        if (StringParseUint32(&configval, 10, strlen(conf_val),
                                    conf_val) > 0) {
            flow_config.prealloc = configval;
        }
    }

    flow_config.memcap_policy = ExceptionPolicyParse("flow.memcap-policy", false);

    SCLogDebug("Flow config from suricata.yaml: memcap: %"PRIu64", hash-size: "
               "%"PRIu32", prealloc: %"PRIu32, SC_ATOMIC_GET(flow_config.memcap),
               flow_config.hash_size, flow_config.prealloc);

    /* alloc hash memory */
    uint64_t hash_size = flow_config.hash_size * sizeof(FlowBucket);
    if (!(FLOW_CHECK_MEMCAP(hash_size))) {
        SCLogError("allocating flow hash failed: "
                   "max flow memcap is smaller than projected hash size. "
                   "Memcap: %" PRIu64 ", Hash table size %" PRIu64 ". Calculate "
                   "total hash size by multiplying \"flow.hash-size\" with %" PRIuMAX ", "
                   "which is the hash bucket size.",
                SC_ATOMIC_GET(flow_config.memcap), hash_size, (uintmax_t)sizeof(FlowBucket));
        exit(EXIT_FAILURE);
    }
    flow_hash = SCMallocAligned(flow_config.hash_size * sizeof(FlowBucket), CLS);
    if (unlikely(flow_hash == NULL)) {
        FatalError("Fatal error encountered in FlowInitConfig. Exiting...");
    }
    memset(flow_hash, 0, flow_config.hash_size * sizeof(FlowBucket));

    uint32_t i = 0;
    for (i = 0; i < flow_config.hash_size; i++) {
        FBLOCK_INIT(&flow_hash[i]);
        SC_ATOMIC_INIT(flow_hash[i].next_ts);
    }
    (void) SC_ATOMIC_ADD(flow_memuse, (flow_config.hash_size * sizeof(FlowBucket)));

    if (!quiet) {
        SCLogConfig("allocated %"PRIu64" bytes of memory for the flow hash... "
                  "%" PRIu32 " buckets of size %" PRIuMAX "",
                  SC_ATOMIC_GET(flow_memuse), flow_config.hash_size,
                  (uintmax_t)sizeof(FlowBucket));
    }
    FlowSparePoolInit();
    if (!quiet) {
        SCLogConfig("flow memory usage: %"PRIu64" bytes, maximum: %"PRIu64,
                SC_ATOMIC_GET(flow_memuse), SC_ATOMIC_GET(flow_config.memcap));
    }

    FlowInitFlowProto();

    uint32_t sz = sizeof(Flow) + SCFlowStorageSize();
    SCLogConfig("flow size %u, memcap allows for %" PRIu64 " flows. Per hash row in perfect "
                "conditions %" PRIu64,
            sz, flow_memcap_copy / sz, (flow_memcap_copy / sz) / flow_config.hash_size);
}

void FlowReset(void)
{
    // resets the flows (for reuse by fuzzing)
    for (uint32_t u = 0; u < flow_config.hash_size; u++) {
        Flow *f = flow_hash[u].head;
        while (f) {
            Flow *n = f->next;
            uint8_t proto_map = FlowGetProtoMapping(f->proto);
            FlowClearMemory(f, proto_map);
            FlowFree(f);
            f = n;
        }
        flow_hash[u].head = NULL;
    }
}

/** \brief shutdown the flow engine
 *  \warning Not thread safe */
void FlowShutdown(void)
{
    Flow *f;
    while ((f = FlowDequeue(&flow_recycle_q))) {
        FlowFree(f);
    }

    /* clear and free the hash */
    if (flow_hash != NULL) {
        /* clean up flow mutexes */
        for (uint32_t u = 0; u < flow_config.hash_size; u++) {
            f = flow_hash[u].head;
            while (f) {
                Flow *n = f->next;
                uint8_t proto_map = FlowGetProtoMapping(f->proto);
                FlowClearMemory(f, proto_map);
                FlowFree(f);
                f = n;
            }
            f = flow_hash[u].evicted;
            while (f) {
                Flow *n = f->next;
                uint8_t proto_map = FlowGetProtoMapping(f->proto);
                FlowClearMemory(f, proto_map);
                FlowFree(f);
                f = n;
            }

            FBLOCK_DESTROY(&flow_hash[u]);
        }
        SCFreeAligned(flow_hash);
        flow_hash = NULL;
    }
    (void) SC_ATOMIC_SUB(flow_memuse, flow_config.hash_size * sizeof(FlowBucket));
    FlowQueueDestroy(&flow_recycle_q);
    FlowSparePoolDestroy();
    DEBUG_VALIDATE_BUG_ON(SC_ATOMIC_GET(flow_memuse) != 0);
}

/**
 *  \brief  Function to set the default timeout, free function and flow state
 *          function for all supported flow_proto.
 */

void FlowInitFlowProto(void)
{
    FlowTimeoutsInit();

#define SET_DEFAULTS(p, n, e, c, b, ne, ee, ce, be)     \
    flow_timeouts_normal[(p)].new_timeout = (n);     \
    flow_timeouts_normal[(p)].est_timeout = (e);     \
    flow_timeouts_normal[(p)].closed_timeout = (c);  \
    flow_timeouts_normal[(p)].bypassed_timeout = (b); \
    flow_timeouts_emerg[(p)].new_timeout = (ne);     \
    flow_timeouts_emerg[(p)].est_timeout = (ee);     \
    flow_timeouts_emerg[(p)].closed_timeout = (ce); \
    flow_timeouts_emerg[(p)].bypassed_timeout = (be); \

    SET_DEFAULTS(FLOW_PROTO_DEFAULT,
                FLOW_DEFAULT_NEW_TIMEOUT, FLOW_DEFAULT_EST_TIMEOUT,
                    0, FLOW_DEFAULT_BYPASSED_TIMEOUT,
                FLOW_DEFAULT_EMERG_NEW_TIMEOUT, FLOW_DEFAULT_EMERG_EST_TIMEOUT,
                    0, FLOW_DEFAULT_EMERG_BYPASSED_TIMEOUT);
    SET_DEFAULTS(FLOW_PROTO_TCP,
                FLOW_IPPROTO_TCP_NEW_TIMEOUT, FLOW_IPPROTO_TCP_EST_TIMEOUT,
                    FLOW_IPPROTO_TCP_CLOSED_TIMEOUT, FLOW_IPPROTO_TCP_BYPASSED_TIMEOUT,
                FLOW_IPPROTO_TCP_EMERG_NEW_TIMEOUT, FLOW_IPPROTO_TCP_EMERG_EST_TIMEOUT,
                    FLOW_IPPROTO_TCP_EMERG_CLOSED_TIMEOUT, FLOW_DEFAULT_EMERG_BYPASSED_TIMEOUT);
    SET_DEFAULTS(FLOW_PROTO_UDP,
                FLOW_IPPROTO_UDP_NEW_TIMEOUT, FLOW_IPPROTO_UDP_EST_TIMEOUT,
                    0, FLOW_IPPROTO_UDP_BYPASSED_TIMEOUT,
                FLOW_IPPROTO_UDP_EMERG_NEW_TIMEOUT, FLOW_IPPROTO_UDP_EMERG_EST_TIMEOUT,
                    0, FLOW_DEFAULT_EMERG_BYPASSED_TIMEOUT);
    SET_DEFAULTS(FLOW_PROTO_ICMP,
                FLOW_IPPROTO_ICMP_NEW_TIMEOUT, FLOW_IPPROTO_ICMP_EST_TIMEOUT,
                    0, FLOW_IPPROTO_ICMP_BYPASSED_TIMEOUT,
                FLOW_IPPROTO_ICMP_EMERG_NEW_TIMEOUT, FLOW_IPPROTO_ICMP_EMERG_EST_TIMEOUT,
                    0, FLOW_DEFAULT_EMERG_BYPASSED_TIMEOUT);

    flow_freefuncs[FLOW_PROTO_DEFAULT].Freefunc = NULL;
    flow_freefuncs[FLOW_PROTO_TCP].Freefunc = NULL;
    flow_freefuncs[FLOW_PROTO_UDP].Freefunc = NULL;
    flow_freefuncs[FLOW_PROTO_ICMP].Freefunc = NULL;

    /* Let's see if we have custom timeouts defined from config */
    const char *new = NULL;
    const char *established = NULL;
    const char *closed = NULL;
    const char *bypassed = NULL;
    const char *emergency_new = NULL;
    const char *emergency_established = NULL;
    const char *emergency_closed = NULL;
    const char *emergency_bypassed = NULL;

    SCConfNode *flow_timeouts = SCConfGetNode("flow-timeouts");
    if (flow_timeouts != NULL) {
        SCConfNode *proto = NULL;
        uint32_t configval = 0;

        /* Defaults. */
        proto = SCConfNodeLookupChild(flow_timeouts, "default");
        if (proto != NULL) {
            new = SCConfNodeLookupChildValue(proto, "new");
            established = SCConfNodeLookupChildValue(proto, "established");
            closed = SCConfNodeLookupChildValue(proto, "closed");
            bypassed = SCConfNodeLookupChildValue(proto, "bypassed");
            emergency_new = SCConfNodeLookupChildValue(proto, "emergency-new");
            emergency_established = SCConfNodeLookupChildValue(proto, "emergency-established");
            emergency_closed = SCConfNodeLookupChildValue(proto, "emergency-closed");
            emergency_bypassed = SCConfNodeLookupChildValue(proto, "emergency-bypassed");

            if (new != NULL &&
                StringParseUint32(&configval, 10, strlen(new), new) > 0) {

                    flow_timeouts_normal[FLOW_PROTO_DEFAULT].new_timeout = configval;
            }
            if (established != NULL &&
                StringParseUint32(&configval, 10, strlen(established),
                                        established) > 0) {

                flow_timeouts_normal[FLOW_PROTO_DEFAULT].est_timeout = configval;
            }
            if (closed != NULL &&
                StringParseUint32(&configval, 10, strlen(closed),
                                        closed) > 0) {

                flow_timeouts_normal[FLOW_PROTO_DEFAULT].closed_timeout = configval;
            }
            if (bypassed != NULL &&
                    StringParseUint32(&configval, 10,
                                            strlen(bypassed),
                                            bypassed) > 0) {

                flow_timeouts_normal[FLOW_PROTO_DEFAULT].bypassed_timeout = configval;
            }
            if (emergency_new != NULL &&
                StringParseUint32(&configval, 10, strlen(emergency_new),
                                        emergency_new) > 0) {

                flow_timeouts_emerg[FLOW_PROTO_DEFAULT].new_timeout = configval;
            }
            if (emergency_established != NULL &&
                    StringParseUint32(&configval, 10,
                                            strlen(emergency_established),
                                            emergency_established) > 0) {

                flow_timeouts_emerg[FLOW_PROTO_DEFAULT].est_timeout= configval;
            }
            if (emergency_closed != NULL &&
                    StringParseUint32(&configval, 10,
                                            strlen(emergency_closed),
                                            emergency_closed) > 0) {

                flow_timeouts_emerg[FLOW_PROTO_DEFAULT].closed_timeout = configval;
            }
            if (emergency_bypassed != NULL &&
                    StringParseUint32(&configval, 10,
                                            strlen(emergency_bypassed),
                                            emergency_bypassed) > 0) {

                flow_timeouts_emerg[FLOW_PROTO_DEFAULT].bypassed_timeout = configval;
            }
        }

        /* TCP. */
        proto = SCConfNodeLookupChild(flow_timeouts, "tcp");
        if (proto != NULL) {
            new = SCConfNodeLookupChildValue(proto, "new");
            established = SCConfNodeLookupChildValue(proto, "established");
            closed = SCConfNodeLookupChildValue(proto, "closed");
            bypassed = SCConfNodeLookupChildValue(proto, "bypassed");
            emergency_new = SCConfNodeLookupChildValue(proto, "emergency-new");
            emergency_established = SCConfNodeLookupChildValue(proto, "emergency-established");
            emergency_closed = SCConfNodeLookupChildValue(proto, "emergency-closed");
            emergency_bypassed = SCConfNodeLookupChildValue(proto, "emergency-bypassed");

            if (new != NULL &&
                StringParseUint32(&configval, 10, strlen(new), new) > 0) {

                flow_timeouts_normal[FLOW_PROTO_TCP].new_timeout = configval;
            }
            if (established != NULL &&
                StringParseUint32(&configval, 10, strlen(established),
                                        established) > 0) {

                flow_timeouts_normal[FLOW_PROTO_TCP].est_timeout = configval;
            }
            if (closed != NULL &&
                StringParseUint32(&configval, 10, strlen(closed),
                                        closed) > 0) {

                flow_timeouts_normal[FLOW_PROTO_TCP].closed_timeout = configval;
            }
            if (bypassed != NULL &&
                    StringParseUint32(&configval, 10,
                                            strlen(bypassed),
                                            bypassed) > 0) {

                flow_timeouts_normal[FLOW_PROTO_TCP].bypassed_timeout = configval;
            }
            if (emergency_new != NULL &&
                StringParseUint32(&configval, 10, strlen(emergency_new),
                                        emergency_new) > 0) {

                flow_timeouts_emerg[FLOW_PROTO_TCP].new_timeout = configval;
            }
            if (emergency_established != NULL &&
                StringParseUint32(&configval, 10,
                                        strlen(emergency_established),
                                        emergency_established) > 0) {

                flow_timeouts_emerg[FLOW_PROTO_TCP].est_timeout = configval;
            }
            if (emergency_closed != NULL &&
                StringParseUint32(&configval, 10,
                                        strlen(emergency_closed),
                                        emergency_closed) > 0) {

                flow_timeouts_emerg[FLOW_PROTO_TCP].closed_timeout = configval;
            }
            if (emergency_bypassed != NULL &&
                    StringParseUint32(&configval, 10,
                                            strlen(emergency_bypassed),
                                            emergency_bypassed) > 0) {

                flow_timeouts_emerg[FLOW_PROTO_TCP].bypassed_timeout = configval;
            }
        }

        /* UDP. */
        proto = SCConfNodeLookupChild(flow_timeouts, "udp");
        if (proto != NULL) {
            new = SCConfNodeLookupChildValue(proto, "new");
            established = SCConfNodeLookupChildValue(proto, "established");
            bypassed = SCConfNodeLookupChildValue(proto, "bypassed");
            emergency_new = SCConfNodeLookupChildValue(proto, "emergency-new");
            emergency_established = SCConfNodeLookupChildValue(proto, "emergency-established");
            emergency_bypassed = SCConfNodeLookupChildValue(proto, "emergency-bypassed");

            if (new != NULL &&
                StringParseUint32(&configval, 10, strlen(new), new) > 0) {

                flow_timeouts_normal[FLOW_PROTO_UDP].new_timeout = configval;
            }
            if (established != NULL &&
                StringParseUint32(&configval, 10, strlen(established),
                                        established) > 0) {

                flow_timeouts_normal[FLOW_PROTO_UDP].est_timeout = configval;
            }
            if (bypassed != NULL &&
                    StringParseUint32(&configval, 10,
                                            strlen(bypassed),
                                            bypassed) > 0) {

                flow_timeouts_normal[FLOW_PROTO_UDP].bypassed_timeout = configval;
            }
            if (emergency_new != NULL &&
                StringParseUint32(&configval, 10, strlen(emergency_new),
                                        emergency_new) > 0) {

                flow_timeouts_emerg[FLOW_PROTO_UDP].new_timeout = configval;
            }
            if (emergency_established != NULL &&
                StringParseUint32(&configval, 10,
                                        strlen(emergency_established),
                                        emergency_established) > 0) {

                flow_timeouts_emerg[FLOW_PROTO_UDP].est_timeout = configval;
            }
            if (emergency_bypassed != NULL &&
                    StringParseUint32(&configval, 10,
                                            strlen(emergency_bypassed),
                                            emergency_bypassed) > 0) {

                flow_timeouts_emerg[FLOW_PROTO_UDP].bypassed_timeout = configval;
            }
        }

        /* ICMP. */
        proto = SCConfNodeLookupChild(flow_timeouts, "icmp");
        if (proto != NULL) {
            new = SCConfNodeLookupChildValue(proto, "new");
            established = SCConfNodeLookupChildValue(proto, "established");
            bypassed = SCConfNodeLookupChildValue(proto, "bypassed");
            emergency_new = SCConfNodeLookupChildValue(proto, "emergency-new");
            emergency_established = SCConfNodeLookupChildValue(proto, "emergency-established");
            emergency_bypassed = SCConfNodeLookupChildValue(proto, "emergency-bypassed");

            if (new != NULL &&
                StringParseUint32(&configval, 10, strlen(new), new) > 0) {

                flow_timeouts_normal[FLOW_PROTO_ICMP].new_timeout = configval;
            }
            if (established != NULL &&
                StringParseUint32(&configval, 10, strlen(established),
                                        established) > 0) {

                flow_timeouts_normal[FLOW_PROTO_ICMP].est_timeout = configval;
            }
            if (bypassed != NULL &&
                    StringParseUint32(&configval, 10,
                                            strlen(bypassed),
                                            bypassed) > 0) {

                flow_timeouts_normal[FLOW_PROTO_ICMP].bypassed_timeout = configval;
            }
            if (emergency_new != NULL &&
                StringParseUint32(&configval, 10, strlen(emergency_new),
                                        emergency_new) > 0) {

                flow_timeouts_emerg[FLOW_PROTO_ICMP].new_timeout = configval;
            }
            if (emergency_established != NULL &&
                StringParseUint32(&configval, 10,
                                        strlen(emergency_established),
                                        emergency_established) > 0) {

                flow_timeouts_emerg[FLOW_PROTO_ICMP].est_timeout = configval;
            }
            if (emergency_bypassed != NULL &&
                    StringParseUint32(&configval, 10,
                                            strlen(emergency_bypassed),
                                            emergency_bypassed) > 0) {

                flow_timeouts_emerg[FLOW_PROTO_ICMP].bypassed_timeout = configval;
            }
        }
    }

    /* validate and if needed update emergency timeout values */
    for (uint8_t i = 0; i < FLOW_PROTO_MAX; i++) {
        const FlowProtoTimeout *n = &flow_timeouts_normal[i];
        FlowProtoTimeout *e = &flow_timeouts_emerg[i];

        if (e->est_timeout > n->est_timeout) {
            SCLogWarning("emergency timeout value %u for \'established\' "
                         "must be below regular value %u",
                    e->est_timeout, n->est_timeout);
            e->est_timeout = n->est_timeout / 10;
        }

        if (e->new_timeout > n->new_timeout) {
            SCLogWarning("emergency timeout value %u for \'new\' must be "
                         "below regular value %u",
                    e->new_timeout, n->new_timeout);
            e->new_timeout = n->new_timeout / 10;
        }

        if (e->closed_timeout > n->closed_timeout) {
            SCLogWarning("emergency timeout value %u for \'closed\' must "
                         "be below regular value %u",
                    e->closed_timeout, n->closed_timeout);
            e->closed_timeout = n->closed_timeout / 10;
        }

        if (e->bypassed_timeout > n->bypassed_timeout) {
            SCLogWarning("emergency timeout value %u for \'bypassed\' "
                         "must be below regular value %u",
                    e->bypassed_timeout, n->bypassed_timeout);
            e->bypassed_timeout = n->bypassed_timeout / 10;
        }
    }

    for (uint8_t i = 0; i < FLOW_PROTO_MAX; i++) {
        FlowProtoTimeout *n = &flow_timeouts_normal[i];
        FlowProtoTimeout *e = &flow_timeouts_emerg[i];
        FlowProtoTimeout *d = &flow_timeouts_delta[i];

        if (e->est_timeout > n->est_timeout) {
            SCLogWarning("emergency timeout value for \'established\' must be below normal value");
            e->est_timeout = n->est_timeout / 10;
        }
        d->est_timeout = n->est_timeout - e->est_timeout;

        if (e->new_timeout > n->new_timeout) {
            SCLogWarning("emergency timeout value for \'new\' must be below normal value");
            e->new_timeout = n->new_timeout / 10;
        }
        d->new_timeout = n->new_timeout - e->new_timeout;

        if (e->closed_timeout > n->closed_timeout) {
            SCLogWarning("emergency timeout value for \'closed\' must be below normal value");
            e->closed_timeout = n->closed_timeout / 10;
        }
        d->closed_timeout = n->closed_timeout - e->closed_timeout;

        if (e->bypassed_timeout > n->bypassed_timeout) {
            SCLogWarning("emergency timeout value for \'bypassed\' must be below normal value");
            e->bypassed_timeout = n->bypassed_timeout / 10;
        }
        d->bypassed_timeout = n->bypassed_timeout - e->bypassed_timeout;

        SCLogDebug("deltas: new: -%u est: -%u closed: -%u bypassed: -%u",
                d->new_timeout, d->est_timeout, d->closed_timeout, d->bypassed_timeout);
    }
}

/**
 *  \brief  Function clear the flow memory before queueing it to spare flow
 *          queue.
 *
 *  \param  f           pointer to the flow needed to be cleared.
 *  \param  proto_map   mapped value of the protocol to FLOW_PROTO's.
 */

int FlowClearMemory(Flow* f, uint8_t proto_map)
{
    SCEnter();

    if (unlikely(f->flags & FLOW_HAS_EXPECTATION)) {
        AppLayerExpectationClean(f);
    }

    /* call the protocol specific free function if we have one */
    if (flow_freefuncs[proto_map].Freefunc != NULL) {
        flow_freefuncs[proto_map].Freefunc(f->protoctx);
    }

    SCFlowFreeStorage(f);

    FLOW_RECYCLE(f);

    SCReturnInt(1);
}

/**
 *  \brief  Function to set the function to get protocol specific flow state.
 *
 *  \param   proto  protocol of which function is needed to be set.
 *  \param   Free   Function pointer which will be called to free the protocol
 *                  specific memory.
 */

int FlowSetProtoFreeFunc (uint8_t proto, void (*Free)(void *))
{
    uint8_t proto_map;
    proto_map = FlowGetProtoMapping(proto);

    flow_freefuncs[proto_map].Freefunc = Free;
    return 1;
}

/**
 *  \brief get 'disruption' flags: GAP/DEPTH/PASS
 *  \param f locked flow
 *  \param flags existing flags to be amended
 *  \retval flags original flags + disrupt flags (if any)
 *  \TODO handle UDP
 */
uint8_t FlowGetDisruptionFlags(const Flow *f, uint8_t flags)
{
    if (f->proto != IPPROTO_TCP) {
        return flags;
    }
    if (f->protoctx == NULL) {
        return flags;
    }

    uint8_t newflags = flags;
    TcpSession *ssn = f->protoctx;
    TcpStream *stream = flags & STREAM_TOSERVER ? &ssn->client : &ssn->server;

    if (stream->flags & STREAMTCP_STREAM_FLAG_DEPTH_REACHED) {
        newflags |= STREAM_DEPTH;
    }
    if (ssn->flags & STREAMTCP_FLAG_ASYNC) {
        if (stream->tcp_flags == 0) {
            newflags |= STREAM_ASYNC;
        }
    }
    /* todo: handle pass case (also for UDP!) */

    return newflags;
}

void FlowUpdateState(Flow *f, const enum FlowState s)
{
    if (s != f->flow_state) {
        /* a bypass ends the app layer without a further update: bypassed
         * flows get no flow-end packets, so the txs still pending must be
         * logged once */
        if ((s == FLOW_STATE_LOCAL_BYPASSED
#ifdef CAPTURE_OFFLOAD
                    || s == FLOW_STATE_CAPTURE_BYPASSED
#endif
                    ) &&
                f->alparser != NULL) {
            f->flags |= FLOW_APP_LAYER_FLUSH_PENDING;
        }

        /* set the state */
        // Explicit cast from the enum type to the compact version
        f->flow_state = (FlowStateType)s;

        /* update timeout policy and value */
        const uint32_t timeout_policy = FlowGetTimeoutPolicy(f);
        if (timeout_policy != f->timeout_policy) {
            f->timeout_policy = timeout_policy;
        }
    }
#ifdef UNITTESTS
    if (f->fb != NULL) {
#endif
        /* and reset the flow bucket next_ts value so that the flow manager
         * has to revisit this row */
        SC_ATOMIC_SET(f->fb->next_ts, 0);
#ifdef UNITTESTS
    }
#endif
}

/**
 * \brief Get flow last time as individual values.
 *
 * Instead of returning a pointer to the timeval copy the timeval
 * parts into output pointers to make it simpler to call from Rust
 * over FFI using only basic data types.
 */
void SCFlowGetLastTimeAsParts(const Flow *flow, uint64_t *secs, uint64_t *usecs)
{
    *secs = (uint64_t)SCTIME_SECS(flow->lastts);
    *usecs = (uint64_t)SCTIME_USECS(flow->lastts);
}

/**
 * \brief Get flow source port.
 *
 * A function to get the flow sport useful when the caller only has an
 * opaque pointer to the flow structure.
 */
uint16_t SCFlowGetSourcePort(const Flow *flow)
{
    return flow->sp;
}

const uint8_t *SCFlowGetSourceAddressAsRawPtr(const Flow *flow)
{
    return flow->src.address.address_un_data8;
}

const uint8_t *SCFlowGetDestinationAddressAsRawPtr(const Flow *flow)
{
    return flow->dst.address.address_un_data8;
}

/**
 * \brief Return true if the flow is IPv4.
 */
bool SCFlowIsIPv4(const Flow *flow)
{
    return FLOW_IS_IPV4(flow);
}

/**
 * \brief Return true if the flow is IPv6.
 */
bool SCFlowIsIPv6(const Flow *flow)
{
    return FLOW_IS_IPV6(flow);
}

/**
 * \brief Get flow IP protocol.
 */
uint8_t SCFlowGetIPProtocol(const Flow *flow)
{
    return flow->proto;
}

AppProto SCFlowGetAppProtocol(const Flow *f)
{
    return f->alproto;
}

AppProto SCFlowGetAppProtocolToClient(const Flow *f)
{
    return f->alproto_tc;
}

/**
 * \brief Get flow destination port.
 *
 * A function to get the flow dport useful when the caller only has an
 * opaque pointer to the flow structure.
 */

uint16_t SCFlowGetDestinationPort(const Flow *flow)
{
    return flow->dp;
}

/**
 * \brief Get the number of packets seen toserver.
 */
uint32_t SCFlowGetToServerPacketCount(const Flow *flow)
{
    return flow->todstpktcnt;
}

/**
 * \brief Get the number of packets seen toclient.
 */
uint32_t SCFlowGetToClientPacketCount(const Flow *flow)
{
    return flow->tosrcpktcnt;
}

/**
 * \brief Get flow flags.
 *
 * A function to get the flow flags useful when the caller only has an
 * opaque pointer to the flow structure.
 */
uint64_t SCFlowGetFlags(const Flow *flow)
{
    return flow->flags;
}
/************************************Unittests*******************************/

#ifdef UNITTESTS
#include "threads.h"

/**
 *  \test   Test the setting of the per protocol timeouts.
 *
 *  \retval On success it returns 1 and on failure 0.
 */

static int FlowTest01 (void)
{
    uint8_t proto_map;

    FlowInitFlowProto();
    proto_map = FlowGetProtoMapping(IPPROTO_TCP);
    FAIL_IF(flow_timeouts_normal[proto_map].new_timeout != FLOW_IPPROTO_TCP_NEW_TIMEOUT);
    FAIL_IF(flow_timeouts_normal[proto_map].est_timeout != FLOW_IPPROTO_TCP_EST_TIMEOUT);
    FAIL_IF(flow_timeouts_emerg[proto_map].new_timeout != FLOW_IPPROTO_TCP_EMERG_NEW_TIMEOUT);
    FAIL_IF(flow_timeouts_emerg[proto_map].est_timeout != FLOW_IPPROTO_TCP_EMERG_EST_TIMEOUT);

    proto_map = FlowGetProtoMapping(IPPROTO_UDP);
    FAIL_IF(flow_timeouts_normal[proto_map].new_timeout != FLOW_IPPROTO_UDP_NEW_TIMEOUT);
    FAIL_IF(flow_timeouts_normal[proto_map].est_timeout != FLOW_IPPROTO_UDP_EST_TIMEOUT);
    FAIL_IF(flow_timeouts_emerg[proto_map].new_timeout != FLOW_IPPROTO_UDP_EMERG_NEW_TIMEOUT);
    FAIL_IF(flow_timeouts_emerg[proto_map].est_timeout != FLOW_IPPROTO_UDP_EMERG_EST_TIMEOUT);

    proto_map = FlowGetProtoMapping(IPPROTO_ICMP);
    FAIL_IF(flow_timeouts_normal[proto_map].new_timeout != FLOW_IPPROTO_ICMP_NEW_TIMEOUT);
    FAIL_IF(flow_timeouts_normal[proto_map].est_timeout != FLOW_IPPROTO_ICMP_EST_TIMEOUT);
    FAIL_IF(flow_timeouts_emerg[proto_map].new_timeout != FLOW_IPPROTO_ICMP_EMERG_NEW_TIMEOUT);
    FAIL_IF(flow_timeouts_emerg[proto_map].est_timeout != FLOW_IPPROTO_ICMP_EMERG_EST_TIMEOUT);

    proto_map = FlowGetProtoMapping(IPPROTO_DCCP);
    FAIL_IF(flow_timeouts_normal[proto_map].new_timeout != FLOW_DEFAULT_NEW_TIMEOUT);
    FAIL_IF(flow_timeouts_normal[proto_map].est_timeout != FLOW_DEFAULT_EST_TIMEOUT);
    FAIL_IF(flow_timeouts_emerg[proto_map].new_timeout != FLOW_DEFAULT_EMERG_NEW_TIMEOUT);
    FAIL_IF(flow_timeouts_emerg[proto_map].est_timeout != FLOW_DEFAULT_EMERG_EST_TIMEOUT);

    PASS;
}

/*Test function for the unit test FlowTest02*/

static void test(void *f) {}

/**
 *  \test   Test the setting of the per protocol free function to free the
 *          protocol specific memory.
 *
 *  \retval On success it returns 1 and on failure 0.
 */

static int FlowTest02 (void)
{
    FlowSetProtoFreeFunc(IPPROTO_DCCP, test);
    FlowSetProtoFreeFunc(IPPROTO_TCP, test);
    FlowSetProtoFreeFunc(IPPROTO_UDP, test);
    FlowSetProtoFreeFunc(IPPROTO_ICMP, test);

    FAIL_IF(flow_freefuncs[FLOW_PROTO_DEFAULT].Freefunc != test);
    FAIL_IF(flow_freefuncs[FLOW_PROTO_TCP].Freefunc != test);
    FAIL_IF(flow_freefuncs[FLOW_PROTO_UDP].Freefunc != test);
    FAIL_IF(flow_freefuncs[FLOW_PROTO_ICMP].Freefunc != test);

    PASS;
}

/**
 *  \test   Test flow allocations when it reach memcap
 *
 *
 *  \retval On success it returns 1 and on failure 0.
 */

static int FlowTest07 (void)
{
    int result = 0;
    FlowInitConfig(FLOW_QUIET);
    FlowConfig backup;
    memcpy(&backup, &flow_config, sizeof(FlowConfig));

    uint32_t ini = 0;
    uint32_t end = FlowSpareGetPoolSize();
    SC_ATOMIC_SET(flow_config.memcap, 10000);
    flow_config.prealloc = 100;

    /* Let's get the flow spare pool empty */
    UTHBuildPacketOfFlows(ini, end, 0);

    /* And now let's try to reach the memcap val */
    while (FLOW_CHECK_MEMCAP(sizeof(Flow))) {
        ini = end + 1;
        end = end + 2;
        UTHBuildPacketOfFlows(ini, end, 0);
    }

    /* should time out normal */
    TimeSetIncrementTime(2000);
    ini = end + 1;
    end = end + 2;
    UTHBuildPacketOfFlows(ini, end, 0);

    /* This means that the engine entered emerg mode: should happen as easy
     * with flow mgr activated */
    if (SC_ATOMIC_GET(flow_flags) & FLOW_EMERGENCY)
        result = 1;

    FlowShutdown();
    memcpy(&flow_config, &backup, sizeof(FlowConfig));

    return result;
}

/**
 *  \test   Test flow allocations when it reach memcap
 *
 *
 *  \retval On success it returns 1 and on failure 0.
 */

static int FlowTest08 (void)
{
    int result = 0;

    FlowInitConfig(FLOW_QUIET);
    FlowConfig backup;
    memcpy(&backup, &flow_config, sizeof(FlowConfig));

    uint32_t ini = 0;
    uint32_t end = FlowSpareGetPoolSize();
    SC_ATOMIC_SET(flow_config.memcap, 10000);
    flow_config.prealloc = 100;

    /* Let's get the flow spare pool empty */
    UTHBuildPacketOfFlows(ini, end, 0);

    /* And now let's try to reach the memcap val */
    while (FLOW_CHECK_MEMCAP(sizeof(Flow))) {
        ini = end + 1;
        end = end + 2;
        UTHBuildPacketOfFlows(ini, end, 0);
    }

    /* By default we use 30  for timing out new flows. This means
     * that the Emergency mode should be set */
    TimeSetIncrementTime(20);
    ini = end + 1;
    end = end + 2;
    UTHBuildPacketOfFlows(ini, end, 0);

    /* This means that the engine released 5 flows by emergency timeout */
    if (SC_ATOMIC_GET(flow_flags) & FLOW_EMERGENCY)
        result = 1;

    memcpy(&flow_config, &backup, sizeof(FlowConfig));
    FlowShutdown();

    return result;
}

/**
 *  \test   Test flow allocations when it reach memcap
 *
 *
 *  \retval On success it returns 1 and on failure 0.
 */

static int FlowTest09 (void)
{
    int result = 0;

    FlowInitConfig(FLOW_QUIET);
    FlowConfig backup;
    memcpy(&backup, &flow_config, sizeof(FlowConfig));

    uint32_t ini = 0;
    uint32_t end = FlowSpareGetPoolSize();
    SC_ATOMIC_SET(flow_config.memcap, 10000);
    flow_config.prealloc = 100;

    /* Let's get the flow spare pool empty */
    UTHBuildPacketOfFlows(ini, end, 0);

    /* And now let's try to reach the memcap val */
    while (FLOW_CHECK_MEMCAP(sizeof(Flow))) {
        ini = end + 1;
        end = end + 2;
        UTHBuildPacketOfFlows(ini, end, 0);
    }

    /* No timeout will work */
    TimeSetIncrementTime(5);
    ini = end + 1;
    end = end + 2;
    UTHBuildPacketOfFlows(ini, end, 0);

    /* engine in emerg mode */
    if (SC_ATOMIC_GET(flow_flags) & FLOW_EMERGENCY)
        result = 1;

    memcpy(&flow_config, &backup, sizeof(FlowConfig));
    FlowShutdown();

    return result;
}

#ifdef CAPTURE_OFFLOAD
static bool FlowTestBypassUpdate(Flow *f, void *data, time_t tsec)
{
    return true;
}

/** \brief init the flow engine with the flow bypass info storage */
static void FlowTestCaptureBypassInit(void)
{
    SCStorageCleanup();
    SCStorageInit();
    RegisterFlowBypassInfo();
    SCStorageFinalize();
    FlowInitConfig(FLOW_QUIET);
}

/**
 *  \brief put a locked flow in capture bypass
 *  \param update_cb the capture method registers a BypassUpdate() callback
 */
static bool FlowTestCaptureBypass(Flow *f, const bool update_cb)
{
    FlowBypassInfo *fc = SCCalloc(1, sizeof(*fc));
    if (fc == NULL) {
        return false;
    }
    if (update_cb) {
        fc->BypassUpdate = FlowTestBypassUpdate;
    }
    SCFlowSetStorageById(f, GetFlowBypassInfoID(), fc);
    FlowUpdateState(f, FLOW_STATE_CAPTURE_BYPASSED);
    return true;
}

/**
 *  \brief run the worker timeout check on the hash row of a timed out
 *         capture-bypassed flow
 *  \param update_cb the flow has a BypassUpdate() callback
 */
static int FlowTestCaptureBypassedWorkerTimeoutRun(const bool update_cb)
{
    FlowTestCaptureBypassInit();

    ThreadVars tv;
    memset(&tv, 0, sizeof(tv));
    FlowLookupStruct fls;
    memset(&fls, 0, sizeof(fls));
    uint8_t payload[] = "Payload";

    Packet *p1 = UTHBuildPacketSrcDst(payload, sizeof(payload), IPPROTO_UDP, "1.2.3.4", "5.6.7.8");
    FAIL_IF_NULL(p1);
    p1->ts = SCTIME_FROM_SECS(1000);
    FlowHandlePacket(&tv, &fls, p1);
    Flow *f = p1->flow;
    FAIL_IF_NULL(f);
    FlowBucket *fb = f->fb;
    FAIL_IF_NOT(FlowTestCaptureBypass(f, update_cb));
    FLOWLOCK_UNLOCK(f);

    /* another flow in the same row, long after the first one timed out */
    Packet *p2 = UTHBuildPacketSrcDst(payload, sizeof(payload), IPPROTO_UDP, "1.2.3.4", "9.9.9.9");
    FAIL_IF_NULL(p2);
    p2->flow_hash = p1->flow_hash;
    p2->ts = SCTIME_ADD_SECS(p1->ts, f->timeout_policy * 2);
    SC_ATOMIC_SET(fb->next_ts, 0);
    FlowHandlePacket(&tv, &fls, p2);
    FAIL_IF_NULL(p2->flow);
    FAIL_IF(p2->flow == f);
    FLOWLOCK_UNLOCK(p2->flow);
    FAIL_IF(fb->head != p2->flow);

    if (update_cb) {
        /* left in the row for the flow manager */
        FAIL_IF(f->fb != fb);
        FAIL_IF(p2->flow->next != f);
        FAIL_IF(f->flow_end_flags & FLOW_END_FLAG_TIMEOUT);
        FAIL_IF(fls.work_queue.len != 0);
    } else {
        /* nothing to poll: timed out by the worker */
        FAIL_IF(p2->flow->next != NULL);
        FAIL_IF_NOT(f->flow_end_flags & FLOW_END_FLAG_TIMEOUT);
        FAIL_IF(FlowQueuePrivateGetFromTop(&fls.work_queue) != f);
        FlowClearMemory(f, f->protomap);
        FlowFree(f);
    }

    UTHFreePacket(p1);
    UTHFreePacket(p2);
    Flow *spare;
    while ((spare = FlowQueuePrivateGetFromTop(&fls.spare_queue))) {
        FlowFree(spare);
    }
    FlowShutdown();
    SCStorageCleanup();
    PASS;
}

/**
 *  \test A packet lookup that runs the timeout check on a hash row must
 *        leave a timed out capture-bypassed flow in the row if the flow has
 *        to be polled in the capture method.
 */
static int FlowTestCaptureBypassedWorkerTimeout(void)
{
    return FlowTestCaptureBypassedWorkerTimeoutRun(true);
}

/**
 *  \test A capture-bypassed flow without BypassUpdate() callback is timed
 *        out by the packet lookup like any other flow.
 */
static int FlowTestCaptureBypassedNoUpdateWorkerTimeout(void)
{
    return FlowTestCaptureBypassedWorkerTimeoutRun(false);
}

static int flow_test_downgrade_calls = 0;

/** \brief like a capture method: reads 5 packets dropped since the last poll */
static void FlowTestBypassDowngrade(Flow *f, void *data)
{
    flow_test_downgrade_calls++;
    FlowBypassInfo *fc = SCFlowGetStorageById(f, GetFlowBypassInfoID());
    fc->todstpktcnt += 5;
    fc->todstbytecnt += 500;
}

/**
 *  \test A packet of a capture-bypassed flow seen more than half the
 *        bypassed timeout after the last update downgrades the flow to
 *        local bypass. The capture method is told and reads its counters a
 *        last time, which stay in the flow, and the capture bypass is
 *        ended, so the flow is no longer polled.
 */
static int FlowTestCaptureBypassedDowngrade(void)
{
    FlowTestCaptureBypassInit();

    ThreadVars tv;
    memset(&tv, 0, sizeof(tv));
    DecodeThreadVars dtv;
    memset(&dtv, 0, sizeof(dtv));
    FlowLookupStruct fls;
    memset(&fls, 0, sizeof(fls));
    uint8_t payload[] = "Payload";

    Packet *p = UTHBuildPacketSrcDst(payload, sizeof(payload), IPPROTO_UDP, "1.2.3.4", "5.6.7.8");
    FAIL_IF_NULL(p);
    p->ts = SCTIME_FROM_SECS(1000);
    FlowHandlePacket(&tv, &fls, p);
    Flow *f = p->flow;
    FAIL_IF_NULL(f);
    FAIL_IF_NOT(FlowTestCaptureBypass(f, true));
    FlowBypassInfo *fc = SCFlowGetStorageById(f, GetFlowBypassInfoID());
    FAIL_IF_NULL(fc);
    fc->BypassDowngrade = FlowTestBypassDowngrade;
    flow_test_downgrade_calls = 0;
    f->lastts = p->ts;
    const SCTime_t lastts = f->lastts;
    FlowProtoTimeoutPtr flow_timeouts = SC_ATOMIC_GET(flow_timeouts);
    const uint32_t half = flow_timeouts[f->protomap].bypassed_timeout / 2;

    /* within half the bypassed timeout: still capture bypassed */
    p->ts = SCTIME_ADD_SECS(lastts, half);
    FlowHandlePacketUpdate(f, p, &tv, &dtv);
    FAIL_IF(f->flow_state != FLOW_STATE_CAPTURE_BYPASSED);
    FAIL_IF(flow_test_downgrade_calls != 0);
    FAIL_IF_NULL(fc->BypassUpdate);

    /* later: downgraded to local bypass, capture bypass ended */
    p->ts = SCTIME_ADD_SECS(lastts, half + 1);
    FlowHandlePacketUpdate(f, p, &tv, &dtv);
    FAIL_IF(f->flow_state != FLOW_STATE_LOCAL_BYPASSED);
    FAIL_IF(flow_test_downgrade_calls != 1);
    FAIL_IF_NOT_NULL(fc->BypassUpdate);
    FAIL_IF(fc->todstpktcnt != 5 || fc->todstbytecnt != 500);

    /* ending it again is a no-op */
    FAIL_IF(FlowCaptureBypassEnd(f, fc));
    FAIL_IF_NOT_NULL(fc->BypassUpdate);

    FLOWLOCK_UNLOCK(f);
    UTHFreePacket(p);
    Flow *spare;
    while ((spare = FlowQueuePrivateGetFromTop(&fls.spare_queue))) {
        FlowFree(spare);
    }
    FlowShutdown();
    SCStorageCleanup();
    PASS;
}

/** \brief no spare flows, memcap reached and only 2 rows to pick a used flow from */
static void FlowTestCaptureBypassMemcap(FlowLookupStruct *fls)
{
    Flow *spare;
    while ((spare = FlowQueuePrivateGetFromTop(&fls->spare_queue))) {
        FlowFree(spare);
    }
    FlowQueuePrivate pool = FlowSpareGetFromPool();
    while (pool.len != 0) {
        while ((spare = FlowQueuePrivateGetFromTop(&pool))) {
            FlowFree(spare);
        }
        pool = FlowSpareGetFromPool();
    }
    SC_ATOMIC_SET(flow_config.memcap, 0);
    flow_config.hash_size = 2;
}

/**
 *  \brief with the memcap reached and no spare flows, look up a new flow
 *         while a hash row holds a capture-bypassed flow in front of two
 *         other flows
 *  \param recent the flow behind the capture-bypassed flow was just seen
 */
static int FlowTestCaptureBypassedGetUsedBehindRun(const bool recent)
{
    FlowTestCaptureBypassInit();
    FlowConfig backup;
    memcpy(&backup, &flow_config, sizeof(FlowConfig));

    ThreadVars tv;
    memset(&tv, 0, sizeof(tv));
    FlowLookupStruct fls;
    memset(&fls, 0, sizeof(fls));
    uint8_t payload[] = "Payload";
    const SCTime_t start = SCTIME_FROM_SECS(1000);
    const SCTime_t later = SCTIME_ADD_SECS(start, 100000);

    /* flows are added in front of their row: the last flow of the row first */
    Packet *p0 = UTHBuildPacketSrcDst(payload, sizeof(payload), IPPROTO_UDP, "1.2.3.4", "4.4.4.4");
    FAIL_IF_NULL(p0);
    p0->ts = start;
    p0->flow_hash = 1;
    FlowHandlePacket(&tv, &fls, p0);
    Flow *tail = p0->flow;
    FAIL_IF_NULL(tail);
    FlowBucket *fb = tail->fb;
    FAIL_IF(fb != &flow_hash[1]);
    tail->lastts = start;
    FLOWLOCK_UNLOCK(tail);

    Packet *p1 = UTHBuildPacketSrcDst(payload, sizeof(payload), IPPROTO_UDP, "1.2.3.4", "5.6.7.8");
    FAIL_IF_NULL(p1);
    p1->ts = start;
    p1->flow_hash = 1;
    FlowHandlePacket(&tv, &fls, p1);
    Flow *behind = p1->flow;
    FAIL_IF_NULL(behind);
    behind->lastts = recent ? later : start;
    FLOWLOCK_UNLOCK(behind);

    Packet *p2 = UTHBuildPacketSrcDst(payload, sizeof(payload), IPPROTO_UDP, "1.2.3.4", "6.6.6.6");
    FAIL_IF_NULL(p2);
    p2->ts = start;
    p2->flow_hash = 1;
    FlowHandlePacket(&tv, &fls, p2);
    Flow *bypassed = p2->flow;
    FAIL_IF_NULL(bypassed);
    FAIL_IF_NOT(FlowTestCaptureBypass(bypassed, true));
    FLOWLOCK_UNLOCK(bypassed);
    FAIL_IF(fb->head != bypassed);
    FAIL_IF(bypassed->next != behind);
    FAIL_IF(behind->next != tail);

    FlowTestCaptureBypassMemcap(&fls);

    /* a flow for the other row */
    Packet *p3 = UTHBuildPacketSrcDst(payload, sizeof(payload), IPPROTO_UDP, "1.2.3.4", "9.9.9.9");
    FAIL_IF_NULL(p3);
    p3->ts = later;
    p3->flow_hash = 0;
    FlowHandlePacket(&tv, &fls, p3);

    FAIL_IF(fb->head != bypassed);
    FAIL_IF(bypassed->fb != fb);
    FAIL_IF(bypassed->flow_state != FLOW_STATE_CAPTURE_BYPASSED);
    FAIL_IF(bypassed->flow_end_flags & FLOW_END_FLAG_FORCED);
    FAIL_IF(FLOWLOCK_TRYWRLOCK(bypassed) != 0);
    FLOWLOCK_UNLOCK(bypassed);
    if (recent) {
        /* the flow behind is still alive: no flow for the packet */
        FAIL_IF_NOT_NULL(p3->flow);
        FAIL_IF(bypassed->next != behind);
        FAIL_IF(behind->next != tail);
    } else {
        /* the idle flow behind is taken for the packet */
        FAIL_IF(p3->flow != behind);
        FAIL_IF(behind->fb != &flow_hash[0]);
        FLOWLOCK_UNLOCK(behind);
        FAIL_IF(bypassed->next != tail);
    }
    FAIL_IF(tail->next != NULL);
    FAIL_IF(tail->fb != fb);

    UTHFreePacket(p0);
    UTHFreePacket(p1);
    UTHFreePacket(p2);
    UTHFreePacket(p3);
    SC_ATOMIC_AND(flow_flags, ~FLOW_EMERGENCY);
    FlowTimeoutsReset();
    memcpy(&flow_config, &backup, sizeof(FlowConfig));
    FlowShutdown();
    SCStorageCleanup();
    PASS;
}

/**
 *  \test With the memcap reached and no spare flows, an idle flow behind a
 *        capture-bypassed flow in its hash row is evicted for a new flow,
 *        and the rest of the row is left as it was.
 */
static int FlowTestCaptureBypassedGetUsedBehind(void)
{
    return FlowTestCaptureBypassedGetUsedBehindRun(false);
}

/**
 *  \test The flow behind a capture-bypassed flow is not evicted if it was
 *        just seen, like the first flow of any other row.
 */
static int FlowTestCaptureBypassedGetUsedBehindRecent(void)
{
    return FlowTestCaptureBypassedGetUsedBehindRun(true);
}
#endif /* CAPTURE_OFFLOAD */

#endif /* UNITTESTS */

/**
 *  \brief   Function to register the Flow Unitests.
 */
void FlowRegisterTests (void)
{
#ifdef UNITTESTS
    UtRegisterTest("FlowTest01 -- Protocol Specific Timeouts", FlowTest01);
    UtRegisterTest("FlowTest02 -- Setting Protocol Specific Free Function",
                   FlowTest02);
    UtRegisterTest("FlowTest07 -- Test flow Allocations when it reach memcap",
                   FlowTest07);
    UtRegisterTest("FlowTest08 -- Test flow Allocations when it reach memcap",
                   FlowTest08);
    UtRegisterTest("FlowTest09 -- Test flow Allocations when it reach memcap",
                   FlowTest09);
#ifdef CAPTURE_OFFLOAD
    UtRegisterTest("FlowTestCaptureBypassedWorkerTimeout", FlowTestCaptureBypassedWorkerTimeout);
    UtRegisterTest("FlowTestCaptureBypassedNoUpdateWorkerTimeout",
            FlowTestCaptureBypassedNoUpdateWorkerTimeout);
    UtRegisterTest("FlowTestCaptureBypassedDowngrade", FlowTestCaptureBypassedDowngrade);
    UtRegisterTest("FlowTestCaptureBypassedGetUsedBehind", FlowTestCaptureBypassedGetUsedBehind);
    UtRegisterTest("FlowTestCaptureBypassedGetUsedBehindRecent",
            FlowTestCaptureBypassedGetUsedBehindRecent);
#endif

    SCRegisterFlowStorageTests();
#endif /* UNITTESTS */
}
