/* Copyright (C) 2007-2026 Open Information Security Foundation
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
 * \defgroup decode Packet decoding
 *
 * \brief Code in charge of protocol decoding
 *
 * The task of decoding packets is made in different files and
 * as Suricata is supporting encapsulation there is a potential
 * recursivity in the call.
 *
 * For each protocol a DecodePROTO function is provided. For
 * example we have DecodeIPV4() for IPv4 and DecodePPP() for
 * PPP.
 *
 * These functions have all a pkt and a len argument which
 * are respectively a pointer to the protocol data and the length
 * of this protocol data.
 *
 * \attention The pkt parameter must point to the effective data because
 * it will be used later to set per protocol pointer like Packet::tcph
 *
 * @{
 */


/**
 * \file
 *
 * \author Victor Julien <victor@inliniac.net>
 *
 * Decode the raw packet
 */

#include "suricata-common.h"
#include "decode.h"

#include "packet.h"
#include "flow.h"
#include "flow-storage.h"
#include "tmqh-packetpool.h"
#include "app-layer.h"
#include "output.h"

#include "decode-vxlan.h"
#include "decode-geneve.h"
#include "decode-erspan.h"
#include "decode-teredo.h"
#include "decode-arp.h"
#include "decode-chdlc.h"
#include "decode-etag.h"
#include "decode-sll.h"
#include "decode-sll2.h"
#include "decode-vntag.h"

#include "defrag-hash.h"

#include "util-hash.h"
#include "util-hash-string.h"
#include "util-print.h"
#include "util-profiling.h"
#include "util-validate.h"
#include "util-debug.h"
#include "util-exception-policy.h"
#include "action-globals.h"

uint32_t default_packet_size = 0;
extern bool stats_decoder_events;
extern const char *stats_decoder_events_prefix;
extern bool stats_stream_events;
uint8_t decoder_max_layers = PKT_DEFAULT_MAX_DECODED_LAYERS;
uint16_t packet_alert_max = PACKET_ALERT_MAX;

/* Settings order as in the enum */
// clang-format off
ExceptionPolicyStatsSetts defrag_memcap_eps_stats = {
    .valid_settings_ids = {
    /* EXCEPTION_POLICY_NOT_SET */      false,
    /* EXCEPTION_POLICY_AUTO */         false,
    /* EXCEPTION_POLICY_PASS_PACKET */  true,
    /* EXCEPTION_POLICY_PASS_FLOW */    false,
    /* EXCEPTION_POLICY_BYPASS_FLOW */  true,
    /* EXCEPTION_POLICY_DROP_PACKET */  false,
    /* EXCEPTION_POLICY_DROP_FLOW */    false,
    /* EXCEPTION_POLICY_REJECT */       true,
    /* EXCEPTION_POLICY_REJECT_BOTH */  true,
    },
    .valid_settings_ips = {
    /* EXCEPTION_POLICY_NOT_SET */      false,
    /* EXCEPTION_POLICY_AUTO */         false,
    /* EXCEPTION_POLICY_PASS_PACKET */  true,
    /* EXCEPTION_POLICY_PASS_FLOW */    false,
    /* EXCEPTION_POLICY_BYPASS_FLOW */  true,
    /* EXCEPTION_POLICY_DROP_PACKET */  true,
    /* EXCEPTION_POLICY_DROP_FLOW */    false,
    /* EXCEPTION_POLICY_REJECT */       true,
    /* EXCEPTION_POLICY_REJECT_BOTH */  true,
    },
};
// clang-format on

/* Settings order as in the enum */
// clang-format off
ExceptionPolicyStatsSetts flow_memcap_eps_stats = {
    .valid_settings_ids = {
    /* EXCEPTION_POLICY_NOT_SET */      false,
    /* EXCEPTION_POLICY_AUTO */         false,
    /* EXCEPTION_POLICY_PASS_PACKET */  true,
    /* EXCEPTION_POLICY_PASS_FLOW */    false,
    /* EXCEPTION_POLICY_BYPASS_FLOW */  true,
    /* EXCEPTION_POLICY_DROP_PACKET */  false,
    /* EXCEPTION_POLICY_DROP_FLOW */    false,
    /* EXCEPTION_POLICY_REJECT */       true,
    /* EXCEPTION_POLICY_REJECT_BOTH */  true,
    },
    .valid_settings_ips = {
    /* EXCEPTION_POLICY_NOT_SET */      false,
    /* EXCEPTION_POLICY_AUTO */         false,
    /* EXCEPTION_POLICY_PASS_PACKET */  true,
    /* EXCEPTION_POLICY_PASS_FLOW */    false,
    /* EXCEPTION_POLICY_BYPASS_FLOW */  true,
    /* EXCEPTION_POLICY_DROP_PACKET */  true,
    /* EXCEPTION_POLICY_DROP_FLOW */    false,
    /* EXCEPTION_POLICY_REJECT */       true,
    /* EXCEPTION_POLICY_REJECT_BOTH */  true,
    },
};
// clang-format on

/**
 * \brief Initialize PacketAlerts with dynamic alerts array size
 *
 */
PacketAlert *PacketAlertCreate(void)
{
    return SCCalloc(packet_alert_max, sizeof(PacketAlert));
}

void PacketAlertRecycle(PacketAlert *pa_array, uint16_t cnt)
{
    if (pa_array == NULL)
        return;
    /* Clean json content for alerts attached to the packet */
    for (int i = 0; i < cnt; i++) {
        struct PacketContextData *current_json = pa_array[i].json_info;
        while (current_json) {
            struct PacketContextData *next_json = current_json->next;
            SCFree(current_json->json_string);
            SCFree(current_json);
            current_json = next_json;
        }
        pa_array[i].json_info = NULL;
    }
}

/** \brief Release the alert context the drop slot owns, then invalidate the slot.
 *  Not an `alerts[]` entry, so clearing `action` alone leaves it owning the chain;
 *  `action` is the guard consumers read, so a leaked slot still reads as empty.
 */
void PacketAlertDropReset(Packet *p)
{
    PacketAlertRecycle(&p->alerts.drop, 1);
    p->alerts.drop.action = 0;
}

void PacketAlertFree(PacketAlert *pa_array)
{
    if (pa_array == NULL)
        return;
    for (int i = 0; i < packet_alert_max; i++) {
        struct PacketContextData *allocated_json = pa_array[i].json_info;
        while (allocated_json) {
            struct PacketContextData *next_json = allocated_json->next;
            SCFree(allocated_json->json_string);
            SCFree(allocated_json);
            allocated_json = next_json;
        }
    }
    SCFree(pa_array);
}

static int DecodeTunnel(ThreadVars *, DecodeThreadVars *, Packet *, Packet *, const uint8_t *,
        uint32_t, enum SCPacketTunnelProto) WARN_UNUSED;

/**
 * \param parent the packet the tunnel packet \a p was found in. A tunnel packet
 *        that fails to decode is discarded together with its events, so a
 *        decoder sets an event that must reach detection on \a parent.
 */
static int DecodeTunnel(ThreadVars *tv, DecodeThreadVars *dtv, Packet *p, Packet *parent,
        const uint8_t *pkt, uint32_t len, enum SCPacketTunnelProto proto)
{
    switch (proto) {
        case DECODE_TUNNEL_PPP:
            return DecodePPP(tv, dtv, p, pkt, len);
        case DECODE_TUNNEL_IPV4:
            DEBUG_VALIDATE_BUG_ON(len > UINT16_MAX);
            return DecodeIPV4(tv, dtv, p, pkt, (uint16_t)len);
        case DECODE_TUNNEL_IPV6:
        case DECODE_TUNNEL_IPV6_TEREDO:
            return DecodeIPV6(tv, dtv, p, pkt, len);
        case DECODE_TUNNEL_VLAN:
            return DecodeVLAN(tv, dtv, p, pkt, len);
        case DECODE_TUNNEL_ETHERNET:
            return DecodeEthernet(tv, dtv, p, pkt, len);
        case DECODE_TUNNEL_ERSPANIII:
            return DecodeERSPANTypeIII(tv, dtv, p, parent, pkt, len);
        case DECODE_TUNNEL_ERSPANII:
            return DecodeERSPAN(tv, dtv, p, parent, pkt, len);
        case DECODE_TUNNEL_ERSPANI:
            return DecodeERSPANTypeI(tv, dtv, p, parent, pkt, len);
        case DECODE_TUNNEL_VXLAN:
            return DecodeEthernet(tv, dtv, p, pkt, len);
        case DECODE_TUNNEL_NSH:
            return DecodeNSH(tv, dtv, p, pkt, len);
        case DECODE_TUNNEL_ARP:
            return DecodeARP(tv, dtv, p, pkt, len);
        default:
            SCLogDebug("FIXME: DecodeTunnel: protocol %" PRIu32 " not supported.", proto);
            break;
    }
    return TM_ECODE_OK;
}

/**
 * \brief Return a malloced packet.
 */
void PacketFree(Packet *p)
{
    PacketDestructor(p);
    SCFree(p);
}

/**
 * \brief Finalize decoding of a packet
 *
 * This function needs to be call at the end of decode
 * functions when decoding has been successful.
 *
 */
void PacketDecodeFinalize(ThreadVars *tv, DecodeThreadVars *dtv, Packet *p)
{
    if (p->flags & PKT_IS_INVALID) {
        StatsCounterIncr(&tv->stats, dtv->counter_invalid);
    }
}

void PacketUpdateEngineEventCounters(ThreadVars *tv,
        DecodeThreadVars *dtv, Packet *p)
{
    for (uint8_t i = 0; i < p->events.cnt; i++) {
        const uint8_t e = p->events.events[i];

        if (e <= DECODE_EVENT_PACKET_MAX && !stats_decoder_events)
            continue;
        else if (e > DECODE_EVENT_PACKET_MAX && !stats_stream_events)
            continue;
        StatsCounterIncr(&tv->stats, dtv->counter_engine_events[e]);
    }
}

/**
 * \brief Get a malloced packet.
 *
 * \retval p packet, NULL on error
 */
Packet *PacketGetFromAlloc(void)
{
    Packet *p = SCCalloc(1, SIZE_OF_PACKET);
    if (unlikely(p == NULL)) {
        return NULL;
    }
    if (!PacketInit(p)) {
        SCFree(p);
        return NULL;
    }
    p->ReleasePacket = PacketFree;

    SCLogDebug("allocated a new packet only using alloc...");

    PACKET_PROFILING_START(p);
    return p;
}

/**
 * \brief Return a packet to where it was allocated.
 */
void PacketFreeOrRelease(Packet *p)
{
    if (likely(p->pool != NULL)) {
        p->ReleasePacket = PacketPoolReturnPacket;
        PacketPoolReturnPacket(p);
    } else {
        PacketFree(p);
    }
}

/**
 *  \brief Get a packet. We try to get a packet from the packetpool first, but
 *         if that is empty we alloc a packet that is free'd again after
 *         processing.
 *
 *  \retval p packet, NULL on error
 */
Packet *PacketGetFromQueueOrAlloc(void)
{
    /* try the pool first */
    Packet *p = PacketPoolGetPacket();

    if (p == NULL) {
        /* non fatal, we're just not processing a packet then */
        p = PacketGetFromAlloc();
    } else {
        DEBUG_VALIDATE_BUG_ON(p->ReleasePacket != PacketPoolReturnPacket);
        PACKET_PROFILING_START(p);
    }

    return p;
}

inline int PacketCallocExtPkt(Packet *p, int datalen)
{
    if (! p->ext_pkt) {
        p->ext_pkt = SCCalloc(1, datalen);
        if (unlikely(p->ext_pkt == NULL)) {
            SET_PKT_LEN(p, 0);
            return -1;
        }
    }
    return 0;
}

/**
 *  \brief Copy data to Packet payload at given offset
 *
 * This function copies data/payload to a Packet. It uses the
 * space allocated at Packet creation (pointed by Packet::pkt)
 * or allocate some memory (pointed by Packet::ext_pkt) if the
 * data size is to big to fit in initial space (of size
 * default_packet_size).
 *
 *  \param Pointer to the Packet to modify
 *  \param Offset of the copy relatively to payload of Packet
 *  \param Pointer to the data to copy
 *  \param Length of the data to copy
 */
inline int PacketCopyDataOffset(Packet *p, uint32_t offset, const uint8_t *data, uint32_t datalen)
{
    if (unlikely(offset + datalen > MAX_PAYLOAD_SIZE)) {
        /* too big */
        SET_PKT_LEN(p, 0);
        return -1;
    }

    /* Do we have already an packet with allocated data */
    if (! p->ext_pkt) {
        uint32_t newsize = offset + datalen;
        // check overflow
        if (newsize < offset)
            return -1;
        if (newsize <= default_packet_size) {
            /* data will fit in memory allocated with packet */
            memcpy(GET_PKT_DIRECT_DATA(p) + offset, data, datalen);
        } else {
            /* here we need a dynamic allocation */
#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
            p->ext_pkt = SCMalloc(offset + datalen);
#else
            p->ext_pkt = SCMalloc(MAX_PAYLOAD_SIZE);
#endif
            if (unlikely(p->ext_pkt == NULL)) {
                SET_PKT_LEN(p, 0);
                return -1;
            }
            /* copy initial data */
            memcpy(p->ext_pkt, GET_PKT_DIRECT_DATA(p), GET_PKT_DIRECT_MAX_SIZE(p));
            /* copy data as asked */
            memcpy(p->ext_pkt + offset, data, datalen);
        }
    } else {
        memcpy(p->ext_pkt + offset, data, datalen);
    }
    return 0;
}

/**
 *  \brief Copy data to Packet payload and set packet length
 *
 *  \param Pointer to the Packet to modify
 *  \param Pointer to the data to copy
 *  \param Length of the data to copy
 */
inline int PacketCopyData(Packet *p, const uint8_t *pktdata, uint32_t pktlen)
{
    SET_PKT_LEN(p, pktlen);
    return PacketCopyDataOffset(p, 0, pktdata, pktlen);
}

static void *decode_tunnels_map;

void PacketSetTunnelId(Packet *p, uint32_t session)
{
    if (p->tunnel_id) {
        // set only the tunnel id for the first layer of encapsulation
        return;
    }
    if (decode_tunnels_map == NULL || p->root == NULL || !PacketIsIPv4(p->root)) {
        p->tunnel_id = 0;
        return;
    }
    struct flowtunnel_keys k = {};
    k.src = htonl(GET_IPV4_SRC_ADDR_U32(p->root));
    k.dst = htonl(GET_IPV4_DST_ADDR_U32(p->root));
    k.session = session;
    k.tunnel_proto = (uint8_t)p->tproto;
    p->tunnel_id = DecodeTunnelsId(decode_tunnels_map, k);
}
Packet *PacketTunnelPktSetupWithSession(ThreadVars *tv, DecodeThreadVars *dtv, Packet *parent,
        const uint8_t *pkt, uint32_t len, enum SCPacketTunnelProto proto, uint32_t *session)
{
    int ret;

    SCEnter();

    if (parent->nb_decoded_layers + 1 >= decoder_max_layers) {
        ENGINE_SET_INVALID_EVENT(parent, GENERIC_TOO_MANY_LAYERS);
        SCReturnPtr(NULL, "Packet");
    }

    /* get us a packet */
    Packet *p = PacketGetFromQueueOrAlloc();
    if (unlikely(p == NULL)) {
        SCReturnPtr(NULL, "Packet");
    }

    /* copy packet and set length, proto */
    PacketCopyData(p, pkt, len);
    DEBUG_VALIDATE_BUG_ON(parent->recursion_level == 255);
    p->recursion_level = parent->recursion_level + 1;
    DEBUG_VALIDATE_BUG_ON(parent->nb_decoded_layers >= decoder_max_layers);
    p->nb_decoded_layers = parent->nb_decoded_layers + 1;
    p->ts = parent->ts;
    p->datalink = DLT_RAW;
    p->tenant_id = parent->tenant_id;
    p->livedev_id = parent->livedev_id;

    /* set the root ptr to the lowest layer */
    if (parent->root != NULL) {
        p->root = parent->root;
        BUG_ON(!PacketIsTunnelChild(parent));
    } else {
        p->root = parent;
        parent->ttype = PacketTunnelRoot;
    }
    /* tell new packet it's part of a tunnel */
    p->ttype = PacketTunnelChild;
    p->tproto = (uint8_t)proto;
    p->tunnel_id = parent->tunnel_id;
    if (session) {
        PacketSetTunnelId(p, *session);
    }

    ret = DecodeTunnel(tv, dtv, p, parent, GET_PKT_DATA(p), GET_PKT_LEN(p), proto);

    if (unlikely(ret != TM_ECODE_OK) ||
            (proto == DECODE_TUNNEL_IPV6_TEREDO && (p->flags & PKT_IS_INVALID)))
    {
        /* Not a (valid) tunnel packet */
        SCLogDebug("tunnel packet is invalid");
        p->root = NULL;
        TmqhOutputPacketpool(tv, p);
        SCReturnPtr(NULL, "Packet");
    }

    /* Update tunnel settings in parent */
    if (parent->root == NULL) {
        parent->ttype = PacketTunnelRoot;
    }
    TUNNEL_INCR_PKT_TPR(p);

    /* disable payload (not packet) inspection on the parent, as the payload
     * is the packet we will now run through the system separately. We do
     * check it against the ip/port/other header checks though */
    DecodeSetNoPayloadInspectionFlag(parent);
    SCReturnPtr(p, "Packet");
}

/**
 *  \brief Setup a pseudo packet (tunnel)
 *
 *  \param parent parent packet for this pseudo pkt
 *  \param pkt raw packet data
 *  \param len packet data length
 *  \param proto protocol of the tunneled packet
 *
 *  \retval p the pseudo packet or NULL if out of memory
 */
Packet *PacketTunnelPktSetup(ThreadVars *tv, DecodeThreadVars *dtv, Packet *parent,
        const uint8_t *pkt, uint32_t len, enum SCPacketTunnelProto proto)
{
    return PacketTunnelPktSetupWithSession(tv, dtv, parent, pkt, len, proto, NULL);
}

/**
 *  \brief Setup a pseudo packet (reassembled frags)
 *
 *  Difference with PacketPseudoPktSetup is that this func doesn't increment
 *  the recursion level. It needs to be on the same level as the frags because
 *  we run the flow engine against this and we need to get the same flow.
 *
 *  \param parent parent packet for this pseudo pkt
 *  \param pkt raw packet data
 *  \param len packet data length
 *  \param proto protocol of the tunneled packet
 *
 *  \retval p the pseudo packet or NULL if out of memory
 */
Packet *PacketDefragPktSetup(Packet *parent, const uint8_t *pkt, uint32_t len, uint8_t proto)
{
    SCEnter();

    /* get us a packet */
    Packet *p = PacketGetFromQueueOrAlloc();
    if (unlikely(p == NULL)) {
        SCReturnPtr(NULL, "Packet");
    }

    /* set the root ptr to the lowest layer */
    if (parent->root != NULL) {
        p->root = parent->root;
        BUG_ON(!PacketIsTunnelChild(parent));
    } else {
        p->root = parent;
        // we set parent->ttype later
    }
    /* tell new packet it's part of a tunnel */
    p->ttype = PacketTunnelChild;

#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
    if (!p->ext_pkt) {
        p->ext_pkt = SCMalloc(MAX_PAYLOAD_SIZE);
        if (unlikely(p->ext_pkt == NULL)) {
            PacketFreeOrRelease(p);
            return NULL;
        }
    }
#endif
    /* copy packet and set length, proto */
    if (pkt && len) {
        PacketCopyData(p, pkt, len);
    }
    p->recursion_level = parent->recursion_level; /* NOT incremented */
    p->nb_decoded_layers = parent->nb_decoded_layers;
    p->ts = parent->ts;
    p->tenant_id = parent->tenant_id;
    memcpy(&p->vlan_id[0], &parent->vlan_id[0], sizeof(p->vlan_id));
    p->vlan_idx = parent->vlan_idx;
    p->livedev_id = parent->livedev_id;
    p->tunnel_id = parent->tunnel_id;

    SCReturnPtr(p, "Packet");
}

/**
 *  \brief inform defrag "parent" that a pseudo packet is
 *         now associated to it.
 */
void PacketDefragPktSetupParent(Packet *parent)
{
    /* tell parent packet it's part of a tunnel */
    if (parent->ttype == PacketTunnelNone)
        parent->ttype = PacketTunnelRoot;

    /* increment tunnel packet refcnt in the root packet */
    TUNNEL_INCR_PKT_TPR(parent);

    /* disable payload (not packet) inspection on the parent, as the payload
     * is the packet we will now run through the system separately. We do
     * check it against the ip/port/other header checks though */
    DecodeSetNoPayloadInspectionFlag(parent);
}

/**
 *  \note if p->flow is set, the flow is locked
 */
void PacketBypassCallback(Packet *p)
{
    if (PKT_IS_PSEUDOPKT(p))
        return;

#ifdef CAPTURE_OFFLOAD
    /* Don't try to bypass if flow is already out or
     * if we have failed to do it once */
    if (p->flow) {
        int state = p->flow->flow_state;
        if ((state == FLOW_STATE_LOCAL_BYPASSED) ||
                (state == FLOW_STATE_CAPTURE_BYPASSED)) {
            return;
        }

        FlowBypassInfo *fc;

        fc = SCFlowGetStorageById(p->flow, GetFlowBypassInfoID());
        if (fc == NULL) {
            fc = SCCalloc(sizeof(FlowBypassInfo), 1);
            if (fc) {
                SCFlowSetStorageById(p->flow, GetFlowBypassInfoID(), fc);
            } else {
                return;
            }
        }
    }
    if (p->BypassPacketsFlow && p->BypassPacketsFlow(p)) {
        if (p->flow) {
            FlowUpdateState(p->flow, FLOW_STATE_CAPTURE_BYPASSED);
        }
    } else {
        if (p->flow) {
            FlowUpdateState(p->flow, FLOW_STATE_LOCAL_BYPASSED);
        }
    }
#else /* CAPTURE_OFFLOAD */
    if (p->flow) {
        int state = p->flow->flow_state;
        if (state == FLOW_STATE_LOCAL_BYPASSED)
            return;
        FlowUpdateState(p->flow, FLOW_STATE_LOCAL_BYPASSED);
    }
#endif
}

/** \brief switch direction of a packet */
void PacketSwap(Packet *p)
{
    if (PKT_IS_TOSERVER(p)) {
        p->flowflags &= ~FLOW_PKT_TOSERVER;
        p->flowflags |= FLOW_PKT_TOCLIENT;

        if (p->flowflags & FLOW_PKT_TOSERVER_FIRST) {
            p->flowflags &= ~FLOW_PKT_TOSERVER_FIRST;
            p->flowflags |= FLOW_PKT_TOCLIENT_FIRST;
        }
    } else {
        p->flowflags &= ~FLOW_PKT_TOCLIENT;
        p->flowflags |= FLOW_PKT_TOSERVER;

        if (p->flowflags & FLOW_PKT_TOCLIENT_FIRST) {
            p->flowflags &= ~FLOW_PKT_TOCLIENT_FIRST;
            p->flowflags |= FLOW_PKT_TOSERVER_FIRST;
        }
    }
}

/* counter name store */
static HashTable *g_counter_table = NULL;
static SCMutex g_counter_table_mutex = SCMUTEX_INITIALIZER;

void DecodeUnregisterCounters(void)
{
    SCMutexLock(&g_counter_table_mutex);
    if (g_counter_table) {
        HashTableFree(g_counter_table);
        g_counter_table = NULL;
    }
    SCMutexUnlock(&g_counter_table_mutex);
}

void DecodeGlobalConfigDeinit(void)
{
    DecodeTunnelsFree(decode_tunnels_map);
    decode_tunnels_map = NULL;
}

static bool IsDefragMemcapExceptionPolicyStatsValid(enum ExceptionPolicy policy)
{
    if (EngineModeIsIPS()) {
        return defrag_memcap_eps_stats.valid_settings_ips[policy];
    }
    return defrag_memcap_eps_stats.valid_settings_ids[policy];
}

static bool IsFlowMemcapExceptionPolicyStatsValid(enum ExceptionPolicy policy)
{
    if (EngineModeIsIPS()) {
        return flow_memcap_eps_stats.valid_settings_ips[policy];
    }
    return flow_memcap_eps_stats.valid_settings_ids[policy];
}

void DecodeRegisterPerfCounters(DecodeThreadVars *dtv, ThreadVars *tv)
{
    /* register counters */
    dtv->counter_pkts = StatsRegisterCounter("decoder.pkts", &tv->stats);
    dtv->counter_bytes = StatsRegisterCounter("decoder.bytes", &tv->stats);
    dtv->counter_invalid = StatsRegisterCounter("decoder.invalid", &tv->stats);
    dtv->counter_ipv4 = StatsRegisterCounter("decoder.ipv4", &tv->stats);
    dtv->counter_ipv6 = StatsRegisterCounter("decoder.ipv6", &tv->stats);
    dtv->counter_eth = StatsRegisterCounter("decoder.ethernet", &tv->stats);
    dtv->counter_arp = StatsRegisterCounter("decoder.arp", &tv->stats);
    dtv->counter_ethertype_unknown = StatsRegisterCounter("decoder.unknown_ethertype", &tv->stats);
    dtv->counter_chdlc = StatsRegisterCounter("decoder.chdlc", &tv->stats);
    dtv->counter_raw = StatsRegisterCounter("decoder.raw", &tv->stats);
    dtv->counter_null = StatsRegisterCounter("decoder.null", &tv->stats);
    dtv->counter_sll = StatsRegisterCounter("decoder.sll", &tv->stats);
    dtv->counter_sll2 = StatsRegisterCounter("decoder.sll2", &tv->stats);
    dtv->counter_tcp = StatsRegisterCounter("decoder.tcp", &tv->stats);

    dtv->counter_tcp_syn = StatsRegisterCounter("tcp.syn", &tv->stats);
    dtv->counter_tcp_synack = StatsRegisterCounter("tcp.synack", &tv->stats);
    dtv->counter_tcp_rst = StatsRegisterCounter("tcp.rst", &tv->stats);
    dtv->counter_tcp_urg = StatsRegisterCounter("tcp.urg", &tv->stats);

    dtv->counter_udp = StatsRegisterCounter("decoder.udp", &tv->stats);
    dtv->counter_sctp = StatsRegisterCounter("decoder.sctp", &tv->stats);
    dtv->counter_sctp_init = StatsRegisterCounter("sctp.init", &tv->stats);
    dtv->counter_sctp_init_ack = StatsRegisterCounter("sctp.init_ack", &tv->stats);
    dtv->counter_sctp_data = StatsRegisterCounter("sctp.data", &tv->stats);
    dtv->counter_sctp_abort = StatsRegisterCounter("sctp.abort", &tv->stats);
    dtv->counter_sctp_shutdown = StatsRegisterCounter("sctp.shutdown", &tv->stats);
    dtv->counter_esp = StatsRegisterCounter("decoder.esp", &tv->stats);
    dtv->counter_icmpv4 = StatsRegisterCounter("decoder.icmpv4", &tv->stats);
    dtv->counter_icmpv6 = StatsRegisterCounter("decoder.icmpv6", &tv->stats);
    dtv->counter_igmp = StatsRegisterCounter("decoder.igmp", &tv->stats);
    dtv->counter_ppp = StatsRegisterCounter("decoder.ppp", &tv->stats);
    dtv->counter_pppoe = StatsRegisterCounter("decoder.pppoe", &tv->stats);
    dtv->counter_geneve = StatsRegisterCounter("decoder.geneve", &tv->stats);
    dtv->counter_gre = StatsRegisterCounter("decoder.gre", &tv->stats);
    dtv->counter_vlan = StatsRegisterCounter("decoder.vlan", &tv->stats);
    dtv->counter_vlan_qinq = StatsRegisterCounter("decoder.vlan_qinq", &tv->stats);
    dtv->counter_vlan_qinqinq = StatsRegisterCounter("decoder.vlan_qinqinq", &tv->stats);
    dtv->counter_vxlan = StatsRegisterCounter("decoder.vxlan", &tv->stats);
    dtv->counter_vntag = StatsRegisterCounter("decoder.vntag", &tv->stats);
    dtv->counter_etag = StatsRegisterCounter("decoder.etag", &tv->stats);
    dtv->counter_ieee8021ah = StatsRegisterCounter("decoder.ieee8021ah", &tv->stats);
    dtv->counter_teredo = StatsRegisterCounter("decoder.teredo", &tv->stats);
    dtv->counter_ipv4inipv4 = StatsRegisterCounter("decoder.ipv4_in_ipv4", &tv->stats);
    dtv->counter_ipv6inipv4 = StatsRegisterCounter("decoder.ipv6_in_ipv4", &tv->stats);
    dtv->counter_ipv4inipv6 = StatsRegisterCounter("decoder.ipv4_in_ipv6", &tv->stats);
    dtv->counter_ipv6inipv6 = StatsRegisterCounter("decoder.ipv6_in_ipv6", &tv->stats);
    dtv->counter_ipv4_unknown_proto =
            StatsRegisterCounter("decoder.ipv4.unknown_protocol", &tv->stats);
    dtv->counter_mpls = StatsRegisterCounter("decoder.mpls", &tv->stats);
    dtv->counter_avg_pkt_size = StatsRegisterDeriveDivCounter(
            "decoder.avg_pkt_size", "decoder.bytes", "decoder.pkts", &tv->stats);
    dtv->counter_max_pkt_size = StatsRegisterMaxCounter("decoder.max_pkt_size", &tv->stats);
    dtv->counter_max_mac_addrs_src =
            StatsRegisterMaxCounter("decoder.max_mac_addrs_src", &tv->stats);
    dtv->counter_max_mac_addrs_dst =
            StatsRegisterMaxCounter("decoder.max_mac_addrs_dst", &tv->stats);
    dtv->counter_erspan = StatsRegisterCounter("decoder.erspan", &tv->stats);
    dtv->counter_nsh = StatsRegisterCounter("decoder.nsh", &tv->stats);
    dtv->counter_flow_memcap = StatsRegisterCounter("flow.memcap", &tv->stats);
    ExceptionPolicySetStatsCounters(tv, &dtv->counter_flow_memcap_eps, &flow_memcap_eps_stats,
            FlowGetMemcapExceptionPolicy(), "exception_policy.flow.memcap.",
            IsFlowMemcapExceptionPolicyStatsValid);

    dtv->counter_tcp_active_sessions = StatsRegisterCounter("tcp.active_sessions", &tv->stats);
    dtv->counter_flow_total = StatsRegisterCounter("flow.total", &tv->stats);
    dtv->counter_flow_active = StatsRegisterCounter("flow.active", &tv->stats);
    dtv->counter_flow_tcp = StatsRegisterCounter("flow.tcp", &tv->stats);
    dtv->counter_flow_udp = StatsRegisterCounter("flow.udp", &tv->stats);
    dtv->counter_flow_icmp4 = StatsRegisterCounter("flow.icmpv4", &tv->stats);
    dtv->counter_flow_icmp6 = StatsRegisterCounter("flow.icmpv6", &tv->stats);
    dtv->counter_flow_tcp_reuse = StatsRegisterCounter("flow.tcp_reuse", &tv->stats);
    dtv->counter_flow_elephant = StatsRegisterCounter("flow.elephant", &tv->stats);
    dtv->counter_flow_elephant_toserver =
            StatsRegisterCounter("flow.elephant_toserver", &tv->stats);
    dtv->counter_flow_elephant_toclient =
            StatsRegisterCounter("flow.elephant_toclient", &tv->stats);
    dtv->counter_flow_get_used = StatsRegisterCounter("flow.get_used", &tv->stats);
    dtv->counter_flow_get_used_eval = StatsRegisterCounter("flow.get_used_eval", &tv->stats);
    dtv->counter_flow_get_used_eval_reject =
            StatsRegisterCounter("flow.get_used_eval_reject", &tv->stats);
    dtv->counter_flow_get_used_eval_busy =
            StatsRegisterCounter("flow.get_used_eval_busy", &tv->stats);
    dtv->counter_flow_get_used_failed = StatsRegisterCounter("flow.get_used_failed", &tv->stats);

    dtv->counter_flow_spare_sync_avg =
            StatsRegisterAvgCounter("flow.wrk.spare_sync_avg", &tv->stats);
    dtv->counter_flow_spare_sync = StatsRegisterCounter("flow.wrk.spare_sync", &tv->stats);
    dtv->counter_flow_spare_sync_incomplete =
            StatsRegisterCounter("flow.wrk.spare_sync_incomplete", &tv->stats);
    dtv->counter_flow_spare_sync_empty =
            StatsRegisterCounter("flow.wrk.spare_sync_empty", &tv->stats);

    dtv->counter_defrag_ipv4_fragments = StatsRegisterCounter("defrag.ipv4.fragments", &tv->stats);
    dtv->counter_defrag_ipv4_reassembled =
            StatsRegisterCounter("defrag.ipv4.reassembled", &tv->stats);
    dtv->counter_defrag_ipv6_fragments = StatsRegisterCounter("defrag.ipv6.fragments", &tv->stats);
    dtv->counter_defrag_ipv6_reassembled =
            StatsRegisterCounter("defrag.ipv6.reassembled", &tv->stats);
    dtv->counter_defrag_max_hit = StatsRegisterCounter("defrag.max_trackers_reached", &tv->stats);
    dtv->counter_defrag_no_frags = StatsRegisterCounter("defrag.max_frags_reached", &tv->stats);
    dtv->counter_defrag_tracker_soft_reuse =
            StatsRegisterCounter("defrag.tracker_soft_reuse", &tv->stats);
    dtv->counter_defrag_tracker_hard_reuse =
            StatsRegisterCounter("defrag.tracker_hard_reuse", &tv->stats);
    dtv->counter_defrag_tracker_timeout =
            StatsRegisterCounter("defrag.wrk.tracker_timeout", &tv->stats);

    ExceptionPolicySetStatsCounters(tv, &dtv->counter_defrag_memcap_eps, &defrag_memcap_eps_stats,
            DefragGetMemcapExceptionPolicy(), "exception_policy.defrag.memcap.",
            IsDefragMemcapExceptionPolicyStatsValid);

    for (int i = 0; i < DECODE_EVENT_MAX; i++) {
        BUG_ON(i != (int)DEvents[i].code);

        if (i <= DECODE_EVENT_PACKET_MAX && !stats_decoder_events)
            continue;
        else if (i > DECODE_EVENT_PACKET_MAX && !stats_stream_events)
            continue;

        if (i < DECODE_EVENT_PACKET_MAX &&
                strncmp(DEvents[i].event_name, "decoder.", 8) == 0)
        {
            SCMutexLock(&g_counter_table_mutex);
            if (g_counter_table == NULL) {
                g_counter_table = HashTableInit(256, StringHashFunc,
                        StringHashCompareFunc,
                        StringHashFreeFunc);
                if (g_counter_table == NULL) {
                    FatalError("decoder counter hash "
                               "table init failed");
                }
            }

            char name[256];
            const char *dot = strchr(DEvents[i].event_name, '.');
            BUG_ON(!dot);
            snprintf(name, sizeof(name), "%s.%s",
                    stats_decoder_events_prefix, dot+1);

            const char *found = HashTableLookup(g_counter_table, name, 0);
            if (!found) {
                char *add = SCStrdup(name);
                if (add == NULL)
                    FatalError("decoder counter hash "
                               "table name init failed");
                int r = HashTableAdd(g_counter_table, add, 0);
                if (r != 0)
                    FatalError("decoder counter hash "
                               "table name add failed");
                found = add;
            }
            dtv->counter_engine_events[i] = StatsRegisterCounter(found, &tv->stats);

            SCMutexUnlock(&g_counter_table_mutex);
        } else {
            dtv->counter_engine_events[i] = StatsRegisterCounter(DEvents[i].event_name, &tv->stats);
        }
    }
}

void DecodeUpdatePacketCounters(ThreadVars *tv,
                                const DecodeThreadVars *dtv, const Packet *p)
{
    StatsCounterIncr(&tv->stats, dtv->counter_pkts);
    StatsCounterAddI64(&tv->stats, dtv->counter_bytes, GET_PKT_LEN(p));
    StatsCounterMaxUpdateI64(&tv->stats, dtv->counter_max_pkt_size, GET_PKT_LEN(p));
}

/**
 *  \brief Debug print function for printing addresses
 *
 *  \param Address object
 *
 *  \todo IPv6
 */
void AddressDebugPrint(Address *a)
{
    if (a == NULL)
        return;

    switch (a->family) {
        case AF_INET:
        {
            char s[16];
            PrintInet(AF_INET, (const void *)&a->addr_data32[0], s, sizeof(s));
            SCLogDebug("%s", s);
            break;
        }
    }
}

/** \brief Alloc and setup DecodeThreadVars */
DecodeThreadVars *DecodeThreadVarsAlloc(ThreadVars *tv)
{
    DecodeThreadVars *dtv = NULL;

    if ((dtv = SCCalloc(1, sizeof(DecodeThreadVars))) == NULL)
        return NULL;

    dtv->app_tctx = AppLayerGetCtxThread();

    if (OutputFlowLogThreadInit(tv, &dtv->output_flow_thread_data) != TM_ECODE_OK) {
        SCLogError("initializing flow log API for thread failed");
        DecodeThreadVarsFree(tv, dtv);
        return NULL;
    }

    return dtv;
}

void DecodeThreadVarsFree(ThreadVars *tv, DecodeThreadVars *dtv)
{
    if (dtv != NULL) {
        if (dtv->app_tctx != NULL)
            AppLayerDestroyCtxThread(dtv->app_tctx);

        if (dtv->output_flow_thread_data != NULL)
            OutputFlowLogThreadDeinit(tv, dtv->output_flow_thread_data);

        SCFree(dtv);
    }
}

/**
 * \brief Set data for Packet and set length when zero copy is used
 *
 *  \param Pointer to the Packet to modify
 *  \param Pointer to the data
 *  \param Length of the data
 */
inline int PacketSetData(Packet *p, const uint8_t *pktdata, uint32_t pktlen)
{
    SET_PKT_LEN(p, pktlen);
    if (unlikely(!pktdata)) {
        return -1;
    }
    // ext_pkt cannot be const (because we sometimes copy)
    p->ext_pkt = (uint8_t *) pktdata;
    p->flags |= PKT_ZERO_COPY;

    return 0;
}

const char *PktSrcToString(enum PktSrcEnum pkt_src)
{
    const char *pkt_src_str = NULL;
    switch (pkt_src) {
        case PKT_SRC_WIRE:
            pkt_src_str = "wire/pcap";
            break;
        case PKT_SRC_DECODER_GRE:
            pkt_src_str = "gre tunnel";
            break;
        case PKT_SRC_DECODER_IPV4:
            pkt_src_str = "ipv4 tunnel";
            break;
        case PKT_SRC_DECODER_IPV6:
            pkt_src_str = "ipv6 tunnel";
            break;
        case PKT_SRC_DECODER_TEREDO:
            pkt_src_str = "teredo tunnel";
            break;
        case PKT_SRC_DEFRAG:
            pkt_src_str = "defrag";
            break;
        case PKT_SRC_STREAM_TCP_DETECTLOG_FLUSH:
            pkt_src_str = "stream (detect/log)";
            break;
        case PKT_SRC_FFR:
            pkt_src_str = "stream (flow timeout)";
            break;
        case PKT_SRC_DECODER_GENEVE:
            pkt_src_str = "geneve encapsulation";
            break;
        case PKT_SRC_DECODER_VXLAN:
            pkt_src_str = "vxlan encapsulation";
            break;
        case PKT_SRC_DETECT_RELOAD_FLUSH:
            pkt_src_str = "detect reload flush";
            break;
        case PKT_SRC_CAPTURE_TIMEOUT:
            pkt_src_str = "capture timeout flush";
            break;
        case PKT_SRC_SHUTDOWN_FLUSH:
            pkt_src_str = "shutdown flush";
            break;
    }
    DEBUG_VALIDATE_BUG_ON(pkt_src_str == NULL);
    return pkt_src_str;
}

const char *PacketDropReasonToString(enum PacketDropReason r)
{
    switch (r) {
        case PKT_DROP_REASON_DECODE_ERROR:
            return "decode error";
        case PKT_DROP_REASON_DEFRAG_ERROR:
            return "defrag error";
        case PKT_DROP_REASON_DEFRAG_MEMCAP:
            return "defrag memcap";
        case PKT_DROP_REASON_FLOW_MEMCAP:
            return "flow memcap";
        case PKT_DROP_REASON_FLOW_DROP:
            return "flow drop";
        case PKT_DROP_REASON_EP_FLOW_DROP:
            return "exception policy flow drop";
        case PKT_DROP_REASON_STREAM_ERROR:
            return "stream error";
        case PKT_DROP_REASON_STREAM_MEMCAP:
            return "stream memcap";
        case PKT_DROP_REASON_STREAM_MIDSTREAM:
            return "stream midstream";
        case PKT_DROP_REASON_STREAM_URG:
            return "stream urgent";
        case PKT_DROP_REASON_STREAM_REASSEMBLY:
            return "stream reassembly";
        case PKT_DROP_REASON_APPLAYER_ERROR:
            return "applayer error";
        case PKT_DROP_REASON_APPLAYER_MEMCAP:
            return "applayer memcap";
        case PKT_DROP_REASON_RULES:
            return "rules";
        case PKT_DROP_REASON_RULES_THRESHOLD:
            return "threshold detection_filter";
        case PKT_DROP_REASON_NFQ_ERROR:
            return "nfq error";
        case PKT_DROP_REASON_CAPTURE_ERROR:
            return "capture error";
        case PKT_DROP_REASON_INNER_PACKET:
            return "tunnel packet drop";
        case PKT_DROP_REASON_FW_RULES:
            return "firewall rules";
        case PKT_DROP_REASON_FW_DEFAULT_PACKET_POLICY:
            return "firewall default packet policy";
        case PKT_DROP_REASON_FW_DEFAULT_APP_POLICY:
            return "firewall default app policy";
        case PKT_DROP_REASON_FW_STREAM_PRE_HOOK:
            return "firewall pre stream hook";
        case PKT_DROP_REASON_FW_FLOW_PRE_HOOK:
            return "firewall pre flow hook";
        case PKT_DROP_REASON_FW_FLOW_DROP:
            return "firewall flow drop";
        case PKT_DROP_REASON_NOT_SET:
        case PKT_DROP_REASON_MAX:
            return NULL;
    }
    return NULL;
}

static const char *PacketDropReasonToJsonString(enum PacketDropReason r)
{
    switch (r) {
        case PKT_DROP_REASON_DECODE_ERROR:
            return "ips.drop_reason.decode_error";
        case PKT_DROP_REASON_DEFRAG_ERROR:
            return "ips.drop_reason.defrag_error";
        case PKT_DROP_REASON_DEFRAG_MEMCAP:
            return "ips.drop_reason.defrag_memcap";
        case PKT_DROP_REASON_FLOW_MEMCAP:
            return "ips.drop_reason.flow_memcap";
        case PKT_DROP_REASON_FLOW_DROP:
            return "ips.drop_reason.flow_drop";
        case PKT_DROP_REASON_EP_FLOW_DROP:
            return "ips.drop_reason.exception_policy_flow_drop";
        case PKT_DROP_REASON_STREAM_ERROR:
            return "ips.drop_reason.stream_error";
        case PKT_DROP_REASON_STREAM_MEMCAP:
            return "ips.drop_reason.stream_memcap";
        case PKT_DROP_REASON_STREAM_MIDSTREAM:
            return "ips.drop_reason.stream_midstream";
        case PKT_DROP_REASON_STREAM_URG:
            return "ips.drop_reason.stream_urgent";
        case PKT_DROP_REASON_STREAM_REASSEMBLY:
            return "ips.drop_reason.stream_reassembly";
        case PKT_DROP_REASON_APPLAYER_ERROR:
            return "ips.drop_reason.applayer_error";
        case PKT_DROP_REASON_APPLAYER_MEMCAP:
            return "ips.drop_reason.applayer_memcap";
        case PKT_DROP_REASON_RULES:
            return "ips.drop_reason.rules";
        case PKT_DROP_REASON_RULES_THRESHOLD:
            return "ips.drop_reason.threshold_detection_filter";
        case PKT_DROP_REASON_NFQ_ERROR:
            return "ips.drop_reason.nfq_error";
        case PKT_DROP_REASON_CAPTURE_ERROR:
            return "ips.drop_reason.capture_error";
        case PKT_DROP_REASON_INNER_PACKET:
            return "ips.drop_reason.tunnel_packet_drop";
        case PKT_DROP_REASON_FW_RULES:
            return "firewall.drop_reason.rules";
        case PKT_DROP_REASON_FW_STREAM_PRE_HOOK:
            return "firewall.drop_reason.pre_stream_hook";
        case PKT_DROP_REASON_FW_FLOW_PRE_HOOK:
            return "firewall.drop_reason.pre_flow_hook";
        case PKT_DROP_REASON_FW_FLOW_DROP:
            return "firewall.drop_reason.flow_drop";
        case PKT_DROP_REASON_FW_DEFAULT_PACKET_POLICY:
            return "firewall.drop_reason.default_packet_policy";
        case PKT_DROP_REASON_FW_DEFAULT_APP_POLICY:
            return "firewall.drop_reason.default_app_policy";
        case PKT_DROP_REASON_NOT_SET:
        case PKT_DROP_REASON_MAX:
            return NULL;
    }
    return NULL;
}

typedef struct CaptureStats_ {
    StatsCounterId counter_ips_accepted;
    StatsCounterId counter_ips_blocked;
    StatsCounterId counter_ips_rejected;
    StatsCounterId counter_ips_replaced;
    StatsCounterId counter_fw_accepted;
    StatsCounterId counter_fw_blocked;
    StatsCounterId counter_fw_rejected;

    StatsCounterId counter_drop_reason[PKT_DROP_REASON_MAX];
} CaptureStats;

thread_local CaptureStats t_capture_stats;

static bool VerdictByFirewall(const Packet *p)
{
    if (!EngineModeIsFirewall()) {
        return false;
    }
    if (p->drop_reason >= PKT_DROP_REASON_FW_RULES) {
        return true;
    }
    return false;
}

static bool PacketBypassed(const Packet *p)
{
    if ((p->flags & PKT_FW_BYPASSED) != 0)
        return true;
    return false;
}

void CaptureStatsUpdate(ThreadVars *tv, const Packet *p)
{
    if (!EngineModeIsIPS() || PKT_IS_PSEUDOPKT(p))
        return;

    CaptureStats *s = &t_capture_stats;

    if (EngineModeIsFirewall()) {
        /** The firewall mode and its stats counters should work as when there are two different
         * devices for the firewall control and the IPS control.
         * As such, if the firewall blocks a packet, it won't reach the IPS level of evaluation,
         * so won't be counted in either stats.
         * When the firewall accepts a packet, it can still be blocked, rejected or accepted by
         * IPS rules and policies.
         */
        if (unlikely(PacketCheckAction(p, ACTION_REJECT_ANY))) {
            if (VerdictByFirewall(p)) {
                StatsCounterIncr(&tv->stats, s->counter_fw_rejected);
            } else {
                StatsCounterIncr(&tv->stats, s->counter_fw_accepted);
                StatsCounterIncr(&tv->stats, s->counter_ips_rejected);
            }
        } else if (PacketCheckAction(p, ACTION_DROP)) {
            if (VerdictByFirewall(p)) {
                StatsCounterIncr(&tv->stats, s->counter_fw_blocked);
            } else {
                /* If a packet was dropped by IPS, it had to first be accepted by the firewall, to
                 * reach the IPS flow control */
                StatsCounterIncr(&tv->stats, s->counter_fw_accepted);
                StatsCounterIncr(&tv->stats, s->counter_ips_blocked);
            }
        } else if (PacketCheckAction(p, ACTION_ACCEPT)) {
            StatsCounterIncr(&tv->stats, s->counter_fw_accepted);
            /* A packet bypassed by the firewall isn't seen by IPS */
            if (!PacketBypassed(p))
                StatsCounterIncr(&tv->stats, s->counter_ips_accepted);
        }
    } else {
        if (unlikely(PacketCheckAction(p, ACTION_REJECT_ANY))) {
            StatsCounterIncr(&tv->stats, s->counter_ips_rejected);
        } else if (unlikely(PacketCheckAction(p, ACTION_DROP))) {
            StatsCounterIncr(&tv->stats, s->counter_ips_blocked);
        } else if (unlikely(p->flags & PKT_STREAM_MODIFIED)) {
            StatsCounterIncr(&tv->stats, s->counter_ips_replaced);
        } else {
            StatsCounterIncr(&tv->stats, s->counter_ips_accepted);
        }
    }

    if (p->drop_reason != PKT_DROP_REASON_NOT_SET) {
        StatsCounterIncr(&tv->stats, s->counter_drop_reason[p->drop_reason]);
    }
}

void CaptureStatsSetup(ThreadVars *tv)
{
    if (EngineModeIsIPS()) {
        CaptureStats *s = &t_capture_stats;
        s->counter_ips_accepted = StatsRegisterCounter("ips.accepted", &tv->stats);
        s->counter_ips_blocked = StatsRegisterCounter("ips.blocked", &tv->stats);
        s->counter_ips_rejected = StatsRegisterCounter("ips.rejected", &tv->stats);
        s->counter_ips_replaced = StatsRegisterCounter("ips.replaced", &tv->stats);
        for (int i = PKT_DROP_REASON_NOT_SET; i <= PKT_DROP_REASON_NON_FW_MAX; i++) {
            const char *name = PacketDropReasonToJsonString(i);
            if (name != NULL)
                s->counter_drop_reason[i] = StatsRegisterCounter(name, &tv->stats);
        }
        if (EngineModeIsFirewall()) {
            s->counter_fw_accepted = StatsRegisterCounter("firewall.accepted", &tv->stats);
            s->counter_fw_blocked = StatsRegisterCounter("firewall.blocked", &tv->stats);
            s->counter_fw_rejected = StatsRegisterCounter("firewall.rejected", &tv->stats);
            for (int i = PKT_DROP_REASON_FW_RULES; i < PKT_DROP_REASON_MAX; i++) {
                const char *name = PacketDropReasonToJsonString(i);
                if (name != NULL)
                    s->counter_drop_reason[i] = StatsRegisterCounter(name, &tv->stats);
            }
        }
    }
}

void DecodeGlobalConfig(void)
{
    DecodeTeredoConfig();
    DecodeGeneveConfig();
    DecodeVXLANConfig();
    DecodeERSPANConfig();
    decode_tunnels_map = DecodeTunnelsConfig();
    if (decode_tunnels_map && (EngineModeIsIPS() || EngineModeIsFirewall())) {
        SCLogWarning("Tunnels are not meant to be used in IPS or firewall mode");
    }
    intmax_t value = 0;
    if (SCConfGetInt("decoder.max-layers", &value) == 1) {
        if (value < 0 || value > UINT8_MAX) {
            SCLogWarning("Invalid value for decoder.max-layers");
        } else {
            decoder_max_layers = (uint8_t)value;
        }
    }
    PacketAlertGetMaxConfig();
}

void PacketAlertGetMaxConfig(void)
{
    intmax_t max = 0;
    if (SCConfGetInt("packet-alert-max", &max) == 1) {
        if (max <= 0 || max > UINT8_MAX) {
            SCLogWarning("Invalid value for packet-alert-max, default value set instead");
        } else {
            packet_alert_max = (uint16_t)max;
        }
    }
    SCLogDebug("detect->packet_alert_max set to %d", packet_alert_max);
}

static inline bool PcapPacketCntRunmodeCanAccess(void)
{
    SCRunMode m = SCRunmodeGet();
    return m == RUNMODE_PCAP_FILE || m == RUNMODE_UNITTEST || m == RUNMODE_UNIX_SOCKET;
}

inline uint64_t PcapPacketCntGet(const Packet *p)
{
    if (PcapPacketCntRunmodeCanAccess() && p != NULL) {
        return p->pcap_v.pcap_cnt;
    }
    return 0;
}

inline void PcapPacketCntSet(Packet *p, uint64_t pcap_cnt)
{
    if (PcapPacketCntRunmodeCanAccess() && p != NULL) {
        p->pcap_v.pcap_cnt = pcap_cnt;
    }
}

/** \brief get the ethertype that stopped layer 2 decoding
 *
 *  The decoder raises ETHERNET_UNKNOWN_ETHERTYPE and stops when it reads a
 *  type it has no decoder for. Find that type again in the raw packet.
 *  Start at the type field of the last ethernet header decoded. Without an
 *  ethernet header, start at the type field of the VLAN header that a GRE
 *  VLAN tunnel packet begins with, or at the protocol field of the SLL, SLL2
 *  or Cisco HDLC header. Then step over VLAN, 802.1ah, E-Tag and VN-Tag
 *  headers as the decoder does, until reaching a type that is none of those.
 *
 *  \param p packet
 *  \param ethertype set to the ethertype in host byte order
 *  \retval true if found, false otherwise, including when the packet does
 *          not carry the ETHERNET_UNKNOWN_ETHERTYPE event
 */
bool DecodeGetUnknownEthertype(const Packet *p, uint16_t *ethertype)
{
    if (!ENGINE_ISSET_EVENT(p, ETHERNET_UNKNOWN_ETHERTYPE))
        return false;

    const uint8_t *pkt = GET_PKT_DATA(p);
    const uint32_t len = GET_PKT_LEN(p);
    /* type_off is where the type field is, next_off is where the header it
     * announces starts. These are not adjacent in SLL2, where the protocol
     * field comes first. */
    uint32_t type_off;
    uint32_t next_off;

    if (PacketIsEthernet(p)) {
        const uint8_t *ethh = (const uint8_t *)PacketGetEthernet(p);
        if (ethh < pkt || ethh >= pkt + len)
            return false;
        type_off = (uint32_t)(ethh - pkt) + offsetof(EthernetHdr, eth_type);
        next_off = (uint32_t)(ethh - pkt) + ETHERNET_HEADER_LEN;
    } else if (PacketIsTunnelChild(p)) {
        /* the only tunnel packet that reaches DecodeNetworkLayer() without
         * an ethernet header is a GRE VLAN one (GRE protocol 0x8100), and
         * its data starts with the VLAN header */
        type_off = offsetof(VLANHdr, protocol);
        next_off = VLAN_HEADER_LEN;
    } else {
        switch (p->datalink) {
            case LINKTYPE_LINUX_SLL:
                type_off = offsetof(SllHdr, sll_protocol);
                next_off = SLL_HEADER_LEN;
                break;
            case LINKTYPE_LINUX_SLL2:
                type_off = offsetof(Sll2Hdr, sll_protocol);
                next_off = SLL2_HEADER_LEN;
                break;
            case LINKTYPE_CISCO_HDLC:
                type_off = offsetof(CHDLCHdr, protocol);
                next_off = CHDLC_HEADER_LEN;
                break;
            default:
                return false;
        }
    }

    /* every step moves both offsets forward, so the loop ends */
    while (type_off + sizeof(uint16_t) <= len) {
        const uint16_t proto = (uint16_t)((pkt[type_off] << 8) | pkt[type_off + 1]);
        switch (proto) {
            case ETHERNET_TYPE_VLAN:
            case ETHERNET_TYPE_8021AD:
            case ETHERNET_TYPE_8021QINQ:
                type_off = next_off + offsetof(VLANHdr, protocol);
                next_off += VLAN_HEADER_LEN;
                break;
            case ETHERNET_TYPE_8021AH:
                type_off = next_off + offsetof(IEEE8021ahHdr, type);
                next_off += IEEE8021AH_HEADER_LEN;
                break;
            case ETHERNET_TYPE_ETAG:
                type_off = next_off + offsetof(ETagHdr, protocol);
                next_off += ETAG_HEADER_LEN;
                break;
            case ETHERNET_TYPE_VNTAG:
                type_off = next_off + offsetof(VNTagHdr, protocol);
                next_off += VNTAG_HEADER_LEN;
                break;
            default:
                *ethertype = proto;
                return true;
        }
    }
    return false;
}

/**
 * @}
 */
