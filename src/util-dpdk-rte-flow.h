/* Copyright (C) 2025 Open Information Security Foundation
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
 *  \defgroup dpdk DPDK rte_flow rules util functions
 *
 *  @{
 */

/**
 * \file
 *
 * \author Adam Kiripolsky <adam.kiripolsky@cesnet.cz>
 *
 * DPDK rte_flow rules util functions
 *
 */

#ifndef SURICATA_RTE_FLOW_RULES_H
#define SURICATA_RTE_FLOW_RULES_H

#ifdef HAVE_DPDK

#include "conf.h"
#include "flow-bypass.h"
#include "flow-hash.h"
#include "util-dpdk.h"
#include "util-dpdk-common.h"
#include "util-dpdk-rte-flow-structs.h"

#define DPDK_RESOURCE_ID_UNSET UINT16_MAX

#define RTE_BYPASS_AUTO_DELAY 1

int ConfigSetResourceId(DPDKIfaceConfig *, intmax_t);
int RteBypassRegister(DPDKIfaceConfig *iconf, const char *driver_name);
int RteBypassFinalize(void);
void RteBypassIncRef(RteFlowBypassData *bypass_data);
void RteBypassDecRef(RteFlowBypassData **bypass_data);
int RteFlowCreateJumpRule(uint16_t port_id, const char *port_name);
int RteFlowBypassCallback(Packet *);
int RteFlowBypassRuleLoad(
        ThreadVars *th_v, struct flows_stats *bypassstats, struct timespec *curtime, void *data);
bool RteBypassUpdate(Flow *flow, void *data, time_t tsec);

#endif /* HAVE_DPDK */
#endif /* SURICATA_RTE_FLOW_RULES_H */
/**
 * @}
 */
