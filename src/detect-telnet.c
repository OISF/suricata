/* Copyright (C) 2026 Open Information Security Foundation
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
 * Telnet detection keywords.
 */

#include "suricata-common.h"

#include "app-layer-telnet.h"
#include "detect-engine.h"
#include "detect-engine-buffer.h"
#include "detect-engine-content-inspection.h"
#include "detect-engine-helper.h"
#include "detect-engine-mpm.h"
#include "detect-engine-prefilter.h"
#include "detect-parse.h"
#include "flow.h"
#include "rust.h"

#include "detect-telnet.h"

static int g_telnet_auth_result_buffer_id = 0;

static int DetectTelnetAuthResultSetup(DetectEngineCtx *de_ctx, Signature *s, const char *arg)
{
    if (SCDetectBufferSetActiveList(de_ctx, s, g_telnet_auth_result_buffer_id) < 0)
        return -1;

    if (SCDetectSignatureSetAppProto(s, ALPROTO_TELNET) < 0)
        return -1;

    return 0;
}

/** \brief the outcome of the login exchange, absent before a result line */
static bool GetTelnetAuthResultData(DetectEngineThreadCtx *_det_ctx, const void *txv,
        const uint8_t _flow_flags, const uint32_t idx, const uint8_t **data, uint32_t *data_len)
{
    if (idx != 0)
        return false;
    switch (SCTelnetTxGetAuthResult(txv)) {
        case TELNET_AUTH_SUCCESS:
            *data = (const uint8_t *)"success";
            *data_len = 7;
            return true;
        case TELNET_AUTH_FAILURE:
            *data = (const uint8_t *)"failure";
            *data_len = 7;
            return true;
        default:
            return false;
    }
}

void SCDetectTelnetRegister(void)
{
    SCSigTableAppLiteElmt kw = { 0 };
    kw.name = "telnet.auth_result";
    kw.desc = "Telnet login exchange outcome buffer";
    kw.url = "/firewall/telnet-states.html#telnet-states";
    kw.Setup = DetectTelnetAuthResultSetup;
    kw.flags = SIGMATCH_NOOPT | SIGMATCH_INFO_STICKY_BUFFER;
    SCDetectHelperKeywordRegister(&kw);
    g_telnet_auth_result_buffer_id = SCDetectHelperMultiBufferProgressMpmRegisterSubState(
            "telnet.auth_result", "Telnet auth result", ALPROTO_TELNET, STREAM_TOCLIENT,
            GetTelnetAuthResultData, TELNET_TX_TYPE_LOGIN, TELNET_LOGIN_RESULT_TC);
}
