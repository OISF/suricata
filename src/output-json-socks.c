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
 */

#include "suricata-common.h"

#include "detect.h"
#include "pkt-var.h"
#include "conf.h"

#include "threads.h"
#include "threadvars.h"
#include "tm-threads.h"

#include "util-debug.h"

#include "output.h"
#include "output-json.h"
#include "output-json-socks.h"

#include "app-layer.h"
#include "app-layer-parser.h"

#include "rust.h"

#define SOCKS_LOG_PASSWORDS BIT_U32(0)

typedef struct OutputSocksCtx_ {
    uint32_t flags;
    OutputJsonCtx *eve_ctx;
} OutputSocksCtx;

typedef struct LogSocksLogThread_ {
    OutputSocksCtx *sockslog_ctx;
    OutputJsonThreadCtx *ctx;
} LogSocksLogThread;

bool JsonSocksAddMetadata(const void *vtx, void *jb)
{
    // the alert copy of a transaction carries no password, whatever any
    // eve-log output has configured
    return SCSocksLogger((const void *)vtx, 0, jb);
}

static void JsonSocksLogParseConfig(SCConfNode *conf, OutputSocksCtx *socks_ctx)
{
    const char *query = SCConfNodeLookupChildValue(conf, "passwords");
    if (query != NULL && SCConfValIsTrue(query)) {
        socks_ctx->flags |= SOCKS_LOG_PASSWORDS;
    }
}

static int JsonSocksLogger(ThreadVars *tv, void *thread_data, const Packet *p, Flow *f, void *state,
        void *txptr, uint64_t tx_id)
{
    LogSocksLogThread *thread = thread_data;
    SCLogDebug("Logging socks transaction %" PRIu64 ".", tx_id);

    SCJsonBuilder *jb =
            CreateEveHeader(p, LOG_DIR_PACKET, "socks", NULL, thread->sockslog_ctx->eve_ctx);
    if (unlikely(jb == NULL)) {
        return TM_ECODE_FAILED;
    }

    if (!SCSocksLogger(txptr, thread->sockslog_ctx->flags, jb)) {
        goto error;
    }

    OutputJsonBuilderBuffer(tv, p, p->flow, jb, thread->ctx);
    SCJbFree(jb);

    return TM_ECODE_OK;

error:
    SCJbFree(jb);
    return TM_ECODE_FAILED;
}

static void OutputSocksLogDeInitCtxSub(OutputCtx *output_ctx)
{
    OutputSocksCtx *socks_ctx = (OutputSocksCtx *)output_ctx->data;
    SCFree(socks_ctx);
    SCFree(output_ctx);
}

static OutputInitResult OutputSocksLogInitSub(SCConfNode *conf, OutputCtx *parent_ctx)
{
    OutputInitResult result = { NULL, false };
    OutputJsonCtx *ojc = parent_ctx->data;

    OutputSocksCtx *socks_ctx = SCCalloc(1, sizeof(*socks_ctx));
    if (unlikely(socks_ctx == NULL))
        return result;

    OutputCtx *output_ctx = SCCalloc(1, sizeof(*output_ctx));
    if (unlikely(output_ctx == NULL)) {
        SCFree(socks_ctx);
        return result;
    }

    socks_ctx->eve_ctx = ojc;
    socks_ctx->flags = 0;

    output_ctx->data = socks_ctx;
    output_ctx->DeInit = OutputSocksLogDeInitCtxSub;

    JsonSocksLogParseConfig(conf, socks_ctx);

    SCAppLayerParserRegisterLogger(IPPROTO_TCP, ALPROTO_SOCKS);

    SCLogDebug("SOCKS log sub-module initialized.");

    result.ctx = output_ctx;
    result.ok = true;
    return result;
}

static TmEcode JsonSocksLogThreadInit(ThreadVars *t, const void *initdata, void **data)
{
    LogSocksLogThread *thread = SCCalloc(1, sizeof(*thread));
    if (unlikely(thread == NULL)) {
        return TM_ECODE_FAILED;
    }

    if (initdata == NULL) {
        SCLogDebug("Error getting context for EveLogSocks.  \"initdata\" is NULL.");
        SCFree(thread);
        return TM_ECODE_FAILED;
    }

    thread->sockslog_ctx = ((OutputCtx *)initdata)->data;
    thread->ctx = CreateEveThreadCtx(t, thread->sockslog_ctx->eve_ctx);
    if (!thread->ctx) {
        SCFree(thread);
        return TM_ECODE_FAILED;
    }

    *data = (void *)thread;
    return TM_ECODE_OK;
}

static TmEcode JsonSocksLogThreadDeinit(ThreadVars *t, void *data)
{
    LogSocksLogThread *thread = (LogSocksLogThread *)data;
    if (thread == NULL) {
        return TM_ECODE_OK;
    }

    FreeEveThreadCtx(thread->ctx);
    SCFree(thread);
    return TM_ECODE_OK;
}

void JsonSocksLogRegister(void)
{
    /* Register as an eve sub-module. */
    OutputRegisterTxSubModule(LOGGER_JSON_TX, "eve-log", "JsonSocksLog", "eve-log.socks",
            OutputSocksLogInitSub, ALPROTO_SOCKS, JsonSocksLogger, JsonSocksLogThreadInit,
            JsonSocksLogThreadDeinit);
}
