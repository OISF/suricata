/* Copyright (C) 2026 Open Information Security Foundation
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#include "suricata-common.h"
#include "suricata-plugin.h"
#include "flow-callbacks.h"
#include "flow-storage.h"

static FlowStorageId worker_id;

static void ReleaseWorker(void *ptr)
{
    /* Borrowed ThreadVars; the flow does not own it. */
}

static void OnFlowInit(ThreadVars *tv, Flow *f, const Packet *p, void *user)
{
    if (FlowSetStorageById(f, worker_id, tv) != 0)
        FatalError("failed to save flow worker");
}

static void OnFlowFinish(ThreadVars *tv, Flow *f, void *user)
{
    SCLogNotice("flow finish: original worker = %s",
            tv != NULL && FlowGetStorageById(f, worker_id) == tv ? "yes" : "no");
}

static void Init(void)
{
    worker_id = FlowStorageRegister("ci-worker", sizeof(void *), NULL, ReleaseWorker);
    if (worker_id.id < 0 || !SCFlowRegisterInitCallback(OnFlowInit, NULL) ||
            !SCFlowRegisterFinishCallback(OnFlowFinish, NULL))
        FatalError("failed to register flow finish test");
}

const SCPlugin *SCPluginRegister(void)
{
    static const SCPlugin plugin = {
        .version = SC_API_VERSION,
        .suricata_version = SC_PACKAGE_VERSION,
        .name = "ci-flow-finish",
        .plugin_version = "1",
        .author = "OISF",
        .license = "GPLv2",
        .Init = Init,
    };
    return &plugin;
}
