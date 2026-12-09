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
 * \author Jeff Lucovsky <jlucovsky@oisf.net>
 *
 * Implements the exec.windows keyword for detecting Windows PE files in
 * network traffic with optional metadata matching.
 *
 * The exec.windows keyword can be used alone or with a comma-separated list
 * of options, e.g. "exec.windows: arch x86_64, size >1000000, ws2_32.dll;".
 * The full option list is in doc/userguide/rules/file-keywords.rst.
 *
 * Option parsing, setup and matching are in rust/src/detect/windows_pe.rs.
 */

#include "suricata-common.h"
#include "detect.h"
#include "detect-engine-register.h"
#include "detect-engine-mpm.h"
#include "detect-file-data.h"
#include "detect-windows-pe.h"
#include "rust.h"
#include "util-file.h"

static uint16_t g_windows_pe_id = 0;

#ifdef UNITTESTS
static void DetectWindowsPERegisterTests(void);
#endif

static bool WindowsPESupportsPrefilter(const Signature *s)
{
    return true;
}

/* Add the group's exec.windows rules as candidates only for transactions
 * with a file that can be a PE. */
static int WindowsPESetupPrefilter(DetectEngineCtx *de_ctx, SigGroupHead *sgh)
{
    if (sgh->init->sig_cnt == 0)
        return 0;

    SigIntId *sids = SCCalloc(sgh->init->sig_cnt, sizeof(SigIntId));
    if (sids == NULL)
        return -1;

    uint32_t cnt = 0;
    for (uint32_t i = 0; i < sgh->init->sig_cnt; i++) {
        const Signature *s = sgh->init->match_array[i];
        if (s == NULL || s->init_data->prefilter_sm == NULL ||
                s->init_data->prefilter_sm->type != g_windows_pe_id)
            continue;
        sids[cnt++] = s->iid;
    }

    int r = DetectFileAppendPrefilter(
            de_ctx, sgh, "exec.windows", SCDetectWindowsPEFileMayMatch, sids, cnt);
    SCFree(sids);
    return r;
}

void DetectWindowsPERegister(void)
{
    g_windows_pe_id = SCDetectWindowsPERegister();
    if (g_windows_pe_id == (uint16_t)-1)
        return;

    sigmatch_table[g_windows_pe_id].SupportsPrefilter = WindowsPESupportsPrefilter;
    sigmatch_table[g_windows_pe_id].SetupPrefilter = WindowsPESetupPrefilter;
    sigmatch_table[g_windows_pe_id].flags |=
            SIGMATCH_PREFILTER_IF_NO_MPM | SIGMATCH_INFO_PREFILTER_PER_FILE;
#ifdef UNITTESTS
    sigmatch_table[g_windows_pe_id].RegisterTests = DetectWindowsPERegisterTests;
#endif
}

#ifdef UNITTESTS
#include "detect-engine.h"
#include "detect-parse.h"
#include "util-unittest.h"

/* A loaded exec.windows rule turns on the PE hold, and freeing the rule, or
 * a rule that fails to parse after the keyword, turns it off again. */
static int DetectWindowsPEHoldTest01(void)
{
    FAIL_IF(SCFilePeHoldEnabled());

    DetectEngineCtx *de_ctx = DetectEngineCtxInit();
    FAIL_IF_NULL(de_ctx);
    Signature *s = DetectEngineAppendSig(de_ctx,
            "alert http any any -> any any (exec.windows: arch x86; nosuchkeyword; sid:1;)");
    FAIL_IF_NOT_NULL(s);
    FAIL_IF(SCFilePeHoldEnabled());

    s = DetectEngineAppendSig(de_ctx, "alert http any any -> any any (exec.windows; sid:2;)");
    FAIL_IF_NULL(s);
    FAIL_IF_NOT(SCFilePeHoldEnabled());

    DetectEngineCtxFree(de_ctx);
    FAIL_IF(SCFilePeHoldEnabled());
    PASS;
}

/* A rule on the keyword's prefilter is added again for each new file, also
 * when it uses filestore. */
static int DetectWindowsPEPerFileTest01(void)
{
    DetectEngineCtx *de_ctx = DetectEngineCtxInit();
    FAIL_IF_NULL(de_ctx);
    Signature *s = DetectEngineAppendSig(
            de_ctx, "alert http any any -> any any (exec.windows: arch x86; sid:1;)");
    FAIL_IF_NULL(s);
    FAIL_IF_NOT(s->flags & SIG_FLAG_PREFILTER_PER_FILE);
    s = DetectEngineAppendSig(
            de_ctx, "alert http any any -> any any (exec.windows: arch x86; filestore; sid:2;)");
    FAIL_IF_NULL(s);
    FAIL_IF_NOT(s->flags & SIG_FLAG_PREFILTER_PER_FILE);
    DetectEngineCtxFree(de_ctx);
    PASS;
}

static void DetectWindowsPERegisterTests(void)
{
    UtRegisterTest("DetectWindowsPEHoldTest01", DetectWindowsPEHoldTest01);
    UtRegisterTest("DetectWindowsPEPerFileTest01", DetectWindowsPEPerFileTest01);
}
#endif
