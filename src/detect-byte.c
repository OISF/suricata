/* Copyright (C) 2020-2026 Open Information Security Foundation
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
 * \author Jeff Lucovsky <jeff@lucovsky.org>
 */

#include "suricata-common.h"
#include "rust.h"
#include "detect-byte.h"
#include "detect-byte-extract.h"
#include "detect-bytemath.h"
#include "detect-engine-buffer.h"
#include "detect-bytetest.h"
#include "detect-bytejump.h"
#include "detect-content.h"
#include "detect-isdataat.h"
#include "detect-lua.h"
#include "detect-engine.h"
#include "detect-engine-mpm.h"
#include "detect-file-data.h"

/**
 * \brief Used to retrieve args from BM.
 *
 * \param arg The name of the variable being sought
 * \param s The signature to check for the variable
 * \param sm_list The caller's matching buffer
 * \param index When found, the value of the slot within the byte vars
 *
 * \retval true A match for the variable was found.
 * \retval false
 */
bool DetectByteRetrieveSMVar(
        const char *arg, const Signature *s, int sm_list, DetectByteIndexType *index)
{
    SigMatch *bed_sm = DetectByteExtractRetrieveSMVar(arg, sm_list, s);
    if (bed_sm != NULL) {
        *index = ((SCDetectByteExtractData *)bed_sm->ctx)->local_id;
        return true;
    }

    SigMatch *bmd_sm = DetectByteMathRetrieveSMVar(arg, sm_list, s);
    if (bmd_sm != NULL) {
        *index = ((DetectByteMathData *)bmd_sm->ctx)->local_id;
        return true;
    }
    return false;
}

bool SCDetectByteVarResolve(
        const Signature *s, const char *name, uint8_t *local_id, uint8_t *nbytes)
{
    /* byte_extract has a default key width (the number of bytes it reads),
     * so resolve it directly to get both the runtime slot and that width. */
    SigMatch *bed_sm = DetectByteExtractRetrieveSMVar(name, s->init_data->list, s);
    if (bed_sm != NULL) {
        const SCDetectByteExtractData *bed = (const SCDetectByteExtractData *)bed_sm->ctx;
        *local_id = bed->local_id;
        /* There is no default width when the value can be wider than the bytes
         * read: with string, nbytes counts characters, and multiplier or align
         * can scale the value. Report 0 and let the caller require a width. */
        const bool scaled = (bed->flags & DETECT_BYTE_EXTRACT_FLAG_ALIGN) ||
                            bed->multiplier_value != DETECT_BYTE_EXTRACT_MULTIPLIER_DEFAULT;
        *nbytes = ((bed->flags & DETECT_BYTE_EXTRACT_FLAG_STRING) || scaled) ? 0 : bed->nbytes;
        return true;
    }

    /* a byte_math result can be wider than the bytes byte_math read, so it
     * has no default width: report 0 and let the caller require one. */
    SigMatch *bmd_sm = DetectByteMathRetrieveSMVar(name, s->init_data->list, s);
    if (bmd_sm != NULL) {
        *local_id = ((const DetectByteMathData *)bmd_sm->ctx)->local_id;
        *nbytes = 0;
        return true;
    }

    return false;
}

uint64_t SCDetectEngineThreadCtxGetByteVar(const DetectEngineThreadCtx *det_ctx, uint8_t id)
{
    return det_ctx->byte_values[id].value;
}

/* a rule's byte variables have local ids 0 to 255 */
typedef struct ByteVarSet_ {
    uint64_t bits[4];
} ByteVarSet;

static inline void ByteVarSetAdd(ByteVarSet *set, const uint32_t id)
{
    if (id < 256)
        set->bits[id / 64] |= 1ULL << (id % 64);
}

static inline bool ByteVarSetHas(const ByteVarSet *set, const uint32_t id)
{
    return id < 256 && (set->bits[id / 64] >> (id % 64)) & 1;
}

/** \brief the local id a keyword sets, or -1 */
static int ByteVarSetBy(const SigMatchData *smd)
{
    if (smd->type == DETECT_BYTE_EXTRACT)
        return ((const SCDetectByteExtractData *)smd->ctx)->local_id;
    if (smd->type == DETECT_BYTEMATH)
        return ((const DetectByteMathData *)smd->ctx)->local_id;
    return -1;
}

/** \brief the variable name a keyword sets */
static const char *ByteVarName(const SigMatchData *smd)
{
    if (smd->type == DETECT_BYTE_EXTRACT)
        return ((const SCDetectByteExtractData *)smd->ctx)->name;
    return ((const DetectByteMathData *)smd->ctx)->result;
}

/** \brief add the local ids a keyword reads to \a reads */
static void ByteVarsReadBy(const SigMatchData *smd, ByteVarSet *reads)
{
    switch (smd->type) {
        case DETECT_CONTENT: {
            const DetectContentData *cd = (const DetectContentData *)smd->ctx;
            if (cd->flags & DETECT_CONTENT_OFFSET_VAR)
                ByteVarSetAdd(reads, cd->offset);
            if (cd->flags & DETECT_CONTENT_DEPTH_VAR)
                ByteVarSetAdd(reads, cd->depth);
            if (cd->flags & DETECT_CONTENT_DISTANCE_VAR)
                ByteVarSetAdd(reads, (uint32_t)cd->distance);
            if (cd->flags & DETECT_CONTENT_WITHIN_VAR)
                ByteVarSetAdd(reads, (uint32_t)cd->within);
            break;
        }
        case DETECT_BYTETEST: {
            const DetectBytetestData *btd = (const DetectBytetestData *)smd->ctx;
            if (btd->flags & DETECT_BYTETEST_VALUE_VAR)
                ByteVarSetAdd(reads, (uint32_t)btd->value);
            if (btd->flags & DETECT_BYTETEST_OFFSET_VAR)
                ByteVarSetAdd(reads, (uint32_t)btd->offset);
            if (btd->flags & DETECT_BYTETEST_NBYTES_VAR)
                ByteVarSetAdd(reads, btd->nbytes);
            break;
        }
        case DETECT_BYTEJUMP: {
            const DetectBytejumpData *bjd = (const DetectBytejumpData *)smd->ctx;
            if (bjd->flags & DETECT_BYTEJUMP_OFFSET_VAR)
                ByteVarSetAdd(reads, (uint32_t)bjd->offset);
            if (bjd->flags & DETECT_BYTEJUMP_NBYTES_VAR)
                ByteVarSetAdd(reads, bjd->nbytes);
            break;
        }
        case DETECT_BYTEMATH: {
            const DetectByteMathData *bmd = (const DetectByteMathData *)smd->ctx;
            if (bmd->flags & DETECT_BYTEMATH_FLAG_RVALUE_VAR)
                ByteVarSetAdd(reads, bmd->rvalue);
            if (bmd->flags & DETECT_BYTEMATH_FLAG_NBYTES_VAR)
                ByteVarSetAdd(reads, bmd->nbytes);
            break;
        }
        case DETECT_ISDATAAT: {
            const DetectIsdataatData *idad = (const DetectIsdataatData *)smd->ctx;
            if (idad->flags & ISDATAAT_OFFSET_VAR)
                ByteVarSetAdd(reads, idad->dataat);
            break;
        }
        case DETECT_LUA: {
            /* the variables the script maps in its init function */
            const DetectLuaData *ld = (const DetectLuaData *)smd->ctx;
            for (uint16_t i = 0; i < ld->bytevars; i++)
                ByteVarSetAdd(reads, ld->bytevar[i].id);
            break;
        }
        default:
            break;
    }
}

/** \brief add the local ids an engine reads, in its transforms and keywords, to \a reads */
static void ByteVarsReadByEngine(const DetectEngineAppInspectionEngine *e, ByteVarSet *reads)
{
    const DetectEngineTransforms *t = e->v2.transforms;
    for (int x = 0; t != NULL && x < t->cnt; x++) {
        uint8_t id;
        if (SCDetectTransformByteVar(t->transforms[x].transform, t->transforms[x].options, &id))
            ByteVarSetAdd(reads, id);
    }
    for (const SigMatchData *smd = e->smd; smd != NULL; smd++) {
        ByteVarsReadBy(smd, reads);
        if (smd->is_last)
            break;
    }
}

/**
 * \brief mark the engines that read a byte variable set from a file buffer
 *
 * That includes a variable another buffer computes from one. When another file
 * is inspected, what such an engine matched before no longer counts.
 *
 * Call once the signature's app-layer inspect engines are set up.
 */
void DetectByteVarsMarkFileReads(const Signature *s)
{
    if (s->byte_var_count == 0)
        return;

    ByteVarSet from_file = { { 0 } };
    bool changed;
    do {
        changed = false;
        for (DetectEngineAppInspectionEngine *e = s->app_inspect; e != NULL; e = e->next) {
            if (!DetectEngineIsFileBuffer(e)) {
                if (e->file_byte_var)
                    continue;
                ByteVarSet reads = { { 0 } };
                ByteVarsReadByEngine(e, &reads);
                for (uint32_t id = 0; id < s->byte_var_count && !e->file_byte_var; id++)
                    e->file_byte_var = ByteVarSetHas(&reads, id) && ByteVarSetHas(&from_file, id);
                if (!e->file_byte_var)
                    continue;
            }
            for (const SigMatchData *smd = e->smd; smd != NULL; smd++) {
                const int id = ByteVarSetBy(smd);
                if (id >= 0 && !ByteVarSetHas(&from_file, (uint32_t)id)) {
                    ByteVarSetAdd(&from_file, (uint32_t)id);
                    changed = true;
                }
                if (smd->is_last)
                    break;
            }
        }
    } while (changed);
}

/** \brief whether engine \a e is inspected for transactions of \a alproto
 *         and \a sub_state */
static bool EngineInGroup(
        const DetectEngineAppInspectionEngine *e, const AppProto alproto, const uint8_t sub_state)
{
    return e->alproto == ALPROTO_UNKNOWN || (e->alproto == alproto && e->sub_state == sub_state);
}

/** \brief a variable read before it is set, and the protocols where that happens */
typedef struct ByteVarEarlyRead_ {
    const char *reader; /**< name of the keyword or transform that reads it */
    const SigMatchData *setter;
    int reader_list;
    int setter_list;
    char protos[128];
} ByteVarEarlyRead;

/** \brief the transforms and keywords of one buffer, in the order buffers are
 *         inspected; a packet buffer's transforms are left out, since no
 *         variable they read can be set in a buffer inspected later */
typedef struct ByteVarStep_ {
    const DetectEngineTransforms *transforms;
    const SigMatchData *smd;
    int list;
} ByteVarStep;

/**
 * \brief list the buffers inspected for one protocol, in inspection order
 *
 * Packet buffers run first, in list order. The payload engine runs after
 * them and only reads variables set before it, so it is left out. The packet
 * matches, where a lua keyword sits, come next. App-layer engines of the
 * protocol follow in list order, toserver before toclient for a '=>' rule.
 * A '=>' rule whose fast pattern is in a toclient buffer is first inspected
 * on the toclient pass, which runs all its engines in list order.
 *
 * \retval number of steps filled in
 */
static uint32_t ByteVarsSteps(const Signature *s, const AppProto alproto, const uint8_t sub_state,
        ByteVarStep *steps, const uint32_t max)
{
    uint32_t n = 0;
    for (const DetectEnginePktInspectionEngine *e = s->pkt_inspect; e != NULL && n < max;
            e = e->next) {
        /* the packet match engine reads the signature's match list itself */
        const SigMatchData *smd = e->smd;
        if (smd == NULL && e->sm_list == DETECT_SM_LIST_MATCH)
            smd = s->sm_arrays[DETECT_SM_LIST_MATCH];
        if (smd != NULL)
            steps[n++] = (ByteVarStep){ .smd = smd, .list = e->sm_list };
    }
    int passes = (s->flags & SIG_FLAG_TXBOTHDIR) ? 2 : 1;
    if (passes == 2) {
        /* it need not be the first one of its protocol: engines with a lower
         * progress can be placed before it when another protocol has the
         * fast pattern buffer as well */
        for (const DetectEngineAppInspectionEngine *e = s->app_inspect; e != NULL; e = e->next) {
            if (EngineInGroup(e, alproto, sub_state) && e->mpm) {
                if (e->dir == 1)
                    passes = 1;
                break;
            }
        }
    }
    for (int pass = 0; pass < passes; pass++) {
        for (const DetectEngineAppInspectionEngine *e = s->app_inspect; e != NULL && n < max;
                e = e->next) {
            if (!EngineInGroup(e, alproto, sub_state) || e->smd == NULL)
                continue;
            if (passes == 2 && e->dir != pass)
                continue;
            steps[n++] = (ByteVarStep){
                .transforms = e->v2.transforms, .smd = e->smd, .list = e->sm_list
            };
        }
    }
    return n;
}

/** \brief record the variables in \a reads that are read before they are set
 *
 *  \param reader name of the keyword or transform that reads them
 *  \param list   the buffer it reads them in
 *  \param set    the variables set so far in inspection order
 *  \param noted  the variables already reported for this protocol
 */
static void ByteVarsNoteEarly(const Signature *s, const ByteVarSet *reads, const char *reader,
        const int list, const ByteVarSet *set, ByteVarSet *noted, const SigMatchData **set_by,
        const int *set_in, const char *proto, ByteVarEarlyRead *early)
{
    for (uint32_t id = 0; id < s->byte_var_count && id < 256; id++) {
        /* a variable no buffer of this protocol sets is not read before it is
         * set here */
        if (!ByteVarSetHas(reads, id) || ByteVarSetHas(set, id) || ByteVarSetHas(noted, id) ||
                set_by[id] == NULL)
            continue;
        ByteVarEarlyRead *r = &early[id];
        if (r->reader == NULL) {
            r->reader = reader;
            r->reader_list = list;
            r->setter = set_by[id];
            r->setter_list = set_in[id];
        }
        if (proto != NULL) {
            if (r->protos[0] != '\0')
                strlcat(r->protos, ", ", sizeof(r->protos));
            strlcat(r->protos, proto, sizeof(r->protos));
        }
        ByteVarSetAdd(noted, id);
    }
}

/**
 * \brief find byte variables read before they are set, for one protocol
 *
 * A keyword that reads a variable set by a buffer later in inspection order
 * reads it before it is set.
 */
static void ByteVarsCheckOrderForGroup(const Signature *s, const AppProto alproto,
        const uint8_t sub_state, ByteVarStep *steps, const uint32_t max, ByteVarEarlyRead *early)
{
    const uint32_t n = ByteVarsSteps(s, alproto, sub_state, steps, max);

    /* the buffer that sets each variable, first in inspection order */
    int set_in[256];
    const SigMatchData *set_by[256] = { NULL };
    for (uint32_t i = 0; i < n; i++) {
        for (const SigMatchData *smd = steps[i].smd;; smd++) {
            const int id = ByteVarSetBy(smd);
            if (id >= 0 && set_by[id] == NULL) {
                set_in[id] = steps[i].list;
                set_by[id] = smd;
            }
            if (smd->is_last)
                break;
        }
    }

    const char *proto = s->app_inspect == NULL       ? NULL
                        : alproto == ALPROTO_UNKNOWN ? "all protocols"
                                                     : AppProtoToString(alproto);
    ByteVarSet set = { { 0 } };
    ByteVarSet noted = { { 0 } };
    for (uint32_t i = 0; i < n; i++) {
        /* a transform builds the buffer, before its keywords run */
        const DetectEngineTransforms *t = steps[i].transforms;
        for (int x = 0; t != NULL && x < t->cnt; x++) {
            uint8_t id;
            if (!SCDetectTransformByteVar(
                        t->transforms[x].transform, t->transforms[x].options, &id))
                continue;
            ByteVarSet reads = { { 0 } };
            ByteVarSetAdd(&reads, id);
            ByteVarsNoteEarly(s, &reads, sigmatch_table[t->transforms[x].transform].name,
                    steps[i].list, &set, &noted, set_by, set_in, proto, early);
        }
        for (const SigMatchData *smd = steps[i].smd;; smd++) {
            ByteVarSet reads = { { 0 } };
            ByteVarsReadBy(smd, &reads);
            ByteVarsNoteEarly(s, &reads, sigmatch_table[smd->type].name, steps[i].list, &set,
                    &noted, set_by, set_in, proto, early);
            const int id = ByteVarSetBy(smd);
            if (id >= 0)
                ByteVarSetAdd(&set, (uint32_t)id);
            if (smd->is_last)
                break;
        }
    }
}

/** \brief the name of list \a list for the warning: the payload and packet match
 *         lists have no buffer name */
static const char *ByteVarListName(const DetectEngineCtx *de_ctx, const int list)
{
    if (list == DETECT_SM_LIST_PMATCH)
        return "payload";
    if (list == DETECT_SM_LIST_MATCH)
        return "packet";
    const char *name = DetectEngineBufferTypeGetNameById(de_ctx, list);
    return name != NULL ? name : "unknown buffer";
}

/**
 * \brief warn when a rule reads a byte variable before the variable is set
 *
 * The parser only lets a keyword use a variable that an earlier keyword in
 * the rule sets, but buffers are not inspected in rule order. The buffer
 * holding the fast pattern goes first, packet buffers come before app-layer
 * buffers, and app-layer buffers follow the protocol's progress, which can
 * differ per protocol. A variable set in a buffer inspected later than the
 * one that reads it is not set yet when it is read. One warning per variable
 * names the protocols where that happens.
 *
 * Call once the signature's packet and app-layer inspect engines are set up.
 *
 * \retval number of warnings logged
 */
uint32_t DetectByteVarsCheckOrder(const DetectEngineCtx *de_ctx, const Signature *s)
{
    if (s->byte_var_count == 0 || (s->app_inspect == NULL && s->pkt_inspect == NULL))
        return 0;

    uint32_t max = 0;
    for (const DetectEnginePktInspectionEngine *e = s->pkt_inspect; e != NULL; e = e->next)
        max++;
    for (const DetectEngineAppInspectionEngine *e = s->app_inspect; e != NULL; e = e->next)
        max++;
    ByteVarEarlyRead *early = SCCalloc(256, sizeof(*early));
    if (early == NULL)
        return 0;
    ByteVarStep *steps = SCCalloc(max, sizeof(*steps));
    if (steps == NULL) {
        SCFree(early);
        return 0;
    }

    bool any = false;
    for (const DetectEngineAppInspectionEngine *e = s->app_inspect; e != NULL; e = e->next) {
        if (e->alproto == ALPROTO_UNKNOWN)
            continue;
        /* check each protocol and sub state once, at its first engine */
        bool seen = false;
        for (const DetectEngineAppInspectionEngine *p = s->app_inspect; p != e; p = p->next) {
            if (p->alproto == e->alproto && p->sub_state == e->sub_state) {
                seen = true;
                break;
            }
        }
        if (seen)
            continue;
        any = true;
        ByteVarsCheckOrderForGroup(s, e->alproto, e->sub_state, steps, max, early);
    }
    if (!any)
        ByteVarsCheckOrderForGroup(s, ALPROTO_UNKNOWN, 0, steps, max, early);

    uint32_t cnt = 0;
    for (uint32_t id = 0; id < s->byte_var_count && id < 256; id++) {
        const ByteVarEarlyRead *r = &early[id];
        if (r->reader == NULL)
            continue;
        const char *reader_buf = ByteVarListName(de_ctx, r->reader_list);
        const char *setter_buf = ByteVarListName(de_ctx, r->setter_list);
        if (r->protos[0] != '\0') {
            SCLogWarning("rule %u: %s in %s reads byte variable \"%s\" before %s sets it in %s, "
                         "which is inspected later for %s; the rule may not match there",
                    s->id, r->reader, reader_buf, ByteVarName(r->setter),
                    sigmatch_table[r->setter->type].name, setter_buf, r->protos);
        } else {
            SCLogWarning("rule %u: %s in %s reads byte variable \"%s\" before %s sets it in %s, "
                         "which is inspected later; the rule may not match",
                    s->id, r->reader, reader_buf, ByteVarName(r->setter),
                    sigmatch_table[r->setter->type].name, setter_buf);
        }
        cnt++;
    }
    SCFree(steps);
    SCFree(early);
    return cnt;
}
