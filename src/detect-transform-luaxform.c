/* Copyright (C) 2024 Open Information Security Foundation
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
 * Implements the luxaform transform keyword
 */

#include "suricata-common.h"

#include "detect.h"
#include "detect-engine.h"
#include "detect-engine-buffer.h"
#include "detect-parse.h"
#include "detect-lua.h"
#include "detect-transform-luaxform.h"
#include "detect-lua-extensions.h"

#include "util-lua.h"
#include "util-lua-common.h"
#include "util-lua-builtins.h"

static int DetectTransformLuaxformSetup(DetectEngineCtx *, Signature *, const char *);
static void DetectTransformLuaxformFree(DetectEngineCtx *de_ctx, void *ptr);
static void TransformLuaxform(
        DetectEngineThreadCtx *det_ctx, InspectionBuffer *buffer, const void *options);

#define LUAXFORM_MAX_ARGS 10

/* rate-limit the transform error warning to one per thread per type.
 * tlua is a DetectLuaThreadData, shared with the lua rule path - one
 * flags namespace: 0-4 option bits, 23-26 that path's sticky bits,
 * so the luaxform sticky bits take 27-30 */
#define LFLAG_ERROR_LOGGED             BIT_U32(27)
#define LFLAG_BLOCKED_FUNCTION_LOGGED  BIT_U32(28)
#define LFLAG_INSTRUCTION_LIMIT_LOGGED BIT_U32(29)
#define LFLAG_MEMORY_LIMIT_LOGGED      BIT_U32(30)

typedef struct DetectLuaxformData {
    int thread_ctx_id;
    int allow_restricted_functions;
    int arg_count;
    uint64_t alloc_limit;
    uint64_t instruction_limit;
    const char *filename;
    char *copystr;
    const char *id_data;
    uint32_t id_data_len;
    const char *args[LUAXFORM_MAX_ARGS];
} DetectLuaxformData;

typedef struct DetectLuaxformThreadData {
    lua_State *luastate;
} DetectLuaxformThreadData;

static void DetectTransformLuaxformId(const uint8_t **data, uint32_t *length, const void *context)
{
    if (context) {
        DetectLuaxformData *lua = (DetectLuaxformData *)context;
        *data = (uint8_t *)lua->id_data;
        *length = lua->id_data_len;
    }
}

static void DetectTransformLuaxformFree(DetectEngineCtx *de_ctx, void *ptr)
{
    if (ptr != NULL) {
        DetectLuaxformData *lua = (DetectLuaxformData *)ptr;

        if (lua->filename)
            SCFree((void *)lua->filename);

        if (lua->copystr)
            SCFree((void *)lua->copystr);

        if (lua->id_data)
            SCFree((void *)lua->id_data);

        if (de_ctx) {
            DetectUnregisterThreadCtxFuncs(de_ctx, lua, "luaxform");
        }

        SCFree(lua);
    }
}

static int DetectTransformLuaxformSetupPrime(
        DetectEngineCtx *de_ctx, DetectLuaxformData *ld, const Signature *s)
{
    lua_State *luastate = SCLuaSbStateNew(ld->alloc_limit, ld->instruction_limit);
    if (luastate == NULL)
        return -1;
    if (ld->allow_restricted_functions) {
        luaL_openlibs(luastate);
        SCLuaRequirefBuiltIns(luastate);
    } else {
        SCLuaSbLoadLibs(luastate);
    }

    int status = luaL_loadfilex(luastate, ld->filename, "t");
    if (status) {
        SCLogError("couldn't load file: %s", lua_tostring(luastate, -1));
        goto error;
    }

    /* prime the script (or something) */
    if (lua_pcall(luastate, 0, 0, 0) != 0) {
        SCLogError("couldn't prime file: %s", lua_tostring(luastate, -1));
        goto error;
    }

    lua_getglobal(luastate, "transform");
    if (lua_type(luastate, -1) != LUA_TFUNCTION) {
        SCLogError("no transform function in script");
        goto error;
    }
    lua_pop(luastate, 1);

    SCLuaSbStateClose(luastate);
    return 0;

error:
    SCLuaSbStateClose(luastate);
    return -1;
}

static DetectLuaxformData *DetectLuaxformParse(DetectEngineCtx *de_ctx, const char *optsstr)
{
    DetectLuaxformData *lua = NULL;

    /* We have a correct lua option */
    lua = SCCalloc(1, sizeof(DetectLuaxformData));
    if (unlikely(lua == NULL)) {
        FatalError("unable to allocate memory for Lua transform: %s", optsstr);
    }

    lua->copystr = strdup(optsstr);
    lua->id_data = strdup(optsstr);
    if (unlikely(lua->copystr == NULL || lua->id_data == NULL)) {
        FatalError("unable to allocate memory for Lua transform: %s", optsstr);
    }

    lua->id_data_len = (uint32_t)strlen(lua->id_data);

    int count = 0;
    char *saveptr = NULL;
    char *token = strtok_r(lua->copystr, ",", &saveptr);
    while (token != NULL && count < LUAXFORM_MAX_ARGS) {
        lua->args[count++] = token;
        token = strtok_r(NULL, ",", &saveptr);
    }

    if (count == 0) {
        SCLogError("Lua script name not supplied");
        goto error;
    }

    lua->arg_count = count - 1;

    /* get full filename */
    lua->filename = DetectLoadCompleteSigPath(de_ctx, lua->args[0]);
    if (lua->filename == NULL) {
        goto error;
    }

    return lua;

error:
    if (lua != NULL)
        DetectTransformLuaxformFree(de_ctx, lua);
    return NULL;
}

static void *DetectLuaxformThreadInit(void *data)
{
    /* Note: This will always be non-null as alloc errors are checked before registering callback */
    DetectLuaxformData *lua = (DetectLuaxformData *)data;

    DetectLuaThreadData *t = SCCalloc(1, sizeof(DetectLuaThreadData));
    if (unlikely(t == NULL)) {
        FatalError("unable to allocate luaxform context memory");
    }

    t->luastate = SCLuaSbStateNew(lua->alloc_limit, lua->instruction_limit);
    if (t->luastate == NULL) {
        SCLogError("luastate pool depleted");
        goto error;
    }

    if (lua->allow_restricted_functions) {
        luaL_openlibs(t->luastate);
        SCLuaRequirefBuiltIns(t->luastate);
    } else {
        SCLuaSbLoadLibs(t->luastate);
    }

    int status = luaL_loadfilex(t->luastate, lua->filename, "t");
    if (status) {
        SCLogError("couldn't load file: %s", lua_tostring(t->luastate, -1));
        goto error;
    }

    /* setup calls get a fresh instruction budget so a low max-instructions
     * bounds per-packet work, not engine start or reload */
    SCLuaSbResetInstructionCounter(t->luastate);
    /* prime the script (or something) */
    if (lua_pcall(t->luastate, 0, 0, 0) != 0) {
        SCLogError("couldn't prime file: %s", lua_tostring(t->luastate, -1));
        goto error;
    }

    /* when present: thread_init call */
    lua_getglobal(t->luastate, "thread_init");
    if (lua_isfunction(t->luastate, -1)) {
        SCLuaSbResetInstructionCounter(t->luastate);
        if (lua_pcall(t->luastate, 0, 0, 0) != 0) {
            SCLogError("couldn't run script 'thread_init' function: %s",
                    lua_tostring(t->luastate, -1));
            goto error;
        }
    } else {
        lua_pop(t->luastate, 1);
    }

    return (void *)t;

error:
    if (t->luastate != NULL)
        SCLuaSbStateClose(t->luastate);
    SCFree(t);
    return NULL;
}

static void DetectLuaxformThreadFree(void *ctx)
{
    if (ctx != NULL) {
        DetectLuaxformThreadData *t = (DetectLuaxformThreadData *)ctx;
        if (t->luastate != NULL)
            SCLuaSbStateClose(t->luastate);
        SCFree(t);
    }
}

/**
 *  \internal
 *  \brief Apply the luaxform keyword to the last pattern match
 *  \param de_ctx detection engine ctx
 *  \param s signature
 *  \param str lua filename and optional args
 *  \retval 0 ok
 *  \retval -1 failure
 */
static int DetectTransformLuaxformSetup(DetectEngineCtx *de_ctx, Signature *s, const char *optsstr)
{
    SCEnter();

    /* First check if Lua rules are enabled, by default Lua in rules
     * is disabled. */
    int enabled = 0;
    if (SCConfGetBool("security.lua.allow-rules", &enabled) == 1 && !enabled) {
        SCLogError("Lua rules disabled by security configuration: security.lua.allow-rules");
        SCReturnInt(-1);
    }

    DetectLuaxformData *lua = DetectLuaxformParse(de_ctx, optsstr);
    if (lua == NULL)
        goto error;

    /* Load lua sandbox configurations */
    intmax_t lua_alloc_limit = DEFAULT_LUA_ALLOC_LIMIT;
    intmax_t lua_instruction_limit = DEFAULT_LUA_INSTRUCTION_LIMIT;
    int allow_restricted_functions = 0;
    (void)SCConfGetInt("security.lua.max-bytes", &lua_alloc_limit);
    (void)SCConfGetInt("security.lua.max-instructions", &lua_instruction_limit);
    (void)SCConfGetBool("security.lua.allow-restricted-functions", &allow_restricted_functions);

    /* a negative value would wrap the cap below the baseline and fail
     * every call silently; 0 means unlimited */
    if (lua_alloc_limit < 0) {
        SCLogError("security.lua.max-bytes must be non-negative (got %" PRIdMAX "), "
                   "use 0 for no limit",
                lua_alloc_limit);
        goto error;
    }

    lua->alloc_limit = lua_alloc_limit;
    lua->instruction_limit = lua_instruction_limit;
    lua->allow_restricted_functions = allow_restricted_functions;

    if (DetectTransformLuaxformSetupPrime(de_ctx, lua, s) == -1) {
        goto error;
    }

    lua->thread_ctx_id = DetectRegisterThreadCtxFuncs(
            de_ctx, "luaxform", DetectLuaxformThreadInit, (void *)lua, DetectLuaxformThreadFree, 0);
    if (lua->thread_ctx_id == -1)
        goto error;

    if (0 == SCDetectSignatureAddTransform(s, DETECT_TRANSFORM_LUAXFORM, lua))
        SCReturnInt(0);

error:

    if (lua != NULL)
        DetectTransformLuaxformFree(de_ctx, lua);
    SCReturnInt(-1);
}

static void TransformLuaxform(
        DetectEngineThreadCtx *det_ctx, InspectionBuffer *buffer, const void *options)
{
    if (buffer->inspect_len == 0) {
        return;
    }

    const DetectLuaxformData *lua = options;
    DetectLuaThreadData *tlua =
            (DetectLuaThreadData *)DetectThreadCtxGetKeywordThreadCtx(det_ctx, lua->thread_ctx_id);
    if (tlua == NULL) {
        return;
    }

    lua_getglobal(tlua->luastate, "transform");

    const uint8_t *input = buffer->inspect;
    const uint32_t input_len = buffer->inspect_len;

    /* disable bytes limit temporarily to allow the setup of buffer and other data the script will
     * use. */
    const uint64_t cfg_limit = SCLuaSbResetBytesLimit(tlua->luastate);

    /* Lua script args are: buffer, rule args table */
    LuaPushStringBuffer(tlua->luastate, input, (size_t)input_len);

    /*
     * Add provided arguments for lua script (these are optionally
     * provided by the rule writer).
     *
     * Start at offset 1 (arg[0] is the lua script filename)
     */
    lua_newtable(tlua->luastate);
    for (int i = 1; i < lua->arg_count + 1; i++) {
        LuaPushInteger(tlua->luastate, i);
        lua_pushstring(tlua->luastate, lua->args[i]);
        lua_settable(tlua->luastate, -3);
    }

    /* restore configured bytes limit and account for the allocations done for the setup above. */
    SCLuaSbRestoreBytesLimit(tlua->luastate, cfg_limit);
    SCLuaSbUpdateBytesLimit(tlua->luastate);
    SCLuaSbResetInstructionCounter(tlua->luastate);

    if (LUA_OK != lua_pcall(tlua->luastate, 2, 2, 0)) {
        const char *reason = lua_tostring(tlua->luastate, -1);
        SCLuaSbState *context = SCLuaSbGetContext(tlua->luastate);
        uint32_t flag = LFLAG_ERROR_LOGGED;
        /* mirror DetectLuaRunMatch: the aggregate counts every failure,
         * a sandbox failure adds its category counter */
        StatsCounterIncr(&det_ctx->tv->stats, det_ctx->lua_transform_errors);
        if (context->blocked_function_error) {
            StatsCounterIncr(&det_ctx->tv->stats, det_ctx->lua_transform_blocked_function_errors);
            flag = LFLAG_BLOCKED_FUNCTION_LOGGED;
        } else if (context->instruction_count_error) {
            StatsCounterIncr(&det_ctx->tv->stats, det_ctx->lua_transform_instruction_limit_errors);
            flag = LFLAG_INSTRUCTION_LIMIT_LOGGED;
        } else if (context->memory_limit_error) {
            StatsCounterIncr(&det_ctx->tv->stats, det_ctx->lua_transform_memory_limit_errors);
            flag = LFLAG_MEMORY_LIMIT_LOGGED;
            reason = "memory limit exceeded";
        }
        if (!(tlua->flags & flag)) {
            SCLogWarning("luaxform '%s' failed to run successfully: %s "
                         "(buffer keeps the untransformed data)",
                    lua->filename, reason);
            tlua->flags |= flag;
        }
    } else {
        /* Lua transform functions must return 2 values: buffer and length */
        int return_value_count = lua_gettop(tlua->luastate);
        if (return_value_count != 2) {
            StatsCounterIncr(&det_ctx->tv->stats, det_ctx->lua_transform_errors);
            if (!(tlua->flags & LFLAG_ERROR_LOGGED)) {
                SCLogWarning("luaxform '%s': expected 2 return values (buffer, length) "
                             "but got %d; keeping the untransformed buffer",
                        lua->filename, return_value_count);
                tlua->flags |= LFLAG_ERROR_LOGGED;
            }
            goto error;
        }

        if (lua_isstring(tlua->luastate, -2)) {
            size_t real_len = 0;
            const char *transformed_buffer = lua_tolstring(tlua->luastate, -2, &real_len);
            int isnum = 0;
            lua_Integer transformed_buffer_byte_count = lua_tointegerx(tlua->luastate, -1, &isnum);
            /* the returned length is script-controlled: validate it against
             * the real string length before copying. isnum keeps a missing
             * second return (lua_pcall pads it with nil) from reading as a
             * valid zero length */
            if (transformed_buffer == NULL || !isnum || transformed_buffer_byte_count < 0 ||
                    (size_t)transformed_buffer_byte_count > real_len ||
                    (size_t)transformed_buffer_byte_count > UINT32_MAX) {
                StatsCounterIncr(&det_ctx->tv->stats, det_ctx->lua_transform_errors);
                if (!(tlua->flags & LFLAG_ERROR_LOGGED)) {
                    if (isnum) {
                        SCLogWarning("luaxform '%s' returned an invalid length "
                                     "%" PRIi64 " (string len %zu); keeping the "
                                     "untransformed buffer",
                                lua->filename, (int64_t)transformed_buffer_byte_count, real_len);
                    } else {
                        SCLogWarning("luaxform '%s' returned a non-numeric length; keeping "
                                     "the untransformed buffer",
                                lua->filename);
                    }
                    tlua->flags |= LFLAG_ERROR_LOGGED;
                }
            } else if (transformed_buffer_byte_count > 0) {
                /* 0 is a valid empty result: the buffer stays as it was. A
                 * zero-length copy would empty it only when the thread's
                 * buffer was expanded before (history dependent) */
                InspectionBufferCopy(buffer, (uint8_t *)transformed_buffer,
                        (uint32_t)transformed_buffer_byte_count);
                SCLogDebug("transform returns [nbytes %" PRIi64 "] \"%p\"",
                        (int64_t)transformed_buffer_byte_count, transformed_buffer);
            }
        } else {
            StatsCounterIncr(&det_ctx->tv->stats, det_ctx->lua_transform_errors);
            if (!(tlua->flags & LFLAG_ERROR_LOGGED)) {
                SCLogWarning("luaxform '%s' returned a non-string buffer; keeping the "
                             "untransformed buffer",
                        lua->filename);
                tlua->flags |= LFLAG_ERROR_LOGGED;
            }
        }
    }

error:
    while (lua_gettop(tlua->luastate) > 0) {
        lua_pop(tlua->luastate, 1);
    }
    SCLuaSbRestoreBytesLimit(tlua->luastate, cfg_limit);
}

void DetectTransformLuaxformRegister(void)
{
    sigmatch_table[DETECT_TRANSFORM_LUAXFORM].name = "luaxform";
    sigmatch_table[DETECT_TRANSFORM_LUAXFORM].desc =
            "pass inspection buffer to a Lua function along with "
            "arguments supplied to the transform";
    sigmatch_table[DETECT_TRANSFORM_LUAXFORM].url = "/rules/transforms.html#luaxform";
    sigmatch_table[DETECT_TRANSFORM_LUAXFORM].Transform = TransformLuaxform;
    sigmatch_table[DETECT_TRANSFORM_LUAXFORM].Free = DetectTransformLuaxformFree;
    sigmatch_table[DETECT_TRANSFORM_LUAXFORM].Setup = DetectTransformLuaxformSetup;
    sigmatch_table[DETECT_TRANSFORM_LUAXFORM].flags |= SIGMATCH_QUOTES_OPTIONAL;
    sigmatch_table[DETECT_TRANSFORM_LUAXFORM].TransformId = DetectTransformLuaxformId;
}
