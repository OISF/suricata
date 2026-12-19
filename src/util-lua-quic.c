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
 * Lua access to the QUIC handshake, so that output scripts can report the
 * server name of an http3 connection the way they do for tls.
 */

#include "suricata-common.h"
#include "util-lua-quic.h"
#include "util-lua.h"
#include "util-lua-common.h"
#include "app-layer-protos.h"
#include "rust.h"

#include "lauxlib.h"

static const char quic_tx[] = "suricata:quic:tx";

struct LuaTx {
    SCLuaTxRef ref;
};

static int LuaQuicGetTx(lua_State *L)
{
    if (!(LuaStateNeedProto(L, ALPROTO_QUIC))) {
        return LuaCallbackError(L, "error: protocol not quic");
    }
    void *tx = LuaStateGetTX(L);
    if (tx == NULL) {
        return LuaCallbackError(L, "error: no tx available");
    }
    struct LuaTx *ltx = SCLuaNewUserData(L, SCLUA_TUD_QUIC_TX, sizeof(*ltx));
    if (ltx == NULL) {
        return LuaCallbackError(L, "error: fail to allocate user data");
    }
    SCLuaTxRefInit(L, &ltx->ref, LuaStateGetTxId(L));

    luaL_getmetatable(L, quic_tx);
    lua_setmetatable(L, -2);

    return 1;
}

static int LuaQuicTxGetSni(lua_State *L)
{
    struct LuaTx *tx = SCLuaTestUserData(L, 1, quic_tx, SCLUA_TUD_QUIC_TX);
    if (tx == NULL) {
        lua_pushnil(L);
        return 1;
    }
    SCLUA_RESOLVE_TX(L, &tx->ref, txptr);

    const uint8_t *buf = NULL;
    uint32_t b_len = 0;
    if (!SCQuicTxGetSni(txptr, &buf, &b_len) || buf == NULL || b_len == 0) {
        lua_pushnil(L);
        return 1;
    }

    return LuaPushStringBuffer(L, buf, b_len);
}

static const struct luaL_Reg txlib[] = {
    // clang-format off
    { "get_sni", LuaQuicTxGetSni },
    { NULL, NULL, }
    // clang-format on
};

static const struct luaL_Reg quiclib[] = {
    // clang-format off
    { "get_tx", LuaQuicGetTx },
    { NULL, NULL, }
    // clang-format on
};

int SCLuaLoadQuicLib(lua_State *L)
{
    luaL_newmetatable(L, quic_tx);
    lua_pushvalue(L, -1);
    lua_setfield(L, -2, "__index");
    luaL_setfuncs(L, txlib, 0);

    luaL_newlib(L, quiclib);
    return 1;
}
