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
 * Registration and unit tests for the Rust telnet parser.
 *
 */

#ifndef APP_LAYER_TELNET_H
#define APP_LAYER_TELNET_H

/** tx types (sub states), must match the Rust parser */
#define TELNET_TX_TYPE_LOGIN   1
#define TELNET_TX_TYPE_COMMAND 2

/** last progress value per tx type and direction, must match Rust */
#define TELNET_LOGIN_COMPLETE_TS   2
#define TELNET_LOGIN_RESULT_TC     2
#define TELNET_LOGIN_COMPLETE_TC   3
#define TELNET_COMMAND_COMPLETE_TS 1
#define TELNET_COMMAND_COMPLETE_TC 1

/** auth result values, must match SCTelnetTxGetAuthResult */
#define TELNET_AUTH_PENDING 0
#define TELNET_AUTH_SUCCESS 1
#define TELNET_AUTH_FAILURE 2

uint8_t SCTelnetTxGetAuthResult(const void *tx);

void TelnetParserRegister(void);

#endif /* APP_LAYER_TELNET_H */
