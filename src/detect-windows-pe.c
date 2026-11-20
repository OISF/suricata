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
#include "detect-windows-pe.h"
#include "rust.h"

/* Forward declaration for Rust FFI */
extern void SCDetectWindowsPERegister(void);

void DetectWindowsPERegister(void)
{
    SCDetectWindowsPERegister();
}
