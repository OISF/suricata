/* Copyright (C) 2017-2026 Open Information Security Foundation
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

/** \file
 *
 * \author Giuseppe Longo <giuseppe@glongo.it>
 *
 *
 */

#ifndef SURICATA_UTIL_FILE_DECOMPRESSION_H
#define SURICATA_UTIL_FILE_DECOMPRESSION_H

#include "detect.h"

#define SWF_HEADER_LEN      8
#define SWF_LZMA_HEADER_LEN 13
/* SWF header, compressed length and LZMA properties */
#define SWF_ZWS_HEADER_LEN 17

#define MAX_SWF_DECOMPRESS_DEPTH (UINT32_MAX / 2 + 1 - SWF_HEADER_LEN)
#define MAX_SWF_COMPRESS_DEPTH   (UINT32_MAX - SWF_LZMA_HEADER_LEN)

enum {
    FILE_IS_NOT_SWF = 0,
    FILE_SWF_NO_COMPRESSION,
    FILE_SWF_ZLIB_COMPRESSION,
    FILE_SWF_LZMA_COMPRESSION,
};

int FileIsSwfFile(const uint8_t *buffer, uint32_t buffer_len);
bool FileSwfCanDecompress(const uint8_t *buffer, uint32_t buffer_len);
int FileSwfDecompression(const uint8_t *buffer, uint32_t buffer_len,
                         DetectEngineThreadCtx *det_ctx,
                         InspectionBuffer *out_buffer,
                         int swf_type,
                         uint32_t decompress_depth, uint32_t compress_depth);

#endif /* SURICATA_UTIL_FILE_DECOMPRESSION_H */
