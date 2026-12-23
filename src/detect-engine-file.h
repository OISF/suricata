/* Copyright (C) 2007-2026 Open Information Security Foundation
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

#ifndef SURICATA_DETECT_ENGINE_FILE_H
#define SURICATA_DETECT_ENGINE_FILE_H

/** \brief check if the current inspection of a rule leaves out this file */
static inline bool DetectFileFiltered(const DetectEngineThreadCtx *det_ctx, const File *file)
{
    if (likely(det_ctx->file_filter == DETECT_FILE_FILTER_NONE))
        return false;
    if (det_ctx->file_filter == DETECT_FILE_FILTER_LAST)
        return file->next != NULL;
    const bool seen = (file->flags & FILE_DETECT_SEEN) != 0;
    return seen != (det_ctx->file_filter == DETECT_FILE_FILTER_SEEN);
}

uint8_t DetectFileInspectGeneric(DetectEngineCtx *de_ctx, DetectEngineThreadCtx *det_ctx,
        const struct DetectEngineAppInspectionEngine_ *engine, const Signature *s, Flow *f,
        uint8_t flags, void *_alstate, void *tx, uint64_t tx_id);

void DetectFileRegisterProto(
        AppProto alproto, int direction, uint8_t to_client_progress, uint8_t to_server_progress);

#endif /* SURICATA_DETECT_ENGINE_FILE_H */
