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

/** \brief get the first file of a container that the current inspection covers
 *  \param id set to the position of the file in the container */
static inline File *DetectFileFirst(
        const DetectEngineThreadCtx *det_ctx, const FileContainer *ffc, int *id)
{
    if (unlikely(det_ctx->file_one.fc == ffc)) {
        *id = det_ctx->file_one.id;
        return det_ctx->file_one.file;
    }
    *id = 0;
    return ffc->head;
}

/** \brief get the next file of a container that the current inspection covers */
static inline File *DetectFileNext(
        const DetectEngineThreadCtx *det_ctx, const FileContainer *ffc, const File *file)
{
    if (unlikely(det_ctx->file_one.fc == ffc))
        return NULL;
    return file->next;
}

uint8_t DetectFileInspectGeneric(DetectEngineCtx *de_ctx, DetectEngineThreadCtx *det_ctx,
        const struct DetectEngineAppInspectionEngine_ *engine, const Signature *s, Flow *f,
        uint8_t flags, void *_alstate, void *tx, uint64_t tx_id);

void DetectFileRegisterProto(
        AppProto alproto, int direction, uint8_t to_client_progress, uint8_t to_server_progress);

#endif /* SURICATA_DETECT_ENGINE_FILE_H */
