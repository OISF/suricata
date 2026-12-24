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

#ifndef SURICATA_DETECT_FILEDATA_H
#define SURICATA_DETECT_FILEDATA_H

/* prototypes */
void DetectFiledataRegister (void);

/* File handler registration */
#define MAX_DETECT_ALPROTO_CNT 10
typedef struct DetectFileHandlerTableElmt_ {
    const char *name;
    int priority;
    PrefilterRegisterFunc PrefilterFn;
    InspectEngineFuncPtr Callback;
} DetectFileHandlerTableElmt;
void DetectFileRegisterFileProtocols(DetectFileHandlerTableElmt *entry);

/* File registration table */
extern DetectFileHandlerTableElmt filehandler_table[DETECT_TBLSIZE_STATIC];

/** \brief check if an engine inspects file.data, file.name or file.magic */
static inline bool DetectEngineIsFileBuffer(const DetectEngineAppInspectionEngine *e)
{
    return e->v2.Callback != NULL &&
           (e->v2.Callback == filehandler_table[DETECT_FILE_DATA].Callback ||
                   e->v2.Callback == filehandler_table[DETECT_FILE_NAME].Callback ||
                   e->v2.Callback == filehandler_table[DETECT_FILE_MAGIC].Callback);
}

uint8_t DetectEngineInspectFiledata(DetectEngineCtx *de_ctx, DetectEngineThreadCtx *det_ctx,
        const DetectEngineAppInspectionEngine *engine, const Signature *s, Flow *f, uint8_t flags,
        void *alstate, void *txv, uint64_t tx_id);
int PrefilterMpmFiledataRegister(DetectEngineCtx *de_ctx, SigGroupHead *sgh, MpmCtx *mpm_ctx,
        const DetectBufferMpmRegistry *mpm_reg, int list_id);

#endif /* SURICATA_DETECT_FILEDATA_H */
