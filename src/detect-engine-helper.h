/* Copyright (C) 2023-2026 Open Information Security Foundation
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
 * \author Philippe Antoine <p.antoine@catenacyber.fr>
 */

#ifndef SURICATA_DETECT_ENGINE_HELPER_H
#define SURICATA_DETECT_ENGINE_HELPER_H

#include "app-layer-protos.h"
#include "detect-engine-inspect-buffer.h"

// type from flow.h with only forward declarations for bindgen
typedef struct Flow_ Flow;
// type from decode.h with only a forward declaration for bindgen
typedef struct Packet_ Packet;
// type from util-file.h
typedef struct File_ File;
// types from detect.h with only forward declarations for bindgen
// could be #ifndef SURICATA_BINDGEN_H #include "detect.h" #endif
typedef struct DetectEngineCtx_ DetectEngineCtx;
typedef struct Signature_ Signature;
typedef struct SigMatchCtx_ SigMatchCtx;
typedef struct DetectEngineThreadCtx_ DetectEngineThreadCtx;
typedef struct DetectEngineTransforms DetectEngineTransforms;
typedef InspectionBuffer *(*InspectionBufferGetDataPtr)(struct DetectEngineThreadCtx_ *det_ctx,
        const DetectEngineTransforms *transforms, Flow *f, const uint8_t flow_flags, void *txv,
        const int list_id);
typedef bool (*InspectionMultiBufferGetDataPtr)(struct DetectEngineThreadCtx_ *det_ctx,
        const void *txv, const uint8_t flow_flags, uint32_t local_id, const uint8_t **buf,
        uint32_t *buf_len);
typedef bool (*InspectionSingleBufferGetDataPtr)(
        const void *txv, const uint8_t flow_flags, const uint8_t **buf, uint32_t *buf_len);

/// App-layer light version of SigTableElmt
typedef struct SCSigTableAppLiteElmt {
    /// keyword name
    const char *name;
    /// keyword description
    const char *desc;
    /// keyword documentation url
    const char *url;
    /// flags SIGMATCH_*
    uint32_t flags;
    /// function callback to parse and setup keyword in rule
    int (*Setup)(DetectEngineCtx *, Signature *, const char *);
    /// function callback to free structure allocated by setup if any
    void (*Free)(DetectEngineCtx *, void *);
    /// function callback to match on an app-layer transaction
    int (*AppLayerTxMatch)(DetectEngineThreadCtx *, Flow *, uint8_t flags, void *alstate, void *txv,
            const Signature *, const SigMatchCtx *);
} SCSigTableAppLiteElmt;

typedef struct SCTransformTableElmt {
    const char *name;
    const char *desc;
    const char *url;
    uint32_t flags;
    int (*Setup)(DetectEngineCtx *, Signature *, const char *);
    void (*Free)(DetectEngineCtx *, void *);
    void (*Transform)(DetectEngineThreadCtx *, InspectionBuffer *, const void *context);
    bool (*TransformValidate)(const uint8_t *content, uint16_t content_len, const void *context);
    void (*TransformId)(const uint8_t **id_data, uint32_t *id_length, const void *context);
} SCTransformTableElmt;

int SCDetectHelperNewKeywordId(void);

uint16_t SCDetectHelperKeywordRegister(const SCSigTableAppLiteElmt *kw);
void SCDetectHelperKeywordPacketMatchRegister(uint16_t kwid,
        int (*Match)(DetectEngineThreadCtx *, Packet *, const Signature *, const SigMatchCtx *));
void SCDetectHelperKeywordAliasRegister(uint16_t kwid, const char *alias);
typedef struct SCJsonBuilder SCJsonBuilder;
void SCDetectHelperKeywordJsonInfoRegister(uint16_t kwid, void (*cb)(struct SCJsonBuilder *));
int SCDetectHelperBufferProgressRegister(
        const char *name, AppProto alproto, uint8_t direction, uint8_t progress);

int SCDetectHelperBufferMpmRegister(const char *name, const char *desc, AppProto alproto,
        uint8_t direction, InspectionSingleBufferGetDataPtr GetData);
int SCDetectHelperBufferProgressRegisterSubState(
        const char *name, AppProto alproto, uint8_t direction, uint8_t sub_state, uint8_t progress);
int SCDetectRegisterMpmGeneric(const char *name, const char *desc, AppProto alproto,
        uint8_t direction, InspectionBufferGetDataPtr GetData, uint8_t progress);
int SCDetectHelperBufferProgressMpmRegister(const char *name, const char *desc, AppProto alproto,
        uint8_t direction, InspectionSingleBufferGetDataPtr GetData, uint8_t progress);
int SCDetectHelperMultiBufferMpmRegister(const char *name, const char *desc, AppProto alproto,
        uint8_t direction, InspectionMultiBufferGetDataPtr GetData);
int SCDetectHelperMultiBufferProgressMpmRegister(const char *name, const char *desc,
        AppProto alproto, uint8_t direction, InspectionMultiBufferGetDataPtr GetData,
        uint8_t progress);
int SCDetectHelperMultiBufferProgressMpmRegisterSubState(const char *name, const char *desc,
        AppProto alproto, uint8_t direction, InspectionMultiBufferGetDataPtr GetData,
        uint8_t sub_state, uint8_t progress);

int SCDetectHelperTransformRegister(const SCTransformTableElmt *kw);

void SCDetectRegisterBufferLowerMd5Callbacks(const char *name);

/** Lite keyword registration struct for file-match keywords. */
typedef struct SCSigTableFileLiteElmt_ {
    const char *name;
    const char *desc;
    const char *url;
    uint32_t flags;
    /* 1: match, 0: cannot match, negative: needs more file data (see
     * SigTableElmt.FileMatch) */
    int (*FileMatch)(DetectEngineThreadCtx *, Flow *, uint8_t flags, File *, const Signature *,
            const SigMatchCtx *);
    int (*Setup)(DetectEngineCtx *, Signature *, const char *);
    void (*Free)(DetectEngineCtx *, void *);
} SCSigTableFileLiteElmt;

uint16_t SCDetectHelperFileKeywordRegister(const SCSigTableFileLiteElmt *kw);
int SCDetectHelperGetFilesBufferId(void);
const uint8_t *SCFileGetData(const File *file, uint32_t *data_len_out, uint64_t *offset_out);
void SCDetectSignatureSetFileInspect(Signature *s);

#endif /* SURICATA_DETECT_ENGINE_HELPER_H */
