/* Copyright (C) 2021 Open Information Security Foundation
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

#ifndef SURICATA_APP_LAYER_FRAMES_H
#define SURICATA_APP_LAYER_FRAMES_H

#include "app-layer-protos.h"

typedef struct Flow_ Flow;
typedef struct Packet_ Packet;
typedef struct StreamSlice StreamSlice;

/** special value for matching any type */
#define FRAME_ANY_TYPE 62
/** max 63 to fit the 64 bit per protocol space */
#define FRAME_STREAM_TYPE 63

typedef int64_t FrameId;

/**
 * \brief completeness state of a frame, from the detector's point of view.
 *
 * Answers "is the frame's data fully available yet?". This is the data-
 * availability axis; it is orthogonal to the inspection axis (how far a rule
 * has scanned, tracked by Frame::inspect_progress).
 */
typedef enum FrameState_ {
    FRAME_STATE_NEW = 0,      /**< just created / not yet inspected */
    FRAME_STATE_IN_PROGRESS,  /**< may still grow: end unknown or data incomplete */
    FRAME_STATE_CLOSED,       /**< complete: end known and all data present */
} FrameState;

enum {
    FRAME_FLAGE_TX_ID_SET,
#define FRAME_FLAG_TX_ID_SET BIT_U8(FRAME_FLAGE_TX_ID_SET)
    FRAME_FLAGE_ENDS_AT_EOF,
#define FRAME_FLAG_ENDS_AT_EOF BIT_U8(FRAME_FLAGE_ENDS_AT_EOF)
    FRAME_FLAGE_LOGGED,
#define FRAME_FLAG_LOGGED BIT_U8(FRAME_FLAGE_LOGGED)
};

typedef struct Frame {
    uint8_t type;  /**< protocol specific field type. E.g. NBSS.HDR or SMB.DATA */
    uint8_t flags; /**< frame flags: FRAME_FLAG_* */
    uint8_t event_cnt;
    // TODO one event per frame enough?
    uint8_t events[4];  /**< per frame store for events */
    uint64_t offset;    /**< offset from the start of the stream */
    int64_t len;
    int64_t id;
    uint64_t tx_id; /**< tx_id to match this frame. UINT64T_MAX if not used. */
    uint64_t inspect_progress; /**< inspection tracker relative to the start of the frame */
} Frame;

#define FRAMES_STATIC_CNT 3

typedef struct Frames {
    uint16_t cnt;
    uint16_t dyn_size;     /**< size in elements of `dframes` */
    uint32_t left_edge_rel;
    uint64_t base_id;
    Frame sframes[FRAMES_STATIC_CNT]; /**< static frames */
    Frame *dframes;                   /**< dynamically allocated space for more frames */
#ifdef DEBUG
    uint8_t ipproto;
    AppProto alproto;
#endif
} Frames;

typedef struct FramesContainer {
    Frames toserver;
    Frames toclient;
} FramesContainer;

void FramesFree(Frames *frames);
#ifndef SURICATA_BINDGEN_H
// do not let bindgen see Packet
void FramesPrune(Flow *f, Packet *p);
#endif

Frame *AppLayerFrameNewByPointer(Flow *f, const StreamSlice *stream_slice,
        const uint8_t *frame_start, const int64_t len, int dir, uint8_t frame_type);
Frame *SCAppLayerFrameNewByRelativeOffset(Flow *f, const void *stream_slice,
        const uint32_t frame_start_rel, const int64_t len, int dir, uint8_t frame_type);
Frame *AppLayerFrameNewByAbsoluteOffset(Flow *f, const StreamSlice *stream_slice,
        const uint64_t frame_start, const int64_t len, int dir, uint8_t frame_type);

/** tx-child frame model: frames owned by a transaction. The frame is stored
 *  in the frames container owned by the tx and is freed with the tx. */
Frame *AppLayerFrameNewInTxByAbsoluteOffset(Flow *f, void *alstate, const uint64_t tx_id,
        const StreamSlice *stream_slice, const uint64_t frame_start, const int64_t len,
        int dir, uint8_t frame_type);
Frame *AppLayerFrameGetByIdInTx(const Flow *f, void *alstate, const uint64_t tx_id,
        const int dir, const FrameId frame_id);
void AppLayerFrameDump(Flow *f);

Frame *FrameGetByIndex(Frames *frames, const uint32_t idx);
Frame *FrameGetById(Frames *frames, const int64_t id);
Frame *FrameGetLastOpenByType(Frames *frames, const uint8_t frame_type);

/**
 * \brief compute a frame's completeness state given how much of the stream
 *  (absolute right edge) is available.
 *
 * A frame is CLOSED when its end is known (len >= 0) and all of its bytes
 * are present (offset + len <= available). A frame with len == -1 (end
 * unknown), or whose data is not all present yet, is still growing; it is
 * reported as NEW when never inspected (inspect_progress == 0) and
 * IN_PROGRESS otherwise. NEW and IN_PROGRESS are equivalent for the detector
 * (both mean "not final yet"); CLOSED is the only state where a final
 * verdict is possible.
 */
FrameState FrameGetState(const Frame *frame, const uint64_t available);

Frame *AppLayerFrameGetById(const Flow *f, const int direction, const FrameId frame_id);
Frame *AppLayerFrameGetLastOpenByType(Flow *f, const int direction, const uint8_t frame_type);

void AppLayerFrameAddEvent(Frame *frame, uint8_t e);
void SCAppLayerFrameAddEventById(const Flow *f, const int dir, const FrameId id, uint8_t e);
void AppLayerFrameSetLength(Frame *frame, int64_t len);
void SCAppLayerFrameSetLengthById(const Flow *f, const int dir, const FrameId id, int64_t len);
void AppLayerFrameSetTxId(Frame *r, uint64_t tx_id);
void SCAppLayerFrameSetTxIdById(const Flow *f, const int dir, const FrameId id, uint64_t tx_id);

void AppLayerFramesSlide(Flow *f, const uint32_t slide, const uint8_t direction);

/** tx-child frame model: slide frames owned by txs (called alongside
 *  AppLayerFramesSlide when the stream buffer slides). */
void AppLayerFramesSlideTx(Flow *f, const uint32_t slide, const uint8_t direction);

/** \brief compute the minimum left edge (absolute stream offset) needed by
 *  all frames of the flow (legacy container + tx-owned containers).
 *  \param direction STREAM_TOSERVER/STREAM_TOCLIENT
 *  TCP only. */
uint64_t AppLayerFramesGetLeftEdge(const Flow *f, const uint8_t direction);

/** \brief true if any live tx of the flow owns frames in the given
 *  direction (tx-child frame model). TCP only.
 *  \param direction STREAM_TOSERVER/STREAM_TOCLIENT
 *  \retval true at least one tx container has frames in that direction
 *  \retval false no tx-owned frames in that direction
 */
bool AppLayerFlowHasTxFrames(const Flow *f, const uint8_t direction);

/**
 *  \retval true at least one frame type is enabled for the protocol
 */
bool SCAppLayerFramesProtoEnabled(const AppProto p);

FramesContainer *AppLayerFramesGetContainer(const Flow *f);
FramesContainer *AppLayerFramesSetupContainer(Flow *f);

void FrameConfigInit(void);
void FrameConfigDeInit(void);
void FrameConfigEnableAll(void);
void FrameConfigEnable(const AppProto p, const uint8_t type);

#endif
