/* Copyright (C) 2026 Inliniac, Victor Julien
 *
 * You can copy, redistribute or modify the Program under the terms of
 * the GNU General Public License version 2 as published by the Free Software
 * Foundation.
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
 * Pin for the frame prefilter direction filter (POC tx-child frame model):
 * frame prefilter engines are direction-filtered by the frame's container
 * direction. An MPM frame prefilter engine only holds patterns of
 * direction-constrained rules of the direction it was built for, so running
 * it against a frame of the other container can only produce candidates
 * that fail the direction check at inspect time - while the shared frame
 * inspect_progress still advances and would suppress the frame's own
 * direction's matches. DetectRunPrefilterFrame must skip the
 * direction-mismatching engine and run direction-agnostic engines
 * (FRAME_DIR_ANY, e.g. the non-prefilter frame candidates) for all frames.
 */

#include "../suricata-common.h"
#include "../decode.h"
#include "../detect.h"
#include "../detect-engine-frame.h"

static int ut_frame_pf_calls[2];

static void UT_FramePrefilterRecord(DetectEngineThreadCtx *det_ctx, const void *pectx, Packet *p,
        const Frames *frames, const Frame *frame, const uint8_t dir)
{
    ut_frame_pf_calls[dir]++;
}

/**
 * \test MPM-style frame engine of FRAME_DIR_TOSERVER runs only for
 *        toserver frames; the FRAME_DIR_ANY engine runs for both.
 */
static int TestDetectFramePrefilterDirFilter(void)
{
    memset(ut_frame_pf_calls, 0, sizeof(ut_frame_pf_calls));

    SigGroupHead sgh;
    memset(&sgh, 0, sizeof(sgh));
    Packet *p = PacketGetFromAlloc();
    FAIL_IF_NULL(p);
    DetectEngineThreadCtx det_ctx;
    memset(&det_ctx, 0, sizeof(det_ctx));

    PrefilterEngine engines[2];
    memset(engines, 0, sizeof(engines));
    engines[0].alproto = ALPROTO_SMB;
    engines[0].ctx.frame_type = 1;
    engines[0].frame_dir = FRAME_DIR_TOSERVER;
    engines[0].cb.PrefilterFrame = UT_FramePrefilterRecord;
    engines[1].alproto = ALPROTO_UNKNOWN;
    engines[1].ctx.frame_type = FRAME_ANY_TYPE;
    engines[1].frame_dir = FRAME_DIR_ANY;
    engines[1].cb.PrefilterFrame = UT_FramePrefilterRecord;
    engines[1].is_last = true;
    sgh.frame_engines = engines;

    Frame frame;
    memset(&frame, 0, sizeof(frame));
    frame.type = 1;

    /* toserver frame: the direction-constrained engine and the
     * direction-agnostic engine both run. */
    DetectRunPrefilterFrame(&det_ctx, &sgh, p, NULL, &frame, ALPROTO_SMB, 0);
    FAIL_IF_NOT(ut_frame_pf_calls[0] == 2);

    /* toclient frame: the FRAME_DIR_TOSERVER engine must be skipped;
     * only the FRAME_ANY_TYPE/FRAME_DIR_ANY engine runs. */
    DetectRunPrefilterFrame(&det_ctx, &sgh, p, NULL, &frame, ALPROTO_SMB, 1);
    FAIL_IF_NOT(ut_frame_pf_calls[0] == 2);
    FAIL_IF_NOT(ut_frame_pf_calls[1] == 1);

    PacketFree(p);
    PASS;
}

void DetectFramePrefilterRegisterTests(void)
{
    UtRegisterTest("DetectFramePrefilterDirFilter", TestDetectFramePrefilterDirFilter);
}
