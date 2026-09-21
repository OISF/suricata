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
 */

#ifndef SURICATA_DETECT_FRAME_H
#define SURICATA_DETECT_FRAME_H

/* Prototypes */
void DetectFrameRegister(void);
/**
 *  \brief POC tx-child frame model: is the frame buffer one of the buffers
 *   whose frames the parsers currently create in the transaction's frames
 *   container (tx-child frame model)?
 *   The frame part of a rule mixing frame keywords with app-layer keywords
 *   can only match frames owned by the tx; for any other frame buffer the
 *   frames still live in the flow-level container and the frame part can
 *   never match (the load-time code warns about such rules).
 *  \param buffer_name registered frame buffer name, lowercase
 */
bool DetectFrameBufferIsTxFrames(const char *buffer_name);


#endif /* SURICATA_DETECT_FRAME_H */
