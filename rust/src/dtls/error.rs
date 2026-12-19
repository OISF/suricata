/* Copyright (C) 2024-2026 Open Information Security Foundation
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

use std::error::Error;
use std::fmt;

#[derive(Debug, PartialEq, Eq)]
pub enum DtlsError {
    Incomplete,
    InvalidRecord,
    InvalidHandshake,
    FragTooLong,
}

impl fmt::Display for DtlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DtlsError::Incomplete => write!(f, "Incomplete data"),
            DtlsError::InvalidRecord => write!(f, "Invalid DTLS record"),
            DtlsError::InvalidHandshake => write!(f, "Invalid DTLS handshake message"),
            DtlsError::FragTooLong => write!(f, "DTLS handshake fragment too long"),
        }
    }
}

impl Error for DtlsError {}
