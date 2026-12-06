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

// Author: Giuseppe Longo <glongo@oisf.net>

use super::parser::{SSDPHeader, SSDPMessage};
use super::ssdp::SSDPTransaction;
use crate::jsonbuilder::{JsonBuilder, JsonError};

fn log_headers(headers: &[SSDPHeader], jb: &mut JsonBuilder) -> Result<(), JsonError> {
    if headers.is_empty() {
        return Ok(());
    }

    jb.open_array("headers")?;
    for header in headers {
        jb.start_object()?
            .set_string_from_bytes("name", &header.name)?
            .set_string_from_bytes("value", &header.value)?;
        jb.close()?;
    }
    jb.close()?;
    Ok(())
}

fn log(tx: &SSDPTransaction, jb: &mut JsonBuilder) -> Result<(), JsonError> {
    jb.open_object("ssdp")?;
    match &tx.message {
        Some(SSDPMessage::Request(request)) => {
            jb.set_string("type", "request")?
                .set_string("method", request.method)?
                .set_string("uri", request.uri)?
                .set_string("version", request.version)?;
            log_headers(&request.headers, jb)?;
        }
        Some(SSDPMessage::Response(response)) => {
            jb.set_string("type", "response")?
                .set_string("version", response.version)?
                .set_uint("status", response.status)?
                .set_string("reason", response.reason)?;
            log_headers(&response.headers, jb)?;
        }
        None => {
            jb.set_string("type", "malformed")?;
        }
    }
    jb.close()?;
    Ok(())
}

pub unsafe extern "C" fn ssdp_log_json(
    tx: *const std::os::raw::c_void, jb: *mut std::os::raw::c_void,
) -> bool {
    let tx = cast_pointer!(tx, SSDPTransaction);
    let jb = cast_pointer!(jb, JsonBuilder);
    log(tx, jb).is_ok()
}
