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

use super::socks::SocksTransaction;
use crate::dns::log::dns_print_addr;
use crate::jsonbuilder::{JsonBuilder, JsonError};
use std::net::Ipv6Addr;

/// The eve type's `passwords` option, read per output: the C sub-module
/// parses it and passes the flag to every log call, as pgsql and mqtt do.
const SOCKS_LOG_PASSWORDS: u32 = 1 << 0;

fn log_socks(tx: &SocksTransaction, flags: u32, js: &mut JsonBuilder) -> Result<(), JsonError> {
    js.open_object("socks")?;
    if let Some(ref connect) = tx.connect {
        js.open_object("connect")?;
        if let Some(ref domain) = connect.domain {
            js.set_string_from_bytes("domain", domain)?;
        }
        if let Some(ref ipv4) = connect.ipv4 {
            js.set_string("ipv4", &dns_print_addr(ipv4))?;
        }
        if let Some(ref ipv6) = connect.ipv6 {
            if let Ok(addr) = <[u8; 16]>::try_from(ipv6.as_slice()) {
                js.set_string("ipv6", &Ipv6Addr::from(addr).to_string())?;
            }
        }
        js.set_uint("port", connect.port as u64)?;
        if let Some(status) = connect.response {
            js.set_uint("response", status as u64)?;
        }
        js.close()?;
    }
    if let Some(ref auth) = tx.auth_userpass {
        js.open_object("auth_userpass")?;
        js.set_uint("subnegotiation_version", auth.subver as u64)?;
        js.set_string_from_bytes("user", &auth.user)?;
        if flags & SOCKS_LOG_PASSWORDS != 0 {
            js.set_string_from_bytes("pass", &auth.pass)?;
        } else {
            js.set_bool("password_redacted", true)?;
        }
        if let Some(status) = auth.response {
            js.set_uint("response", status as u64)?;
        }
        js.close()?;
    }
    if let Some(ref auth_methods) = tx.auth_methods {
        js.open_object("auth_methods")?;
        // a carrier transaction has no request to show, only the reply
        if !auth_methods.request_methods.is_empty() {
            js.open_array("request")?;
            for method in &auth_methods.request_methods {
                js.append_uint(*method as u64)?;
            }
            js.close()?;
        }
        // no response means the server never answered the greeting
        if let Some(method) = auth_methods.response_method {
            js.set_uint("response", method as u64)?;
        }
        js.close()?;
    }
    js.close()?;
    Ok(())
}

#[no_mangle]
pub extern "C" fn SCSocksLogger(tx: &SocksTransaction, flags: u32, js: &mut JsonBuilder) -> bool {
    log_socks(tx, flags, js).is_ok()
}
