/* Copyright (C) 2026 Open Information Security Foundation
 *
 * You can copy, redistribute or modify this Program under the terms
 * of the GNU General Public License version 2 as published by the
 * Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * version 2 along with this program; if not, write to the Free
 * Software Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston,
 * MA 02110-1301, USA.
 */

//! eve-log writer for the telnet transaction.

use super::telnet::{
    TelnetAuth, TelnetTransaction, TELNET_LOG_COMMAND_OUTPUT, TELNET_LOG_PASSWORDS,
};
use crate::jsonbuilder::{JsonBuilder, JsonError};

/// marker replacing the password line when passwords logging is off
const PASSWORD_REDACTED: &[u8] = b"******";

/// the lines as the logger emits them: one trailing CR stripped per
/// line, the redacted indices replaced by the marker. Returns the
/// emitted lines and whether a line was redacted.
#[cfg(test)]
pub(crate) fn logged_lines(data: &[u8], redact: &[usize]) -> (Vec<String>, bool) {
    let mut redacted = false;
    let lines: Vec<String> = data
        .split(|&b| b == b'\n')
        .enumerate()
        .map(|(i, line)| {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if redact.contains(&i) {
                redacted = true;
                String::from_utf8_lossy(PASSWORD_REDACTED).into_owned()
            } else {
                String::from_utf8_lossy(line).into_owned()
            }
        })
        .collect();
    (lines, redacted)
}

fn log_lines(
    js: &mut JsonBuilder, key: &str, data: &[u8], redact: &[usize],
) -> Result<bool, JsonError> {
    if data.is_empty() {
        return Ok(false);
    }
    let js_lines = js.open_array(key)?;
    let mut redacted = false;
    for (i, line) in data.split(|&b| b == b'\n').enumerate() {
        // the lines keep no line end; one trailing CR is stripped
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if redact.contains(&i) {
            js_lines.append_string_from_bytes(PASSWORD_REDACTED)?;
            redacted = true;
        } else {
            js_lines.append_string_from_bytes(line)?;
        }
    }
    js_lines.close()?;
    Ok(redacted)
}

fn log_telnet(tx: &TelnetTransaction, js: &mut JsonBuilder) -> Result<(), JsonError> {
    js.open_object("telnet")?;
    if tx.command {
        // a post-auth command tx: no login, no auth result; the
        // response is the capped excerpt plus its full length
        let redact: &[usize] = if unsafe { TELNET_LOG_PASSWORDS } {
            &[]
        } else {
            &tx.redacted
        };
        let redacted = log_lines(js, "request", &tx.request, redact)?;
        // the command output is session payload like file data: the
        // excerpt is logged only when it is asked for, the length is
        // always there
        if unsafe { TELNET_LOG_COMMAND_OUTPUT } {
            log_lines(js, "response", &tx.response, &[])?;
        }
        if tx.response_len > 0 {
            js.set_uint("response_len", tx.response_len as u64)?;
        }
        if redacted {
            js.set_bool("password_redacted", true)?;
        }
        if tx.truncated {
            js.set_bool("truncated", true)?;
        }
        js.close()?;
        return Ok(());
    }
    if let Some(login) = &tx.login {
        js.set_string("login", login)?;
    }
    let result = match tx.result {
        TelnetAuth::Pending => "pending",
        TelnetAuth::Success => "success",
        TelnetAuth::Failure => "failure",
    };
    js.set_string("auth_result", result)?;
    // the exchange lines: the password lines are redacted by default,
    // like the mqtt/pgsql passwords convention
    let redact: &[usize] = if unsafe { TELNET_LOG_PASSWORDS } {
        &[]
    } else {
        &tx.redacted
    };
    let redacted = log_lines(js, "request", &tx.request, redact)?;
    log_lines(js, "response", &tx.response, &[])?;
    if redacted {
        js.set_bool("password_redacted", true)?;
    }
    if tx.truncated {
        js.set_bool("truncated", true)?;
    }
    js.close()?;
    Ok(())
}

/// C-facing writer for the eve-log telnet sub-module: one record per
/// completed login exchange and per post-auth command.
#[no_mangle]
pub extern "C" fn SCTelnetLogJson(tx: &TelnetTransaction, js: &mut JsonBuilder) -> bool {
    log_telnet(tx, js).is_ok()
}

#[cfg(test)]
mod tests {
    use super::super::telnet::{TelnetTransaction, TELNET_LOG_COMMAND_OUTPUT};
    use super::log_telnet;
    use crate::jsonbuilder::JsonBuilder;

    fn logged(tx: &TelnetTransaction) -> String {
        let mut js = JsonBuilder::try_new_object().unwrap();
        log_telnet(tx, &mut js).unwrap();
        js.close().unwrap();
        format!("{js:?}")
    }

    #[test]
    fn command_output_is_opt_in() {
        let mut tx = TelnetTransaction::new(1);
        tx.command = true;
        tx.request.extend_from_slice(b"id");
        tx.response.extend_from_slice(b"uid=0(root) gid=0(root)");
        tx.response_len = 42;

        // off by default: the payload stays out, the length is there
        let out = logged(&tx);
        assert!(out.contains("request"));
        assert!(!out.contains("uid=0"));
        assert!(out.contains("response_len"));

        // on request, the excerpt is logged as before
        unsafe { TELNET_LOG_COMMAND_OUTPUT = true };
        let out = logged(&tx);
        unsafe { TELNET_LOG_COMMAND_OUTPUT = false };
        assert!(out.contains("uid=0(root) gid=0(root)"));
    }
}
