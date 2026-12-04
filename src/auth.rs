// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mycroft Technologies Inc.

// pam_exec helper. krdpserver authenticates nla logins against the `login` pam service,
// which has a line like:
//
//   auth sufficient pam_exec.so quiet expose_authtok /usr/libexec/securesessiond-auth
//
// pam_exec runs us as the krdpserver user with PAM_USER set and the password on stdin.
// we ask the broker whether it's the ticket for that user and exit 0 if so.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

pub fn run(socket: &Path) -> i32 {
    match check(socket) {
        Ok(true) => 0,
        Ok(false) => 1,
        Err(e) => {
            eprintln!("securesessiond-auth: {e}");
            1
        }
    }
}

fn check(socket: &Path) -> std::io::Result<bool> {
    if std::env::var("PAM_TYPE").as_deref() != Ok("auth") {
        return Ok(false);
    }
    let Ok(user) = std::env::var("PAM_USER") else { return Ok(false) };

    let mut tok = String::new();
    std::io::stdin().take(4096).read_to_string(&mut tok)?;
    let tok = tok.trim_end_matches(['\0', '\n']);
    if tok.is_empty() || tok.contains('\n') || user.contains('\n') {
        return Ok(false);
    }

    let mut s = match UnixStream::connect(socket) {
        Ok(s) => s,
        // daemon isn't running, just let the rest of the stack decide
        Err(_) => return Ok(false),
    };
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.write_all(format!("{user}\n{tok}\n").as_bytes())?;
    s.shutdown(std::net::Shutdown::Write)?;
    let mut reply = String::new();
    s.take(16).read_to_string(&mut reply)?;
    Ok(reply == "ok\n")
}
