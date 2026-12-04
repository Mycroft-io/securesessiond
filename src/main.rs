// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mycroft Technologies Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

mod auth;
mod broker;
mod config;
mod net;
mod pam;
mod pcb;
mod routing;
mod status;
mod token;
mod users;
mod worker;

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use base64::Engine;

use config::Config;

const USAGE: &str = "usage:
  securesessiond [serve] [--config PATH]
  securesessiond mint USER [--ttl SECS] [--config PATH]
  securesessiond subkey LABEL [--config PATH]
  securesessiond auth [--socket PATH]     (pam_exec helper)
  securesessiond worker ...               (internal)";

fn opt(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // also installed as securesessiond-auth so the pam line doesn't need arguments
    let argv0 = std::env::args().next().unwrap_or_default();
    if argv0.ends_with("securesessiond-auth") || args.first().map(String::as_str) == Some("auth") {
        let sock = opt(&args, "--socket").unwrap_or_else(|| Config::default().auth_socket.display().to_string());
        std::process::exit(auth::run(sock.as_ref()));
    }
    if let Err(e) = run(args) {
        eprintln!("securesessiond: {e:#}");
        std::process::exit(1);
    }
}

fn run(args: Vec<String>) -> Result<()> {
    let cfg_path = opt(&args, "--config").map(PathBuf::from).or_else(|| {
        let p = PathBuf::from("/etc/securesessiond/config.toml");
        p.exists().then_some(p)
    });
    let cfg = Config::load(cfg_path.as_deref())?;

    match args.first().map(String::as_str) {
        None | Some("serve") | Some("--config") => {
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(broker::serve(cfg, cfg_path))
        }
        Some("worker") => {
            let user = opt(&args, "--user").context("--user is required")?;
            let port = opt(&args, "--port").context("--port is required")?.parse()?;
            let rhost = opt(&args, "--rhost").unwrap_or_default();
            worker::run(&cfg, &user, port, &rhost)
        }
        Some("mint") => {
            let user = args.get(1).context(USAGE)?;
            if !token::valid_username(user) {
                bail!("invalid username {user}");
            }
            let ttl = opt(&args, "--ttl").map(|t| t.parse()).transpose()?.unwrap_or(60);
            let mut nonce = [0u8; 12];
            std::fs::File::open("/dev/urandom").and_then(|mut f| std::io::Read::read_exact(&mut f, &mut nonce))?;
            let nonce = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(nonce);
            println!("{}", token::mint(&cfg.key()?, user, ttl, &nonce));
            Ok(())
        }
        Some("subkey") => {
            let label = args.get(1).context(USAGE)?;
            println!("{}", token::subkey(&cfg.key()?, label));
            Ok(())
        }
        _ => bail!(USAGE),
    }
}
