// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mycroft Technologies Inc.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

// how the broker decides whose session a connection goes to, before tls
#[derive(Deserialize, Clone, Copy, Debug, PartialEq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Routing {
    // a signed token from the routing token or preconnection blob. the only safe mode.
    #[default]
    Token,
    // also accept the plain `Cookie: mstshash=<user>` every rdp client sends, so ordinary
    // clients can log in with a unix password. UNAUTHENTICATED: anyone who can reach the
    // port can start any user's session (krdp still wants the password before showing it).
    // for trusted networks only, see README.
    InsecureUsername,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub listen: String,
    pub routing: Routing,
    pub key_file: PathBuf,
    pub auth_socket: PathBuf,
    pub pam_service: String,
    pub session_cmd: Vec<String>,
    pub port_base: u16,
    pub max_sessions: u16,
    pub min_uid: u32,
    pub width: u32,
    pub height: u32,
    pub ready_timeout_secs: u64,
    // create a token's user if it doesn't exist yet. the backend is the source of truth
    // for who may use the enclave, and a valid token is its word for it.
    pub create_users: bool,
    // only names with this prefix are ever created, so a token can't conjure up `admin`
    pub create_prefix: String,
    // never hold more than this many accounts with the prefix
    pub max_created_users: usize,
    pub useradd: PathBuf,
    // GET /status with basic health, see status.rs. empty turns it off. needs the key file
    pub status_listen: String,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            listen: "0.0.0.0:3389".into(),
            routing: Routing::Token,
            key_file: "/etc/securesessiond/key".into(),
            auth_socket: "/run/securesessiond/auth.sock".into(),
            pam_service: "securesessiond".into(),
            session_cmd: vec!["/usr/bin/startplasma-wayland".into()],
            port_base: 33900,
            max_sessions: 64,
            min_uid: 1000,
            width: 1920,
            height: 1080,
            ready_timeout_secs: 90,
            create_users: false,
            create_prefix: "u_".into(),
            max_created_users: 500,
            useradd: "/usr/sbin/useradd".into(),
            status_listen: "127.0.0.1:3390".into(),
        }
    }
}

impl Config {
    pub fn load(path: Option<&Path>) -> Result<Config> {
        let Some(path) = path else { return Ok(Config::default()) };
        let s = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let cfg: Config = toml::from_str(&s).with_context(|| format!("parsing {}", path.display()))?;
        if cfg.session_cmd.is_empty() {
            bail!("session_cmd can't be empty");
        }
        if cfg.create_users && cfg.create_prefix.is_empty() {
            bail!("create_users needs a create_prefix");
        }
        Ok(cfg)
    }

    // in insecure-username mode the key is optional: without one only usernames route
    pub fn broker_key(&self) -> Result<Option<Vec<u8>>> {
        if self.routing == Routing::InsecureUsername && !self.key_file.exists() {
            return Ok(None);
        }
        self.key().map(Some)
    }

    pub fn key(&self) -> Result<Vec<u8>> {
        let k = std::fs::read(&self.key_file).with_context(|| format!("reading {}", self.key_file.display()))?;
        let k = k.trim_ascii().to_vec();
        if k.len() < 32 {
            bail!("{} is too short, use at least 32 bytes", self.key_file.display());
        }
        Ok(k)
    }
}
