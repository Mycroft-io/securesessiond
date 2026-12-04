// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mycroft Technologies Inc.

use std::ffi::{CStr, CString};

pub struct User {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
}

pub fn lookup(name: &str) -> Option<User> {
    let cname = CString::new(name).ok()?;
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 16384];
    let mut res = std::ptr::null_mut();
    let rc = unsafe { libc::getpwnam_r(cname.as_ptr(), &mut pw, buf.as_mut_ptr(), buf.len(), &mut res) };
    if rc != 0 || res.is_null() {
        return None;
    }
    let s = |p: *const libc::c_char| unsafe { CStr::from_ptr(p).to_string_lossy().into_owned() };
    Some(User { name: s(pw.pw_name), uid: pw.pw_uid, gid: pw.pw_gid, home: s(pw.pw_dir), shell: s(pw.pw_shell) })
}

// whether a token's user may be created: right prefix, something after it, and room left.
// the name has already passed token::valid_username.
pub fn may_create(name: &str, prefix: &str, existing: usize, max: usize) -> anyhow::Result<()> {
    if prefix.is_empty() || name.len() <= prefix.len() || !name.starts_with(prefix) {
        anyhow::bail!("won't create {name}: only names starting with {prefix:?} are created");
    }
    if existing >= max {
        anyhow::bail!("won't create {name}: already {existing} accounts with prefix {prefix:?}");
    }
    Ok(())
}

// accounts in the passwd file whose name has the prefix. useradd writes local accounts only,
// so the passwd file is where created users live.
pub fn count_with_prefix(passwd: &str, prefix: &str) -> usize {
    passwd.lines().filter(|l| l.split(':').next().is_some_and(|n| n.starts_with(prefix))).count()
}

// a plain local account with its own group and home, no password and no extra groups,
// the same kind provisioning makes. the name goes in as its own argv entry, never via a shell.
pub async fn create(useradd: &std::path::Path, name: &str) -> anyhow::Result<User> {
    use anyhow::Context;
    let st = tokio::process::Command::new(useradd)
        .args(["--create-home", "--user-group", "--shell", "/bin/bash", "--comment", "securesessiond", "--", name])
        .status()
        .await
        .with_context(|| format!("running {}", useradd.display()))?;
    // 9: the name is taken, someone else created it first. lookup decides
    if !st.success() && st.code() != Some(9) {
        anyhow::bail!("{} {name} failed: {st}", useradd.display());
    }
    lookup(name).with_context(|| format!("{name} doesn't exist after useradd"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_only_prefixed_names() {
        assert!(may_create("u_3f9a12", "u_", 0, 10).is_ok());
        assert!(may_create("alice", "u_", 0, 10).is_err());
        assert!(may_create("u_", "u_", 0, 10).is_err());
        assert!(may_create("root", "", 0, 10).is_err());
    }

    #[test]
    fn stops_at_the_limit() {
        assert!(may_create("u_a", "u_", 9, 10).is_ok());
        assert!(may_create("u_a", "u_", 10, 10).is_err());
    }

    #[test]
    fn counts_prefixed_accounts() {
        let pw = "root:x:0:0::/root:/bin/bash\nu_a:x:1003:1003::/var/home/u_a:/bin/bash\n\
                  alice:x:1001:1001::/var/home/alice:/bin/bash\nu_b:x:1004:1004::/var/home/u_b:/bin/bash\n";
        assert_eq!(count_with_prefix(pw, "u_"), 2);
    }
}
