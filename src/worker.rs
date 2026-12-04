// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mycroft Technologies Inc.

// one worker process per session, spawned by the broker. modelled on gdm's session worker:
// it opens the pam session (pam_systemd moves *this* process into the new logind session,
// which is why it can't happen inside the broker), starts plasma as the user, prints
// "ready" on stdout once krdpserver is listening, and tears everything down when the
// broker closes our stdin or plasma exits.

use std::ffi::CString;
use std::io::Write;
use std::os::fd::AsFd;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

use crate::config::Config;
use crate::pam::Pam;
use crate::{net, users};

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

pub fn run(cfg: &Config, user: &str, port: u16, rhost: &str) -> Result<()> {
    unsafe {
        libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
    }
    let pw = users::lookup(user).with_context(|| format!("no such user {user}"))?;
    let root = unsafe { libc::geteuid() } == 0;

    // without root there's no pam or privilege drop, the session just runs as us. dev only.
    let mut pam = None;
    // through a login shell, like sddm's wayland-session: /etc/profile, profile.d and
    // ~/.profile set up the environment (flatpak's XDG_DATA_DIRS, for one) before plasma
    // starts and copies it into the user manager. /bin/sh rather than the user's shell, so
    // an odd or missing login shell can't keep a session from starting.
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-l", "-c", r#"exec "$@""#, "sh"]).args(&cfg.session_cmd);
    if root {
        let mut p = Pam::start(&cfg.pam_service, user)?;
        p.set_rhost(rhost)?;
        p.putenv("XDG_SESSION_TYPE=wayland")?;
        p.putenv("XDG_SESSION_CLASS=user")?;
        p.putenv("XDG_SESSION_DESKTOP=KDE")?;
        p.acct_mgmt()?;
        p.open_session()?;

        cmd.env_clear()
            .env("HOME", &pw.home)
            .env("USER", &pw.name)
            .env("LOGNAME", &pw.name)
            .env("SHELL", &pw.shell)
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .env("LANG", std::env::var("LANG").unwrap_or("C.UTF-8".into()))
            .envs(p.env());
        drop_privileges(&mut cmd, &pw)?;
        pam = Some(p);
    } else {
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
    }

    // the systemd drop-ins in contrib/ pick these up through the user manager's environment.
    // no lockscreen: sso users have no password to unlock it with
    let kwin_args = format!("--virtual --width {} --height {} --no-lockscreen", cfg.width, cfg.height);
    cmd.env("XDG_SESSION_TYPE", "wayland")
        .env("XDG_SESSION_CLASS", "user")
        .env("XDG_SESSION_DESKTOP", "KDE")
        .env("XDG_CURRENT_DESKTOP", "KDE")
        .env("SECURESESSIOND_RDP_PORT", port.to_string())
        .env("SECURESESSIOND_KWIN_ARGS", kwin_args);

    // stdout is our pipe to the broker, so session output goes to stderr with ours
    let err = std::io::stderr().as_fd().try_clone_to_owned()?;
    let mut child = cmd.stdin(Stdio::null()).stdout(Stdio::from(err)).spawn().context("starting session")?;
    eprintln!("session for {user} started, pid {}, rdp port {port}", child.id());

    let res = supervise(&mut child, cfg, pw.uid, port);
    terminate(&mut child);
    drop(pam);
    eprintln!("session for {user} closed");
    res
}

fn drop_privileges(cmd: &mut Command, pw: &users::User) -> Result<()> {
    let name = CString::new(pw.name.clone())?;
    let home = CString::new(pw.home.clone())?;
    let (uid, gid) = (pw.uid, pw.gid);
    unsafe {
        cmd.pre_exec(move || {
            if libc::setsid() < 0
                || libc::initgroups(name.as_ptr(), gid) != 0
                || libc::setgid(gid) != 0
                || libc::setuid(uid) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            if libc::chdir(home.as_ptr()) != 0 {
                libc::chdir(c"/".as_ptr());
            }
            Ok(())
        });
    }
    Ok(())
}

fn supervise(child: &mut Child, cfg: &Config, uid: u32, port: u16) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(cfg.ready_timeout_secs);
    let mut ready = false;
    loop {
        if STOP.load(Ordering::SeqCst) {
            return Ok(());
        }
        if let Some(status) = child.try_wait()? {
            if ready {
                return Ok(());
            }
            bail!("session exited before it was ready: {status}");
        }
        if broker_gone()? {
            return Ok(());
        }
        if !ready {
            if net::listener_uid(port) == Some(uid) {
                println!("ready");
                std::io::stdout().flush()?;
                ready = true;
            } else if Instant::now() > deadline {
                bail!("krdpserver never showed up on port {port}");
            }
        }
    }
}

// waits up to half a second for the broker to hang up on our stdin
fn broker_gone() -> Result<bool> {
    let mut pfd = libc::pollfd { fd: 0, events: libc::POLLIN, revents: 0 };
    let n = unsafe { libc::poll(&mut pfd, 1, 500) };
    if n <= 0 {
        return Ok(false);
    }
    let mut buf = [0u8; 64];
    let r = unsafe { libc::read(0, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
    Ok(r <= 0)
}

fn terminate(child: &mut Child) {
    if let Ok(Some(_)) = child.try_wait() {
        return;
    }
    let pgid = child.id() as libc::pid_t;
    unsafe { libc::killpg(pgid, libc::SIGTERM) };
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    eprintln!("session didn't exit, killing it");
    unsafe { libc::killpg(pgid, libc::SIGKILL) };
    let _ = child.wait();
}
