// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mycroft Technologies Inc.

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_void};
use std::ptr;

use anyhow::{Result, bail};

const PAM_SUCCESS: c_int = 0;
const PAM_CONV_ERR: c_int = 19;
const PAM_PROMPT_ECHO_OFF: c_int = 1;
const PAM_PROMPT_ECHO_ON: c_int = 2;
const PAM_RHOST: c_int = 4;

#[repr(C)]
struct Message {
    style: c_int,
    msg: *const c_char,
}

#[repr(C)]
struct Response {
    resp: *mut c_char,
    retcode: c_int,
}

type ConvFn = extern "C" fn(c_int, *mut *const Message, *mut *mut Response, *mut c_void) -> c_int;

#[repr(C)]
struct Conv {
    conv: ConvFn,
    appdata: *mut c_void,
}

enum Handle {}

unsafe extern "C" {
    fn pam_start(service: *const c_char, user: *const c_char, conv: *const Conv, pamh: *mut *mut Handle) -> c_int;
    fn pam_end(pamh: *mut Handle, status: c_int) -> c_int;
    fn pam_set_item(pamh: *mut Handle, item: c_int, value: *const c_void) -> c_int;
    fn pam_putenv(pamh: *mut Handle, nameval: *const c_char) -> c_int;
    fn pam_getenvlist(pamh: *mut Handle) -> *mut *mut c_char;
    fn pam_acct_mgmt(pamh: *mut Handle, flags: c_int) -> c_int;
    fn pam_open_session(pamh: *mut Handle, flags: c_int) -> c_int;
    fn pam_close_session(pamh: *mut Handle, flags: c_int) -> c_int;
    fn pam_strerror(pamh: *mut Handle, errnum: c_int) -> *const c_char;
}

// we never answer prompts, auth already happened via the token. info/error text is just logged.
// TODO(homed): luks unlock will need a real answer here
extern "C" fn conv(n: c_int, msgs: *mut *const Message, resp: *mut *mut Response, _: *mut c_void) -> c_int {
    unsafe {
        let out = libc::calloc(n as usize, size_of::<Response>()) as *mut Response;
        if out.is_null() {
            return PAM_CONV_ERR;
        }
        for i in 0..n as usize {
            let m = &**msgs.add(i);
            if m.style == PAM_PROMPT_ECHO_OFF || m.style == PAM_PROMPT_ECHO_ON {
                libc::free(out as *mut c_void);
                return PAM_CONV_ERR;
            }
            if !m.msg.is_null() {
                eprintln!("pam: {}", CStr::from_ptr(m.msg).to_string_lossy());
            }
        }
        *resp = out;
    }
    PAM_SUCCESS
}

pub struct Pam {
    h: *mut Handle,
    _conv: Box<Conv>,
    session_open: bool,
}

impl Pam {
    pub fn start(service: &str, user: &str) -> Result<Pam> {
        let service = CString::new(service)?;
        let user = CString::new(user)?;
        let c = Box::new(Conv { conv, appdata: ptr::null_mut() });
        let mut h = ptr::null_mut();
        let rc = unsafe { pam_start(service.as_ptr(), user.as_ptr(), &*c, &mut h) };
        if rc != PAM_SUCCESS {
            bail!("pam_start failed: {rc}");
        }
        Ok(Pam { h, _conv: c, session_open: false })
    }

    fn check(&self, what: &str, rc: c_int) -> Result<()> {
        if rc == PAM_SUCCESS {
            return Ok(());
        }
        let msg = unsafe { CStr::from_ptr(pam_strerror(self.h, rc)) };
        bail!("{what}: {}", msg.to_string_lossy())
    }

    pub fn set_rhost(&mut self, rhost: &str) -> Result<()> {
        let v = CString::new(rhost)?;
        self.check("pam_set_item", unsafe { pam_set_item(self.h, PAM_RHOST, v.as_ptr() as *const c_void) })
    }

    pub fn putenv(&mut self, kv: &str) -> Result<()> {
        let v = CString::new(kv)?;
        self.check("pam_putenv", unsafe { pam_putenv(self.h, v.as_ptr()) })
    }

    pub fn acct_mgmt(&mut self) -> Result<()> {
        self.check("pam_acct_mgmt", unsafe { pam_acct_mgmt(self.h, 0) })
    }

    pub fn open_session(&mut self) -> Result<()> {
        self.check("pam_open_session", unsafe { pam_open_session(self.h, 0) })?;
        self.session_open = true;
        Ok(())
    }

    pub fn env(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        unsafe {
            let list = pam_getenvlist(self.h);
            if list.is_null() {
                return out;
            }
            let mut p = list;
            while !(*p).is_null() {
                let kv = CStr::from_ptr(*p).to_string_lossy().into_owned();
                if let Some((k, v)) = kv.split_once('=') {
                    out.push((k.to_string(), v.to_string()));
                }
                libc::free(*p as *mut c_void);
                p = p.add(1);
            }
            libc::free(list as *mut c_void);
        }
        out
    }
}

impl Drop for Pam {
    fn drop(&mut self) {
        unsafe {
            if self.session_open {
                let rc = pam_close_session(self.h, 0);
                if rc != PAM_SUCCESS {
                    eprintln!("pam_close_session: {}", CStr::from_ptr(pam_strerror(self.h, rc)).to_string_lossy());
                }
            }
            pam_end(self.h, PAM_SUCCESS);
        }
    }
}
