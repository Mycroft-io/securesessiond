// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mycroft Technologies Inc.

fn main() {
    // link the runtime soname so pam-devel isn't needed to build
    println!("cargo:rustc-link-lib=dylib:+verbatim=libpam.so.0");
}
