// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mycroft Technologies Inc.

// GET /status: basic health of the server.

use std::ffi::CString;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};

use crate::broker::Broker;

#[derive(Serialize)]
struct Status {
    version: &'static str,
    os: String,
    uptime_secs: u64,
    cpus: usize,
    cpu_percent: f64,
    load: [f64; 3],
    mem_total_bytes: u64,
    mem_available_bytes: u64,
    disk_total_bytes: u64,
    disk_free_bytes: u64,
    sessions: usize,
}

pub async fn serve(listener: TcpListener, broker: Arc<Broker>, token: String) {
    let token = Arc::new(token);
    loop {
        let Ok((sock, _)) = listener.accept().await else { continue };
        let (b, t) = (broker.clone(), token.clone());
        tokio::spawn(async move {
            if let Err(e) = handle(sock, &b, &t).await {
                eprintln!("status: {e:#}");
            }
        });
    }
}

async fn handle(mut sock: TcpStream, broker: &Broker, token: &str) -> Result<()> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = timeout(Duration::from_secs(5), sock.read(&mut chunk)).await??;
        if n == 0 || buf.len() > 8192 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let req = String::from_utf8_lossy(&buf);
    let mut lines = req.lines();
    let start = lines.next().unwrap_or_default();
    let auth = lines
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("authorization"))
        .map(|(_, v)| v.trim().strip_prefix("Bearer ").unwrap_or_default().to_string())
        .unwrap_or_default();

    let (code, body) = if !start.starts_with("GET /status ") {
        ("404 Not Found", String::new())
    } else if !same(auth.as_bytes(), token.as_bytes()) {
        ("401 Unauthorized", String::new())
    } else {
        ("200 OK", serde_json::to_string(&collect(broker).await)?)
    };
    let head = format!(
        "HTTP/1.1 {code}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    sock.write_all(head.as_bytes()).await?;
    sock.write_all(body.as_bytes()).await?;
    Ok(())
}

// constant time, so the token can't be guessed byte by byte
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

async fn collect(broker: &Broker) -> Status {
    let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
    // busy share of all cpus over a quarter second
    let cpu = |s: String| -> (u64, u64) {
        let f: Vec<u64> = s.lines().next().unwrap_or_default().split_whitespace().skip(1).take(8).filter_map(|x| x.parse().ok()).collect();
        (f.iter().sum(), f.get(3).unwrap_or(&0) + f.get(4).unwrap_or(&0))
    };
    let (t0, i0) = cpu(read("/proc/stat"));
    sleep(Duration::from_millis(250)).await;
    let (t1, i1) = cpu(read("/proc/stat"));
    let cpu_percent = if t1 > t0 { 100.0 * (1.0 - (i1 - i0) as f64 / (t1 - t0) as f64) } else { 0.0 };

    let meminfo = read("/proc/meminfo");
    let mem = |key: &str| {
        meminfo.lines().find_map(|l| l.strip_prefix(key)).and_then(|v| v.split_whitespace().next()?.parse::<u64>().ok()).unwrap_or(0) * 1024
    };
    let load: Vec<f64> = read("/proc/loadavg").split_whitespace().take(3).filter_map(|x| x.parse().ok()).collect();
    let (disk_total_bytes, disk_free_bytes) = disk("/var");

    Status {
        version: env!("CARGO_PKG_VERSION"),
        os: read("/etc/os-release").lines().find_map(|l| l.strip_prefix("PRETTY_NAME=")).unwrap_or_default().trim_matches('"').to_string(),
        uptime_secs: read("/proc/uptime").split('.').next().and_then(|s| s.parse().ok()).unwrap_or(0),
        cpus: std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1),
        cpu_percent: (cpu_percent * 10.0).round() / 10.0,
        load: [load.first().copied().unwrap_or(0.0), load.get(1).copied().unwrap_or(0.0), load.get(2).copied().unwrap_or(0.0)],
        mem_total_bytes: mem("MemTotal:"),
        mem_available_bytes: mem("MemAvailable:"),
        disk_total_bytes,
        disk_free_bytes,
        sessions: broker.session_count(),
    }
}

// where homes live
fn disk(path: &str) -> (u64, u64) {
    let p = CString::new(path).unwrap();
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(p.as_ptr(), &mut s) } != 0 {
        return (0, 0);
    }
    (s.f_blocks as u64 * s.f_frsize as u64, s.f_bavail as u64 * s.f_frsize as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_tokens() {
        assert!(same(b"abc", b"abc"));
        assert!(!same(b"abc", b"abd"));
        assert!(!same(b"abc", b"ab"));
        assert!(!same(b"", b"abc"));
    }
}
