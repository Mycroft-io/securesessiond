// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mycroft Technologies Inc.

// who is listening on 127.0.0.1:port? used to make sure the krdpserver we're about to
// hand a connection to really belongs to the session's user and not someone squatting the port.
pub fn listener_uid(port: u16) -> Option<u32> {
    let tcp = std::fs::read_to_string("/proc/net/tcp").ok()?;
    find_listener(&tcp, port)
}

fn find_listener(tcp: &str, port: u16) -> Option<u32> {
    // kernel prints the be32 address with %08X, so match it in native order
    let local = format!("{:08X}:{:04X}", u32::from_ne_bytes([127, 0, 0, 1]), port);
    tcp.lines().skip(1).find_map(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        (f.len() > 7 && f[1] == local && f[3] == "0A").then(|| f[7].parse().ok()).flatten()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_endian = "little")]
    fn finds_listener() {
        let tcp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:84D0 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1001        0 12345 1 0
   1: 0100007F:84D1 0100007F:9C40 01 00000000:00000000 00:00000000 00000000  1002        0 12346 1 0";
        assert_eq!(find_listener(tcp, 0x84D0), Some(1001));
        assert_eq!(find_listener(tcp, 0x84D1), None);
        assert_eq!(find_listener(tcp, 1234), None);
    }
}
