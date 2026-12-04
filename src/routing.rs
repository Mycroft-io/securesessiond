// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mycroft Technologies Inc.

// the token can also arrive as the routing token of the x.224 connection request
// (ms-rdpbcgr 2.2.1.1), which is what brokers and load balancers normally read. guacd sets it
// from `load-balance-info`, freerdp from /load-balance-info:
//
//   tpkt:  03 00 <u16 be length>
//   x.224: <u8 length of the rest> e0 <dst ref> <src ref> <class>
//   then:  <routing token> \r\n, then usually an 8 byte rdp_neg_req
//
// guacd needs this path. with a preconnection blob it skips security negotiation like a
// hyper-v console would, never sees what the server supports, and krdp then loses it during
// licensing. the token is stripped again before the request goes on to krdp.
//
// ordinary clients put "Cookie: mstshash=<user>" there instead. that's only used with
// `routing = "insecure-username"` and is passed on to krdp untouched.

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncRead, AsyncReadExt};

pub const TPKT: [u8; 2] = [3, 0];

pub enum Route {
    Token(String),
    // from the mstshash cookie, domain stripped. not authenticated in any way
    Username(String),
}

// returns where the client wants to go and the connection request to send on
pub async fn read_request<R: AsyncRead + Unpin>(r: &mut R) -> Result<(Route, Vec<u8>)> {
    let mut head = [0u8; 4];
    r.read_exact(&mut head).await?;
    let len = u16::from_be_bytes([head[2], head[3]]) as usize;
    // the x.224 length is one byte, so a connection request can't be longer than this
    if head[..2] != TPKT || !(11..=4 + 256).contains(&len) {
        bail!("bad connection request");
    }
    let mut x224 = vec![0u8; len - 4];
    r.read_exact(&mut x224).await?;
    if x224[0] as usize != x224.len() - 1 || x224[1] != 0xe0 {
        bail!("bad connection request");
    }
    let (fixed, rest) = x224.split_at(7);
    let end = rest.windows(2).position(|w| w == b"\r\n").context("connection request has no routing token")?;
    let token = std::str::from_utf8(&rest[..end]).context("routing token isn't text")?;
    if let Some(cookie) = token.strip_prefix("Cookie:") {
        let user = cookie.trim().strip_prefix("mstshash=").context("connection request has an unknown cookie")?;
        // DOMAIN\user, same as krdp does before comparing it to its own user
        let user = user.rsplit('\\').next().unwrap_or(user);
        let mut orig = head.to_vec();
        orig.extend(&x224);
        return Ok((Route::Username(user.to_string()), orig));
    }
    let rest = &rest[end + 2..];

    let mut out = Vec::with_capacity(11 + rest.len());
    out.extend(TPKT);
    out.extend(((11 + rest.len()) as u16).to_be_bytes());
    out.push((6 + rest.len()) as u8);
    out.extend(&fixed[1..]);
    out.extend(rest);
    Ok((Route::Token(token.to_string()), out))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NEG_REQ: [u8; 8] = [1, 0, 8, 0, 1, 0, 0, 0];

    fn request(token: &[u8]) -> Vec<u8> {
        let var = [token, &NEG_REQ[..]].concat();
        let mut out = vec![3, 0];
        out.extend(((11 + var.len()) as u16).to_be_bytes());
        out.push((6 + var.len()) as u8);
        out.extend([0xe0, 0, 0, 0, 0, 0]);
        out.extend(var);
        out
    }

    #[tokio::test]
    async fn strips_token_and_leaves_rest_of_stream() {
        let mut data = request(b"alice.123.n.sig\r\n");
        data.extend([0x16, 3, 1]);
        let mut r = &data[..];
        let (route, fwd) = read_request(&mut r).await.unwrap();
        assert!(matches!(route, Route::Token(t) if t == "alice.123.n.sig"));
        assert_eq!(fwd, request(b""));
        assert_eq!(r, &[0x16, 3, 1]);
    }

    #[tokio::test]
    async fn passes_cookie_through_untouched() {
        for (cookie, user) in [(&b"Cookie: mstshash=alice\r\n"[..], "alice"), (b"Cookie: mstshash=WORKGROUP\\bob\r\n", "bob")] {
            let mut data = request(cookie);
            data.extend([0x16, 3, 1]);
            let mut r = &data[..];
            let (route, fwd) = read_request(&mut r).await.unwrap();
            assert!(matches!(route, Route::Username(u) if u == user));
            assert_eq!(fwd, request(cookie));
            assert_eq!(r, &[0x16, 3, 1]);
        }
    }

    #[tokio::test]
    async fn rejects_requests_without_a_token() {
        assert!(read_request(&mut &request(b"")[..]).await.is_err());
        assert!(read_request(&mut &request(b"Cookie: msts=abc\r\n")[..]).await.is_err());
    }

    #[tokio::test]
    async fn rejects_bad_lengths() {
        let mut data = request(b"alice.123.n.sig\r\n");
        data[4] += 1;
        assert!(read_request(&mut &data[..]).await.is_err());
        assert!(read_request(&mut &[3u8, 0, 0, 5, 0][..]).await.is_err());
    }
}
