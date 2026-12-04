// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mycroft Technologies Inc.

// rdp preconnection pdu (ms-rdpeps 2.2.1). sent in the clear before the x.224
// connection request, guacd sets it from `preconnection-blob`, freerdp from /pcb:
//
//   u32 cbSize, u32 flags, u32 version, u32 id
//   v2 only: u16 cchPCB, then cchPCB utf-16le chars (nul terminated)

use anyhow::{Result, bail};
use tokio::io::{AsyncRead, AsyncReadExt};

const MAX_SIZE: u32 = 8192;

pub async fn read_blob<R: AsyncRead + Unpin>(r: &mut R) -> Result<String> {
    let mut head = [0u8; 4];
    r.read_exact(&mut head).await?;
    // a tpkt header (03 00 ..) is a connection request, the broker handles those in routing.rs
    if head[0] == 3 && head[1] == 0 {
        bail!("client didn't send a preconnection blob");
    }
    let size = u32::from_le_bytes(head);
    if !(18..=MAX_SIZE).contains(&size) {
        bail!("bad preconnection pdu size {size}");
    }
    let mut body = vec![0u8; size as usize - 4];
    r.read_exact(&mut body).await?;
    parse(&body)
}

// body is everything after cbSize
fn parse(body: &[u8]) -> Result<String> {
    let version = u32::from_le_bytes(body[4..8].try_into()?);
    if version != 2 {
        bail!("preconnection pdu v{version} has no blob");
    }
    let cch = u16::from_le_bytes(body[12..14].try_into()?) as usize;
    let chars = body.get(14..14 + cch * 2).ok_or_else(|| anyhow::anyhow!("truncated preconnection blob"))?;
    let units: Vec<u16> = chars.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
    let s = String::from_utf16(&units)?;
    Ok(s.trim_end_matches('\0').to_string())
}

#[cfg(test)]
pub fn encode(blob: &str) -> Vec<u8> {
    let units: Vec<u16> = blob.encode_utf16().chain([0]).collect();
    let size = 18 + units.len() * 2;
    let mut out = Vec::with_capacity(size);
    out.extend((size as u32).to_le_bytes());
    out.extend(0u32.to_le_bytes());
    out.extend(2u32.to_le_bytes());
    out.extend(0u32.to_le_bytes());
    out.extend((units.len() as u16).to_le_bytes());
    for u in units {
        out.extend(u.to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn roundtrip_leaves_rest_of_stream() {
        let mut data = encode("alice.123.n.sig");
        data.extend([3, 0, 0, 19]);
        let mut r = &data[..];
        assert_eq!(read_blob(&mut r).await.unwrap(), "alice.123.n.sig");
        assert_eq!(r, &[3, 0, 0, 19]);
    }

    #[tokio::test]
    async fn rejects_plain_tpkt() {
        let data = [3u8, 0, 0, 19, 14, 224, 0, 0];
        assert!(read_blob(&mut &data[..]).await.is_err());
    }

    #[tokio::test]
    async fn rejects_truncated() {
        let mut data = encode("alice");
        data[16] = 200;
        assert!(read_blob(&mut &data[..]).await.is_err());
    }
}
