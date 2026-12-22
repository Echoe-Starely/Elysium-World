use std::io;

use rand::{Rng, distr::Alphanumeric};
use tokio::io::{AsyncRead, AsyncReadExt};

pub(super) fn padding(min: usize, max: usize) -> String {
    let mut rng = rand::rng();
    let len = rng.random_range(min..max);
    (&mut rng)
        .sample_iter(Alphanumeric)
        .map(char::from)
        .take(len)
        .collect()
}

pub(super) fn request(target: &str, socks_password_method: Option<bool>) -> io::Result<Vec<u8>> {
    if target.is_empty() || target.len() > 2048 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Hysteria2 target length",
        ));
    }
    let pad = padding(64, 512);
    let mut bytes = Vec::with_capacity(target.len() + pad.len() + 8);
    bytes.extend([0x44, 0x01]); // QUIC varint for the TCP request frame type (0x401).
    append_field(&mut bytes, target.as_bytes());
    append_field(&mut bytes, pad.as_bytes());
    if let Some(method) = socks_password_method {
        bytes.extend_from_slice(&crate::socks::greeting(method));
    }
    Ok(bytes)
}

pub(super) fn append_field(out: &mut Vec<u8>, data: &[u8]) {
    // Address and padding lengths are both bounded to less than 16384 above.
    if data.len() < 64 {
        out.push(data.len() as u8);
    } else {
        out.extend((0x4000 | data.len() as u16).to_be_bytes());
    }
    out.extend(data);
}

async fn varint(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<u64> {
    let first = reader.read_u8().await?;
    let len = 1_usize << (first >> 6);
    let mut buf = [0_u8; 8];
    buf[8 - len] = first & 0x3f;
    reader.read_exact(&mut buf[9 - len..]).await?;
    Ok(u64::from_be_bytes(buf))
}

pub(super) async fn response(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<()> {
    let status = reader.read_u8().await?;
    // Never copy remote diagnostic text into logs (may include the target).
    for limit in [2048, 4096] {
        let len = varint(reader).await?;
        if len > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversize Hysteria2 response field",
            ));
        }
        let mut scratch = [0u8; 256];
        let mut remaining = len as usize;
        while remaining != 0 {
            let chunk = scratch.len().min(remaining);
            reader.read_exact(&mut scratch[..chunk]).await?;
            remaining -= chunk;
        }
    }
    match status {
        0 => Ok(()),
        1 => Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "Hysteria2 front rejected the target",
        )),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Hysteria2 response status",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn overlap_sends_only_method_after_the_full_front_request() {
        for method in [None, Some(false), Some(true)] {
            let request = request("landing.invalid:1080", method).unwrap();
            let mut bytes = request.as_slice();
            assert_eq!(varint(&mut bytes).await.unwrap(), 0x401);
            let length = varint(&mut bytes).await.unwrap() as usize;
            let (address, mut rest) = bytes.split_at(length);
            assert_eq!(address, b"landing.invalid:1080");
            let padding = varint(&mut rest).await.unwrap() as usize;
            let (_, payload) = rest.split_at(padding);
            assert_eq!(
                payload,
                match method {
                    None => &[][..],
                    Some(false) => &[5, 1, 0],
                    Some(true) => &[5, 1, 2],
                }
            );
        }
    }

    #[tokio::test]
    async fn response_leaves_application_bytes_and_bounds_untrusted_fields() {
        let mut bytes = &[0, 0x40, 1, b'a', 2, b'b', b'c', b'd'][..];
        response(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"d");
        assert_eq!(
            response(&mut [1, 0, 0].as_slice())
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::ConnectionRefused
        );
        assert_eq!(
            response(&mut [0, 0, 0x50, 0x01].as_slice())
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }
}
