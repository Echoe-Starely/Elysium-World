//! Legacy SSR ciphers, used only when selected explicitly in a profile.
use super::bad;
use aes::cipher::{KeyIvInit, StreamCipher};
use md5_modern::{Digest, Md5};
use std::io;
use zeroize::Zeroizing;

pub fn derive(password: &[u8], size: usize) -> Zeroizing<Vec<u8>> {
    let mut key = Zeroizing::new(Vec::with_capacity(32));
    while key.len() < size {
        let prev = &key[key.len().saturating_sub(16)..];
        let digest = Md5::new()
            .chain_update(prev)
            .chain_update(password)
            .finalize();
        key.extend_from_slice(&digest);
    }
    key.truncate(size);
    key
}

#[derive(Clone, Copy)]
pub enum Method {
    None,
    Rc4(usize),
    Cfb(usize),
    Ctr(usize),
    ChaCha(usize),
}
type Transform = Box<dyn FnMut(&mut [u8]) -> io::Result<()> + Send>;
impl Method {
    pub fn parse(name: &str, password: &str) -> io::Result<(Self, Zeroizing<Vec<u8>>)> {
        let alg = match name {
            "none" | "dummy" => Self::None,
            "rc4-md5" => Self::Rc4(16),
            "rc4-md5-6" => Self::Rc4(6),
            "aes-128-cfb" => Self::Cfb(16),
            "aes-192-cfb" => Self::Cfb(24),
            "aes-256-cfb" => Self::Cfb(32),
            "aes-128-ctr" => Self::Ctr(16),
            "aes-192-ctr" => Self::Ctr(24),
            "aes-256-ctr" => Self::Ctr(32),
            "chacha20" => Self::ChaCha(8),
            "chacha20-ietf" => Self::ChaCha(12),
            _ => return Err(bad()),
        };
        let size = match alg {
            Self::None | Self::Rc4(_) => 16,
            Self::Cfb(n) | Self::Ctr(n) => n,
            Self::ChaCha(_) => 32,
        };
        Ok((alg, derive(password.as_bytes(), size)))
    }
    pub fn iv_len(self) -> usize {
        match self {
            Self::None => 0,
            Self::Rc4(n) | Self::ChaCha(n) => n,
            _ => 16,
        }
    }
    pub fn stream(self, key: &[u8], iv: &[u8], sending: bool) -> io::Result<Transform> {
        macro_rules! cfb {
            ($alg:ty) => {
                if sending {
                    let mut enc = cfb_mode::BufEncryptor::<$alg>::new_from_slices(key, iv)
                        .map_err(|_| bad())?;
                    Box::new(move |data: &mut [u8]| {
                        enc.encrypt(data);
                        Ok(())
                    }) as Transform
                } else {
                    let mut dec = cfb_mode::BufDecryptor::<$alg>::new_from_slices(key, iv)
                        .map_err(|_| bad())?;
                    Box::new(move |data: &mut [u8]| {
                        dec.decrypt(data);
                        Ok(())
                    }) as Transform
                }
            };
        }
        macro_rules! stream {
            ($alg:ty) => {{
                let mut cipher = <$alg>::new_from_slices(key, iv).map_err(|_| bad())?;
                Box::new(move |data: &mut [u8]| cipher.try_apply_keystream(data).map_err(|_| bad()))
                    as Transform
            }};
        }
        Ok(match self {
            Self::None => Box::new(|_: &mut [u8]| Ok(())) as Transform,
            Self::Rc4(_) => {
                use rc4::KeyInit;
                let session = Md5::new().chain_update(key).chain_update(iv).finalize();
                let mut cipher = rc4::Rc4::new_from_slice(&session).map_err(|_| bad())?;
                Box::new(move |data: &mut [u8]| {
                    cipher.apply_keystream(data);
                    Ok(())
                }) as Transform
            }
            Self::Cfb(16) => cfb!(aes::Aes128),
            Self::Cfb(24) => cfb!(aes::Aes192),
            Self::Cfb(32) => cfb!(aes::Aes256),
            Self::Ctr(16) => stream!(ctr::Ctr128BE<aes::Aes128>),
            Self::Ctr(24) => stream!(ctr::Ctr128BE<aes::Aes192>),
            Self::Ctr(32) => stream!(ctr::Ctr128BE<aes::Aes256>),
            Self::ChaCha(8) => stream!(chacha20::ChaCha20Legacy),
            Self::ChaCha(12) => stream!(chacha20::ChaCha20),
            _ => return Err(bad()),
        })
    }
}
