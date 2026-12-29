use md5::{Digest, Md5};
use rand::Rng;
use std::io;
use tokio::io::{AsyncWrite, AsyncWriteExt};

use super::wire::{self, WASTE};

const DEFAULT: &str = "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";
const MAX_PACKETS: usize = 64;
const MAX_STEPS: usize = 32;

enum Step {
    Size(u16, u16),
    Check,
}

pub(super) struct Scheme {
    pub checksum: String,
    rules: Vec<Vec<Step>>,
}

impl Default for Scheme {
    fn default() -> Self {
        Self::parse(DEFAULT.as_bytes()).expect("valid built-in padding scheme")
    }
}

impl Scheme {
    pub fn parse(raw: &[u8]) -> io::Result<Self> {
        let invalid =
            || io::Error::new(io::ErrorKind::InvalidData, "invalid AnyTLS padding scheme");
        if raw.is_empty() || raw.len() > 8192 {
            return Err(invalid());
        }
        let text = std::str::from_utf8(raw).map_err(|_| invalid())?;
        let mut stop = None;
        let mut rules = Vec::new();
        for line in text.lines().filter(|s| !s.is_empty()) {
            let (key, val) = line.split_once('=').ok_or_else(invalid)?;
            if key == "stop" {
                if stop.is_some() {
                    return Err(invalid());
                }
                stop = Some(val.parse::<usize>().map_err(|_| invalid())?);
                continue;
            }
            let idx = key.parse::<usize>().map_err(|_| invalid())?;
            if idx >= MAX_PACKETS {
                return Err(invalid());
            }
            if rules.len() <= idx {
                rules.resize_with(idx + 1, Vec::new);
            }
            if !rules[idx].is_empty() {
                return Err(invalid());
            }
            let mut budget = 0usize;
            for step in val.split(',') {
                if rules[idx].len() >= MAX_STEPS {
                    return Err(invalid());
                }
                if step == "c" && idx != 0 {
                    rules[idx].push(Step::Check);
                } else {
                    let (min, max) = step.split_once('-').ok_or_else(invalid)?;
                    let a: u16 = min.parse().map_err(|_| invalid())?;
                    let b: u16 = max.parse().map_err(|_| invalid())?;
                    let (min, max) = (a.min(b), a.max(b));
                    if min == 0 || max > 16384 || (idx == 0 && !rules[idx].is_empty()) {
                        return Err(invalid());
                    }
                    budget += usize::from(max) + 7;
                    if budget > 65536 {
                        return Err(invalid());
                    }
                    rules[idx].push(Step::Size(min, max));
                }
            }
        }
        let stop = stop.ok_or_else(invalid)?;
        if stop > MAX_PACKETS {
            return Err(invalid());
        }
        rules.truncate(stop);
        Ok(Self {
            checksum: format!("{:x}", Md5::digest(raw)),
            rules,
        })
    }

    pub fn pads(&self, index: usize) -> bool {
        index < self.rules.len()
    }

    pub fn auth_padding(&self) -> usize {
        match self.rules.first().and_then(|r| r.first()) {
            Some(Step::Size(low, high)) => choose(*low, *high),
            _ => 0,
        }
    }

    pub async fn write<W: AsyncWrite + Unpin>(
        &self,
        out: &mut W,
        index: usize,
        mut data: &[u8],
    ) -> io::Result<()> {
        if let Some(steps) = self.rules.get(index) {
            for step in steps {
                let length = match step {
                    Step::Check if data.is_empty() => break,
                    Step::Check => continue,
                    Step::Size(low, high) => choose(*low, *high),
                };
                if data.len() > length {
                    out.write_all(&data[..length]).await?;
                    data = &data[length..];
                } else if data.is_empty() {
                    let mut packet = Vec::with_capacity(length + 7);
                    wire::header(&mut packet, WASTE, 0, length as u16);
                    packet.resize(length + 7, 0);
                    out.write_all(&packet).await?;
                } else {
                    let pad = length.saturating_sub(data.len() + 7);
                    if pad == 0 {
                        out.write_all(data).await?;
                    } else {
                        let mut packet = Vec::with_capacity(length);
                        packet.extend_from_slice(data);
                        wire::header(&mut packet, WASTE, 0, pad as u16);
                        packet.resize(length, 0);
                        out.write_all(&packet).await?;
                    }
                    data = &[];
                }
            }
        }
        if !data.is_empty() {
            out.write_all(data).await?;
        }
        out.flush().await
    }
}

fn choose(a: u16, b: u16) -> usize {
    usize::from(if a == b {
        a
    } else {
        rand::rng().random_range(a..b)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn split_waste_and_check_preserve_data_boundaries() {
        let schema = Scheme::parse(b"stop=2\n0=4-4\n1=2-2,16-16,c,10-10").unwrap();
        let mut sink = Vec::new();
        schema.write(&mut sink, 1, b"hello").await.unwrap();
        assert_eq!(&sink[..5], b"hello");
        assert_eq!(&sink[5..12], &[0, 0, 0, 0, 0, 0, 6]);
        assert_eq!(sink.len(), 18);
        assert_eq!(schema.auth_padding(), 4);
        assert!(Scheme::parse(b"stop=2\n1=30000-30000").is_err());
    }
}
