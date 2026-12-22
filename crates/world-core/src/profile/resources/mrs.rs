use super::{Resource, invalid};
use serde_json::Value;
use std::io::{self, Read};

struct Wire<'a>(&'a [u8]);
impl<'a> Wire<'a> {
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let (v, t) = self
            .0
            .split_at_checked(n)
            .ok_or_else(|| invalid("truncated MRS data"))?;
        self.0 = t;
        Ok(v)
    }
    fn size(&mut self) -> io::Result<usize> {
        usize::try_from(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
            .map_err(|_| invalid("invalid MRS length"))
    }
    fn words(&mut self) -> io::Result<Vec<u64>> {
        let n = self
            .size()?
            .checked_mul(8)
            .ok_or_else(|| invalid("invalid MRS bit vector"))?;
        Ok(self
            .take(n)?
            .chunks_exact(8)
            .map(|x| u64::from_be_bytes(x.try_into().unwrap()))
            .collect())
    }
}
pub(crate) struct Domains {
    ends: Vec<u32>,
    labels: Vec<u8>,
    leaves: Vec<u64>,
}
fn bit(words: &[u64], index: usize) -> bool {
    words
        .get(index / 64)
        .is_some_and(|w| w & (1u64 << (index % 64)) != 0)
}
impl Domains {
    fn read(r: &mut Wire<'_>, budget: &mut usize) -> io::Result<Self> {
        let leaves = r.words()?;
        let shape = r.words()?;
        let count = r.size()?;
        let index_bytes = count
            .checked_add(2)
            .and_then(|v| v.checked_mul(4))
            .ok_or_else(|| invalid("MRS node budget exceeded"))?;
        if count == 0 || index_bytes > *budget || count > 7_000_000 {
            return Err(invalid("MRS node budget exceeded"));
        }
        *budget -= index_bytes;
        let labels = r.take(count)?.to_vec();
        let mut ends = Vec::with_capacity(count + 2);
        ends.push(0);
        let mut edge = 0usize;
        let mut pos = 0usize;
        for node in 0..=count {
            if node > edge {
                return Err(invalid("disconnected MRS trie"));
            }
            while !bit(&shape, pos) {
                if edge >= count {
                    return Err(invalid("invalid MRS child bitmap"));
                }
                edge += 1;
                pos += 1;
            }
            pos += 1;
            ends.push(edge as u32);
        }
        if edge != count
            || shape.len() != pos.div_ceil(64)
            || leaves.len() > (count + 1).div_ceil(64)
        {
            return Err(invalid("invalid MRS trie size"));
        }
        Ok(Self {
            ends,
            labels,
            leaves,
        })
    }
    pub(super) fn matches(&self, name: &str) -> bool {
        let bytes = name.as_bytes();
        let mut stack = vec![(0usize, bytes.len())];
        while let Some((node, rem)) = stack.pop() {
            if rem == 0 {
                if bit(&self.leaves, node) {
                    return true;
                }
                continue;
            }
            for i in self.ends[node] as usize..self.ends[node + 1] as usize {
                match self.labels[i] {
                    b'+' => return true,
                    b'*' => {
                        let next = bytes[..rem]
                            .iter()
                            .rposition(|&b| b == b'.')
                            .map_or(0, |p| p + 1);
                        if next < rem {
                            stack.push((i + 1, next));
                        }
                    }
                    c if c == bytes[rem - 1] => stack.push((i + 1, rem - 1)),
                    _ => {}
                }
            }
        }
        false
    }
}
// Reject enormous advertised windows before constructing the decoder.
fn check_window(bytes: &[u8], limit: usize) -> io::Result<()> {
    let mut h = Wire(bytes);
    if h.take(4)? != [0x28, 0xb5, 0x2f, 0xfd] {
        return Err(invalid("invalid zstd frame"));
    }
    let flags = h.take(1)?[0];
    if flags & 0x1f & !4 != 0 {
        return Err(invalid("unsupported zstd frame options"));
    }
    let single = flags & 32 != 0;
    if !single {
        let wd = h.take(1)?[0];
        let base = 1u64 << (10 + (wd >> 3));
        if base + (base / 8) * u64::from(wd & 7) > limit as u64 {
            return Err(invalid("MRS decompression window too large"));
        }
    }
    let len = match flags >> 6 {
        0 => usize::from(single),
        1 => 2,
        2 => 4,
        _ => 8,
    };
    let mut raw = [0u8; 8];
    raw[..len].copy_from_slice(h.take(len)?);
    if u64::from_le_bytes(raw).saturating_add(if len == 2 { 256 } else { 0 }) > limit as u64 {
        return Err(invalid("MRS decompression size too large"));
    }
    Ok(())
}
pub(super) fn parse(bytes: &[u8], behavior: &Value, budget: &mut usize) -> io::Result<Resource> {
    let limit = (*budget).min(32 << 20);
    check_window(bytes, limit)?;
    let mut decoder = ruzstd::decoding::StreamingDecoder::new(bytes)
        .map_err(|_| invalid("invalid compressed MRS"))?;
    let mut raw = Vec::new();
    decoder
        .by_ref()
        .take(limit as u64 + 1)
        .read_to_end(&mut raw)?;
    if raw.len() > limit || !decoder.get_ref().is_empty() {
        return Err(invalid("excess MRS data"));
    }
    *budget -= raw.len();
    let mut r = Wire(&raw);
    if r.take(4)? != b"MRS\x01" {
        return Err(invalid("invalid MRS magic"));
    }
    let b = r.take(1)?[0];
    let _count = r.size()?;
    let reserve = r.size()?;
    r.take(reserve)?;
    if r.take(1)? != [1] {
        return Err(invalid("unsupported MRS payload version"));
    }
    let item = match (b, behavior.as_str()) {
        (0, Some("domain")) => Resource::Domains(Domains::read(&mut r, budget)?),
        (1, Some("ipcidr")) => {
            let count = r.size()?;
            let mut v = Vec::new();
            if count > r.0.len() / 32 {
                return Err(invalid("invalid MRS IP range count"));
            }
            for _ in 0..count {
                let a = u128::from_be_bytes(r.take(16)?.try_into().unwrap());
                let b = u128::from_be_bytes(r.take(16)?.try_into().unwrap());
                if a > b || v.last().is_some_and(|&(_, previous)| previous >= a) {
                    return Err(invalid("invalid MRS IP ranges"));
                }
                v.push((a, b));
            }
            Resource::Addresses(v, false)
        }
        _ => return Err(invalid("MRS behavior mismatch")),
    };
    if !r.0.is_empty() {
        return Err(invalid("trailing MRS payload"));
    }
    Ok(item)
}
