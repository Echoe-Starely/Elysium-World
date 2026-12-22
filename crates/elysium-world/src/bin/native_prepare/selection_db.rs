use std::collections::{BTreeMap, HashSet};
use std::io;

// Read the selected bucket from a *closed*, immutable copy of the previous
// release's little-endian bbolt v2 database. Check its committed metadata,
// ranges and element offsets before interpreting any data.
fn bad() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid saved selection database",
    )
}
fn take(b: &[u8], p: usize, n: usize) -> io::Result<&[u8]> {
    b.get(p..p.checked_add(n).ok_or_else(bad)?).ok_or_else(bad)
}
fn n16(b: &[u8], p: usize) -> io::Result<u16> {
    Ok(u16::from_le_bytes(take(b, p, 2)?.try_into().unwrap()))
}
fn n32(b: &[u8], p: usize) -> io::Result<u32> {
    Ok(u32::from_le_bytes(take(b, p, 4)?.try_into().unwrap()))
}
fn n64(b: &[u8], p: usize) -> io::Result<u64> {
    Ok(u64::from_le_bytes(take(b, p, 8)?.try_into().unwrap()))
}
fn meta(file: &[u8], size: usize, no: usize) -> Option<(u64, u64, u64)> {
    let p = file.get(no * size..no * size + 80)?;
    if n64(p, 0).ok()? != no as u64
        || n16(p, 8).ok()? != 4
        || n32(p, 16).ok()? != 0xed0cdaed
        || n32(p, 20).ok()? != 2
        || n32(p, 24).ok()? != size as u32
    {
        return None;
    }
    let checksum = p[16..72].iter().fold(14695981039346656037u64, |v, x| {
        (v ^ *x as u64).wrapping_mul(1099511628211)
    });
    let tx = n64(p, 64).ok()?;
    let root = n64(p, 32).ok()?;
    let end = n64(p, 56).ok()?;
    (checksum == n64(p, 72).ok()?
        && tx % 2 == no as u64
        && root >= 2
        && root < end
        && end <= (file.len() / size) as u64)
        .then_some((tx, root, end))
}
struct Tree<'a> {
    file: &'a [u8],
    size: usize,
    end: u64,
    pages: HashSet<u64>,
}
impl<'a> Tree<'a> {
    fn page(&mut self, id: u64) -> io::Result<&'a [u8]> {
        if id < 2 || id >= self.end || !self.pages.insert(id) {
            return Err(bad());
        }
        let pos = id as usize * self.size;
        if n64(self.file, pos)? != id {
            return Err(bad());
        }
        let pages = usize::try_from(n32(self.file, pos + 12)?).map_err(|_| bad())? + 1;
        if pages as u64 > self.end - id {
            return Err(bad());
        }
        take(
            self.file,
            pos,
            pages.checked_mul(self.size).ok_or_else(bad)?,
        )
    }
    fn visit(
        &mut self,
        page: &'a [u8],
        depth: u8,
        f: &mut impl FnMut(u32, &'a [u8], &'a [u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let count = n16(page, 10)? as usize;
        if depth > 32 || 16 + count * 16 > page.len() {
            return Err(bad());
        }
        for i in 0..count {
            let p = 16 + i * 16;
            match n16(page, 8)? {
                1 => {
                    let child = self.page(n64(page, p + 8)?)?;
                    self.visit(child, depth + 1, f)?;
                }
                2 => {
                    let start = p.checked_add(n32(page, p + 4)? as usize).ok_or_else(bad)?;
                    if start < 16 + count * 16 {
                        return Err(bad());
                    }
                    let key = take(page, start, n32(page, p + 8)? as usize)?;
                    f(
                        n32(page, p)?,
                        key,
                        take(page, start + key.len(), n32(page, p + 12)? as usize)?,
                    )?;
                }
                _ => return Err(bad()),
            }
        }
        Ok(())
    }
}
pub(super) fn selections(file: &[u8]) -> io::Result<BTreeMap<String, String>> {
    let (size, (_, root, end)) = (10..=16)
        .flat_map(|bits| {
            let size = 1 << bits;
            (0..2).filter_map(move |n| meta(file, size, n).map(|m| (size, m)))
        })
        .max_by_key(|(_, m)| m.0)
        .ok_or_else(bad)?;
    let mut tree = Tree {
        file,
        size,
        end,
        pages: HashSet::new(),
    };
    let root = tree.page(root)?;
    let mut selected = None;
    tree.visit(root, 0, &mut |flag, key, value| {
        if key == b"selected" && (flag != 1 || selected.replace(value).is_some()) {
            return Err(bad());
        }
        Ok(())
    })?;
    let mut out = BTreeMap::new();
    if let Some(bucket) = selected {
        let child = n64(bucket, 0)?;
        let p = if child == 0 {
            bucket.get(16..).ok_or_else(bad)?
        } else {
            tree.page(child)?
        };
        tree.visit(p, 0, &mut |flag, k, v| {
            if flag != 0 || out.len() >= 1024 || k.len() > 512 || v.len() > 512 {
                return Err(bad());
            }
            let key = std::str::from_utf8(k).map_err(|_| bad())?;
            let val = std::str::from_utf8(v).map_err(|_| bad())?;
            if key.is_empty() || val.is_empty() || out.insert(key.into(), val.into()).is_some() {
                return Err(bad());
            }
            Ok(())
        })?;
    }
    Ok(out)
}
