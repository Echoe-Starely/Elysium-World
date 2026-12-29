//! Snell 6 default-mode wire layout. The PSK fixes the salt positions,
//! authenticated prefix lengths and byte interleave for both directions.
//! Padding bytes and write sizes are chosen independently by World.
use blake2::{Blake2b, Digest, digest::consts::U32};
use rand::RngCore;
use zeroize::Zeroize;
const SEED: [u8; 24] = [
    0x8d, 0x41, 0xa7, 0x13, 0x5c, 0xe2, 0x09, 0xbb, 0x70, 0x2f, 0xd6, 0x94, 0x33, 0x18, 0xc0, 0x6e,
    0x4a, 0x91, 0x25, 0xfd, 0xb8, 0x03, 0x77, 0xac,
];
const STEP: u64 = 0x9e3779b97f4a7c15;
fn mix(n: u64) -> u64 {
    let n = (n ^ (n >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    let n = (n ^ (n >> 27)).wrapping_mul(0x94d049bb133111eb);
    n ^ (n >> 31)
}
fn field(ns: u64, label: u64, x: usize, y: usize) -> usize {
    let a = (x as u64)
        .wrapping_mul(0xe7037ed1a0b428db)
        .wrapping_add(0x8f3907f7b2b80c35);
    let b = (y as u64)
        .wrapping_mul(0x589965cc75374cc3)
        .wrapping_add(0x33a213ec50ffe2e9);
    let v = mix(ns ^ label.wrapping_mul(STEP) ^ a ^ b);
    (v ^ (v >> 32)) as u32 as usize
}

pub(super) struct Profile {
    salt_len: usize,
    slots: [(usize, u8); 16],
    prefix: u64,
    min: usize,
    range: usize,
    layout: u64,
    mode: usize,
    rounds: usize,
    stride: usize,
    block: usize,
    offset: usize,
}
impl Profile {
    pub fn new(psk: &[u8]) -> Self {
        let mut digest = Blake2b::<U32>::new()
            .chain_update(SEED)
            .chain_update(psk)
            .finalize();
        let word = |i: usize| u64::from_le_bytes(digest[i..i + 8].try_into().unwrap());
        let root = word(0)
            ^ word(8).wrapping_add(STEP)
            ^ word(16).rotate_left(17)
            ^ word(24).rotate_right(11);
        digest.as_mut_slice().zeroize();
        let namespace = |id: u64, seed: u64| {
            mix(root ^ id.wrapping_mul(0xd6e8feb86659fd93) ^ seed.wrapping_add(0xa0761d6478bd642f))
        };
        let prefix = namespace(0, 0x5d9217c083e64ab9);
        let salt = namespace(3, 0x3e8a91b52740f6cd);
        let layout = namespace(16, 0xc9f4260b7d1e835a);
        let bounds = |domain, min, max| {
            let low = min + field(prefix, 14, 0, domain) % (max - min + 1);
            let span = (16 + field(prefix, 15, 0, domain) % 145).min(128 - low);
            (low, span + 1)
        };
        let (base, span) = bounds(0x7053, 16usize, 96usize);
        let salt_len = 16 + base + field(prefix, 33, 0, 0x7053) % span;
        let mut positions: Vec<_> = (0..salt_len).collect();
        for round in 0..1 + field(layout, 17, 0, 0x51a7) % 4 {
            for i in 0..salt_len {
                let index = field(salt, 3, 0x51a7 + round, i) % (salt_len - i);
                positions.swap(i, i + index);
            }
        }
        let step = (17 + field(layout, 18, 0, 0x51a7) % 235) as u8;
        let slots = std::array::from_fn(|i| {
            (
                positions[i],
                (i as u8).wrapping_mul(step) ^ field(salt, 2, 0x51a7, i) as u8,
            )
        });
        let (min, range) = bounds(0, 8, 80);
        let choice = |label| field(layout, label, 0, 0);
        Self {
            salt_len,
            slots,
            prefix,
            min,
            range,
            layout,
            mode: choice(16) % 3,
            rounds: 1 + choice(17) % 3,
            stride: 2 + choice(18) % 12,
            block: 8 + choice(20) % 57,
            offset: choice(19) % 16,
        }
    }
    pub fn prefix_len(&self, seq: usize) -> usize {
        self.min + field(self.prefix, 33, seq, 0) % self.range
    }
    pub fn salt_len(&self) -> usize {
        self.salt_len
    }
    pub fn pack(&self, salt: [u8; 16]) -> Vec<u8> {
        let mut encoded = vec![0; self.salt_len];
        rand::rng().fill_bytes(&mut encoded);
        for ((i, mask), byte) in self.slots.into_iter().zip(salt) {
            encoded[i] = byte ^ mask
        }
        encoded
    }
    pub fn unpack(&self, b: &[u8]) -> [u8; 16] {
        self.slots.map(|(i, mask)| b[i] ^ mask)
    }
    pub fn interleave(&self, seq: usize, pad: &mut [u8], data: &mut [u8]) {
        let limit = pad.len().min(data.len());
        for r in 0..self.rounds {
            if self.mode == 1 {
                let chunks = pad[..limit]
                    .chunks_exact_mut(self.block)
                    .zip(data[..limit].chunks_exact_mut(self.block));
                for (a, b) in chunks.skip(r % 2).step_by(2) {
                    a.swap_with_slice(b)
                }
            } else {
                let stride = self.stride + r;
                let delta = if self.mode == 2 {
                    field(self.layout, 3, seq, r) % stride
                } else {
                    0
                };
                for i in ((self.offset + delta) % stride..limit).step_by(stride) {
                    std::mem::swap(&mut pad[i], &mut data[i])
                }
            }
        }
    }
}
