use serde_json::Value;
use std::{io, time::Duration};

#[derive(Default, Clone)]
pub(crate) struct Options {
    pub ports: Vec<(u16, u16)>,
    pub interval: (u64, u64),
    pub up: u64,
    pub down: u64,
    pub disable_loss_compensation: bool,
}

fn bad() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid Hysteria2 options")
}
fn string(v: &Value) -> io::Result<String> {
    match v {
        Value::String(s) => Ok(s.trim().to_owned()),
        Value::Number(n) => Ok(n.to_string()),
        _ => Err(bad()),
    }
}

fn rate(value: Option<&Value>) -> io::Result<u64> {
    let Some(value) = value else { return Ok(0) };
    let text = string(value)?;
    let i = text
        .find(|ch: char| !ch.is_ascii_digit() && ch != '.')
        .unwrap_or(text.len());
    let speed = text[..i].parse::<f64>().map_err(|_| bad())?;
    let factor: u64 = match text[i..].trim().to_ascii_lowercase().as_str() {
        "bps" | "b" => 1,
        "kbps" | "kb" | "k" => 1_000,
        "" | "mbps" | "mb" | "m" => 1_000_000,
        "gbps" | "gb" | "g" => 1_000_000_000,
        "tbps" | "tb" | "t" => 1_000_000_000_000,
        _ => return Err(bad()),
    };
    let bytes = speed * (factor as f64) / 8.;
    if !bytes.is_finite() || bytes > 1e14 || (speed != 0. && bytes < 1024.) {
        return Err(bad());
    }
    Ok(bytes as u64)
}

impl Options {
    pub fn parse(node: &Value) -> io::Result<Self> {
        let mut out = Self {
            disable_loss_compensation: node
                .get("disable-loss-compensation")
                .map(|v| v.as_bool().ok_or_else(bad))
                .transpose()?
                .unwrap_or_default(),
            up: rate(node.get("up"))?,
            down: rate(node.get("down"))?,
            ..Self::default()
        };
        if let Some(ports) = node.get("ports") {
            let list = string(ports)?;
            for v in list.split([',', '/']) {
                let (start, end) = v.split_once(['-', ':']).unwrap_or((v, v));
                let a = start.trim().parse::<u16>().map_err(|_| bad())?;
                let b = end.trim().parse::<u16>().map_err(|_| bad())?;
                if a == 0 || b < a || out.ports.len() >= 128 {
                    return Err(bad());
                }
                out.ports.push((a, b));
            }
            out.ports.sort_unstable();
            if out.ports.windows(2).any(|w| w[0].1 >= w[1].0) {
                return Err(bad());
            }
        }
        let hop = node
            .get("hop-interval")
            .map(string)
            .transpose()?
            .unwrap_or_else(|| "30".into());
        let (a, b) = hop.split_once('-').unwrap_or((&hop, &hop));
        let secs = |s: &str| {
            let s = s.trim();
            s.strip_suffix('s')
                .unwrap_or(s)
                .parse::<u64>()
                .map_err(|_| bad())
        };
        out.interval = (secs(a)?, secs(b)?);
        if out.interval.0 == 0 || out.interval.0 > out.interval.1 || out.interval.1 > 86400 {
            return Err(bad());
        }
        Ok(out)
    }

    pub(super) fn interval(&self) -> Duration {
        Duration::from_secs(rand::random_range(self.interval.0..=self.interval.1))
    }
    pub(super) fn port(&self, previous: u16) -> u16 {
        let count: u32 = self.ports.iter().map(|&(a, b)| u32::from(b - a) + 1).sum();
        if count == 0 {
            return previous;
        }
        let skip = count > 1 && self.ports.iter().any(|&(a, b)| (a..=b).contains(&previous));
        let mut index = rand::random_range(0..count - u32::from(skip));
        for &(a, b) in &self.ports {
            let exclude = skip && (a..=b).contains(&previous);
            let len = u32::from(b - a) + 1 - u32::from(exclude);
            if index < len {
                let port = a + index as u16;
                return port + u16::from(exclude && port >= previous);
            }
            index -= len;
        }
        unreachable!()
    }
}

#[test]
fn ranges_and_rates_are_bounded() {
    let o = Options::parse(
        &serde_json::json!({"ports":"91,100:100","hop-interval":"2-4","up":"2.5 Mbps","down":5}),
    )
    .unwrap();
    assert_eq!(
        (o.port(91), o.port(100), o.up, o.down),
        (100, 91, 312500, 625000)
    );
    for s in ["0", "99999", "-2", "4-3", "1ss"] {
        assert!(Options::parse(&serde_json::json!({"hop-interval":s})).is_err());
    }
    for s in ["-1", "44MB/hour", "3.1.2", "0.1 bps"] {
        assert!(Options::parse(&serde_json::json!({"up":s})).is_err());
    }
    for s in ["0", "65536", "4-1", "8-11,11-22", "1,"] {
        assert!(Options::parse(&serde_json::json!({"ports":s})).is_err());
    }
}
