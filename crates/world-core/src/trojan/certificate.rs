// Both rustls backends use the same trust anchors, pinning policy and signature checks.
// The QUIC fork uses shaped-rustls types. Tokio TLS uses upstream rustls.
include!("certificate/engine.rs");
mod quic {
    use super::Policy;
    use hy_rustls as rustls;
    include!("certificate/engine.rs");
}
#[cfg(test)]
mod tests;

#[derive(Debug, Clone, Copy)]
pub(crate) enum Policy {
    Strict,
    Skip,
    Fingerprint([u8; 32]),
}

impl Policy {
    pub(crate) fn from_options(
        skip: bool,
        ca: Option<&str>,
        fingerprint: Option<&str>,
    ) -> Option<Self> {
        let Some(text) = fingerprint else {
            return Some(if skip && ca.is_none() {
                Self::Skip
            } else {
                Self::Strict
            });
        };
        let mut digest = [0u8; 32];
        let bytes = text.as_bytes();
        let stride = match bytes.len() {
            64 => 2,
            95 => 3,
            _ => return None,
        };
        for (i, pair) in bytes.chunks(stride).enumerate() {
            if pair.len() == 3 && pair[2] != b':' {
                return None;
            }
            if !pair[..2].iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            digest[i] = u8::from_str_radix(std::str::from_utf8(&pair[..2]).ok()?, 16).ok()?;
        }
        Some(Self::Fingerprint(digest))
    }

    pub(crate) fn client_config(self, ca: Option<&str>) -> io::Result<ClientConfig> {
        build(self, ca)
    }

    pub(crate) fn quic_config(self, ca: Option<&str>) -> io::Result<hy_rustls::ClientConfig> {
        quic::build(self, ca)
    }
}
