use serde::{Deserialize, Deserializer, Serialize, de};
use std::fmt;

const MIB: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct CapacityConfig {
    tcp: Option<usize>,
    udp: Option<usize>,
    udp_per_listener: Option<usize>,
}

impl<'de> Deserialize<'de> for CapacityConfig {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        struct Fields;
        impl<'de> de::Visitor<'de> for Fields {
            type Value = CapacityConfig;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a flow_capacity object")
            }

            fn visit_map<A: de::MapAccess<'de>>(
                self,
                mut fields: A,
            ) -> Result<Self::Value, A::Error> {
                let mut config = CapacityConfig::default();
                while let Some(key) = fields.next_key::<String>()? {
                    let slot = match key.as_str() {
                        "tcp" => &mut config.tcp,
                        "udp" => &mut config.udp,
                        "udp_per_listener" => &mut config.udp_per_listener,
                        _ => {
                            return Err(de::Error::unknown_field(
                                &key,
                                &["tcp", "udp", "udp_per_listener"],
                            ));
                        }
                    };
                    let n = fields.next_value::<usize>()?;
                    if slot.is_some() || !(8..=65_536).contains(&n) {
                        return Err(de::Error::custom(
                            "flow capacity requires a unique integer in 8..=65536",
                        ));
                    }
                    *slot = Some(n);
                }
                Ok(config)
            }
        }
        input.deserialize_map(Fields)
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FlowCapacity {
    pub tcp: usize,
    pub udp: usize,
    pub udp_per_listener: usize,
    tcp_source: &'static str,
    udp_source: &'static str,
    udp_per_listener_source: &'static str,
    memory_tier: &'static str,
    memory_bytes: Option<u64>,
}

impl CapacityConfig {
    pub fn resolve(self) -> FlowCapacity {
        #[cfg(target_os = "linux")]
        let (host, limit) = linux::memory();
        #[cfg(not(target_os = "linux"))]
        let (host, limit) = (None, None);
        self.for_memory(host, limit)
    }

    fn for_memory(self, host: Option<u64>, limit: Option<u64>) -> FlowCapacity {
        // A small cgroup ceiling is sufficient to select the small tier. With
        // unknown physical memory, a generous ceiling cannot establish headroom.
        let memory_bytes = match host {
            Some(bytes) => Some(limit.map_or(bytes, |cap| bytes.min(cap))),
            None => limit.filter(|&bytes| bytes < 512 * MIB),
        };
        let (memory_tier, total, per_listener) = match memory_bytes {
            Some(n) if n < 512 * MIB => ("small", 256, 128),
            Some(n) if n >= 2048 * MIB => ("large", 8192, 4096),
            Some(_) => ("medium", 2048, 1024),
            None => ("unknown", 256, 128),
        };
        FlowCapacity {
            tcp: self.tcp.unwrap_or(total),
            udp: self.udp.unwrap_or(total),
            udp_per_listener: self.udp_per_listener.unwrap_or(per_listener),
            tcp_source: if self.tcp.is_some() {
                "configured"
            } else {
                "automatic"
            },
            udp_source: if self.udp.is_some() { "configured" } else { "automatic" },
            udp_per_listener_source: if self.udp_per_listener.is_some() {
                "configured"
            } else {
                "automatic"
            },
            memory_tier,
            memory_bytes,
        }
    }
}

// Growing the process descriptor table during accept/connect can stall other
// workers. Ask Linux for space once, without changing the file limit, binding
// extra listeners or keeping a block of descriptors open.
#[cfg(target_os = "linux")]
impl FlowCapacity {
    fn tcp_table_slots(&self, limit: libc::rlim_t) -> usize {
        // A typical forwarded TCP flow owns two sockets. Allow room for the
        // control and DNS sockets, and cap the hint even for custom capacities.
        let desired = (self.tcp * 2 + 64).min(16 * 1024);
        desired.min(usize::try_from(limit).unwrap_or(usize::MAX))
    }

    pub fn prepare_tcp_table(&self, listener: &impl std::os::fd::AsFd) {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

        let mut limits = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: limits points to a writable rlimit for this call.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limits) } != 0 {
            return;
        }
        let slots = self.tcp_table_slots(limits.rlim_cur);
        if slots <= 64 {
            return;
        }
        // SAFETY: the listener stays borrowed throughout the call. F_DUPFD_CLOEXEC
        // selects a free descriptor without replacing an existing one.
        let fd = unsafe {
            libc::fcntl(
                listener.as_fd().as_raw_fd(),
                libc::F_DUPFD_CLOEXEC,
                (slots - 1) as libc::c_int,
            )
        };
        if fd >= 0 {
            // SAFETY: fcntl returned a newly owned duplicate. Dropping only
            // this duplicate leaves the original listener ready for accept.
            drop(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        // If duplication was denied, normal on-demand growth still works.
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::fs;
    use std::path::{Component, Path, PathBuf};

    pub(super) fn memory() -> (Option<u64>, Option<u64>) {
        let host = fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|s| mem_total(&s));
        let limit = fs::read_to_string("/proc/self/cgroup")
            .ok()
            .and_then(|groups| {
                let mounts = fs::read_to_string("/proc/self/mountinfo").ok()?;
                cgroup_limit(&groups, &mounts, |path| fs::read_to_string(path).ok())
            });
        (host, limit)
    }

    pub(super) fn mem_total(info: &str) -> Option<u64> {
        let mut fields = info
            .lines()
            .find_map(|line| line.strip_prefix("MemTotal:"))?
            .split_whitespace();
        let kib: u64 = fields.next()?.parse().ok()?;
        (kib != 0 && fields.next() == Some("kB")).then(|| kib.checked_mul(1024))?
    }

    // mountinfo escapes spaces, tabs, newlines and backslashes in mount paths.
    fn mount_path(field: &str) -> PathBuf {
        PathBuf::from(
            field
                .replace("\\040", " ")
                .replace("\\011", "\t")
                .replace("\\012", "\n")
                .replace("\\134", "\\"),
        )
    }

    pub(super) fn cgroup_limit(
        groups: &str,
        mounts: &str,
        read: impl Fn(&Path) -> Option<String>,
    ) -> Option<u64> {
        let mut lowest: Option<u64> = None;
        for membership in groups.lines() {
            let mut fields = membership.splitn(3, ':');
            let (Some(id), Some(controllers), Some(group)) =
                (fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            let v2 = id == "0" && controllers.is_empty();
            if !v2 && !controllers.split(',').any(|c| c == "memory") {
                continue;
            }
            let group = Path::new(group);
            if !group.is_absolute() || group.components().any(|c| c == Component::ParentDir) {
                continue;
            }
            for line in mounts.lines() {
                let Some((left, right)) = line.split_once(" - ") else {
                    continue;
                };
                let mut fs_fields = right.split_whitespace();
                let file = match (v2, fs_fields.next()) {
                    (true, Some("cgroup2")) => "memory.max",
                    (false, Some("cgroup"))
                        if fs_fields
                            .nth(1)
                            .is_some_and(|opts| opts.split(',').any(|c| c == "memory")) =>
                    {
                        "memory.limit_in_bytes"
                    }
                    _ => continue,
                };
                let mut mount = left.split_whitespace().skip(3);
                let (Some(root), Some(point)) = (mount.next(), mount.next()) else {
                    continue;
                };
                let root = mount_path(root);
                let point = mount_path(point);
                // A cgroup namespace may report membership relative to its own root.
                let relative = group
                    .strip_prefix(&root)
                    .unwrap_or_else(|_| group.strip_prefix("/").unwrap());
                let mut current = point.join(relative);
                loop {
                    if let Some(n) =
                        read(&current.join(file)).and_then(|s| s.trim().parse::<u64>().ok())
                    {
                        lowest = Some(lowest.map_or(n, |old| old.min(n)));
                    }
                    if current == point || !current.pop() {
                        break;
                    }
                }
            }
        }
        lowest
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[cfg(target_os = "linux")]
    #[test]
    fn descriptor_hint_respects_tcp_capacity_and_soft_limit() {
        let small = CapacityConfig::default().for_memory(None, None);
        let max = CapacityConfig {
            tcp: Some(65_536),
            ..Default::default()
        }
        .for_memory(None, None);
        assert_eq!(small.tcp_table_slots(libc::RLIM_INFINITY), 576);
        assert_eq!(small.tcp_table_slots(32), 32);
        assert_eq!(max.tcp_table_slots(1_024), 1_024);
        assert_eq!(max.tcp_table_slots(libc::RLIM_INFINITY), 16_384);
    }

    #[test]
    fn memory_tiers_and_config_sources_are_independent() {
        let auto = CapacityConfig::default();
        for (host, limit, bytes, tier, tcp, udp) in [
            (Some(512 * MIB - 1), None, Some(512 * MIB - 1), "small", 256, 128),
            (
                Some(512 * MIB),
                None,
                Some(512 * MIB),
                "medium",
                2048,
                1024,
            ),
            (
                Some(2048 * MIB - 1),
                None,
                Some(2048 * MIB - 1),
                "medium",
                2048,
                1024,
            ),
            (
                Some(2048 * MIB),
                None,
                Some(2048 * MIB),
                "large",
                8192,
                4096,
            ),
            (
                Some(4096 * MIB),
                Some(192 * MIB),
                Some(192 * MIB),
                "small",
                256,
                128,
            ),
            (None, Some(128 * MIB), Some(128 * MIB), "small", 256, 128),
            (None, Some(4096 * MIB), None, "unknown", 256, 128),
            (None, None, None, "unknown", 256, 128),
        ] {
            let actual = auto.for_memory(host, limit);
            assert_eq!(
                json!(actual),
                json!({
                    "tcp":tcp,"udp":tcp,"udpPerListener":udp,"tcpSource":"automatic","udpSource":"automatic","udpPerListenerSource":"automatic",
                    "memoryTier":tier,"memoryBytes":bytes
                })
            );
        }
        for (cfg, limits, sources) in [
            (json!({"tcp":8}), [8,256,128], ["configured","automatic","automatic"]),
            (json!({"udp":27}), [256,27,128], ["automatic","configured","automatic"]),
            (json!({"udp_per_listener":65536}), [256,256,65536], ["automatic","automatic","configured"]),
            (json!({"tcp":611,"udp":8,"udp_per_listener":129}), [611,8,129], ["configured";3]),
        ] {
            let cfg: CapacityConfig = serde_json::from_value(cfg).unwrap();
            let actual = cfg.for_memory(Some(128 * MIB), None);
            assert_eq!([actual.tcp, actual.udp, actual.udp_per_listener], limits);
            assert_eq!([actual.tcp_source, actual.udp_source, actual.udp_per_listener_source], sources);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_accounts_for_parent_and_delegated_memory_cgroups() {
        use std::path::Path;
        assert_eq!(
            linux::mem_total("X: 1\nMemTotal:  256000 kB\n"),
            Some(256000 * 1024)
        );
        for malformed in [
            "",
            "MemTotal: 0 kB",
            "MemTotal: 1024 MB",
            "MemTotal: 18446744073709551615 kB",
        ] {
            assert_eq!(linux::mem_total(malformed), None);
        }
        let mounts = "1 0 0:28 /slice /uni rw - cgroup2 cgroup rw\n2 0 0:29 / /mem rw - cgroup cgroup rw,memory\n3 0 0:30 / /cpu rw - cgroup cgroup rw,cpu";
        let files = |p: &Path| match p.to_str()? {
            "/uni/work/leaf/memory.max" => Some("max\n".to_owned()),
            "/uni/work/memory.max" => Some("100\n".to_owned()),
            "/uni/memory.max" => Some("400\n".to_owned()),
            "/mem/leaf/memory.limit_in_bytes" => Some("800".to_owned()),
            "/mem/memory.limit_in_bytes" => Some("200".to_owned()),
            _ => None,
        };
        assert_eq!(
            linux::cgroup_limit("0::/slice/work/leaf", mounts, files),
            Some(100)
        );
        assert_eq!(
            linux::cgroup_limit("0::/work/leaf", mounts, files),
            Some(100)
        );
        assert_eq!(linux::cgroup_limit("0::/", mounts, files), Some(400));
        assert_eq!(
            linux::cgroup_limit("2:memory:/leaf", mounts, files),
            Some(200)
        );
        assert_eq!(
            linux::cgroup_limit("2:memory:/leaf\n0::/slice/work/leaf", mounts, files),
            Some(100)
        );
        assert_eq!(linux::cgroup_limit("2:cpu:/leaf", mounts, files), None);
    }
}
