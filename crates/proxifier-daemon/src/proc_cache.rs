use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct ProcessInfo {
    #[allow(dead_code)]
    pub pid: u32,
    pub comm: String,
    pub exe_path: Option<String>,
    pub cgroup_path: Option<String>,
    pub container_id: Option<String>,
}

impl ProcessInfo {
    /// Returns the best available application name (preferring exe basename over 15-char `comm`).
    pub fn display_name(&self) -> &str {
        if let Some(ref exe) = self.exe_path
            && let Some(base) = Path::new(exe).file_name().and_then(|s| s.to_str())
            && !base.is_empty()
        {
            return base;
        }
        &self.comm
    }
}

struct CachedEntry {
    exe_path: Option<String>,
    cgroup_path: Option<String>,
    container_id: Option<String>,
    fetched_at: Instant,
}

/// Thread-safe TTL cache for `/proc/<pid>/exe` and `/proc/<pid>/cgroup` lookups
/// so process, cgroup, and container attribution avoids repetitive filesystem syscalls.
pub struct ProcCache {
    ttl: Duration,
    max_entries: usize,
    entries: Mutex<HashMap<u32, CachedEntry>>,
}

impl ProcCache {
    pub fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            ttl,
            max_entries,
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub fn resolve(&self, pid: u32, raw_comm: &[u8; 16]) -> ProcessInfo {
        let comm = decode_comm(raw_comm);
        if pid == 0 {
            return ProcessInfo {
                pid,
                comm,
                exe_path: None,
                cgroup_path: None,
                container_id: None,
            };
        }

        let now = Instant::now();
        {
            let map = self.entries.lock().expect("proc cache lock poisoned");
            if let Some(entry) = map.get(&pid)
                && now.duration_since(entry.fetched_at) < self.ttl
            {
                return ProcessInfo {
                    pid,
                    comm,
                    exe_path: entry.exe_path.clone(),
                    cgroup_path: entry.cgroup_path.clone(),
                    container_id: entry.container_id.clone(),
                };
            }
        }

        let exe_path = read_proc_exe(pid);
        let cgroup_path = read_proc_cgroup_v2(pid);
        let container_id = cgroup_path
            .as_deref()
            .and_then(extract_container_id_from_cgroup);

        {
            let mut map = self.entries.lock().expect("proc cache lock poisoned");
            if map.len() >= self.max_entries {
                map.retain(|_, v| now.duration_since(v.fetched_at) < self.ttl);
                if map.len() >= self.max_entries {
                    map.clear();
                }
            }
            map.insert(
                pid,
                CachedEntry {
                    exe_path: exe_path.clone(),
                    cgroup_path: cgroup_path.clone(),
                    container_id: container_id.clone(),
                    fetched_at: now,
                },
            );
        }

        ProcessInfo {
            pid,
            comm,
            exe_path,
            cgroup_path,
            container_id,
        }
    }
}

pub fn decode_comm(raw: &[u8; 16]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

fn read_proc_exe(pid: u32) -> Option<String> {
    let path = format!("/proc/{pid}/exe");
    let resolved = std::fs::read_link(path).ok()?;
    let s = resolved.to_string_lossy();
    // Strip Linux's " (deleted)" suffix if the binary was replaced while running.
    let cleaned = s.strip_suffix(" (deleted)").unwrap_or(&s);
    Some(cleaned.to_string())
}

fn read_proc_cgroup_v2(pid: u32) -> Option<String> {
    let raw = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    parse_cgroup_v2_path(&raw)
}

/// Parses the unified cgroup v2 path (`0::<path>`) from `/proc/<pid>/cgroup` content.
pub fn parse_cgroup_v2_path(content: &str) -> Option<String> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Extracts a container ID from common Linux container runtime cgroup v2 paths
/// (Docker, containerd, CRI-O, Podman, LXC).
pub fn extract_container_id_from_cgroup(cgroup_path: &str) -> Option<String> {
    for segment in cgroup_path.split('/').rev() {
        if segment.is_empty() {
            continue;
        }
        let cleaned = segment.strip_suffix(".scope").unwrap_or(segment);
        for prefix in [
            "docker-",
            "cri-containerd-",
            "crio-",
            "libpod-",
            "lxc.payload.",
        ] {
            if let Some(id) = cleaned.strip_prefix(prefix)
                && !id.is_empty()
            {
                return Some(id.to_string());
            }
        }
        // Fallback: bare 64-char hex container ID directory (e.g. /docker/<64-hex>)
        if cleaned.len() == 64 && cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(cleaned.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_current_process_exe_and_cgroup() {
        let cache = ProcCache::new(Duration::from_secs(5), 256);
        let pid = std::process::id();
        let mut comm = [0u8; 16];
        comm[..4].copy_from_slice(b"test");
        let info = cache.resolve(pid, &comm);
        assert_eq!(info.pid, pid);
        assert!(info.exe_path.is_some());
        assert!(!info.display_name().is_empty());
    }

    #[test]
    fn extracts_container_ids_from_cgroup_v2_paths() {
        assert_eq!(
            parse_cgroup_v2_path("0::/system.slice/docker-deadbeef1234.scope\n").as_deref(),
            Some("/system.slice/docker-deadbeef1234.scope")
        );
        assert_eq!(
            extract_container_id_from_cgroup("/system.slice/docker-deadbeef1234.scope").as_deref(),
            Some("deadbeef1234")
        );
        assert_eq!(
            extract_container_id_from_cgroup(
                "/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-abcdef987654.scope"
            )
            .as_deref(),
            Some("abcdef987654")
        );
        assert_eq!(
            extract_container_id_from_cgroup(
                "/kubepods.slice/kubepods-burstable.slice/cri-containerd-0123456789abcdef.scope"
            )
            .as_deref(),
            Some("0123456789abcdef")
        );
        assert_eq!(
            extract_container_id_from_cgroup("/user.slice/user-1000.slice/session-1.scope"),
            None
        );
    }
}
