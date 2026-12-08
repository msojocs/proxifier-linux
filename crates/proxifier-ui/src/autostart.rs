use std::fs;
use std::io;
use std::path::{Path, PathBuf};

const AUTOSTART_FILENAME: &str = "proxifier-ui.desktop";

/// Returns the XDG config directory (`$XDG_CONFIG_HOME` or `$HOME/.config`).
pub fn config_home() -> io::Result<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        let p = PathBuf::from(xdg);
        if p.is_absolute() {
            return Ok(p);
        }
    }

    let home = std::env::var_os("HOME").filter(|h| !h.is_empty()).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "neither XDG_CONFIG_HOME nor HOME is set",
        )
    })?;
    Ok(PathBuf::from(home).join(".config"))
}

/// Returns the XDG autostart directory (`$XDG_CONFIG_HOME/autostart` or `$HOME/.config/autostart`).
pub fn autostart_dir() -> io::Result<PathBuf> {
    Ok(config_home()?.join("autostart"))
}

/// Returns the full path to `~/.config/autostart/proxifier-ui.desktop`.
pub fn autostart_entry_path() -> io::Result<PathBuf> {
    Ok(autostart_dir()?.join(AUTOSTART_FILENAME))
}

/// Checks whether XDG autostart is currently enabled for `proxifier-ui`.
pub fn is_enabled() -> bool {
    let Ok(path) = autostart_entry_path() else {
        return false;
    };
    is_enabled_at(&path)
}

fn is_enabled_at(path: &Path) -> bool {
    let Ok(content) = fs::read_to_string(path) else {
        return false;
    };
    let mut hidden = false;
    let mut gnome_enabled = true;
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("Hidden=") {
            hidden = val.trim().eq_ignore_ascii_case("true");
        } else if let Some(val) = trimmed.strip_prefix("X-GNOME-Autostart-enabled=") {
            gnome_enabled = !val.trim().eq_ignore_ascii_case("false");
        }
    }
    !hidden && gnome_enabled
}

/// Enables or disables XDG autostart for `proxifier-ui`.
///
/// When enabled, writes `~/.config/autostart/proxifier-ui.desktop` with `--silent`
/// so the client starts silently in the system tray without opening the main window.
pub fn set_enabled(enabled: bool, socket_path: &str) -> io::Result<()> {
    let path = autostart_entry_path()?;
    if enabled {
        let exe = std::env::current_exe()?;
        set_enabled_at(&path, true, &exe, socket_path)
    } else {
        set_enabled_at(&path, false, Path::new(""), socket_path)
    }
}

fn set_enabled_at(path: &Path, enabled: bool, exe: &Path, socket_path: &str) -> io::Result<()> {
    if !enabled {
        match fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(err),
        }
    }

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let content = build_desktop_entry(exe, socket_path);
    fs::write(path, content)
}

/// Escapes a single argument for a Freedesktop `.desktop` `Exec=` key.
///
/// Per the Desktop Entry Specification:
/// - `%` must be doubled (`%%`) to prevent field-code expansion.
/// - Arguments containing spaces or reserved characters must be double-quoted,
///   with `"`, `` ` ``, `$`, and `\` escaped with a leading `\`.
fn escape_desktop_exec_arg(arg: &str) -> String {
    let percent_escaped = arg.replace('%', "%%");
    let needs_quoting = percent_escaped.is_empty()
        || percent_escaped.chars().any(|c| {
            c.is_whitespace()
                || matches!(
                    c,
                    '"' | '\'' | '\\' | '`' | '$' | '>' | '<' | '~' | '|' | '&' | ';' | '*' | '?' | '#' | '(' | ')'
                )
        });
    if !needs_quoting {
        return percent_escaped;
    }

    let mut out = String::with_capacity(percent_escaped.len() + 2);
    out.push('"');
    for ch in percent_escaped.chars() {
        if matches!(ch, '"' | '`' | '$' | '\\') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

fn build_desktop_entry(exe: &Path, socket_path: &str) -> String {
    let exe_arg = escape_desktop_exec_arg(&exe.to_string_lossy());
    let sock = socket_path.trim();
    let exec_line = if sock.is_empty() {
        format!("{exe_arg} --silent")
    } else {
        format!("{exe_arg} --socket {} --silent", escape_desktop_exec_arg(sock))
    };

    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=Proxifier for Linux\n\
         GenericName=Transparent Proxy Client\n\
         Comment=Native Linux transparent proxy client and traffic controller\n\
         Exec={exec_line}\n\
         Icon=proxifier-linux\n\
         StartupWMClass=proxifier-ui\n\
         Terminal=false\n\
         Categories=Network;System;Monitor;\n\
         StartupNotify=false\n\
         X-GNOME-Autostart-enabled=true\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_exec_arg_handles_plain_and_special_paths() {
        assert_eq!(escape_desktop_exec_arg("/usr/bin/proxifier-ui"), "/usr/bin/proxifier-ui");
        assert_eq!(
            escape_desktop_exec_arg("/opt/My Apps/proxifier-ui"),
            "\"/opt/My Apps/proxifier-ui\""
        );
        assert_eq!(
            escape_desktop_exec_arg("/tmp/a$b\"c%d"),
            "\"/tmp/a\\$b\\\"c%%d\""
        );
    }

    #[test]
    fn build_desktop_entry_includes_silent_flag_and_disables_startup_notify() {
        let entry = build_desktop_entry(
            Path::new("/usr/bin/proxifier-ui"),
            "/run/proxifier/daemon.sock",
        );
        assert!(entry.contains("Exec=/usr/bin/proxifier-ui --socket /run/proxifier/daemon.sock --silent\n"));
        assert!(entry.contains("StartupNotify=false\n"));
        assert!(entry.contains("X-GNOME-Autostart-enabled=true\n"));
    }

    #[test]
    fn enable_check_and_disable_roundtrip() {
        let unique = format!(
            "proxifier-autostart-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(unique);
        let path = dir.join(AUTOSTART_FILENAME);

        assert!(!is_enabled_at(&path));

        set_enabled_at(
            &path,
            true,
            Path::new("/usr/bin/proxifier-ui"),
            "/run/proxifier/daemon.sock",
        )
        .unwrap();
        assert!(is_enabled_at(&path));

        // Respect GNOME/XDG disable keys even if file still exists.
        fs::write(&path, "[Desktop Entry]\nHidden=true\n").unwrap();
        assert!(!is_enabled_at(&path));

        fs::write(&path, "[Desktop Entry]\nX-GNOME-Autostart-enabled=false\n").unwrap();
        assert!(!is_enabled_at(&path));

        set_enabled_at(&path, false, Path::new(""), "").unwrap();
        assert!(!path.exists());
        assert!(!is_enabled_at(&path));

        // Disabling again when already absent is a no-op.
        set_enabled_at(&path, false, Path::new(""), "").unwrap();

        let _ = fs::remove_dir_all(&dir);
    }
}
