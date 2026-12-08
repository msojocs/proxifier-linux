//! Light/dark mode and accent color, remembered across launches in
//! `$XDG_CONFIG_HOME/proxifier-ui/appearance.json`.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use gpui_kit::component::{ColorName, Theme, ThemeMode};
use gpui_kit::{white, App, Global, Hsla};
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::i18n::Lang;

const APPEARANCE_FILENAME: &str = "appearance.json";

/// Accent colors offered on the settings page. `Default` keeps the built-in
/// neutral (black / white) theme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Accent {
    #[default]
    Default,
    Blue,
    Violet,
    Green,
    Teal,
    Orange,
    Rose,
}

impl Accent {
    pub const ALL: [Accent; 7] = [
        Accent::Default,
        Accent::Blue,
        Accent::Violet,
        Accent::Green,
        Accent::Teal,
        Accent::Orange,
        Accent::Rose,
    ];

    fn color(self) -> Option<ColorName> {
        match self {
            Accent::Default => None,
            Accent::Blue => Some(ColorName::Blue),
            Accent::Violet => Some(ColorName::Violet),
            Accent::Green => Some(ColorName::Green),
            Accent::Teal => Some(ColorName::Teal),
            Accent::Orange => Some(ColorName::Orange),
            Accent::Rose => Some(ColorName::Rose),
        }
    }

    pub fn label(self, lang: Lang) -> &'static str {
        match self {
            Accent::Default => lang.t("默认", "Default"),
            Accent::Blue => lang.t("蓝", "Blue"),
            Accent::Violet => lang.t("紫", "Violet"),
            Accent::Green => lang.t("绿", "Green"),
            Accent::Teal => lang.t("青", "Teal"),
            Accent::Orange => lang.t("橙", "Orange"),
            Accent::Rose => lang.t("玫红", "Rose"),
        }
    }

    /// The primary color this accent gives buttons and switches, shown as its
    /// swatch on the settings page.
    pub fn swatch(self, dark: bool) -> Hsla {
        match self.color() {
            Some(color) => color.scale(600),
            None => ColorName::Neutral.scale(if dark { 50 } else { 900 }),
        }
    }

    /// Recolors the emphasis colors of the theme's current mode. Shade 600
    /// carries white text in both modes, so primary buttons keep one color.
    fn tint(self, theme: &mut Theme) {
        let Some(color) = self.color() else {
            return;
        };
        let dark = theme.is_dark();
        theme.primary = color.scale(600);
        theme.primary_hover = color.scale(if dark { 500 } else { 700 });
        theme.primary_active = color.scale(if dark { 700 } else { 800 });
        theme.primary_foreground = white();
        // Derived from `primary` only when a theme loads, so set alongside.
        theme.button_primary = theme.primary;
        theme.button_primary_hover = theme.primary_hover;
        theme.button_primary_active = theme.primary_active;
        theme.button_primary_foreground = white();
        theme.ring = color.scale(500);
        theme.progress_bar = color.scale(600);
        theme.slider_bar = color.scale(600);
        // Sidebar selection: a translucent wash of the accent with accent-
        // tinted text, and a solid indicator bar.
        theme.sidebar_accent = color.scale(500).opacity(if dark { 0.2 } else { 0.14 });
        theme.sidebar_accent_foreground = color.scale(if dark { 300 } else { 700 });
        theme.sidebar_primary = color.scale(if dark { 500 } else { 600 });
        theme.sidebar_primary_foreground = white();
    }
}

/// The app's theme choice. Also held as a gpui global: the theme itself does
/// not record which accent was applied, and the main window is rebuilt from
/// scratch whenever it is reopened from the tray.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Appearance {
    pub mode: ThemeMode,
    pub accent: Accent,
}

impl Default for Appearance {
    fn default() -> Self {
        Self {
            mode: ThemeMode::Dark,
            accent: Accent::Default,
        }
    }
}

impl Global for Appearance {}

impl Appearance {
    /// The appearance currently applied to the app.
    pub fn global(cx: &App) -> Self {
        cx.try_global::<Self>().copied().unwrap_or_default()
    }

    pub fn is_dark(self) -> bool {
        self.mode.is_dark()
    }

    /// The saved appearance, or the default (dark, neutral) when nothing has
    /// been saved yet or the file cannot be read.
    pub fn load() -> Self {
        match appearance_path() {
            Ok(path) => Self::load_from(&path),
            Err(err) => {
                warn!("cannot locate saved appearance: {err}");
                Self::default()
            }
        }
    }

    fn load_from(path: &Path) -> Self {
        let content = match fs::read_to_string(path) {
            Ok(content) => content,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Self::default(),
            Err(err) => {
                warn!("cannot read {}: {err}", path.display());
                return Self::default();
            }
        };
        serde_json::from_str(&content).unwrap_or_else(|err| {
            warn!("ignoring malformed {}: {err}", path.display());
            Self::default()
        })
    }

    /// Makes this the app's appearance and repaints every window with it.
    pub fn apply(self, cx: &mut App) {
        cx.set_global(self);
        // Loading the mode's theme resets every color, so the accent goes on
        // after it.
        Theme::change(self.mode, None, cx);
        if self.accent != Accent::Default {
            Theme::update(cx, |theme| self.accent.tint(theme));
        }
    }

    /// Applies this appearance and remembers it for the next launch. The
    /// appearance is applied even when saving fails.
    pub fn apply_and_save(self, cx: &mut App) -> io::Result<()> {
        self.apply(cx);
        self.save_to(&appearance_path()?)
    }

    fn save_to(self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let content = serde_json::to_string_pretty(&self).map_err(io::Error::other)?;
        fs::write(path, content)
    }
}

fn appearance_path() -> io::Result<PathBuf> {
    Ok(crate::autostart::config_home()?
        .join("proxifier-ui")
        .join(APPEARANCE_FILENAME))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path() -> (PathBuf, PathBuf) {
        let unique = format!(
            "proxifier-appearance-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(unique);
        let path = dir.join("proxifier-ui").join(APPEARANCE_FILENAME);
        (dir, path)
    }

    #[test]
    fn saved_appearance_round_trips() {
        let (dir, path) = temp_path();
        assert_eq!(Appearance::load_from(&path), Appearance::default());

        let appearance = Appearance {
            mode: ThemeMode::Light,
            accent: Accent::Teal,
        };
        appearance.save_to(&path).unwrap();
        assert_eq!(Appearance::load_from(&path), appearance);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_fields_fall_back_and_malformed_files_are_ignored() {
        let (dir, path) = temp_path();
        fs::create_dir_all(path.parent().unwrap()).unwrap();

        fs::write(&path, r#"{"accent":"rose"}"#).unwrap();
        let appearance = Appearance::load_from(&path);
        assert_eq!(appearance.mode, ThemeMode::Dark);
        assert_eq!(appearance.accent, Accent::Rose);

        fs::write(&path, r#"{"mode":"light","accent":"chartreuse"}"#).unwrap();
        assert_eq!(Appearance::load_from(&path), Appearance::default());

        let _ = fs::remove_dir_all(&dir);
    }
}
