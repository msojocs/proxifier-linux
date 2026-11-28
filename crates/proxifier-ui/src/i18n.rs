/// Supported UI languages (Simplified Chinese / English).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Zh,
    En,
}

impl Lang {
    /// Detects default language from system `LANG` / `LC_ALL`, defaulting to Chinese if `zh*`.
    pub fn detect() -> Self {
        let env_lang = std::env::var("LC_ALL")
            .or_else(|_| std::env::var("LANG"))
            .unwrap_or_default()
            .to_ascii_lowercase();
        if env_lang.starts_with("zh") {
            Self::Zh
        } else {
            Self::En
        }
    }

    pub fn toggle(self) -> Self {
        match self {
            Self::Zh => Self::En,
            Self::En => Self::Zh,
        }
    }

    #[inline]
    pub fn t<'a>(self, zh: &'a str, en: &'a str) -> &'a str {
        match self {
            Self::Zh => zh,
            Self::En => en,
        }
    }

    pub fn badge(self) -> &'static str {
        match self {
            Self::Zh => "中 / EN",
            Self::En => "EN / 中",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switches_language_and_returns_localized_strings() {
        let lang = Lang::Zh;
        assert_eq!(lang.t("设置", "Settings"), "设置");
        let en = lang.toggle();
        assert_eq!(en, Lang::En);
        assert_eq!(en.t("设置", "Settings"), "Settings");
    }
}
