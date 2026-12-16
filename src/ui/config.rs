//! `[ui]` in `hedge.toml`: Theme, Farbtiefe, Branding, Dichte.
//!
//! Alle vier Werte sind optional; ohne Abschnitt sieht Hedge aus wie immer.
//! Dieselben Namen gelten für `--theme`/`--color` und für `HEDGE_THEME`/
//! `HEDGE_COLOR`, deshalb parst jede Quelle über [`FromStr`] – mit einer
//! Meldung, die die gültigen Werte nennt.

use std::fmt;
use std::str::FromStr;

use serde::Deserialize;

/// Welches Erscheinungsbild Hedge trägt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThemeId {
    /// Der Standard: dunkle Bühne, Violett, Verlauf in der Wortmarke.
    #[default]
    DoeringNight,
    /// Sunset-Palette, Block-Wortmarke, diagonale Überschriften.
    Signature,
}

impl ThemeId {
    pub const ALL: [ThemeId; 2] = [ThemeId::DoeringNight, ThemeId::Signature];

    /// Der Bezeichner in Config, Umgebung und Kommandozeile.
    pub fn as_str(self) -> &'static str {
        match self {
            ThemeId::DoeringNight => "doering-night",
            ThemeId::Signature => "signature",
        }
    }

    /// Der Name für Menschen.
    pub fn display_name(self) -> &'static str {
        match self {
            ThemeId::DoeringNight => "Doering Night",
            ThemeId::Signature => "Signature",
        }
    }
}

/// Wie viele Farben Hedge benutzen soll.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ColorMode {
    /// Das Terminal entscheidet (`COLORTERM`, `TERM`, Pipe oder nicht).
    #[default]
    Auto,
    Truecolor,
    Ansi256,
    Ansi16,
    Never,
}

impl ColorMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ColorMode::Auto => "auto",
            ColorMode::Truecolor => "truecolor",
            ColorMode::Ansi256 => "ansi256",
            ColorMode::Ansi16 => "ansi16",
            ColorMode::Never => "never",
        }
    }
}

/// Wie viel Luft die Ansichten lassen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Density {
    Compact,
    #[default]
    Comfortable,
}

impl Density {
    pub fn as_str(self) -> &'static str {
        match self {
            Density::Compact => "compact",
            Density::Comfortable => "comfortable",
        }
    }
}

/// Ein Wert, den es nicht gibt – mit dem, was stattdessen geht.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownValue {
    what: &'static str,
    got: String,
    valid: &'static str,
}

impl fmt::Display for UnknownValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "unknown {} {:?} – use one of: {}",
            self.what, self.got, self.valid
        )
    }
}

impl std::error::Error for UnknownValue {}

macro_rules! parse_from_names {
    ($ty:ty, $what:literal, $valid:literal, [$($name:literal => $value:expr),+ $(,)?]) => {
        impl FromStr for $ty {
            type Err = UnknownValue;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s.trim().to_ascii_lowercase().as_str() {
                    $($name => Ok($value),)+
                    _ => Err(UnknownValue {
                        what: $what,
                        got: s.to_owned(),
                        valid: $valid,
                    }),
                }
            }
        }

        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let text = String::deserialize(d)?;
                text.parse().map_err(serde::de::Error::custom)
            }
        }

        impl fmt::Display for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

parse_from_names!(ThemeId, "theme", "doering-night, signature", [
    "doering-night" => ThemeId::DoeringNight,
    "signature" => ThemeId::Signature,
]);
parse_from_names!(ColorMode, "color mode", "auto, truecolor, ansi256, ansi16, never", [
    "auto" => ColorMode::Auto,
    "truecolor" => ColorMode::Truecolor,
    "ansi256" => ColorMode::Ansi256,
    "ansi16" => ColorMode::Ansi16,
    "never" => ColorMode::Never,
]);
parse_from_names!(Density, "density", "compact, comfortable", [
    "compact" => Density::Compact,
    "comfortable" => Density::Comfortable,
]);

/// Der Abschnitt `[ui]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct UiConfig {
    pub theme: ThemeId,
    pub color: ColorMode,
    /// Wortmarke und Slogans zeigen. `false` lässt nur, was etwas sagt.
    pub branding: bool,
    pub density: Density,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            theme: ThemeId::DoeringNight,
            color: ColorMode::Auto,
            branding: true,
            density: Density::Comfortable,
        }
    }
}

impl UiConfig {
    /// Liest nur `[ui]` aus einer Config – ohne den Rest zu prüfen. Fehlt die
    /// Datei, der Abschnitt, oder stimmt etwas nicht, gelten die Defaults:
    /// Den Fehler meldet das Kommando, das die Config wirklich braucht
    /// (`hedge check` nennt ihn mit Zeile).
    pub fn peek(path: &std::path::Path) -> Self {
        #[derive(Deserialize, Default)]
        struct Only {
            #[serde(default)]
            ui: UiConfig,
        }
        std::fs::read_to_string(path)
            .ok()
            .and_then(|text| toml::from_str::<Only>(&text).ok())
            .map(|only| only.ui)
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_the_look_hedge_always_had() {
        let ui = UiConfig::default();
        assert_eq!(ui.theme, ThemeId::DoeringNight);
        assert_eq!(ui.color, ColorMode::Auto);
        assert!(ui.branding);
        assert_eq!(ui.density, Density::Comfortable);
    }

    #[test]
    fn every_documented_value_parses() {
        assert_eq!("signature".parse(), Ok(ThemeId::Signature));
        assert_eq!("doering-night".parse(), Ok(ThemeId::DoeringNight));
        assert_eq!(" Signature ".parse(), Ok(ThemeId::Signature));
        for (text, mode) in [
            ("auto", ColorMode::Auto),
            ("truecolor", ColorMode::Truecolor),
            ("ansi256", ColorMode::Ansi256),
            ("ansi16", ColorMode::Ansi16),
            ("never", ColorMode::Never),
        ] {
            assert_eq!(text.parse(), Ok(mode));
            assert_eq!(mode.as_str(), text);
        }
        assert_eq!("compact".parse(), Ok(Density::Compact));
        assert_eq!("comfortable".parse(), Ok(Density::Comfortable));
        for id in ThemeId::ALL {
            assert_eq!(id.as_str().parse(), Ok(id));
        }
    }

    #[test]
    fn an_unknown_value_names_the_valid_ones() {
        let e = "gta-theme".parse::<ThemeId>().unwrap_err().to_string();
        assert!(e.contains("\"gta-theme\""), "{e}");
        assert!(e.contains("doering-night, signature"), "{e}");
        let e = "rainbow".parse::<ColorMode>().unwrap_err().to_string();
        assert!(e.contains("auto, truecolor, ansi256, ansi16, never"), "{e}");
        let e = "cozy".parse::<Density>().unwrap_err().to_string();
        assert!(e.contains("compact, comfortable"), "{e}");
        // Alternative Namen gibt es nicht.
        for alias in ["doering-signature", "signature-edition", "Signature Theme"] {
            assert!(alias.parse::<ThemeId>().is_err(), "{alias}");
        }
    }

    #[test]
    fn the_section_parses_and_rejects_typos() {
        let ui: UiConfig = toml::from_str(
            "theme = \"signature\"\ncolor = \"ansi256\"\nbranding = false\ndensity = \"compact\"",
        )
        .unwrap();
        assert_eq!(
            ui,
            UiConfig {
                theme: ThemeId::Signature,
                color: ColorMode::Ansi256,
                branding: false,
                density: Density::Compact,
            }
        );
        let partial: UiConfig = toml::from_str("theme = \"signature\"").unwrap();
        assert!(partial.branding);
        assert_eq!(partial.color, ColorMode::Auto);

        let e = toml::from_str::<UiConfig>("theme = \"neon\"")
            .unwrap_err()
            .to_string();
        assert!(e.contains("doering-night, signature"), "{e}");
        let e = toml::from_str::<UiConfig>("themes = \"signature\"")
            .unwrap_err()
            .to_string();
        assert!(e.contains("unknown field"), "{e}");
    }
}
