//! Die Themes: je eine Datei mit ihren Design-Tokens.
//!
//! Ein Theme ist nur Daten – [`Tokens`] für 24 Bit und 256 Farben, dazu die
//! Zuordnung auf die 16 Farben des Terminals. Was daraus wird, steht in
//! [`crate::ui::theme`]. Ein drittes Theme ist eine weitere Datei, eine
//! Variante in [`crate::ui::ThemeId`] und eine Zeile in [`tokens`].

use ratatui::style::Color;

use super::config::ThemeId;

pub mod doering_night;
pub mod signature;

/// Die Palette eines Themes als RGB – Quelle für alle Farbtiefen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tokens {
    /// Die Bühne: Hintergrund der ganzen Ansicht.
    pub bg: u32,
    /// Fläche eines normalen Panels.
    pub surface: u32,
    /// Fläche eines hervorgehobenen Panels.
    pub raised: u32,
    /// Hintergrund der gewählten Zeile.
    pub sel: u32,
    /// Rahmen und Linien.
    pub line: u32,
    pub ink: u32,
    pub muted: u32,
    pub dim: u32,
    /// Die leise Markenfarbe: Befehle, Gegenstände.
    pub accent: u32,
    /// Die laute Markenfarbe: Überschriften, Auswahlmarke.
    pub brand: u32,
    pub ok: u32,
    pub warn: u32,
    pub bad: u32,
    /// Die Wortmarke, ein Wert pro Buchstabe von „HEDGE“.
    pub mark: [u32; 5],
    /// Der Markenverlauf – nur für Zierde, nie für Status.
    pub gradient: [u32; 4],
}

/// Dieselben Rollen mit den 16 Farben des Terminals. Hintergrund und Tinte
/// gehören dort dem Terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ansi16 {
    pub accent: Color,
    pub brand: Color,
    pub mark: [Color; 5],
    pub gradient: [Color; 4],
}

pub fn tokens(id: ThemeId) -> &'static Tokens {
    match id {
        ThemeId::DoeringNight => &doering_night::TOKENS,
        ThemeId::Signature => &signature::TOKENS,
    }
}

pub fn ansi16(id: ThemeId) -> &'static Ansi16 {
    match id {
        ThemeId::DoeringNight => &doering_night::ANSI16,
        ThemeId::Signature => &signature::ANSI16,
    }
}
