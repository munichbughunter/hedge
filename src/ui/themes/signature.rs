//! „Signature“ – die Abendstimmung.
//!
//! Tiefes Nachtblau als Bühne, Creme als Schrift, Pink als Stimme. Der
//! Verlauf Indigo → Violett → Pink → Amber ist Zierde und nur Zierde: Über
//! eine Sicherheitsentscheidung sagt er nie etwas. Die HEX-Werte sind
//! verbindlich und werden nicht genähert.

use ratatui::style::Color;

use super::{Ansi16, Tokens};

// Flächen
pub const BACKGROUND: u32 = 0x141426;
pub const SURFACE: u32 = 0x23233B;
pub const RAISED: u32 = 0x302740;
pub const SELECTION: u32 = 0x3C3050;
pub const BORDER: u32 = 0x493A59;

// Schrift
pub const INK: u32 = 0xFFF0D8;
pub const MUTED: u32 = 0xC9BDD0;
pub const DIM: u32 = 0x91849F;

// Marke
pub const BRAND_PINK: u32 = 0xFF4FA3;
pub const BRAND_VIOLET: u32 = 0xA78BFA;
pub const BRAND_INDIGO: u32 = 0x7072F5;
pub const BRAND_PURPLE: u32 = 0xA66CF7;

// Sicherheit
pub const SUCCESS: u32 = 0x6EE7A0;
pub const WARNING: u32 = 0xFFBF69;
pub const DANGER: u32 = 0xF87171;

/// Die Stützstellen des Verlaufs bei 0 %, 33,33 %, 66,66 % und 100 %.
pub const BRAND_GRADIENT: [u32; 4] = [0x7072F5, 0xA66CF7, 0xFF4FA3, 0xFFBF69];

pub const TOKENS: Tokens = Tokens {
    bg: BACKGROUND,
    surface: SURFACE,
    raised: RAISED,
    sel: SELECTION,
    line: BORDER,
    ink: INK,
    muted: MUTED,
    dim: DIM,
    accent: BRAND_VIOLET,
    brand: BRAND_PINK,
    ok: SUCCESS,
    warn: WARNING,
    bad: DANGER,
    // Die Wortmarke ist cremefarben, nicht bunt.
    mark: [INK; 5],
    gradient: BRAND_GRADIENT,
};

pub const ANSI16: Ansi16 = Ansi16 {
    accent: Color::LightMagenta,
    brand: Color::LightMagenta,
    // Tinte des Terminals: lesbar auf hellem wie dunklem Grund.
    mark: [Color::Reset; 5],
    gradient: [
        Color::LightBlue,
        Color::Magenta,
        Color::LightMagenta,
        Color::Yellow,
    ],
};

#[cfg(test)]
mod tests {
    use super::*;

    /// Die Tabelle aus der Spezifikation, Wert für Wert.
    #[test]
    fn the_tokens_are_the_specified_hex_values() {
        for (token, hex) in [
            (BACKGROUND, (20, 20, 38)),
            (SURFACE, (35, 35, 59)),
            (RAISED, (48, 39, 64)),
            (SELECTION, (60, 48, 80)),
            (BORDER, (73, 58, 89)),
            (INK, (255, 240, 216)),
            (MUTED, (201, 189, 208)),
            (DIM, (145, 132, 159)),
            (BRAND_PINK, (255, 79, 163)),
            (BRAND_VIOLET, (167, 139, 250)),
            (BRAND_INDIGO, (112, 114, 245)),
            (BRAND_PURPLE, (166, 108, 247)),
            (SUCCESS, (110, 231, 160)),
            (WARNING, (255, 191, 105)),
            (DANGER, (248, 113, 113)),
        ] {
            assert_eq!(crate::ui::terminal::rgb(token), hex, "{token:#08X}");
        }
        assert_eq!(
            BRAND_GRADIENT,
            [BRAND_INDIGO, BRAND_PURPLE, BRAND_PINK, WARNING]
        );
    }
}
