//! „Doering Night“ – der Standard.
//!
//! Dunkle Bühne, Violett als Stimme, der Verlauf Indigo → Violett → Pink nur
//! in der Wortmarke. Statusfarben sind von der Marke getrennt: Grün = ok,
//! Amber = wartet/auffällig, Rot = gestoppt. Die gefüllte Amber-Fläche gibt
//! es genau einmal: für das, was auf einen Menschen wartet.

use ratatui::style::Color;

use super::{Ansi16, Tokens};

pub const BG: u32 = 0x08070d;
pub const RAISED: u32 = 0x0e0c16;
pub const SEL: u32 = 0x1a1726;
pub const LINE: u32 = 0x2c2842;
pub const INK: u32 = 0xf4f3f8;
pub const MUTED: u32 = 0xa6a3ba;
pub const DIM: u32 = 0x6b6883;
pub const ACCENT: u32 = 0xa78bfa;
pub const OK: u32 = 0x6ee7a0;
pub const WARN: u32 = 0xfbbf24;
pub const BAD: u32 = 0xf87171;
pub const MARK: [u32; 5] = [0x7072f5, 0x8b6ff6, 0xa66cf7, 0xca5dca, 0xee4d9c];

pub const TOKENS: Tokens = Tokens {
    bg: BG,
    // Panels stehen direkt auf der Bühne.
    surface: BG,
    raised: RAISED,
    sel: SEL,
    line: LINE,
    ink: INK,
    muted: MUTED,
    dim: DIM,
    accent: ACCENT,
    // Eine Stimme: Überschriften sprechen im selben Violett.
    brand: ACCENT,
    ok: OK,
    warn: WARN,
    bad: BAD,
    mark: MARK,
    gradient: [MARK[0], MARK[2], MARK[3], MARK[4]],
};

pub const ANSI16: Ansi16 = Ansi16 {
    accent: Color::LightMagenta,
    brand: Color::LightMagenta,
    mark: [
        Color::LightBlue,
        Color::LightBlue,
        Color::LightMagenta,
        Color::LightMagenta,
        Color::Magenta,
    ],
    gradient: [
        Color::LightBlue,
        Color::LightMagenta,
        Color::LightMagenta,
        Color::Magenta,
    ],
};
