//! Die Marke in Zeichen: Wortmarke, Slogans, die Diagonale vor jeder
//! Überschrift. Alles aus Zeichen, die ein Terminal ohnehin hat – keine
//! Schriften, keine Bilder.

use super::config::Density;
use super::theme::Prefs;

/// Die Wortmarke in Blockzeichen, fünf Zeilen hoch.
pub const WORDMARK: [&str; 5] = [
    "█   █  █████  ████   █████  █████",
    "█   █  █      █   █  █      █    ",
    "█████  ████   █   █  █ ███  ████ ",
    "█   █  █      █   █  █   █  █    ",
    "█   █  █████  ████   █████  █████",
];
pub const WORDMARK_WIDTH: u16 = 33;

pub const NAME: &str = "HEDGE";
pub const TAGLINE: &str = "YOUR AI. YOUR RULES.";
pub const SIGN_OFF: &str = "STAY IN CONTROL.";

/// Die Diagonale, an der man Signature erkennt.
pub fn slash(unicode: bool) -> &'static str {
    if unicode { "╱╱" } else { "//" }
}

/// `╱╱ SYSTEM STATUS`
pub fn heading(title: &str, unicode: bool) -> String {
    format!("{} {title}", slash(unicode))
}

/// `╱╱ YOUR AI. YOUR RULES.`
pub fn tagline(unicode: bool) -> String {
    heading(TAGLINE, unicode)
}

/// Das Zeichen einer waagerechten Linie.
pub fn rule(unicode: bool) -> &'static str {
    if unicode { "─" } else { "-" }
}

/// Eine Zeile der Wortmarke; ohne Unicode aus `#`.
pub fn wordmark_row(row: usize, unicode: bool) -> String {
    let line = WORDMARK[row.min(4)];
    if unicode {
        line.to_owned()
    } else {
        line.replace('█', "#")
    }
}

/// Breitenstufen der Ansicht.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tier {
    /// 72–89 Spalten.
    Minimal,
    /// 90–119 Spalten.
    Compact,
    /// 120–159 Spalten.
    Standard,
    /// Ab 160 Spalten.
    Full,
}

impl Tier {
    pub fn of(width: u16) -> Self {
        match width {
            0..=89 => Tier::Minimal,
            90..=119 => Tier::Compact,
            120..=159 => Tier::Standard,
            _ => Tier::Full,
        }
    }
}

/// Wie viel Marke der Kopf der TUI zeigt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Variant {
    /// Block-Wortmarke, Slogan, Zierlinie.
    Full,
    /// Wortmarke als eine Zeile, Slogan darunter.
    Compact,
    /// Nur der Name, in der Zeile der Navigation.
    Minimal,
    /// Keine Marke: Branding ist abgeschaltet.
    Off,
}

impl Variant {
    /// Wählt die Variante. Die große Wortmarke gibt es nur, wenn sie
    /// nichts verdrängt: breites, hohes Terminal, großzügige Dichte, und
    /// niemand wartet gerade auf eine Antwort (`urgent`).
    pub fn pick(width: u16, height: u16, prefs: Prefs, urgent: bool) -> Self {
        if !prefs.branding {
            return Variant::Off;
        }
        let tier = Tier::of(width);
        let roomy = prefs.density == Density::Comfortable;
        if tier >= Tier::Standard && roomy && height >= if urgent { 50 } else { 40 } {
            Variant::Full
        } else if tier >= Tier::Compact && height >= 24 {
            Variant::Compact
        } else {
            Variant::Minimal
        }
    }

    /// Zeilen, die der Kopf mit dieser Variante belegt (ohne Navigation).
    pub fn rows(self) -> u16 {
        match self {
            Variant::Full => 7,
            Variant::Compact => 2,
            Variant::Minimal | Variant::Off => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wordmark_is_a_rectangle_of_block_characters() {
        for row in 0..5 {
            assert_eq!(
                WORDMARK[row].chars().count(),
                WORDMARK_WIDTH as usize,
                "row {row}"
            );
            assert!(WORDMARK[row].chars().all(|c| c == '█' || c == ' '));
            assert!(wordmark_row(row, false).is_ascii());
        }
        assert_eq!(heading("SYSTEM STATUS", true), "╱╱ SYSTEM STATUS");
        assert_eq!(heading("SYSTEM STATUS", false), "// SYSTEM STATUS");
        assert_eq!(tagline(true), "╱╱ YOUR AI. YOUR RULES.");
    }

    #[test]
    fn width_tiers_follow_the_documented_breakpoints() {
        assert_eq!(Tier::of(72), Tier::Minimal);
        assert_eq!(Tier::of(89), Tier::Minimal);
        assert_eq!(Tier::of(90), Tier::Compact);
        assert_eq!(Tier::of(119), Tier::Compact);
        assert_eq!(Tier::of(120), Tier::Standard);
        assert_eq!(Tier::of(159), Tier::Standard);
        assert_eq!(Tier::of(160), Tier::Full);
        assert_eq!(Tier::of(200), Tier::Full);
    }

    #[test]
    fn large_branding_never_costs_operational_room() {
        let prefs = Prefs::default();
        assert_eq!(Variant::pick(200, 60, prefs, false), Variant::Full);
        assert_eq!(Variant::pick(160, 50, prefs, true), Variant::Full);
        assert_eq!(Variant::pick(120, 40, prefs, false), Variant::Full);
        // Wartet jemand, weicht die große Wortmarke zuerst.
        assert_eq!(Variant::pick(120, 40, prefs, true), Variant::Compact);
        assert_eq!(Variant::pick(100, 30, prefs, false), Variant::Compact);
        assert_eq!(Variant::pick(200, 30, prefs, false), Variant::Compact);
        assert_eq!(Variant::pick(80, 24, prefs, false), Variant::Minimal);
        assert_eq!(Variant::pick(72, 14, prefs, false), Variant::Minimal);
        assert_eq!(Variant::pick(200, 20, prefs, false), Variant::Minimal);

        let compact = Prefs {
            density: Density::Compact,
            ..prefs
        };
        assert_eq!(Variant::pick(200, 60, compact, false), Variant::Compact);
        let off = Prefs {
            branding: false,
            ..prefs
        };
        assert_eq!(Variant::pick(200, 60, off, false), Variant::Off);
        assert_eq!(Variant::Off.rows(), 0);
    }
}
