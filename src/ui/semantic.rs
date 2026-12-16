//! Bedeutung vor Farbe. Wer etwas ausgibt, sagt, *was* es ist – „gestoppt“,
//! „wartet“, „ein Befehl zum Kopieren“ – und das Theme entscheidet, wie das
//! aussieht. So ändert ein neues Theme nie, was eine Entscheidung bedeutet.

use super::config::ThemeId;
use super::terminal::{Depth, nearest_256, rgb};
use super::themes::{doering_night, signature};

/// Bedeutung eines Textstücks in der TUI; die Ansicht macht daraus eine Farbe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Ink,
    Muted,
    Dim,
    Accent,
    Ok,
    Warn,
    Bad,
}

/// Bedeutung eines Textstücks in den Zeilen der Kommandozeile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// In Ordnung, erlaubt, freigegeben.
    Ok,
    /// Wartet, auffällig, maskiert.
    Warn,
    /// Gestoppt, abgelehnt, kaputt.
    Bad,
    /// Ein Befehl, den man als Nächstes tippen kann.
    Command,
    /// Ein neutraler Hinweis (z. B. der Modus `observe`).
    Info,
    /// Nebensache: Zeitstempel, Erläuterungen.
    Quiet,
    /// Überschrift eines Abschnitts.
    Heading,
    /// Beschriftung vor einem Wert.
    Label,
    /// Die Wortmarke.
    Brand,
}

/// Eine Vordergrundfarbe als SGR-Parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fg {
    /// 30–37 und 90–97: die Farben des Terminal-Themes.
    Named(u8),
    Indexed(u8),
    Rgb(u8, u8, u8),
}

impl Fg {
    pub fn sgr(self) -> String {
        match self {
            Fg::Named(code) => code.to_string(),
            Fg::Indexed(i) => format!("38;5;{i}"),
            Fg::Rgb(r, g, b) => format!("38;2;{r};{g};{b}"),
        }
    }
}

/// Wie eine Rolle aussieht: Farbe, fett, gedimmt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Look {
    pub fg: Option<Fg>,
    pub bold: bool,
    pub dim: bool,
}

const fn named(code: u8) -> Look {
    Look {
        fg: Some(Fg::Named(code)),
        bold: false,
        dim: false,
    }
}

const BOLD: Look = Look {
    fg: None,
    bold: true,
    dim: false,
};
const DIMMED: Look = Look {
    fg: None,
    bold: false,
    dim: true,
};
const PLAIN: Look = Look {
    fg: None,
    bold: false,
    dim: false,
};

/// Das Aussehen einer Rolle in den Zeilen der Kommandozeile.
///
/// Die Kommandozeile setzt nie einen Hintergrund: Der gehört dem Terminal.
/// Doering Night benutzt die benannten ANSI-Farben wie eh und je; Signature
/// nimmt seine Palette exakt (24 Bit), den nächsten Wert (256) oder die
/// benannten Farben (16).
pub fn cli_look(theme: ThemeId, depth: Depth, role: Role) -> Look {
    let classic = match role {
        Role::Ok => named(32),
        Role::Warn => named(33),
        Role::Bad => named(31),
        Role::Command => named(36),
        Role::Info => named(34),
        Role::Quiet => DIMMED,
        Role::Heading | Role::Brand => BOLD,
        Role::Label => PLAIN,
    };
    match (theme, depth) {
        (_, Depth::Mono) => Look {
            fg: None,
            ..classic
        },
        (ThemeId::DoeringNight, _) => {
            // Die Palette steht für die TUI bereit; die Zeilen der
            // Kommandozeile bleiben bei den Farben des Terminal-Themes.
            let _ = doering_night::TOKENS;
            classic
        }
        (ThemeId::Signature, Depth::Ansi16) => match role {
            Role::Command => named(35),
            Role::Heading => Look {
                fg: Some(Fg::Named(95)),
                bold: true,
                dim: false,
            },
            _ => classic,
        },
        (ThemeId::Signature, depth) => {
            let color = |v: u32| {
                let (r, g, b) = rgb(v);
                Some(if depth == Depth::True {
                    Fg::Rgb(r, g, b)
                } else {
                    Fg::Indexed(nearest_256(r, g, b))
                })
            };
            let (v, bold) = match role {
                Role::Ok => (signature::SUCCESS, false),
                Role::Warn => (signature::WARNING, false),
                Role::Bad => (signature::DANGER, false),
                Role::Command => (signature::BRAND_VIOLET, false),
                Role::Info => (signature::BRAND_INDIGO, false),
                Role::Quiet => (signature::DIM, false),
                Role::Heading => (signature::BRAND_PINK, true),
                Role::Label => (signature::MUTED, false),
                Role::Brand => (signature::INK, true),
            };
            Look {
                fg: color(v),
                bold,
                dim: false,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doering_night_keeps_the_terminal_colors_at_every_depth() {
        for depth in [Depth::True, Depth::Ansi256, Depth::Ansi16] {
            let look = |role| cli_look(ThemeId::DoeringNight, depth, role);
            assert_eq!(look(Role::Ok).fg, Some(Fg::Named(32)));
            assert_eq!(look(Role::Warn).fg, Some(Fg::Named(33)));
            assert_eq!(look(Role::Bad).fg, Some(Fg::Named(31)));
            assert_eq!(look(Role::Command).fg, Some(Fg::Named(36)));
            assert_eq!(look(Role::Info).fg, Some(Fg::Named(34)));
            assert_eq!(look(Role::Quiet), DIMMED);
            assert_eq!(look(Role::Heading), BOLD);
            assert_eq!(look(Role::Label), PLAIN);
        }
    }

    #[test]
    fn signature_uses_its_tokens_exactly_in_truecolor() {
        let look = |role| cli_look(ThemeId::Signature, Depth::True, role);
        assert_eq!(look(Role::Ok).fg, Some(Fg::Rgb(110, 231, 160)));
        assert_eq!(look(Role::Warn).fg, Some(Fg::Rgb(255, 191, 105)));
        assert_eq!(look(Role::Bad).fg, Some(Fg::Rgb(248, 113, 113)));
        assert_eq!(look(Role::Command).fg, Some(Fg::Rgb(167, 139, 250)));
        assert_eq!(look(Role::Info).fg, Some(Fg::Rgb(112, 114, 245)));
        assert_eq!(look(Role::Quiet).fg, Some(Fg::Rgb(145, 132, 159)));
        assert_eq!(look(Role::Label).fg, Some(Fg::Rgb(201, 189, 208)));
        assert_eq!(
            look(Role::Heading),
            Look {
                fg: Some(Fg::Rgb(255, 79, 163)),
                bold: true,
                dim: false
            }
        );
        assert_eq!(
            look(Role::Brand),
            Look {
                fg: Some(Fg::Rgb(255, 240, 216)),
                bold: true,
                dim: false
            }
        );
    }

    #[test]
    fn signature_falls_back_through_256_and_16_colors_to_none() {
        let look = |depth, role| cli_look(ThemeId::Signature, depth, role);
        assert_eq!(look(Depth::Ansi256, Role::Ok).fg, Some(Fg::Indexed(79)));
        assert_eq!(
            look(Depth::Ansi256, Role::Heading).fg,
            Some(Fg::Indexed(205))
        );
        // Status bleibt unterscheidbar.
        let fgs: Vec<_> = [Role::Ok, Role::Warn, Role::Bad]
            .iter()
            .map(|r| look(Depth::Ansi256, *r).fg)
            .collect();
        assert!(fgs[0] != fgs[1] && fgs[1] != fgs[2] && fgs[0] != fgs[2]);

        assert_eq!(look(Depth::Ansi16, Role::Ok).fg, Some(Fg::Named(32)));
        assert_eq!(look(Depth::Ansi16, Role::Warn).fg, Some(Fg::Named(33)));
        assert_eq!(look(Depth::Ansi16, Role::Bad).fg, Some(Fg::Named(31)));
        assert_eq!(look(Depth::Ansi16, Role::Command).fg, Some(Fg::Named(35)));
        assert_eq!(look(Depth::Ansi16, Role::Quiet), DIMMED);

        for theme in ThemeId::ALL {
            for role in [
                Role::Ok,
                Role::Warn,
                Role::Bad,
                Role::Command,
                Role::Heading,
            ] {
                assert_eq!(cli_look(theme, Depth::Mono, role).fg, None);
            }
            // Ohne Farbe trägt die Schriftstärke die Überschrift.
            assert!(cli_look(theme, Depth::Mono, Role::Heading).bold);
        }
    }
}
