//! Farbe für die Zeilen der Kommandozeile.
//!
//! `"✓".good()`, `"hedge on".command()`, `text.quiet()`: Der Aufrufer nennt
//! die Bedeutung, [`cli_look`] kennt das Aussehen im aktiven Theme. Ohne
//! Farben (Pipe, `NO_COLOR`, `--color never`) kommt der Text unverändert
//! heraus – Skripte und `grep` sehen nie eine Escape-Sequenz.

use std::fmt;

use super::semantic::{Look, Role, cli_look};
use super::{Ui, branding, current};

/// Ein Textstück mit seinem Aussehen. Wird erst beim Ausgeben zu ANSI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Painted {
    text: String,
    look: Look,
    /// Ob überhaupt Sequenzen geschrieben werden.
    on: bool,
}

impl Painted {
    fn new(text: String, ui: Ui) -> Self {
        Self {
            text,
            look: Look::default(),
            on: ui.colors,
        }
    }

    fn with(mut self, role: Role, ui: Ui) -> Self {
        let look = cli_look(ui.theme, ui.cli_depth, role);
        // Ein gefärbtes Stück, das zusätzlich „leise“ sein soll, behält
        // seine Farbe und wird gedimmt.
        if role == Role::Quiet && self.look.fg.is_some() {
            self.look.dim = true;
            return self;
        }
        self.look = Look {
            fg: look.fg.or(self.look.fg),
            bold: self.look.bold || look.bold,
            dim: self.look.dim || look.dim,
        };
        self
    }

    /// Der Text ohne Aussehen.
    pub fn plain(&self) -> &str {
        &self.text
    }
}

impl fmt::Display for Painted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Look { fg, bold, dim } = self.look;
        if !self.on || (fg.is_none() && !bold && !dim) {
            return <str as fmt::Display>::fmt(&self.text, f);
        }
        let mut codes: Vec<String> = Vec::with_capacity(3);
        if bold {
            codes.push("1".into());
        }
        if dim {
            codes.push("2".into());
        }
        if let Some(fg) = fg {
            codes.push(fg.sgr());
        }
        let start = format!("\x1b[{}m", codes.join(";"));
        f.write_str(&start)?;
        // Ein bereits gefärbtes Stück im Inneren setzt am Ende alles
        // zurück; danach gilt wieder das äußere Aussehen.
        if self.text.contains("\x1b[0m") {
            let inner = self.text.replace("\x1b[0m", &format!("\x1b[0m{start}"));
            <str as fmt::Display>::fmt(&inner, f)?;
        } else {
            <str as fmt::Display>::fmt(&self.text, f)?;
        }
        f.write_str("\x1b[0m")
    }
}

/// Bedeutung an ein Textstück hängen.
pub trait Paint: Sized {
    fn painted(self) -> Painted;

    fn role(self, role: Role) -> Painted {
        self.painted().with(role, current())
    }
    /// In Ordnung, erlaubt, freigegeben.
    fn good(self) -> Painted {
        self.role(Role::Ok)
    }
    /// Wartet, auffällig, maskiert.
    fn warn(self) -> Painted {
        self.role(Role::Warn)
    }
    /// Gestoppt, abgelehnt, kaputt.
    fn bad(self) -> Painted {
        self.role(Role::Bad)
    }
    /// Ein Befehl zum Tippen.
    fn command(self) -> Painted {
        self.role(Role::Command)
    }
    /// Ein neutraler Hinweis.
    fn info(self) -> Painted {
        self.role(Role::Info)
    }
    /// Nebensache.
    fn quiet(self) -> Painted {
        self.role(Role::Quiet)
    }
    /// Beschriftung vor einem Wert.
    fn label(self) -> Painted {
        self.role(Role::Label)
    }
    /// Hervorgehoben: fett, ohne eigene Farbe.
    fn strong(self) -> Painted {
        let mut p = self.painted();
        p.look.bold = true;
        p
    }
}

impl Paint for Painted {
    fn painted(self) -> Painted {
        self
    }
}

impl Paint for &str {
    fn painted(self) -> Painted {
        Painted::new(self.to_owned(), current())
    }
}

// ---------- Bausteine der Kommandozeile ----------

/// Breite der Linie unter einer Überschrift.
const RULE_WIDTH: usize = 53;

/// Die Überschrift eines Abschnitts. Signature schreibt `╱╱ TITEL`; Doering
/// Night setzt den Titel fett, wie er immer war (`Next:` bleibt `Next:`).
pub fn heading(title: &str) -> String {
    let ui = current();
    if ui.decor {
        branding::heading(
            &title.trim_end_matches(':').to_uppercase(),
            ui.prefs.unicode,
        )
        .role(Role::Heading)
        .to_string()
    } else {
        title.strong().to_string()
    }
}

/// Eine Überschrift, die es nur in Signature gibt: Doering Night beginnt
/// dort ohne Titel, und Pipes bekommen keine neue Zeile.
pub fn extra_heading(title: &str) -> Option<String> {
    current().decor.then(|| heading(title))
}

/// Eine waagerechte Linie in der Farbe der Nebensachen.
pub fn rule() -> String {
    let ui = current();
    branding::rule(ui.prefs.unicode)
        .repeat(RULE_WIDTH)
        .quiet()
        .to_string()
}

/// Überschrift links, ein Status rechts daneben – auf die Breite der Linie.
pub fn heading_with(title: &str, status: &Painted) -> String {
    let ui = current();
    let left = branding::heading(&title.to_uppercase(), ui.prefs.unicode);
    let used = left.chars().count() + status.plain().chars().count();
    let gap = RULE_WIDTH.saturating_sub(used).max(2);
    format!("{}{}{status}", left.role(Role::Heading), " ".repeat(gap))
}

/// `HEDGE v0.1.0` – die Wortmarke in einer Zeile. Ohne Branding nichts.
pub fn wordmark(version: Option<&str>) -> Option<String> {
    let ui = current();
    if !ui.decor || !ui.prefs.branding {
        return None;
    }
    let name = branding::NAME.role(Role::Brand);
    Some(match version {
        Some(v) => format!("{name} {}", format!("v{v}").quiet()),
        None => name.to_string(),
    })
}

/// Der Slogan unter der Wortmarke. Ohne Branding nichts.
pub fn tagline() -> Option<String> {
    let ui = current();
    (ui.decor && ui.prefs.branding).then(|| {
        branding::tagline(ui.prefs.unicode)
            .role(Role::Heading)
            .to_string()
    })
}

/// Das Zeichen vor einer Unterzeile: `│` – in Signature `╰─`.
pub fn sub_mark() -> &'static str {
    let ui = current();
    match (ui.decor, ui.prefs.unicode) {
        (true, true) => "╰─",
        (true, false) => "`-",
        (false, _) => "│",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::{ColorMode, Depth, Prefs, ThemeId};

    fn ui(theme: ThemeId, depth: Depth) -> Ui {
        Ui {
            theme,
            mode: ColorMode::Auto,
            depth,
            cli_depth: depth,
            colors: depth != Depth::Mono,
            decor: theme == ThemeId::Signature,
            prefs: Prefs::default(),
        }
    }

    fn paint(text: &str, ui: Ui, roles: &[Role], strong: bool) -> String {
        let mut p = Painted::new(text.to_owned(), ui);
        for role in roles {
            p = p.with(*role, ui);
        }
        p.look.bold |= strong;
        p.to_string()
    }

    /// Byte für Byte, was die Kommandozeile vor den Themes ausgab.
    #[test]
    fn doering_night_writes_the_same_bytes_as_before() {
        let night = ui(ThemeId::DoeringNight, Depth::True);
        assert_eq!(paint("x", night, &[Role::Ok], false), "\x1b[32mx\x1b[0m");
        assert_eq!(paint("x", night, &[Role::Bad], true), "\x1b[1;31mx\x1b[0m");
        assert_eq!(paint("x", night, &[Role::Warn], true), "\x1b[1;33mx\x1b[0m");
        assert_eq!(
            paint("x", night, &[Role::Command], false),
            "\x1b[36mx\x1b[0m"
        );
        assert_eq!(paint("x", night, &[Role::Info], false), "\x1b[34mx\x1b[0m");
        assert_eq!(paint("x", night, &[Role::Quiet], false), "\x1b[2mx\x1b[0m");
        assert_eq!(paint("x", night, &[], true), "\x1b[1mx\x1b[0m");
        assert_eq!(paint("x", night, &[Role::Quiet], true), "\x1b[1;2mx\x1b[0m");
        assert_eq!(paint("", night, &[Role::Bad], false), "\x1b[31m\x1b[0m");
        assert_eq!(paint("x", night, &[], false), "x");
        // Ein gefärbtes Stück in einer gedimmten Zeile.
        let inner = format!("a {} b", paint("x", night, &[Role::Warn], false));
        assert_eq!(
            paint(&inner, night, &[Role::Quiet], false),
            "\x1b[2ma \x1b[33mx\x1b[0m\x1b[2m b\x1b[0m"
        );
    }

    #[test]
    fn signature_writes_its_exact_colors() {
        let sig = ui(ThemeId::Signature, Depth::True);
        assert_eq!(
            paint("x", sig, &[Role::Ok], false),
            "\x1b[38;2;110;231;160mx\x1b[0m"
        );
        assert_eq!(
            paint("x", sig, &[Role::Warn], true),
            "\x1b[1;38;2;255;191;105mx\x1b[0m"
        );
        assert_eq!(
            paint("x", sig, &[Role::Bad], false),
            "\x1b[38;2;248;113;113mx\x1b[0m"
        );
        assert_eq!(
            paint("x", sig, &[Role::Command], false),
            "\x1b[38;2;167;139;250mx\x1b[0m"
        );
        assert_eq!(
            paint("x", sig, &[Role::Quiet], false),
            "\x1b[38;2;145;132;159mx\x1b[0m"
        );
        assert_eq!(
            paint("x", sig, &[Role::Heading], false),
            "\x1b[1;38;2;255;79;163mx\x1b[0m"
        );
        // Kein Hintergrund, nie: Der gehört dem Terminal.
        for role in [Role::Ok, Role::Heading, Role::Brand, Role::Label] {
            assert!(!paint("x", sig, &[role], false).contains("[48;"));
        }
        // Farbe plus „leise“ behält die Farbe.
        assert_eq!(
            paint("x", sig, &[Role::Warn, Role::Quiet], false),
            "\x1b[2;38;2;255;191;105mx\x1b[0m"
        );
    }

    #[test]
    fn fallbacks_use_fewer_colors_and_then_none() {
        let sig256 = ui(ThemeId::Signature, Depth::Ansi256);
        assert!(paint("x", sig256, &[Role::Ok], false).starts_with("\x1b[38;5;"));
        let sig16 = ui(ThemeId::Signature, Depth::Ansi16);
        assert_eq!(paint("x", sig16, &[Role::Ok], false), "\x1b[32mx\x1b[0m");
        assert_eq!(
            paint("x", sig16, &[Role::Command], false),
            "\x1b[35mx\x1b[0m"
        );
        for theme in ThemeId::ALL {
            let mono = ui(theme, Depth::Mono);
            for role in [Role::Ok, Role::Bad, Role::Heading, Role::Quiet] {
                assert_eq!(paint("x", mono, &[role], true), "x");
            }
        }
    }

    #[test]
    fn padding_applies_to_the_text_not_the_escape_codes() {
        let night = ui(ThemeId::DoeringNight, Depth::True);
        let p = Painted::new("ab".into(), night).with(Role::Ok, night);
        assert_eq!(format!("{p:>4}"), "\x1b[32m  ab\x1b[0m");
        assert_eq!(p.plain(), "ab");
    }
}
