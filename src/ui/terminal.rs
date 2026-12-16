//! Was das Terminal kann: Farbtiefe, Unicode, heller oder dunkler Grund.
//!
//! Nicht jedes Terminal kann 24-Bit-Farben. [`Depth`] wählt die beste Stufe,
//! die das Terminal ankündigt; `NO_COLOR` schaltet Farben ganz ab – auch
//! gegen `--color` und `[ui] color`.

use ratatui::style::Color;

use super::config::ColorMode;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Depth {
    /// 24 Bit: die Palette exakt.
    True,
    /// 256 Farben: nächster Würfel- oder Grauwert.
    Ansi256,
    /// 16 Farben: die Farben des Terminal-Themes.
    Ansi16,
    /// Keine Farben, nur fett/invertiert.
    Mono,
}

impl Depth {
    /// Liest `NO_COLOR`, `COLORTERM` und `TERM`.
    pub fn detect() -> Self {
        let var = |k: &str| std::env::var(k).unwrap_or_default();
        Self::from_env(&var("NO_COLOR"), &var("COLORTERM"), &var("TERM"))
    }

    pub fn from_env(no_color: &str, colorterm: &str, term: &str) -> Self {
        if !no_color.is_empty() || term == "dumb" {
            Depth::Mono
        } else if colorterm.contains("truecolor") || colorterm.contains("24bit") {
            Depth::True
        } else if term.contains("256color") {
            Depth::Ansi256
        } else {
            Depth::Ansi16
        }
    }
}

/// Die Umgebung, soweit sie das Aussehen bestimmt – als Wert, damit sich
/// jede Kombination ohne echte Umgebungsvariablen prüfen lässt.
#[derive(Debug, Clone, Default)]
pub struct Env {
    pub no_color: String,
    pub colorterm: String,
    pub term: String,
    pub clicolor: String,
    pub clicolor_force: String,
    pub colorfgbg: String,
    /// `LC_ALL`, sonst `LC_CTYPE`, sonst `LANG`.
    pub locale: String,
    /// Schreibt Hedge auf ein Terminal (und nicht in eine Pipe oder Datei)?
    pub stdout_tty: bool,
}

impl Env {
    pub fn read() -> Self {
        use std::io::IsTerminal;
        let var = |k: &str| std::env::var(k).unwrap_or_default();
        let locale = ["LC_ALL", "LC_CTYPE", "LANG"]
            .iter()
            .map(|k| var(k))
            .find(|v| !v.is_empty())
            .unwrap_or_default();
        Self {
            no_color: var("NO_COLOR"),
            colorterm: var("COLORTERM"),
            term: var("TERM"),
            clicolor: var("CLICOLOR"),
            clicolor_force: var("CLICOLOR_FORCE"),
            colorfgbg: var("COLORFGBG"),
            locale,
            stdout_tty: std::io::stdout().is_terminal(),
        }
    }

    /// Die Farbtiefe für diesen Modus. `NO_COLOR` gewinnt immer.
    pub fn depth(&self, mode: ColorMode) -> Depth {
        if !self.no_color.is_empty() {
            return Depth::Mono;
        }
        match mode {
            ColorMode::Auto => Depth::from_env("", &self.colorterm, &self.term),
            ColorMode::Truecolor => Depth::True,
            ColorMode::Ansi256 => Depth::Ansi256,
            ColorMode::Ansi16 => Depth::Ansi16,
            ColorMode::Never => Depth::Mono,
        }
    }

    /// Hat jemand Farben ausdrücklich verlangt – auch für eine Pipe?
    pub fn color_forced(&self, mode: ColorMode) -> bool {
        if !self.no_color.is_empty() {
            return false;
        }
        match mode {
            ColorMode::Truecolor | ColorMode::Ansi256 | ColorMode::Ansi16 => true,
            ColorMode::Never => false,
            ColorMode::Auto => !self.clicolor_force.is_empty() && self.clicolor_force != "0",
        }
    }

    /// Sollen Zeilen der Kommandozeile ANSI-Sequenzen tragen? Ohne Wunsch
    /// nur auf einem Terminal: Pipes und Dateien bleiben reiner Text.
    pub fn cli_colors(&self, mode: ColorMode) -> bool {
        if self.depth(mode) == Depth::Mono {
            return false;
        }
        self.color_forced(mode) || (self.stdout_tty && self.clicolor != "0")
    }

    /// Ein heller Terminal-Hintergrund, soweit `COLORFGBG` ihn verrät
    /// (`fg;bg`, bg 7 oder 9–15 ist hell).
    pub fn light_background(&self) -> bool {
        self.colorfgbg
            .rsplit(';')
            .next()
            .and_then(|bg| bg.trim().parse::<u8>().ok())
            .is_some_and(|bg| bg == 7 || (9..=15).contains(&bg))
    }

    /// Kann das Terminal die Zierzeichen (`╱`, `█`, `─`)? Nein, wenn die
    /// Locale ausdrücklich kein UTF-8 ist, und nicht auf der Linux-Konsole.
    pub fn unicode(&self) -> bool {
        if self.term == "linux" {
            return false;
        }
        let locale = self.locale.to_ascii_lowercase();
        locale.is_empty() || locale.contains("utf-8") || locale.contains("utf8")
    }
}

/// Ein RGB-Wert der Palette in der Farbe, die diese Tiefe darstellen kann.
pub fn convert(v: u32, depth: Depth) -> Color {
    let (r, g, b) = rgb(v);
    match depth {
        Depth::True => Color::Rgb(r, g, b),
        _ => Color::Indexed(nearest_256(r, g, b)),
    }
}

pub fn rgb(v: u32) -> (u8, u8, u8) {
    ((v >> 16) as u8, (v >> 8) as u8, v as u8)
}

/// Nächster Wert der xterm-256-Palette: 6×6×6-Würfel oder Graustufe, je
/// nachdem, was näher liegt.
pub fn nearest_256(r: u8, g: u8, b: u8) -> u8 {
    const STEPS: [u8; 6] = [0, 95, 135, 175, 215, 255];
    let step = |v: u8| -> usize {
        STEPS
            .iter()
            .enumerate()
            .min_by_key(|(_, s)| (i32::from(**s) - i32::from(v)).abs())
            .map(|(i, _)| i)
            .unwrap_or(0)
    };
    let dist = |a: (u8, u8, u8)| -> i32 {
        let d = |x: u8, y: u8| (i32::from(x) - i32::from(y)).pow(2);
        d(a.0, r) + d(a.1, g) + d(a.2, b)
    };
    let (ri, gi, bi) = (step(r), step(g), step(b));
    let cube = (STEPS[ri], STEPS[gi], STEPS[bi]);
    let avg = (u16::from(r) + u16::from(g) + u16::from(b)) / 3;
    let gray_i = ((avg.saturating_sub(8) + 5) / 10).min(23) as u8;
    let gray_v = 8 + 10 * gray_i;
    if dist((gray_v, gray_v, gray_v)) < dist(cube) {
        232 + gray_i
    } else {
        (16 + 36 * ri + 6 * gi + bi) as u8
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn depth_follows_the_environment() {
        assert_eq!(
            Depth::from_env("1", "truecolor", "xterm-256color"),
            Depth::Mono
        );
        assert_eq!(Depth::from_env("", "", "dumb"), Depth::Mono);
        assert_eq!(
            Depth::from_env("", "truecolor", "xterm-256color"),
            Depth::True
        );
        assert_eq!(Depth::from_env("", "24bit", "xterm"), Depth::True);
        assert_eq!(Depth::from_env("", "", "xterm-256color"), Depth::Ansi256);
        assert_eq!(Depth::from_env("", "", "xterm"), Depth::Ansi16);
    }

    #[test]
    fn palette_maps_to_sensible_256_colors() {
        assert_eq!(nearest_256(0, 0, 0), 16);
        assert_eq!(nearest_256(255, 255, 255), 231);
        // Fast schwarz mit Blaustich → dunkelste Graustufe, nicht Blau.
        assert_eq!(nearest_256(0x08, 0x07, 0x0d), 232);
        // Violett bleibt violett (Würfel 175,135,255).
        assert_eq!(nearest_256(0xa7, 0x8b, 0xfa), 141);
    }

    fn env(tty: bool) -> Env {
        Env {
            colorterm: "truecolor".into(),
            term: "xterm-256color".into(),
            stdout_tty: tty,
            ..Env::default()
        }
    }

    #[test]
    fn an_explicit_mode_beats_detection_and_no_color_beats_everything() {
        let e = env(true);
        assert_eq!(e.depth(ColorMode::Auto), Depth::True);
        assert_eq!(e.depth(ColorMode::Ansi256), Depth::Ansi256);
        assert_eq!(e.depth(ColorMode::Ansi16), Depth::Ansi16);
        assert_eq!(e.depth(ColorMode::Never), Depth::Mono);
        // tmux und SSH kündigen oft nur 256 Farben an.
        let tmux = Env {
            colorterm: String::new(),
            term: "tmux-256color".into(),
            ..env(true)
        };
        assert_eq!(tmux.depth(ColorMode::Auto), Depth::Ansi256);
        assert_eq!(tmux.depth(ColorMode::Truecolor), Depth::True);

        let quiet = Env {
            no_color: "1".into(),
            clicolor_force: "1".into(),
            ..env(true)
        };
        for mode in [
            ColorMode::Auto,
            ColorMode::Truecolor,
            ColorMode::Ansi256,
            ColorMode::Ansi16,
        ] {
            assert_eq!(quiet.depth(mode), Depth::Mono);
            assert!(!quiet.cli_colors(mode));
            assert!(!quiet.color_forced(mode));
        }
    }

    #[test]
    fn pipes_stay_plain_unless_color_is_forced() {
        let pipe = env(false);
        assert!(!pipe.cli_colors(ColorMode::Auto));
        assert!(pipe.cli_colors(ColorMode::Truecolor));
        assert!(!pipe.cli_colors(ColorMode::Never));
        assert!(env(true).cli_colors(ColorMode::Auto));
        let off = Env {
            clicolor: "0".into(),
            ..env(true)
        };
        assert!(!off.cli_colors(ColorMode::Auto));
        let forced = Env {
            clicolor_force: "1".into(),
            ..env(false)
        };
        assert!(forced.cli_colors(ColorMode::Auto));
    }

    #[test]
    fn light_backgrounds_and_plain_locales_are_recognised() {
        let with = |fgbg: &str| Env {
            colorfgbg: fgbg.into(),
            ..Env::default()
        };
        assert!(with("0;15").light_background());
        assert!(with("0;default;15").light_background());
        assert!(with("0;7").light_background());
        assert!(!with("15;0").light_background());
        assert!(!with("").light_background());
        assert!(!with("nonsense").light_background());

        let locale = |l: &str, term: &str| Env {
            locale: l.into(),
            term: term.into(),
            ..Env::default()
        };
        assert!(locale("en_US.UTF-8", "xterm").unicode());
        assert!(locale("de_DE.utf8", "xterm").unicode());
        assert!(locale("", "xterm").unicode());
        assert!(!locale("C", "xterm").unicode());
        assert!(!locale("en_US.ISO-8859-1", "xterm").unicode());
        assert!(!locale("en_US.UTF-8", "linux").unicode());
    }
}
