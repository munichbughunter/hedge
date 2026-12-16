//! Das Design-System von Hedge: ein Ort für Themes, Farbtiefe und Marke –
//! geteilt von der TUI (`hedge watch`) und den Zeilen der Kommandozeile.
//!
//! - [`config`]    – `[ui]` in `hedge.toml`, die Namen der Themes und Modi
//! - [`terminal`]  – was das Terminal kann: Farbtiefe, Unicode, Pipe
//! - [`themes`]    – die Design-Tokens, eine Datei pro Theme
//! - [`theme`]     – Stile der TUI-Bausteine aus den Tokens
//! - [`semantic`]  – Bedeutungen (ok, wartet, gestoppt, …) → Aussehen
//! - [`paint`]     – Farbe für die Zeilen der Kommandozeile
//! - [`branding`]  – Wortmarke, Slogans, Diagonale
//!
//! Ein Theme bestimmt nur, wie etwas aussieht. Was Hedge entscheidet,
//! bezeugt oder als JSON ausgibt, kennt dieses Modul nicht.

use std::sync::RwLock;

pub mod branding;
pub mod config;
pub mod paint;
pub mod semantic;
pub mod terminal;
pub mod theme;
pub mod themes;

pub use config::{ColorMode, Density, ThemeId, UiConfig};
pub use paint::{Paint, Painted};
pub use semantic::{Role, Tone};
pub use terminal::{Depth, Env};
pub use theme::{Prefs, Theme};

/// Was auf der Kommandozeile oder in der Umgebung ausdrücklich verlangt ist.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Overrides {
    /// `--theme`
    pub cli_theme: Option<ThemeId>,
    /// `--color`
    pub cli_color: Option<ColorMode>,
    /// `HEDGE_THEME`, roh; leer heißt „nicht gesetzt“.
    pub env_theme: String,
    /// `HEDGE_COLOR`, roh.
    pub env_color: String,
}

impl Overrides {
    pub fn with_env(mut self) -> Self {
        self.env_theme = std::env::var("HEDGE_THEME").unwrap_or_default();
        self.env_color = std::env::var("HEDGE_COLOR").unwrap_or_default();
        self
    }
}

/// Das aufgelöste Erscheinungsbild eines Aufrufs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ui {
    pub theme: ThemeId,
    pub mode: ColorMode,
    /// Farbtiefe der TUI, die ihren Hintergrund selbst malt.
    pub depth: Depth,
    /// Farbtiefe der Zeilen der Kommandozeile, die auf dem Hintergrund des
    /// Terminals stehen.
    pub cli_depth: Depth,
    /// Tragen die Zeilen der Kommandozeile ANSI-Sequenzen?
    pub colors: bool,
    /// Zeigt die Kommandozeile die Zierde des Themes (Überschriften mit
    /// Diagonale, Linien)? Nie in einer Pipe, außer Farbe ist erzwungen.
    pub decor: bool,
    pub prefs: Prefs,
}

impl Ui {
    /// Ohne alles: Doering Night, keine Farben, keine Zierde. Gilt, solange
    /// nichts installiert ist – in Tests also immer.
    pub const fn plain() -> Self {
        Self {
            theme: ThemeId::DoeringNight,
            mode: ColorMode::Auto,
            depth: Depth::Mono,
            cli_depth: Depth::Mono,
            colors: false,
            decor: false,
            prefs: Prefs {
                branding: true,
                density: Density::Comfortable,
                unicode: true,
            },
        }
    }

    /// Löst auf, was gilt: Kommandozeile vor Umgebung vor Config vor
    /// Default. `NO_COLOR` schlägt jede Farbeinstellung.
    pub fn resolve(over: &Overrides, file: UiConfig, env: &Env) -> Result<Self, String> {
        // Leer heißt „nicht gesetzt“; alles andere muss ein gültiger Name sein.
        fn from_env<T: std::str::FromStr<Err = config::UnknownValue>>(
            name: &str,
            raw: &str,
        ) -> Result<Option<T>, String> {
            if raw.trim().is_empty() {
                return Ok(None);
            }
            raw.parse()
                .map(Some)
                .map_err(|e| format!("{name}={raw}: {e}"))
        }
        let theme = match over.cli_theme {
            Some(theme) => theme,
            None => from_env("HEDGE_THEME", &over.env_theme)?.unwrap_or(file.theme),
        };
        let mode = match over.cli_color {
            Some(mode) => mode,
            None => from_env("HEDGE_COLOR", &over.env_color)?.unwrap_or(file.color),
        };
        let depth = env.depth(mode);
        // Signature auf hellem Grund: Creme und Amber wären dort kaum zu
        // lesen. Ohne ausdrücklichen Wunsch nimmt die Kommandozeile dann
        // die Farben des Terminal-Themes, die zu dessen Grund passen.
        let cli_depth = if theme == ThemeId::Signature
            && mode == ColorMode::Auto
            && env.light_background()
            && matches!(depth, Depth::True | Depth::Ansi256)
        {
            Depth::Ansi16
        } else {
            depth
        };
        Ok(Self {
            theme,
            mode,
            depth,
            cli_depth,
            colors: env.cli_colors(mode),
            decor: theme == ThemeId::Signature && (env.stdout_tty || env.color_forced(mode)),
            prefs: Prefs {
                branding: file.branding,
                density: file.density,
                unicode: env.unicode(),
            },
        })
    }

    /// Das Theme der TUI zu diesem Aufruf.
    pub fn tui_theme(&self) -> Theme {
        Theme::build(self.theme, self.depth, self.prefs)
    }
}

static CURRENT: RwLock<Ui> = RwLock::new(Ui::plain());

/// Legt fest, wie dieser Prozess aussieht. Einmal, gleich nach dem Start.
pub fn install(ui: Ui) {
    *CURRENT.write().unwrap_or_else(|e| e.into_inner()) = ui;
}

/// Das Erscheinungsbild dieses Prozesses.
pub fn current() -> Ui {
    *CURRENT.read().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn terminal() -> Env {
        Env {
            colorterm: "truecolor".into(),
            term: "xterm-256color".into(),
            stdout_tty: true,
            ..Env::default()
        }
    }

    fn file(theme: ThemeId, color: ColorMode) -> UiConfig {
        UiConfig {
            theme,
            color,
            ..UiConfig::default()
        }
    }

    #[test]
    fn without_any_setting_hedge_looks_as_it_always_did() {
        let ui = Ui::resolve(&Overrides::default(), UiConfig::default(), &terminal()).unwrap();
        assert_eq!(ui.theme, ThemeId::DoeringNight);
        assert_eq!(ui.mode, ColorMode::Auto);
        assert_eq!(ui.depth, Depth::True);
        assert!(ui.colors);
        assert!(!ui.decor);
        assert_eq!(ui.prefs, Prefs::default());
        assert_eq!(ui.tui_theme().id, ThemeId::DoeringNight);
    }

    #[test]
    fn command_line_beats_environment_beats_config_beats_default() {
        let config = file(ThemeId::Signature, ColorMode::Ansi256);
        let pick = |over: Overrides, file: UiConfig| {
            let ui = Ui::resolve(&over, file, &terminal()).unwrap();
            (ui.theme, ui.mode)
        };
        // 4. Default
        assert_eq!(
            pick(Overrides::default(), UiConfig::default()),
            (ThemeId::DoeringNight, ColorMode::Auto)
        );
        // 3. Config
        assert_eq!(
            pick(Overrides::default(), config),
            (ThemeId::Signature, ColorMode::Ansi256)
        );
        // 2. Umgebung
        let env = Overrides {
            env_theme: "doering-night".into(),
            env_color: "ansi16".into(),
            ..Overrides::default()
        };
        assert_eq!(
            pick(env.clone(), config),
            (ThemeId::DoeringNight, ColorMode::Ansi16)
        );
        // 1. Kommandozeile
        let cli = Overrides {
            cli_theme: Some(ThemeId::Signature),
            cli_color: Some(ColorMode::Never),
            ..env
        };
        assert_eq!(pick(cli, config), (ThemeId::Signature, ColorMode::Never));
        // Jede Quelle für sich: Thema von der Zeile, Farbe aus der Umgebung.
        let mixed = Overrides {
            cli_theme: Some(ThemeId::Signature),
            env_color: "truecolor".into(),
            ..Overrides::default()
        };
        assert_eq!(
            pick(mixed, UiConfig::default()),
            (ThemeId::Signature, ColorMode::Truecolor)
        );
    }

    #[test]
    fn a_bad_environment_value_says_which_variable_and_what_is_valid() {
        let over = Overrides {
            env_theme: "gta".into(),
            ..Overrides::default()
        };
        let e = Ui::resolve(&over, UiConfig::default(), &terminal()).unwrap_err();
        assert!(e.contains("HEDGE_THEME=gta"), "{e}");
        assert!(e.contains("doering-night, signature"), "{e}");
        let over = Overrides {
            env_color: "blue".into(),
            ..Overrides::default()
        };
        let e = Ui::resolve(&over, UiConfig::default(), &terminal()).unwrap_err();
        assert!(e.contains("HEDGE_COLOR=blue"), "{e}");
        assert!(e.contains("never"), "{e}");
        // Die Kommandozeile hat Vorrang: Dann zählt der Wert der Umgebung nicht.
        let over = Overrides {
            cli_theme: Some(ThemeId::Signature),
            env_theme: "gta".into(),
            ..Overrides::default()
        };
        assert!(Ui::resolve(&over, UiConfig::default(), &terminal()).is_ok());
    }

    #[test]
    fn no_color_overrides_every_color_setting() {
        let env = Env {
            no_color: "1".into(),
            ..terminal()
        };
        let over = Overrides {
            cli_theme: Some(ThemeId::Signature),
            cli_color: Some(ColorMode::Truecolor),
            ..Overrides::default()
        };
        let ui = Ui::resolve(&over, file(ThemeId::Signature, ColorMode::Truecolor), &env).unwrap();
        assert_eq!(ui.depth, Depth::Mono);
        assert_eq!(ui.cli_depth, Depth::Mono);
        assert!(!ui.colors);
        // Das Theme bleibt gewählt: Layout und Zeichen gelten weiter.
        assert_eq!(ui.theme, ThemeId::Signature);
        assert!(ui.decor);
    }

    #[test]
    fn pipes_get_no_decoration_unless_color_is_forced() {
        let pipe = Env {
            stdout_tty: false,
            ..terminal()
        };
        let signature = file(ThemeId::Signature, ColorMode::Auto);
        let ui = Ui::resolve(&Overrides::default(), signature, &pipe).unwrap();
        assert!(!ui.colors);
        assert!(!ui.decor);

        let forced = file(ThemeId::Signature, ColorMode::Truecolor);
        let ui = Ui::resolve(&Overrides::default(), forced, &pipe).unwrap();
        assert!(ui.colors);
        assert!(ui.decor);
        // Doering Night hat keine Zierde, auch nicht auf dem Terminal.
        let night = file(ThemeId::DoeringNight, ColorMode::Truecolor);
        assert!(
            !Ui::resolve(&Overrides::default(), night, &terminal())
                .unwrap()
                .decor
        );
    }

    #[test]
    fn a_light_terminal_gets_its_own_colors_in_cli_lines() {
        let light = Env {
            colorfgbg: "0;15".into(),
            ..terminal()
        };
        let signature = file(ThemeId::Signature, ColorMode::Auto);
        let ui = Ui::resolve(&Overrides::default(), signature, &light).unwrap();
        // Die TUI malt ihren Hintergrund selbst und behält die Palette.
        assert_eq!(ui.depth, Depth::True);
        assert_eq!(ui.cli_depth, Depth::Ansi16);
        // Ausdrücklich verlangt ist ausdrücklich verlangt.
        let forced = file(ThemeId::Signature, ColorMode::Truecolor);
        let ui = Ui::resolve(&Overrides::default(), forced, &light).unwrap();
        assert_eq!(ui.cli_depth, Depth::True);
    }

    #[test]
    fn branding_density_and_unicode_reach_the_theme() {
        let config = UiConfig {
            theme: ThemeId::Signature,
            branding: false,
            density: Density::Compact,
            ..UiConfig::default()
        };
        let env = Env {
            locale: "C".into(),
            ..terminal()
        };
        let theme = Ui::resolve(&Overrides::default(), config, &env)
            .unwrap()
            .tui_theme();
        assert!(!theme.prefs.branding);
        assert!(theme.compact());
        assert!(!theme.prefs.unicode);
        assert!(theme.is_signature());
    }
}
