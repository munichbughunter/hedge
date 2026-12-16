//! Ein Theme für die TUI: Farben in der Tiefe des Terminals und die Stile
//! der Bausteine (Fläche, Überschrift, Reiter, Auswahl, Status).
//!
//! Die Ansicht fragt nach der *Rolle* („Überschrift“, „gewählte Zeile“),
//! nie nach einem Farbwert. Statusfarben sind von der Marke getrennt: Grün =
//! ok, Amber = wartet/auffällig, Rot = gestoppt – in jedem Theme.

use ratatui::style::{Color, Modifier, Style};

use super::config::{Density, ThemeId};
use super::semantic::Tone;
use super::terminal::{Depth, convert, rgb};
use super::themes;

/// Was der Mensch eingestellt hat und was das Terminal kann – unabhängig
/// von den Farben.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prefs {
    /// Wortmarke und Slogans zeigen.
    pub branding: bool,
    pub density: Density,
    /// Zierzeichen wie `╱╱` und `█` benutzen (sonst ASCII).
    pub unicode: bool,
}

impl Default for Prefs {
    fn default() -> Self {
        Self {
            branding: true,
            density: Density::Comfortable,
            unicode: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Theme {
    pub id: ThemeId,
    pub depth: Depth,
    pub prefs: Prefs,
    pub bg: Color,
    pub surface: Color,
    pub raised: Color,
    pub sel: Color,
    pub line: Color,
    pub ink: Color,
    pub muted: Color,
    pub dim: Color,
    pub accent: Color,
    pub brand: Color,
    pub ok: Color,
    pub warn: Color,
    pub bad: Color,
    /// Verlauf der Wortmarke, ein Wert pro Buchstabe von „HEDGE“.
    pub mark: [Color; 5],
    /// Der Markenverlauf für Zierlinien.
    pub gradient: [Color; 4],
    /// Die Stützstellen als RGB, um dazwischen zu mischen.
    stops: [u32; 4],
}

impl Theme {
    /// Doering Night – der Standard.
    pub fn new(depth: Depth) -> Self {
        Self::build(ThemeId::DoeringNight, depth, Prefs::default())
    }

    pub fn build(id: ThemeId, depth: Depth, prefs: Prefs) -> Self {
        let tokens = themes::tokens(id);
        let c = |v: u32| convert(v, depth);
        match depth {
            Depth::True | Depth::Ansi256 => Self {
                id,
                depth,
                prefs,
                bg: c(tokens.bg),
                surface: c(tokens.surface),
                raised: c(tokens.raised),
                sel: c(tokens.sel),
                line: c(tokens.line),
                ink: c(tokens.ink),
                muted: c(tokens.muted),
                dim: c(tokens.dim),
                accent: c(tokens.accent),
                brand: c(tokens.brand),
                ok: c(tokens.ok),
                warn: c(tokens.warn),
                bad: c(tokens.bad),
                mark: tokens.mark.map(c),
                gradient: tokens.gradient.map(c),
                stops: tokens.gradient,
            },
            // Mit 16 Farben gehört der Hintergrund dem Terminal.
            Depth::Ansi16 => {
                let ansi = themes::ansi16(id);
                Self {
                    id,
                    depth,
                    prefs,
                    bg: Color::Reset,
                    surface: Color::Reset,
                    raised: Color::Reset,
                    sel: Color::DarkGray,
                    line: Color::DarkGray,
                    ink: Color::Reset,
                    muted: Color::Gray,
                    dim: Color::DarkGray,
                    accent: ansi.accent,
                    brand: ansi.brand,
                    ok: Color::LightGreen,
                    warn: Color::Yellow,
                    bad: Color::LightRed,
                    mark: ansi.mark,
                    gradient: ansi.gradient,
                    stops: tokens.gradient,
                }
            }
            Depth::Mono => Self {
                id,
                depth,
                prefs,
                bg: Color::Reset,
                surface: Color::Reset,
                raised: Color::Reset,
                sel: Color::Reset,
                line: Color::Reset,
                ink: Color::Reset,
                muted: Color::Reset,
                dim: Color::Reset,
                accent: Color::Reset,
                brand: Color::Reset,
                ok: Color::Reset,
                warn: Color::Reset,
                bad: Color::Reset,
                mark: [Color::Reset; 5],
                gradient: [Color::Reset; 4],
                stops: tokens.gradient,
            },
        }
    }

    pub fn is_signature(&self) -> bool {
        self.id == ThemeId::Signature
    }

    pub fn compact(&self) -> bool {
        self.prefs.density == Density::Compact
    }

    /// Grundstil jeder Fläche: Text in `ink` auf der Bühne.
    pub fn base(&self) -> Style {
        Style::new().fg(self.ink).bg(self.bg)
    }

    /// Ein normales Panel.
    pub fn panel(&self) -> Style {
        Style::new().fg(self.ink).bg(self.surface)
    }

    /// Ein hervorgehobenes Panel – z. B. das, was auf eine Antwort wartet.
    pub fn elevated(&self) -> Style {
        Style::new().fg(self.ink).bg(self.raised)
    }

    pub fn fg(&self, color: Color) -> Style {
        Style::new().fg(color)
    }

    pub fn tone(&self, tone: Tone) -> Style {
        let style = self.fg(match tone {
            Tone::Ink => self.ink,
            Tone::Muted => self.muted,
            Tone::Dim => self.dim,
            Tone::Accent => self.accent,
            Tone::Ok => self.ok,
            Tone::Warn => self.warn,
            Tone::Bad => self.bad,
        });
        // Ohne Farben trägt die Schriftstärke den Unterschied.
        if self.depth == Depth::Mono && tone == Tone::Dim {
            style.add_modifier(Modifier::DIM)
        } else {
            style
        }
    }

    pub fn bold(&self, tone: Tone) -> Style {
        self.tone(tone).add_modifier(Modifier::BOLD)
    }

    /// Überschrift eines Abschnitts.
    pub fn heading(&self) -> Style {
        self.fg(self.brand).add_modifier(Modifier::BOLD)
    }

    /// Die Marke vor der gewählten Zeile.
    pub fn indicator(&self) -> Style {
        self.fg(self.brand).add_modifier(Modifier::BOLD)
    }

    /// Ein Slogan der Marke.
    pub fn tagline(&self) -> Style {
        self.fg(self.brand)
    }

    /// Zeitstempel: Signature nimmt sie weiter zurück als Doering Night.
    pub fn time(&self) -> Style {
        self.tone(if self.is_signature() {
            Tone::Dim
        } else {
            Tone::Muted
        })
    }

    /// Der Gegenstand einer Zeile (Tool, Modell). In Signature trägt nicht
    /// jede Angabe Farbe: Dort ist das Nebeninformation.
    pub fn subject(&self) -> Style {
        self.tone(self.subject_tone())
    }

    pub fn subject_tone(&self) -> Tone {
        if self.is_signature() {
            Tone::Muted
        } else {
            Tone::Accent
        }
    }

    /// „Maskiert“: in Doering Night die Markenfarbe, in Signature Amber –
    /// es ist etwas aufgefallen.
    pub fn masked(&self) -> Tone {
        if self.is_signature() {
            Tone::Warn
        } else {
            Tone::Accent
        }
    }

    /// Ein Befehl, den man tippen kann: in Signature violett, in Doering
    /// Night in der Tinte.
    pub fn command(&self) -> Style {
        self.tone(if self.is_signature() {
            Tone::Accent
        } else {
            Tone::Ink
        })
    }

    /// Ein Ton, den das Modell geliefert hat. Dort steht `Accent` für
    /// „maskiert“ – was das Theme selbst einfärbt.
    pub fn verdict(&self, tone: Tone) -> Tone {
        if tone == Tone::Accent {
            self.masked()
        } else {
            tone
        }
    }

    /// Gefüllte Fläche in einer Statusfarbe, z. B. `HOLD`.
    pub fn chip(&self, color: Color) -> Style {
        match self.depth {
            Depth::Mono => Style::new().add_modifier(Modifier::REVERSED | Modifier::BOLD),
            Depth::Ansi16 => Style::new()
                .fg(Color::Black)
                .bg(color)
                .add_modifier(Modifier::BOLD),
            _ => Style::new()
                .fg(self.bg)
                .bg(color)
                .add_modifier(Modifier::BOLD),
        }
    }

    /// Ein Reiter der Navigation (Signature): der aktive als cremefarbene
    /// Fläche, die anderen leise auf der Panel-Fläche.
    pub fn tab(&self, active: bool) -> Style {
        match (active, self.depth) {
            (true, Depth::Mono) => Style::new().add_modifier(Modifier::REVERSED | Modifier::BOLD),
            (true, Depth::Ansi16) => Style::new()
                .fg(Color::Black)
                .bg(Color::White)
                .add_modifier(Modifier::BOLD),
            (true, _) => Style::new()
                .fg(self.bg)
                .bg(self.ink)
                .add_modifier(Modifier::BOLD),
            (false, _) => Style::new().fg(self.muted).bg(self.surface),
        }
    }

    /// Die ausgewählte Zeile einer Liste.
    pub fn selected(&self) -> Style {
        match self.depth {
            Depth::Mono => Style::new().add_modifier(Modifier::REVERSED),
            Depth::Ansi16 => Style::new().bg(self.sel).fg(Color::White),
            _ => Style::new().bg(self.sel),
        }
    }

    /// Hintergrund jeder zweiten Zeile einer Tabelle (nur Signature).
    pub fn zebra(&self, row: usize) -> Style {
        if self.is_signature() && row % 2 == 1 && matches!(self.depth, Depth::True | Depth::Ansi256)
        {
            Style::new().bg(self.raised)
        } else {
            Style::new()
        }
    }

    /// Die Farbe des Markenverlaufs an der Stelle `at` (0 = Anfang, 1 =
    /// Ende). Nur für Zierlinien: Status hat eigene, feste Farben.
    pub fn gradient_at(&self, at: f32) -> Color {
        let at = at.clamp(0.0, 1.0) * 3.0;
        let i = (at.floor() as usize).min(2);
        match self.depth {
            Depth::Mono => Color::Reset,
            Depth::Ansi16 => self.gradient[(at.round() as usize).min(3)],
            depth => {
                let (a, b) = (rgb(self.stops[i]), rgb(self.stops[i + 1]));
                let t = at - i as f32;
                let mix = |x: u8, y: u8| (f32::from(x) + (f32::from(y) - f32::from(x)) * t).round();
                let v = ((mix(a.0, b.0) as u32) << 16)
                    | ((mix(a.1, b.1) as u32) << 8)
                    | mix(a.2, b.2) as u32;
                convert(v, depth)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signature(depth: Depth) -> Theme {
        Theme::build(ThemeId::Signature, depth, Prefs::default())
    }

    #[test]
    fn truecolor_uses_the_palette_exactly() {
        let t = Theme::new(Depth::True);
        assert_eq!(t.id, ThemeId::DoeringNight);
        assert_eq!(t.bg, Color::Rgb(0x08, 0x07, 0x0d));
        assert_eq!(t.surface, t.bg);
        assert_eq!(t.accent, Color::Rgb(0xa7, 0x8b, 0xfa));
        assert_eq!(t.brand, t.accent);
        assert_eq!(t.mark[4], Color::Rgb(0xee, 0x4d, 0x9c));
    }

    #[test]
    fn status_stays_distinguishable_in_256_colors() {
        for t in [Theme::new(Depth::Ansi256), signature(Depth::Ansi256)] {
            assert_ne!(t.ok, t.warn);
            assert_ne!(t.warn, t.bad);
            assert_ne!(t.accent, t.bad);
            assert_ne!(t.brand, t.bad);
            assert_ne!(t.bg, t.sel);
        }
    }

    #[test]
    fn without_colors_a_chip_is_still_visible() {
        for t in [Theme::new(Depth::Mono), signature(Depth::Mono)] {
            assert!(t.chip(t.warn).add_modifier.contains(Modifier::REVERSED));
            assert!(t.tab(true).add_modifier.contains(Modifier::REVERSED));
            assert!(t.heading().add_modifier.contains(Modifier::BOLD));
            assert_eq!(t.base().fg, Some(Color::Reset));
            assert_eq!(t.base().bg, Some(Color::Reset));
        }
    }

    /// Die Tabelle „Exact component styling“ der Spezifikation.
    #[test]
    fn signature_components_use_the_specified_colors() {
        let t = signature(Depth::True);
        let (bg, surface, raised) = (
            Color::Rgb(0x14, 0x14, 0x26),
            Color::Rgb(0x23, 0x23, 0x3B),
            Color::Rgb(0x30, 0x27, 0x40),
        );
        let (ink, muted, dim) = (
            Color::Rgb(0xFF, 0xF0, 0xD8),
            Color::Rgb(0xC9, 0xBD, 0xD0),
            Color::Rgb(0x91, 0x84, 0x9F),
        );
        let pink = Color::Rgb(0xFF, 0x4F, 0xA3);

        assert_eq!((t.base().fg, t.base().bg), (Some(ink), Some(bg)));
        assert_eq!((t.panel().fg, t.panel().bg), (Some(ink), Some(surface)));
        assert_eq!(
            (t.elevated().fg, t.elevated().bg),
            (Some(ink), Some(raised))
        );
        assert_eq!(t.selected().bg, Some(Color::Rgb(0x3C, 0x30, 0x50)));
        assert_eq!(t.line, Color::Rgb(0x49, 0x3A, 0x59));
        assert_eq!(t.mark, [ink; 5]);
        assert_eq!(t.tagline().fg, Some(pink));
        assert_eq!(t.heading().fg, Some(pink));
        assert_eq!(t.indicator().fg, Some(pink));
        assert_eq!((t.tab(true).fg, t.tab(true).bg), (Some(bg), Some(ink)));
        assert_eq!(
            (t.tab(false).fg, t.tab(false).bg),
            (Some(muted), Some(surface))
        );
        assert_eq!(t.time().fg, Some(dim));
        assert_eq!(t.command().fg, Some(Color::Rgb(0xA7, 0x8B, 0xFA)));
        assert_eq!(t.tone(Tone::Ok).fg, Some(Color::Rgb(0x6E, 0xE7, 0xA0)));
        assert_eq!(t.tone(Tone::Warn).fg, Some(Color::Rgb(0xFF, 0xBF, 0x69)));
        assert_eq!(t.tone(Tone::Bad).fg, Some(Color::Rgb(0xF8, 0x71, 0x71)));
        assert_eq!(t.tone(Tone::Muted).fg, Some(muted));
        assert_eq!(t.zebra(1).bg, Some(raised));
        assert_eq!(t.zebra(0).bg, None);
    }

    #[test]
    fn the_gradient_passes_through_its_four_stops() {
        let t = signature(Depth::True);
        assert_eq!(t.gradient_at(0.0), Color::Rgb(0x70, 0x72, 0xF5));
        assert_eq!(t.gradient_at(1.0 / 3.0), Color::Rgb(0xA6, 0x6C, 0xF7));
        assert_eq!(t.gradient_at(2.0 / 3.0), Color::Rgb(0xFF, 0x4F, 0xA3));
        assert_eq!(t.gradient_at(1.0), Color::Rgb(0xFF, 0xBF, 0x69));
        // Dazwischen wird gemischt, nie eine Statusfarbe getroffen.
        let mid = t.gradient_at(0.5);
        assert!(matches!(mid, Color::Rgb(..)));
        assert_ne!(mid, t.ok);
        assert_ne!(mid, t.bad);
        assert_eq!(signature(Depth::Mono).gradient_at(0.5), Color::Reset);
    }

    #[test]
    fn sixteen_colors_leave_the_background_to_the_terminal() {
        let t = signature(Depth::Ansi16);
        assert_eq!(t.bg, Color::Reset);
        assert_eq!(t.surface, Color::Reset);
        assert_eq!(t.ink, Color::Reset);
        assert_eq!(t.ok, Color::LightGreen);
        assert_eq!(t.warn, Color::Yellow);
        assert_eq!(t.bad, Color::LightRed);
        assert_eq!(t.zebra(1), Style::new());
    }
}
