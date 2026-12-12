//! Zeichnet die Vorschauen in `docs/themes/` – aus dem echten Renderer.
//!
//! ```sh
//! docs/themes/generate.sh
//! ```
//!
//! Nichts hier ist von Hand gemalt: Die TUI-Bilder sind der Zellpuffer, den
//! `hedge watch` für feste Beispieldaten zeichnet; die CLI-Bilder sind die
//! Zeilen, die `hedge status` und `hedge doctor` ausgeben. Die Beispieldaten
//! sind erfunden (keine echten Sessions, Schlüssel oder Kunden) und haben
//! feste Zeitstempel, damit jeder Lauf dieselben Dateien schreibt.

use std::fmt::Write as _;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use chrono::{Local, TimeZone};
use ed25519_dalek::{Signer, SigningKey};
use hedge::approvals::ApprovalInfo;
use hedge::tui::model::Model;
use hedge::tui::{App, view};
use hedge::ui::{self, ColorMode, Depth, Prefs, Theme, ThemeId, Ui};
use hedge::witness::{self, Entry};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::style::{Color, Modifier};
use serde_json::{Value, json};

const CELL_W: f32 = 9.0;
const CELL_H: f32 = 20.0;
const FONT: &str = "'JetBrains Mono','DejaVu Sans Mono','Menlo','Consolas',monospace";

fn main() {
    // Feste Zeitzone: `hedge watch` zeigt Ortszeit.
    // SAFETY: Erste Anweisung des Programms, es läuft noch kein zweiter Thread.
    unsafe { std::env::set_var("TZ", "UTC") };
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("render") => render_all(Path::new(args.get(1).map_or("docs/themes", |s| s))),
        Some("compare") => compare(
            Path::new(args.get(1).map_or("docs/themes", |s| s)),
            &args.iter().skip(2).map(String::as_str).collect::<Vec<_>>(),
        ),
        Some("ansi") => {
            let mut text = String::new();
            std::io::stdin().read_to_string(&mut text).expect("stdin");
            let out = args.get(1).expect("usage: ansi <out.svg>");
            std::fs::write(out, grid_svg(&ansi_grid(&text))).expect("write");
        }
        _ => {
            eprintln!(
                "usage: theme_previews render [dir] | compare <dir> <name>… | ansi <out.svg> < text"
            );
            std::process::exit(2);
        }
    }
}

// ---------- Beispieldaten ----------

/// Ein Eintrag der Beispielkette als JSON; Hash, Vorgänger und Signatur
/// kommen in [`chain`] dazu.
fn entry(time: &str, session: &str, extra: Value) -> Value {
    let mut base = json!({
        "seq": 0,
        "ts": format!("2026-11-10T{time}.000Z"),
        "upstream": "anthropic",
        "method": "POST",
        "path": "/v1/messages",
        "model": "claude-sonnet-4-5",
        "mode": "block",
        "action": "forward",
        "findings": [],
        "body_sha256_in": "0".repeat(64),
        "body_sha256_out": null,
        "status": 200,
        "duration_ms": 1840,
        "session": session,
        "tokens_in": 4200,
        "tokens_out": 610,
        "key_id": "",
        "prev": "",
        "hash": "",
        "sig": "",
    });
    for (k, v) in extra.as_object().cloned().unwrap_or_default() {
        base[k] = v;
    }
    base
}

fn tool(
    name: &str,
    preview: &str,
    decision: &str,
    rule: Option<&str>,
    approval: Option<&str>,
) -> Value {
    json!({
        "id": "toolu_demo",
        "name": name,
        "input_sha256": "0".repeat(64),
        "preview": preview,
        "rule": rule,
        "decision": decision,
        "approval": approval,
    })
}

/// Verkettet und signiert die Einträge so, wie es der Witness tut – mit
/// einem festen Beispielschlüssel, damit die Kette als geprüft gilt.
fn chain(raw: Vec<Value>) -> (Vec<Entry>, ed25519_dalek::VerifyingKey) {
    let signing = SigningKey::from_bytes(&[42u8; 32]);
    let verifying = signing.verifying_key();
    let key_id = witness::key_id_of(&verifying);
    let mut prev = witness::GENESIS.to_owned();
    let mut entries = Vec::new();
    for (i, mut v) in raw.into_iter().enumerate() {
        v["seq"] = json!(i as u64 + 1);
        v["key_id"] = json!(key_id);
        v["prev"] = json!(prev);
        let mut e: Entry = serde_json::from_value(v).expect("fixture entry");
        e.hash = witness::sha256_hex(&serde_json::to_vec(&e).expect("serializes"));
        e.sig = hex::encode(signing.sign(e.hash.as_bytes()).to_bytes());
        prev = e.hash.clone();
        entries.push(e);
    }
    (entries, verifying)
}

fn fixture() -> App {
    let quiet = |time: &str, session: &str| entry(time, session, json!({}));
    let with_tool = |time: &str, session: &str, name: &str, preview: &str| {
        entry(
            time,
            session,
            json!({"tools": [tool(name, preview, "allow", None, None)]}),
        )
    };
    let raw = vec![
        quiet("16:21:40", "468fb233"),
        with_tool("16:22:05", "468fb233", "Read", "src/lib.rs"),
        with_tool("16:24:31", "468fb233", "Grep", "fn main"),
        quiet("16:30:12", "6d0557ef"),
        with_tool("16:31:47", "6d0557ef", "Edit", "docs/operations.md"),
        entry(
            "16:33:02",
            "6d0557ef",
            json!({"tools": [tool("Bash", "git push --force origin release", "held",
                Some("HEDGE-SHELL-003"), Some("apr-41c0"))]}),
        ),
        entry(
            "16:33:20",
            "6d0557ef",
            json!({"event": "approval", "model": null, "status": null,
                "detail": "apr-41c0 rejected via control api · Bash · HEDGE-SHELL-003"}),
        ),
        with_tool("16:36:15", "6d0557ef", "Bash", "cargo test"),
        with_tool("16:40:51", "08f8f057", "Read", "Cargo.toml"),
        quiet("16:42:08", "08f8f057"),
        entry(
            "16:42:12",
            "08f8f057",
            json!({"action": "redact", "findings": [{
                "kind": "email", "severity": "medium", "path": "messages[3].content",
                "hint": "j…@example.com", "repeat": false, "advisory": false}]}),
        ),
        entry(
            "16:42:18",
            "08f8f057",
            json!({"tools": [tool("Read", ".env.production", "deny",
                Some("HEDGE-CRED-001"), None)]}),
        ),
        entry(
            "16:42:24",
            "08f8f057",
            json!({"tools": [tool("Bash", "git push --force origin main", "held",
                Some("HEDGE-SHELL-003"), Some("apr-7f3a"))]}),
        ),
    ];
    let (entries, key) = chain(raw);
    let mut app = App::new(
        Model::new(Some(key)),
        "http://127.0.0.1:18765".into(),
        false,
    );
    app.rules.insert(
        "HEDGE-SHELL-003".into(),
        "force push rewrites remote history".into(),
    );
    app.rules.insert(
        "HEDGE-CRED-001".into(),
        "credential files stay on this machine".into(),
    );
    app.ingest(entries);
    let waiting = ApprovalInfo {
        id: "apr-7f3a".into(),
        created: "2026-11-10T16:42:24.000Z".into(),
        expires_in_secs: 297,
        upstream: "anthropic".into(),
        client: None,
        session: Some("08f8f057".into()),
        model: Some("claude-sonnet-4-5".into()),
        tool: "Bash".into(),
        preview: "git push --force origin main".into(),
        rule: "HEDGE-SHELL-003".into(),
        reason: "force push rewrites remote history".into(),
        kind: "chat".into(),
    };
    app.on_control(Ok(vec![waiting]), Some(status_fixture()));
    // Die Meldung „neue Freigabe“ verdeckt sonst die Tastenzeile.
    app.toast = None;
    app
}

/// Was `/_hedge/status` für die Beispieldaten meldet.
fn status_fixture() -> Value {
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "mode": "block",
        "uptime_secs": 7384,
        "listen": "127.0.0.1:18765",
        "since_start": {
            "requests": 128, "blocked": 4, "redacted": 9, "findings": 12,
            "tool_calls": 96, "tool_calls_stopped": 5
        },
        "tools": {"rules": 14, "enforce": true, "pending_approvals": 1},
        "witness": {
            "path": "~/.hedge/witness.jsonl",
            "head": "9f2c41d7a05be8136c7d90aa41f3e6b2",
            "ok": true,
            "segment_bytes": 412_672,
            "segment_entries": 128,
            "segments": 0,
            "rotate_mb": 64
        },
        "presidio": {
            "state": "ready", "languages": ["de", "en"], "enforce": true,
            "since_start": {"analyzed": 310, "cached": 122, "unscanned_requests": 0}
        },
        "budget": {"daily_tokens": 2_000_000, "used_today": [
            {"client": "local", "tokens": 611_400}
        ]}
    })
}

// ---------- Rendern ----------

fn theme(id: ThemeId) -> Theme {
    Theme::build(id, Depth::True, Prefs::default())
}

fn draw(app: &App, theme: &Theme, width: u16, height: u16) -> Buffer {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).expect("terminal");
    let now = Local.with_ymd_and_hms(2026, 11, 10, 16, 42, 30).unwrap();
    terminal
        .draw(|f| view::draw(f, app, theme, now))
        .expect("draw");
    terminal.backend().buffer().clone()
}

fn render_all(dir: &Path) {
    let scenes: [(&str, &[KeyCode]); 4] = [
        ("overview", &[]),
        ("live", &[KeyCode::Char('2'), KeyCode::Char('n')]),
        ("approvals", &[KeyCode::Char('3')]),
        ("permissions", &[KeyCode::Char('4')]),
    ];
    for id in ThemeId::ALL {
        let out = dir.join(id.as_str());
        std::fs::create_dir_all(&out).expect("mkdir");
        let theme = theme(id);
        for (name, keys) in scenes {
            let mut app = fixture();
            for key in keys {
                app.on_key(KeyEvent::new(*key, KeyModifiers::NONE));
            }
            // Live zeigt drei Spalten und braucht dafür ein breiteres Terminal.
            let (w, h) = if name == "live" { (170, 44) } else { (132, 40) };
            let svg = grid_svg(&buffer_grid(&draw(&app, &theme, w, h)));
            write(&out.join(format!("{name}.svg")), &svg);
        }
        // Dieselbe Übersicht auf einem kleinen Terminal.
        let narrow = grid_svg(&buffer_grid(&draw(&fixture(), &theme, 80, 24)));
        write(&out.join("overview-80x24.svg"), &narrow);

        ui::install(Ui {
            theme: id,
            mode: ColorMode::Truecolor,
            depth: Depth::True,
            cli_depth: Depth::True,
            colors: true,
            decor: id == ThemeId::Signature,
            prefs: Prefs::default(),
        });
        let status = hedge::cli::status_report(&status_fixture());
        write(&out.join("status.svg"), &grid_svg(&ansi_grid(&status)));
    }
    // Signature in voller Breite, mit der großen Wortmarke.
    let mut calm = fixture();
    calm.on_control(Ok(Vec::new()), Some(status_fixture()));
    let wide = grid_svg(&buffer_grid(&draw(
        &calm,
        &theme(ThemeId::Signature),
        170,
        48,
    )));
    write(&dir.join("signature/overview-170x48.svg"), &wide);

    compare(
        dir,
        &["overview", "live", "approvals", "permissions", "status"],
    );
}

/// Legt die Bilder beider Themes nebeneinander.
fn compare(dir: &Path, names: &[&str]) {
    for name in names {
        let left = std::fs::read_to_string(dir.join(format!("doering-night/{name}.svg")));
        let right = std::fs::read_to_string(dir.join(format!("signature/{name}.svg")));
        if let (Ok(left), Ok(right)) = (left, right) {
            write(
                &dir.join(format!("compare-{name}.svg")),
                &side_by_side(&left, &right),
            );
        }
    }
}

fn write(path: &PathBuf, text: &str) {
    std::fs::write(path, text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    println!("wrote {}", path.display());
}

// ---------- Zellen → SVG ----------

#[derive(Clone, PartialEq)]
struct Cell {
    ch: char,
    fg: String,
    bg: Option<String>,
    bold: bool,
    dim: bool,
    underline: bool,
}

struct Grid {
    rows: Vec<Vec<Cell>>,
    /// Hintergrund der ganzen Fläche.
    page: String,
}

/// Der Grund, auf dem CLI-Zeilen stehen: ein gewöhnliches dunkles Terminal.
const TERMINAL_BG: &str = "#16161d";
const TERMINAL_FG: &str = "#d6d6dd";

fn xterm(i: u8) -> String {
    const BASE: [&str; 16] = [
        "#1c1c24", "#e06c75", "#98c379", "#e5c07b", "#61afef", "#c678dd", "#56b6c2", "#c8ccd4",
        "#5c6370", "#f08a93", "#b5e890", "#ffd88a", "#7fc1ff", "#e39bf5", "#7fd8e3", "#ffffff",
    ];
    match i {
        0..=15 => BASE[i as usize].to_owned(),
        16..=231 => {
            let i = i - 16;
            let v = |n: u8| if n == 0 { 0 } else { 55 + 40 * n };
            format!("#{:02x}{:02x}{:02x}", v(i / 36), v(i / 6 % 6), v(i % 6))
        }
        _ => {
            let v = 8 + 10 * (i - 232);
            format!("#{v:02x}{v:02x}{v:02x}")
        }
    }
}

fn hex_of(color: Color) -> Option<String> {
    Some(match color {
        Color::Reset => return None,
        Color::Rgb(r, g, b) => format!("#{r:02x}{g:02x}{b:02x}"),
        Color::Indexed(i) => xterm(i),
        Color::Black => xterm(0),
        Color::Red => xterm(1),
        Color::Green => xterm(2),
        Color::Yellow => xterm(3),
        Color::Blue => xterm(4),
        Color::Magenta => xterm(5),
        Color::Cyan => xterm(6),
        Color::Gray => xterm(7),
        Color::DarkGray => xterm(8),
        Color::LightRed => xterm(9),
        Color::LightGreen => xterm(10),
        Color::LightYellow => xterm(11),
        Color::LightBlue => xterm(12),
        Color::LightMagenta => xterm(13),
        Color::LightCyan => xterm(14),
        Color::White => xterm(15),
    })
}

fn buffer_grid(buffer: &Buffer) -> Grid {
    let area = buffer.area;
    let page = hex_of(buffer[(0, 0)].bg).unwrap_or_else(|| TERMINAL_BG.to_owned());
    let rows = (0..area.height)
        .map(|y| {
            (0..area.width)
                .map(|x| {
                    let cell = &buffer[(x, y)];
                    let fg = hex_of(cell.fg).unwrap_or_else(|| TERMINAL_FG.to_owned());
                    let bg = hex_of(cell.bg);
                    let reversed = cell.modifier.contains(Modifier::REVERSED);
                    Cell {
                        ch: cell.symbol().chars().next().unwrap_or(' '),
                        fg: if reversed { page.clone() } else { fg.clone() },
                        bg: if reversed { Some(fg) } else { bg },
                        bold: cell.modifier.contains(Modifier::BOLD),
                        dim: cell.modifier.contains(Modifier::DIM),
                        underline: cell.modifier.contains(Modifier::UNDERLINED),
                    }
                })
                .collect()
        })
        .collect();
    Grid { rows, page }
}

/// Liest Text mit SGR-Sequenzen (fett, gedimmt, 16/256/24-Bit-Vordergrund).
fn ansi_grid(text: &str) -> Grid {
    let mut rows = Vec::new();
    let (mut fg, mut bold, mut dim) = (TERMINAL_FG.to_owned(), false, false);
    for line in text.lines() {
        let mut row = Vec::new();
        let mut chars = line.chars().peekable();
        while let Some(c) = chars.next() {
            if c != '\x1b' {
                row.push(Cell {
                    ch: c,
                    fg: fg.clone(),
                    bg: None,
                    bold,
                    dim,
                    underline: false,
                });
                continue;
            }
            chars.next();
            let mut code = String::new();
            for c in chars.by_ref() {
                if c == 'm' {
                    break;
                }
                code.push(c);
            }
            let parts: Vec<u8> = code.split(';').filter_map(|p| p.parse().ok()).collect();
            let mut i = 0;
            while i < parts.len() {
                match parts[i] {
                    0 => (fg, bold, dim) = (TERMINAL_FG.to_owned(), false, false),
                    1 => bold = true,
                    2 => dim = true,
                    30..=37 => fg = xterm(parts[i] - 30),
                    90..=97 => fg = xterm(parts[i] - 90 + 8),
                    38 if parts.get(i + 1) == Some(&2) && i + 4 < parts.len() => {
                        fg = format!(
                            "#{:02x}{:02x}{:02x}",
                            parts[i + 2],
                            parts[i + 3],
                            parts[i + 4]
                        );
                        i += 4;
                    }
                    38 if parts.get(i + 1) == Some(&5) && i + 2 < parts.len() => {
                        fg = xterm(parts[i + 2]);
                        i += 2;
                    }
                    _ => {}
                }
                i += 1;
            }
        }
        rows.push(row);
    }
    let width = rows.iter().map(Vec::len).max().unwrap_or(0) + 2;
    let blank = Cell {
        ch: ' ',
        fg: TERMINAL_FG.to_owned(),
        bg: None,
        bold: false,
        dim: false,
        underline: false,
    };
    for row in &mut rows {
        row.resize(width, blank.clone());
    }
    Grid {
        rows,
        page: TERMINAL_BG.to_owned(),
    }
}

/// Zeichen, die als Fläche oder Linie gezeichnet werden: So stoßen Blöcke
/// und Rahmen lückenlos aneinander, egal welche Schrift der Betrachter hat.
fn shape(c: char, x: f32, y: f32, fill: &str) -> Option<String> {
    let (w, h) = (CELL_W, CELL_H);
    let rect = |dx: f32, dy: f32, rw: f32, rh: f32, opacity: f32| {
        format!(
            "<rect x=\"{:.1}\" y=\"{:.1}\" width=\"{:.1}\" height=\"{:.1}\" fill=\"{fill}\" fill-opacity=\"{opacity}\"/>",
            x + dx,
            y + dy,
            rw,
            rh
        )
    };
    let path = |d: String, stroke: f32| {
        format!(
            "<path d=\"{d}\" stroke=\"{fill}\" stroke-width=\"{stroke}\" fill=\"none\" stroke-linecap=\"square\"/>"
        )
    };
    let (cx, cy) = (x + w / 2.0, y + h / 2.0);
    Some(match c {
        '█' => rect(0.0, 0.0, w + 0.3, h + 0.3, 1.0),
        '▀' => rect(0.0, 0.0, w + 0.3, h / 2.0, 1.0),
        '▄' => rect(0.0, h / 2.0, w + 0.3, h / 2.0 + 0.3, 1.0),
        '▌' => rect(0.0, 0.0, w / 2.0, h + 0.3, 1.0),
        '▏' => rect(0.0, 0.0, 1.2, h, 1.0),
        '░' => rect(0.0, 0.0, w + 0.3, h, 0.25),
        '─' => path(format!("M{x:.1} {cy:.1}H{:.1}", x + w), 1.0),
        '━' => path(format!("M{x:.1} {cy:.1}H{:.1}", x + w), 2.4),
        '│' => path(format!("M{cx:.1} {y:.1}V{:.1}", y + h), 1.0),
        '┌' => path(format!("M{cx:.1} {:.1}V{cy:.1}H{:.1}", y + h, x + w), 1.0),
        '┐' => path(format!("M{x:.1} {cy:.1}H{cx:.1}V{:.1}", y + h), 1.0),
        '└' => path(format!("M{cx:.1} {y:.1}V{cy:.1}H{:.1}", x + w), 1.0),
        '┘' => path(format!("M{x:.1} {cy:.1}H{cx:.1}V{y:.1}"), 1.0),
        '╱' => path(
            format!(
                "M{:.1} {:.1}L{:.1} {:.1}",
                x + 0.5,
                y + h - 3.0,
                x + w - 0.5,
                y + 3.0
            ),
            1.6,
        ),
        _ => return None,
    })
}

fn escape(c: char) -> String {
    match c {
        '<' => "&lt;".into(),
        '>' => "&gt;".into(),
        '&' => "&amp;".into(),
        c => c.to_string(),
    }
}

fn grid_svg(grid: &Grid) -> String {
    let cols = grid.rows.iter().map(Vec::len).max().unwrap_or(0);
    let (pad, width, height) = (
        12.0,
        cols as f32 * CELL_W + 24.0,
        grid.rows.len() as f32 * CELL_H + 24.0,
    );
    let mut out = String::new();
    write!(
        out,
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{width:.0}\" height=\"{height:.0}\" viewBox=\"0 0 {width:.0} {height:.0}\" font-family=\"{FONT}\" font-size=\"15\">\n<rect width=\"100%\" height=\"100%\" rx=\"8\" fill=\"{}\"/>\n",
        grid.page
    )
    .unwrap();
    for (y, row) in grid.rows.iter().enumerate() {
        let top = pad + y as f32 * CELL_H;
        // Hintergründe als zusammenhängende Flächen.
        let mut x = 0;
        while x < row.len() {
            let bg = row[x].bg.clone();
            let start = x;
            while x < row.len() && row[x].bg == bg {
                x += 1;
            }
            if let Some(bg) = bg.filter(|bg| *bg != grid.page) {
                writeln!(
                    out,
                    "<rect x=\"{:.1}\" y=\"{top:.1}\" width=\"{:.1}\" height=\"{:.1}\" fill=\"{bg}\"/>",
                    pad + start as f32 * CELL_W,
                    (x - start) as f32 * CELL_W + 0.3,
                    CELL_H + 0.3
                )
                .unwrap();
            }
        }
        // Text in Läufen gleichen Stils, jedes Zeichen auf seiner Zelle.
        let mut x = 0;
        while x < row.len() {
            let cell = &row[x];
            let left = pad + x as f32 * CELL_W;
            if cell.ch == ' ' {
                x += 1;
                continue;
            }
            if let Some(drawn) = shape(cell.ch, left, top, &cell.fg) {
                out.push_str(&drawn);
                out.push('\n');
                x += 1;
                continue;
            }
            let start = x;
            let same = |c: &Cell| {
                c.fg == cell.fg
                    && c.bold == cell.bold
                    && c.dim == cell.dim
                    && c.underline == cell.underline
            };
            let mut text = String::new();
            let mut xs = Vec::new();
            while x < row.len() && same(&row[x]) && shape(row[x].ch, 0.0, 0.0, "").is_none() {
                if row[x].ch != ' ' {
                    text.push_str(&escape(row[x].ch));
                    xs.push(format!("{:.1}", pad + x as f32 * CELL_W));
                }
                x += 1;
                // Ein Lauf endet an einer längeren Lücke.
                if x + 1 < row.len() && row[x].ch == ' ' && row[x + 1].ch == ' ' {
                    break;
                }
            }
            let _ = start;
            write!(
                out,
                "<text x=\"{}\" y=\"{:.1}\" fill=\"{}\"",
                xs.join(" "),
                top + CELL_H * 0.72,
                cell.fg
            )
            .unwrap();
            if cell.bold {
                out.push_str(" font-weight=\"700\"");
            }
            if cell.dim {
                out.push_str(" fill-opacity=\"0.6\"");
            }
            if cell.underline {
                out.push_str(" text-decoration=\"underline\"");
            }
            writeln!(out, ">{text}</text>").unwrap();
        }
    }
    out.push_str("</svg>\n");
    out
}

/// Zwei Bilder nebeneinander, mit dem Namen des Themes darüber.
fn side_by_side(left: &str, right: &str) -> String {
    let size = |svg: &str| -> (f32, f32) {
        let grab = |key: &str| {
            svg.split_once(&format!("{key}=\""))
                .and_then(|(_, rest)| rest.split_once('"'))
                .and_then(|(v, _)| v.parse().ok())
                .unwrap_or(0.0)
        };
        (grab("width"), grab("height"))
    };
    let ((lw, lh), (rw, rh)) = (size(left), size(right));
    let (gap, top) = (24.0, 34.0);
    let (width, height) = (lw + rw + gap * 3.0, lh.max(rh) + top + gap);
    let label = |x: f32, text: &str| {
        format!(
            "<text x=\"{x:.0}\" y=\"23\" fill=\"#8b8b99\" font-family=\"{FONT}\" font-size=\"14\" font-weight=\"700\">{text}</text>"
        )
    };
    let place =
        |svg: &str, x: f32| svg.replacen("<svg ", &format!("<svg x=\"{x:.0}\" y=\"{top:.0}\" "), 1);
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{width:.0}\" height=\"{height:.0}\" viewBox=\"0 0 {width:.0} {height:.0}\">\n<rect width=\"100%\" height=\"100%\" fill=\"#0b0b10\"/>\n{}\n{}\n{}{}</svg>\n",
        label(gap, "DOERING NIGHT (default)"),
        label(lw + gap * 2.0, "SIGNATURE"),
        place(left, gap),
        place(right, lw + gap * 2.0),
    )
}
