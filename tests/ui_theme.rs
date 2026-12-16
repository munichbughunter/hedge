//! Themes von außen: das echte Binary, eine frische Config, ein echter
//! Witness.
//!
//! Geprüft wird, was Skripte und Menschen erleben: Ohne Wunsch bleibt jede
//! Ausgabe, wie sie war; `--theme signature` ändert das Aussehen und sonst
//! nichts – keinen Exit-Code, kein JSON, keine Zeile in einer Pipe.

#![cfg(unix)]

use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use hedge::ui::{self, ColorMode, Depth, Prefs, ThemeId, Ui};
use hedge::witness::{FindingRecord, Record, ToolRecord, Witness};
use serde_json::{Value, json};

const PINK_HEADING: &str = "\x1b[1;38;2;255;79;163m";
const SUCCESS: &str = "\x1b[38;2;110;231;160m";

/// Ein eigenes `~/.hedge` pro Test, das sich selbst aufräumt.
struct Home(PathBuf);

impl Home {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "hedge-ui-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let home = Home(dir);
        let out = home.run(&["init", "--dir", home.0.to_str().unwrap()], &[]);
        assert!(out.status.success(), "{}", text(&out.stderr));
        home
    }

    fn config(&self) -> PathBuf {
        self.0.join("hedge.toml")
    }

    /// Hängt einen Abschnitt `[ui]` an die Config an.
    fn with_ui(&self, body: &str) -> &Self {
        let mut config = std::fs::read_to_string(self.config()).expect("config");
        // Die Vorlage bringt einen leeren Abschnitt [ui] mit.
        config = config.replace("\n[ui]\n", &format!("\n[ui]\n{body}\n"));
        assert!(config.contains(body), "template has no [ui] section");
        std::fs::write(self.config(), config).expect("write config");
        self
    }

    /// Startet `hedge` mit einer sauberen Umgebung: kein Terminal, keine
    /// Farbwünsche von außen.
    fn run(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hedge"));
        command
            .arg("--config")
            .arg(self.config())
            .args(args)
            .env("HOME", &self.0)
            .env("LANG", "en_US.UTF-8")
            .env("TERM", "xterm-256color");
        for name in [
            "NO_COLOR",
            "CLICOLOR",
            "CLICOLOR_FORCE",
            "COLORTERM",
            "COLORFGBG",
            "LC_ALL",
            "LC_CTYPE",
            "HEDGE_THEME",
            "HEDGE_COLOR",
            "HEDGE_CONFIG",
            "HEDGE_URL",
            "HEDGE_CONTROL_TOKEN",
        ] {
            command.env_remove(name);
        }
        for (name, value) in env {
            command.env(name, value);
        }
        command.output().expect("hedge runs")
    }

    /// Ein paar echte, signierte Einträge: eine ruhige Anfrage, eine mit
    /// maskiertem Fund, ein gestoppter und ein angehaltener Tool-Aufruf.
    fn with_witness(&self) -> &Self {
        let witness = Witness::open(&self.0.join("witness.jsonl"), &self.0.join("witness.key"))
            .expect("witness");
        let request = || Record {
            upstream: "anthropic".into(),
            method: "POST".into(),
            path: "/v1/messages".into(),
            model: Some("claude-sonnet-4-5".into()),
            mode: "redact".into(),
            action: "forward".into(),
            status: Some(200),
            session: Some("08f8f057".into()),
            tokens_in: Some(1000),
            tokens_out: Some(200),
            ..Record::default()
        };
        let tool = |name: &str, decision: &str, rule: &str, approval: Option<&str>| ToolRecord {
            id: "toolu_1".into(),
            name: name.into(),
            preview: Some("git push --force origin main".into()),
            rule: Some(rule.into()),
            decision: decision.into(),
            approval: approval.map(str::to_owned),
            ..ToolRecord::default()
        };
        witness.record(request()).expect("record");
        witness
            .record(Record {
                action: "redact".into(),
                findings: vec![FindingRecord {
                    hint: Some("j…@example.com".into()),
                    ..FindingRecord::new("email", "medium", "messages[3].content")
                }],
                ..request()
            })
            .expect("record");
        witness
            .record(Record {
                tools: vec![tool("Read", "deny", "HEDGE-CRED-001", None)],
                ..request()
            })
            .expect("record");
        witness
            .record(Record {
                tools: vec![tool("Bash", "held", "HEDGE-SHELL-003", Some("apr-1"))],
                ..request()
            })
            .expect("record");
        self
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn stdout(out: &Output) -> String {
    text(&out.stdout)
}

/// Alles, was ein Mensch sieht: Ausgabe und Fehlerausgabe.
fn all(out: &Output) -> String {
    format!("{}{}", text(&out.stdout), text(&out.stderr))
}

const SIGNATURE: [&str; 4] = ["--theme", "signature", "--color", "truecolor"];

fn with<'a>(prefix: &[&'a str], args: &[&'a str]) -> Vec<&'a str> {
    prefix.iter().chain(args).copied().collect()
}

#[test]
fn without_a_wish_output_is_plain_and_unchanged() {
    let home = Home::new();
    let plain = home.run(&["check"], &[]);
    assert!(plain.status.success());
    let out = stdout(&plain);
    assert!(!out.contains('\x1b'), "{out:?}");
    assert!(!out.contains("╱╱"));
    assert!(!out.contains("CONFIGURATION"));
    assert!(out.contains("mode        observe"), "{out}");

    // Signature in einer Pipe: dieselben Bytes – keine Zierde, keine Farbe.
    for (args, env) in [
        (vec!["--theme", "signature", "check"], vec![]),
        (vec!["check"], vec![("HEDGE_THEME", "signature")]),
        (vec!["--theme", "doering-night", "check"], vec![]),
        (vec!["--color", "auto", "check"], vec![]),
    ] {
        let other = home.run(&args, &env);
        assert_eq!(stdout(&other), out, "{args:?} {env:?}");
        assert_eq!(other.status.code(), plain.status.code());
    }
    home.with_ui("theme = \"signature\"");
    assert_eq!(stdout(&home.run(&["check"], &[])), out);
}

#[test]
fn signature_is_selectable_by_flag_environment_and_config() {
    let home = Home::new();
    let shows_signature = |out: &Output| {
        let out = stdout(out);
        out.contains(&format!("{PINK_HEADING}╱╱ CONFIGURATION\x1b[0m"))
    };
    // Kommandozeile.
    let flag = home.run(&with(&SIGNATURE, &["check"]), &[]);
    assert!(shows_signature(&flag), "{:?}", stdout(&flag));
    // Umgebung.
    let env = [("HEDGE_THEME", "signature"), ("HEDGE_COLOR", "truecolor")];
    assert!(shows_signature(&home.run(&["check"], &env)));
    // Die Kommandozeile schlägt die Umgebung …
    let night = home.run(&["--theme", "doering-night", "check"], &env);
    assert!(!shows_signature(&night));
    assert!(!stdout(&night).contains("╱╱"));
    // … und auch für die Farbe.
    let quiet = home.run(&["--color", "never", "check"], &env);
    assert!(!stdout(&quiet).contains('\x1b'));

    // Config – und die Umgebung schlägt die Config.
    home.with_ui("theme = \"signature\"\ncolor = \"truecolor\"");
    assert!(shows_signature(&home.run(&["check"], &[])));
    let night = home.run(&["check"], &[("HEDGE_THEME", "doering-night")]);
    assert!(!shows_signature(&night));
    // Doering Night mit erzwungener Farbe: die Farben des Terminals.
    assert!(stdout(&night).contains("\x1b["), "{:?}", stdout(&night));
    assert!(!stdout(&night).contains("38;2;"));
}

#[test]
fn color_depth_falls_back_and_no_color_always_wins() {
    let home = Home::new();
    let check = |color: &str, env: &[(&str, &str)]| {
        stdout(&home.run(&["--theme", "signature", "--color", color, "check"], env))
    };
    assert!(check("truecolor", &[]).contains("38;2;255;79;163"));
    let ansi256 = check("ansi256", &[]);
    assert!(ansi256.contains("38;5;205"), "{ansi256:?}");
    assert!(!ansi256.contains("38;2;"));
    let ansi16 = check("ansi16", &[]);
    assert!(ansi16.contains("\x1b[1;95m╱╱ CONFIGURATION"), "{ansi16:?}");
    assert!(!ansi16.contains("38;"));
    // Ohne Farbe bleibt die Überschrift – als Text.
    let never = check("never", &[]);
    assert!(!never.contains('\x1b'));
    // NO_COLOR schlägt jede Einstellung, auch eine erzwungene.
    for color in ["truecolor", "ansi256", "ansi16", "auto"] {
        let out = check(color, &[("NO_COLOR", "1"), ("CLICOLOR_FORCE", "1")]);
        assert!(!out.contains('\x1b'), "{color}: {out:?}");
    }
    let out = stdout(&home.run(
        &["check"],
        &[
            ("NO_COLOR", "1"),
            ("HEDGE_THEME", "signature"),
            ("HEDGE_COLOR", "truecolor"),
        ],
    ));
    assert!(!out.contains('\x1b'));
    // Ein Terminal ohne UTF-8 bekommt die Diagonale als ASCII.
    let ascii = check("truecolor", &[("LANG", "C")]);
    assert!(ascii.contains("// CONFIGURATION"), "{ascii:?}");
    assert!(!ascii.contains('╱'));
}

#[test]
fn unknown_values_say_what_is_valid() {
    let home = Home::new();
    let flag = home.run(&["--theme", "gta-theme", "check"], &[]);
    assert_eq!(flag.status.code(), Some(2));
    let err = text(&flag.stderr);
    assert!(err.contains("unknown theme \"gta-theme\""), "{err}");
    assert!(err.contains("doering-night, signature"), "{err}");

    let flag = home.run(&["--color", "rainbow", "check"], &[]);
    assert_eq!(flag.status.code(), Some(2));
    assert!(text(&flag.stderr).contains("auto, truecolor, ansi256, ansi16, never"));

    let env = home.run(&["check"], &[("HEDGE_THEME", "doering-signature")]);
    assert_eq!(env.status.code(), Some(1));
    let err = text(&env.stderr);
    assert!(err.contains("HEDGE_THEME=doering-signature"), "{err}");
    assert!(err.contains("doering-night, signature"), "{err}");
    let env = home.run(&["check"], &[("HEDGE_COLOR", "yes")]);
    assert_eq!(env.status.code(), Some(1));
    assert!(text(&env.stderr).contains("HEDGE_COLOR=yes"));

    // In der Config: `hedge check` nennt Datei, Zeile und die gültigen Werte.
    let before = std::fs::read_to_string(home.config()).unwrap();
    home.with_ui("theme = \"neon\"");
    let bad = home.run(&["check"], &[]);
    assert_eq!(bad.status.code(), Some(1));
    // `hedge check` meldet Fehler der Config in seiner eigenen Ausgabe.
    let err = all(&bad);
    assert!(err.contains("hedge.toml"), "{err}");
    assert!(err.contains("theme = \"neon\""), "{err}");
    assert!(err.contains("doering-night, signature"), "{err}");

    std::fs::write(home.config(), &before).unwrap();
    home.with_ui("density = \"cozy\"");
    let err = all(&home.run(&["check"], &[]));
    assert!(err.contains("compact, comfortable"), "{err}");

    std::fs::write(home.config(), &before).unwrap();
    home.with_ui("colour = \"auto\"");
    let err = all(&home.run(&["check"], &[]));
    assert!(err.contains("unknown field `colour`"), "{err}");

    // Hedge schreibt die Config dabei nie um.
    std::fs::write(home.config(), &before).unwrap();
    home.with_ui("theme = \"signature\"\nbranding = false\ndensity = \"compact\"");
    let written = std::fs::read_to_string(home.config()).unwrap();
    assert!(home.run(&["check"], &[]).status.success());
    home.run(&with(&SIGNATURE, &["doctor"]), &[]);
    assert_eq!(std::fs::read_to_string(home.config()).unwrap(), written);
}

#[test]
fn existing_configs_without_a_ui_section_still_load() {
    let home = Home::new();
    let config = std::fs::read_to_string(home.config()).unwrap();
    let start = config.find("\n# Erscheinungsbild").expect("ui comment");
    let end = config.find("\n# Central-Mode").expect("next section");
    let old = format!("{}{}", &config[..start], &config[end..]);
    assert!(!old.contains("[ui]"));
    std::fs::write(home.config(), old).unwrap();
    let out = home.run(&["check"], &[]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(!stdout(&out).contains("╱╱"));
}

#[test]
fn json_output_is_byte_identical_under_every_theme() {
    let home = Home::new();
    home.with_witness();
    for command in [
        vec!["tail", "--json"],
        vec!["tail", "--json", "-n", "2"],
        vec!["sessions", "--json"],
        vec!["report", "--json"],
    ] {
        let plain = home.run(&command, &[]);
        assert!(
            plain.status.success(),
            "{command:?}: {}",
            text(&plain.stderr)
        );
        let out = stdout(&plain);
        assert!(!out.is_empty());
        // Jede Zeile bzw. das Ganze ist gültiges JSON.
        if command[0] == "tail" {
            for line in out.lines() {
                serde_json::from_str::<Value>(line).unwrap_or_else(|e| panic!("{e}: {line}"));
            }
        } else {
            serde_json::from_str::<Value>(&out).unwrap_or_else(|e| panic!("{e}: {out}"));
        }
        for (prefix, env) in [
            (SIGNATURE.to_vec(), vec![]),
            (vec!["--theme", "signature"], vec![("CLICOLOR_FORCE", "1")]),
            (
                vec![],
                vec![("HEDGE_THEME", "signature"), ("HEDGE_COLOR", "ansi256")],
            ),
            (vec!["--color", "ansi16"], vec![]),
        ] {
            let themed = home.run(&with(&prefix, &command), &env);
            assert_eq!(stdout(&themed), out, "{command:?} {prefix:?} {env:?}");
            assert_eq!(themed.status.code(), plain.status.code());
            assert!(!stdout(&themed).contains('\x1b'));
            assert!(!stdout(&themed).contains("╱╱"));
            assert!(!stdout(&themed).contains("HEDGE v"));
        }
    }
}

#[test]
fn tail_stays_compact_and_greppable() {
    let home = Home::new();
    home.with_witness();
    let plain = stdout(&home.run(&["tail"], &[]));
    assert!(!plain.contains('\x1b'));
    for word in ["STOP", "HOLD", "REDACT", "HEDGE-CRED-001", "│"] {
        assert!(plain.contains(word), "{word}\n{plain}");
    }
    // In einer Pipe ändert Signature keine Zeile: `hedge tail | grep` bleibt.
    assert_eq!(
        stdout(&home.run(&["--theme", "signature", "tail"], &[])),
        plain
    );

    let themed = stdout(&home.run(&with(&SIGNATURE, &["tail"]), &[]));
    assert_eq!(themed.lines().count(), plain.lines().count());
    // Kein Banner, keine Überschrift in einem Strom – nur Farbe und `╰─`.
    assert!(!themed.contains("HEDGE v"));
    assert!(!themed.contains("╱╱"));
    assert!(themed.contains("╰─"), "{themed:?}");
    assert!(!themed.contains('│'));
    assert!(
        themed.contains("\x1b[1;38;2;248;113;113mSTOP"),
        "{themed:?}"
    );
    assert!(themed.contains("\x1b[1;38;2;255;191;105mHOLD"));
    // Ohne die Sequenzen steht dasselbe da wie ohne Theme.
    let strip = |s: &str| {
        let mut out = String::new();
        let mut chars = s.chars();
        while let Some(c) = chars.next() {
            if c == '\x1b' {
                for c in chars.by_ref() {
                    if c == 'm' {
                        break;
                    }
                }
            } else {
                out.push(c);
            }
        }
        out
    };
    // `╰─` ist ein Zeichen breiter als `│`.
    assert_eq!(strip(&themed).replace("╰─", "│"), plain);
}

#[test]
fn doctor_keeps_its_checks_and_exit_code() {
    let home = Home::new();
    let plain = home.run(&["doctor"], &[]);
    let themed = home.run(&with(&SIGNATURE, &["doctor"]), &[]);
    assert_eq!(plain.status.code(), themed.status.code());
    let (plain, themed) = (stdout(&plain), stdout(&themed));
    assert!(plain.contains("  hedge doctor"), "{plain}");
    assert!(!plain.contains('\x1b'));
    assert!(themed.contains(&format!("{PINK_HEADING}╱╱ SYSTEM DIAGNOSTICS\x1b[0m")));
    assert!(themed.contains("\x1b[1;38;2;255;240;216mHEDGE\x1b[0m"));
    assert!(themed.contains(&format!("{SUCCESS}✓\x1b[0m config")));
    // Jede Prüfung steht in beiden Ausgaben.
    for check in [
        "config",
        "port",
        "upstream",
        "signing key",
        "witness",
        "control token",
    ] {
        assert!(plain.contains(check) && themed.contains(check), "{check}");
    }
    // Ohne Branding: Überschrift ja, Wortmarke nein.
    home.with_ui("branding = false");
    let bare = stdout(&home.run(&with(&SIGNATURE, &["doctor"]), &[]));
    assert!(bare.contains("╱╱ SYSTEM DIAGNOSTICS"));
    assert!(!bare.contains("HEDGE\x1b[0m\n"), "{bare:?}");
}

#[test]
fn help_is_available_in_both_looks() {
    let home = Home::new();
    let plain = home.run(&["--help"], &[]);
    let out = stdout(&plain);
    assert!(plain.status.success());
    assert!(!out.contains('\x1b'));
    assert!(out.contains("--theme <THEME>"), "{out}");
    assert!(out.contains("--color <MODE>"));
    assert!(out.contains("HEDGE_THEME"));
    let themed = stdout(&home.run(&with(&SIGNATURE, &["--help"]), &[]));
    assert!(themed.contains("YOUR AI. YOUR RULES."));
    assert!(themed.contains("38;2;255;79;163"));
    // Die globalen Schalter gelten auch hinter dem Kommando.
    let after = home.run(
        &["check", "--theme", "signature", "--color", "truecolor"],
        &[],
    );
    assert!(stdout(&after).contains("╱╱ CONFIGURATION"));
}

// ---------- `hedge status`, ohne laufenden Proxy ----------

/// `ui::install` gilt für den ganzen Prozess: Diese Tests laufen nacheinander.
static LOOK: Mutex<()> = Mutex::new(());

fn status() -> Value {
    json!({
        "version": "0.1.0",
        "mode": "block",
        "uptime_secs": 7200,
        "listen": "127.0.0.1:18765",
        "since_start": {"requests": 128, "blocked": 4, "redacted": 9, "findings": 12,
            "tool_calls": 96, "tool_calls_stopped": 5},
        "tools": {"rules": 14, "enforce": true, "pending_approvals": 1},
        "witness": {"path": "/w/witness.jsonl", "head": "9f2c41d7", "ok": true},
        "presidio": {"state": "unavailable", "languages": ["de", "en"],
            "reason": "connection refused", "hint": "hedge presidio status"},
        "budget": {"daily_tokens": 0, "used_today": []}
    })
}

fn look(theme: ThemeId, depth: Depth, prefs: Prefs) -> Ui {
    Ui {
        theme,
        mode: ColorMode::Auto,
        depth,
        cli_depth: depth,
        colors: depth != Depth::Mono,
        decor: theme == ThemeId::Signature,
        prefs,
    }
}

#[test]
fn status_in_doering_night_reads_as_it_always_did() {
    let _guard = LOOK.lock().unwrap_or_else(|e| e.into_inner());
    ui::install(Ui::plain());
    let report = hedge::cli::status_report(&status());
    let expected = "
  hedge 0.1.0   mode: block   up 2.0h
  listening   127.0.0.1:18765
  requests    128 since start – 4 blocked, 9 redacted, 12 findings
  tool calls  96 seen, 5 stopped   (14 rules, enforced)
  approvals   1 waiting → hedge approvals
  witness     /w/witness.jsonl  head 9f2c41d7
";
    assert!(report.starts_with(expected), "{report}");
    assert!(report.contains("  presidio    "), "{report}");
    assert!(report.contains("              → hedge presidio status"));
    assert!(!report.contains("╱╱"));
    assert!(!report.contains("NEXT"));
    assert!(!report.contains('\x1b'));

    // Mit Farbe: die benannten ANSI-Farben, wie vor den Themes.
    ui::install(look(ThemeId::DoeringNight, Depth::True, Prefs::default()));
    let colored = hedge::cli::status_report(&status());
    assert!(colored.contains("\x1b[1mhedge\x1b[0m 0.1.0"), "{colored:?}");
    assert!(colored.contains("\x1b[1;33m1 waiting\x1b[0m → \x1b[36mhedge approvals\x1b[0m"));
    assert!(!colored.contains("38;2;"));
    ui::install(Ui::plain());
}

#[test]
fn status_in_signature_has_headings_states_as_words_and_next_steps() {
    let _guard = LOOK.lock().unwrap_or_else(|e| e.into_inner());
    ui::install(look(ThemeId::Signature, Depth::True, Prefs::default()));
    let report = hedge::cli::status_report(&status());
    for piece in [
        "\x1b[1;38;2;255;240;216mHEDGE\x1b[0m \x1b[38;2;145;132;159mv0.1.0\x1b[0m",
        "\x1b[1;38;2;255;79;163m╱╱ SYSTEM STATUS\x1b[0m",
        "\x1b[1;38;2;110;231;160m● OPERATIONAL\x1b[0m",
        "\x1b[38;2;201;189;208mpolicy     \x1b[0m \x1b[1mBLOCK\x1b[0m",
        "\x1b[1;38;2;255;191;105m1 waiting\x1b[0m",
        "\x1b[1;38;2;255;79;163m╱╱ NEXT\x1b[0m",
        "\x1b[38;2;167;139;250mhedge watch\x1b[0m",
        "\x1b[38;2;167;139;250mhedge approvals\x1b[0m",
        "\x1b[38;2;167;139;250mhedge presidio status\x1b[0m",
    ] {
        assert!(report.contains(piece), "{piece:?}\n{report:?}");
    }
    // Nie ein Hintergrund: Der gehört dem Terminal.
    assert!(!report.contains("\x1b[48;") && !report.contains(";48;"));
    // Dieselben Angaben wie in Doering Night.
    for fact in [
        "127.0.0.1:18765",
        "128 since start – 4 blocked, 9 redacted, 12 findings",
        "96 seen, 5 stopped   (14 rules, enforced)",
        "/w/witness.jsonl  head 9f2c41d7",
    ] {
        assert!(report.contains(fact), "{fact}\n{report}");
    }

    // Nicht bereit: steht als Wort da, nicht nur in Rot.
    let mut down = status();
    down["not_ready"] = json!("presidio is unavailable");
    let report = hedge::cli::status_report(&down);
    assert!(report.contains("✗ NOT READY"), "{report}");
    assert!(!report.contains("OPERATIONAL"));
    assert!(report.contains("presidio is unavailable"));
    assert!(report.contains("requests that need presidio are rejected until it is back"));

    // Ohne Farbe und ohne Branding: Überschriften bleiben, die Wortmarke geht.
    ui::install(look(
        ThemeId::Signature,
        Depth::Mono,
        Prefs {
            branding: false,
            ..Prefs::default()
        },
    ));
    let bare = hedge::cli::status_report(&status());
    assert!(!bare.contains('\x1b'));
    assert!(!bare.contains("HEDGE"));
    assert!(bare.contains("╱╱ SYSTEM STATUS"));
    assert!(bare.contains("● OPERATIONAL"));
    ui::install(Ui::plain());
}
