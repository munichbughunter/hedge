//! `hedge on` und `hedge off` von außen: das echte Binary, ein isoliertes
//! Home und ein nachgestelltes `launchctl` bzw. `systemctl`.
//!
//! Die Nachbauten tun, was die echten tun würden: Sie lesen die Dienst-
//! Definition, die Hedge geschrieben hat, und starten genau das, was darin
//! steht – mit genau der Umgebung, die darin steht (`env -i`). So prüft der
//! Test auch, dass die Definition allein genügt, um Hedge zu starten.
//!
//! Geprüft wird die Reihenfolge, auf die es ankommt: Claude Code zeigt nie
//! auf einen Hedge, der nicht läuft.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Output;
use std::time::Duration;

use hedge::config;
use hedge::witness;
use serde_json::{Value, json};

const FAKE_SYSTEMCTL: &str = r#"#!/bin/sh
dir="$(dirname "$0")"
echo "$@" >> "$dir/calls"
[ "$1" = "--user" ] && shift
unit="$HOME/.config/systemd/user/hedge.service"
alive() { [ -f "$dir/pid" ] && kill -0 "$(cat "$dir/pid")" 2>/dev/null; }
stop() {
  if alive; then
    pid="$(cat "$dir/pid")"
    kill "$pid"
    while kill -0 "$pid" 2>/dev/null; do sleep 0.05; done
  fi
  rm -f "$dir/pid"
}
case "$1" in
  show-environment)
    [ -f "$dir/unusable" ] && { echo "Failed to connect to bus: No medium found" >&2; exit 1; }
    echo "PATH=/usr/bin" ;;
  daemon-reload|reset-failed|enable) ;;
  is-active)
    if alive; then echo active; else echo inactive; exit 3; fi ;;
  restart)
    stop
    exe="$(sed -n 's/^ExecStart="\(.*\)" run$/\1/p' "$unit")"
    set --
    while IFS= read -r line; do
      case "$line" in
        Environment=\"*) kv="${line#Environment=\"}"; set -- "$@" "${kv%\"}" ;;
      esac
    done < "$unit"
    env -i "$@" "$exe" run </dev/null >/dev/null 2>&1 &
    echo $! > "$dir/pid" ;;
  disable) stop ;;
esac
exit 0
"#;

const FAKE_LAUNCHCTL: &str = r#"#!/bin/sh
dir="$(dirname "$0")"
echo "$@" >> "$dir/calls"
alive() { [ -f "$dir/pid" ] && kill -0 "$(cat "$dir/pid")" 2>/dev/null; }
case "$1" in
  print)
    case "$2" in
      gui/*/dev.hedge.proxy)
        [ -f "$dir/loaded" ] || { echo "Could not find service" >&2; exit 113; } ;;
      *)
        [ -f "$dir/unusable" ] && { echo "Could not find domain for user gui" >&2; exit 125; } ;;
    esac ;;
  enable) ;;
  bootstrap)
    [ -f "$dir/loaded" ] && { echo "Bootstrap failed: 5: Input/output error" >&2; exit 5; }
    plist="$3"
    exe="$(awk '/<array>/{getline; gsub(/^ *<string>|<\/string>$/,""); print; exit}' "$plist")"
    awk '/<key>EnvironmentVariables<\/key>/{f=1;next} f&&/<\/dict>/{exit} f&&/<key>/{gsub(/^ *<key>|<\/key>$/,"");k=$0;getline;gsub(/^ *<string>|<\/string>$/,"");print k"="$0}' "$plist" > "$dir/env"
    set --
    while IFS= read -r kv; do set -- "$@" "$kv"; done < "$dir/env"
    touch "$dir/loaded"
    env -i "$@" "$exe" run </dev/null >/dev/null 2>&1 &
    echo $! > "$dir/pid" ;;
  bootout)
    [ -f "$dir/loaded" ] || { echo "Boot-out failed: 3: No such process" >&2; exit 3; }
    if alive; then
      pid="$(cat "$dir/pid")"
      kill "$pid"
      while kill -0 "$pid" 2>/dev/null; do sleep 0.05; done
    fi
    rm -f "$dir/pid" "$dir/loaded" ;;
esac
exit 0
"#;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Launchd,
    Systemd,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Launchd => "launchd",
            Kind::Systemd => "systemd",
        }
    }
}

struct Env {
    kind: Kind,
    home: PathBuf,
    tools: PathBuf,
    port: u16,
    /// Ein eigenes Binary statt des gebauten (für den Test mit dem alten Binary).
    bin: PathBuf,
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

impl Env {
    async fn new(kind: Kind) -> Self {
        let root = std::env::temp_dir().join(format!(
            "hedge-onoff-{}-{}",
            std::process::id(),
            getrandom::u64().unwrap_or(0)
        ));
        let home = root.join("home");
        let tools = root.join("tools");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&tools).unwrap();
        for (name, script) in [("systemctl", FAKE_SYSTEMCTL), ("launchctl", FAKE_LAUNCHCTL)] {
            let path = tools.join(name);
            std::fs::write(&path, script).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let env = Self {
            kind,
            home,
            tools,
            port: free_port(),
            bin: PathBuf::from(env!("CARGO_BIN_EXE_hedge")),
        };
        let out = env.hedge(&["init"]).await;
        assert!(out.status.success(), "{}", text(&out));
        env.set_listen(env.port);
        env
    }

    fn set_listen(&self, port: u16) {
        let cfg = self.config_path();
        let edited = config::set_key(
            &std::fs::read_to_string(&cfg).unwrap(),
            "server",
            "listen",
            &format!("\"127.0.0.1:{port}\""),
        );
        std::fs::write(&cfg, edited).unwrap();
    }

    fn config_path(&self) -> PathBuf {
        self.home.join(".hedge").join("hedge.toml")
    }

    fn settings_path(&self) -> PathBuf {
        self.home.join(".claude").join("settings.json")
    }

    fn write_settings(&self, doc: &Value) {
        std::fs::create_dir_all(self.settings_path().parent().unwrap()).unwrap();
        std::fs::write(
            self.settings_path(),
            serde_json::to_string_pretty(doc).unwrap(),
        )
        .unwrap();
    }

    fn settings(&self) -> Value {
        match std::fs::read_to_string(self.settings_path()) {
            Ok(t) => serde_json::from_str(&t).unwrap(),
            Err(_) => Value::Null,
        }
    }

    fn base_url(&self) -> Option<String> {
        self.settings()["env"]["ANTHROPIC_BASE_URL"]
            .as_str()
            .map(str::to_owned)
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn agent_url(&self) -> String {
        format!("{}/anthropic", self.url())
    }

    fn service_file(&self) -> PathBuf {
        match self.kind {
            Kind::Launchd => self.home.join("Library/LaunchAgents/dev.hedge.proxy.plist"),
            Kind::Systemd => self.home.join(".config/systemd/user/hedge.service"),
        }
    }

    /// Die Aufrufe des Dienst-Managers, ohne das führende `--user`.
    fn calls(&self) -> Vec<String> {
        std::fs::read_to_string(self.tools.join("calls"))
            .unwrap_or_default()
            .lines()
            .map(|l| l.trim_start_matches("--user ").to_owned())
            .collect()
    }

    /// Wie oft wurde Hedge über den Dienst-Manager gestartet?
    fn starts(&self) -> usize {
        let verb = match self.kind {
            Kind::Launchd => "bootstrap",
            Kind::Systemd => "restart",
        };
        self.calls().iter().filter(|c| c.starts_with(verb)).count()
    }

    fn events(&self) -> Vec<String> {
        witness::read_chain(&self.home.join(".hedge").join("witness.jsonl"))
            .unwrap_or_default()
            .into_iter()
            .filter_map(|e| e.event)
            .collect()
    }

    async fn healthy_at(&self, port: u16) -> bool {
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(1))
            .build()
            .unwrap();
        matches!(
            client.get(format!("http://127.0.0.1:{port}/health")).send().await,
            Ok(r) if r.status().is_success()
        )
    }

    async fn healthy(&self) -> bool {
        self.healthy_at(self.port).await
    }

    fn command(&self, args: &[&str]) -> tokio::process::Command {
        let path = format!(
            "{}:{}",
            self.tools.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let mut cmd = tokio::process::Command::new(&self.bin);
        cmd.args(args)
            .env("HOME", &self.home)
            .env("PATH", path)
            .env("HEDGE_SERVICE_MANAGER", self.kind.name())
            .env("NO_COLOR", "1")
            .env("HTTPS_PROXY", "http://proxy.invalid:3128")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("ANTHROPIC_BASE_URL")
            .env_remove("HEDGE_CONFIG")
            .env_remove("HEDGE_URL")
            .env_remove("HEDGE_LOG_FILE")
            .env_remove("HEDGE_CONTROL_TOKEN")
            .stdin(std::process::Stdio::null());
        cmd
    }

    async fn hedge(&self, args: &[&str]) -> Output {
        self.command(args).output().await.unwrap()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        // Was der nachgestellte Dienst-Manager gestartet hat, endet mit dem Test.
        if let Ok(pid) = std::fs::read_to_string(self.tools.join("pid"))
            && let Ok(pid) = pid.trim().parse::<i32>()
        {
            // SAFETY: Beendet nur den Prozess, den dieser Test gestartet hat.
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }
        if let Some(root) = self.home.parent() {
            let _ = std::fs::remove_dir_all(root);
        }
    }
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// Normale Ausgabe redet von an und aus, nicht von der Mechanik dahinter.
fn assert_plain(t: &str) {
    let lower = t.to_lowercase();
    for word in [
        "launchd",
        "systemd",
        "daemon",
        "service",
        "launchctl",
        "systemctl",
    ] {
        assert!(!lower.contains(word), "{word:?} in normal output:\n{t}");
    }
}

fn position(events: &[String], name: &str) -> usize {
    events
        .iter()
        .rposition(|e| e == name)
        .unwrap_or_else(|| panic!("no {name:?} event in {events:?}"))
}

async fn on_then_off(kind: Kind) {
    let env = Env::new(kind).await;
    env.write_settings(&json!({
        "model": "opus",
        "env": { "FOO": "bar" },
        "permissions": { "allow": ["Bash(ls:*)"] }
    }));

    // --- on: starten, auf /health warten, erst dann die URL
    let out = env.hedge(&["on"]).await;
    let t = text(&out);
    assert!(out.status.success(), "{t}");
    assert!(t.contains("Hedge is on."), "{t}");
    assert!(t.contains("starts at login"), "{t}");
    assert!(t.contains("recorded as entry #"), "{t}");
    assert!(t.contains("restart them"), "{t}");
    assert_plain(&t);
    assert!(env.healthy().await);
    assert_eq!(env.base_url().as_deref(), Some(env.agent_url().as_str()));
    assert_eq!(env.settings()["env"]["FOO"], "bar");
    assert_eq!(env.settings()["model"], "opus");
    assert_eq!(env.settings()["permissions"]["allow"][0], "Bash(ls:*)");

    // Die Definition: absoluter Pfad zum Binary, Config und Proxy aus der Shell.
    let definition = std::fs::read_to_string(env.service_file()).unwrap();
    assert!(
        definition.contains(env!("CARGO_BIN_EXE_hedge")),
        "{definition}"
    );
    assert!(
        definition.contains(
            &env.config_path()
                .canonicalize()
                .unwrap()
                .display()
                .to_string()
        ),
        "{definition}"
    );
    assert!(
        definition.contains("http://proxy.invalid:3128"),
        "{definition}"
    );
    let calls = env.calls();
    match kind {
        Kind::Launchd => {
            // SAFETY: getuid liest nur die Nutzer-ID.
            let domain = format!("gui/{}", unsafe { libc::getuid() });
            assert!(
                calls.contains(&format!(
                    "bootstrap {domain} {}",
                    env.service_file().display()
                )),
                "{calls:?}"
            );
            assert!(!calls.iter().any(|c| c.starts_with("load")), "{calls:?}");
        }
        Kind::Systemd => {
            assert!(
                calls.contains(&"enable hedge.service".to_owned()),
                "{calls:?}"
            );
        }
    }
    assert_eq!(env.starts(), 1);
    // Ohne Terminal schreibt Hedge in seine Logdatei, ohne Farbcodes.
    let log = std::fs::read_to_string(env.home.join(".hedge/hedge.log")).unwrap();
    assert!(log.contains("hedge started"), "{log}");
    assert!(!log.contains('\u{1b}'), "colour codes in the log:\n{log}");

    // --- on, zum zweiten Mal: alles ist schon so
    let out = env.hedge(&["on"]).await;
    let t = text(&out);
    assert!(out.status.success(), "{t}");
    assert!(t.contains("Hedge is already on."), "{t}");
    assert_eq!(
        env.starts(),
        1,
        "a second `on` must not restart: {:?}",
        env.calls()
    );

    // --- status: ok
    let out = env.hedge(&["status"]).await;
    let t = text(&out);
    assert!(out.status.success(), "{t}");
    assert!(
        t.contains("Hedge is on. Claude Code goes through Hedge."),
        "{t}"
    );
    assert!(t.contains("requests"), "{t}");
    assert_plain(&t);

    // --- run, während Hedge im Hintergrund läuft: ein Satz statt eines Port-Fehlers
    let out = env.hedge(&["run"]).await;
    let t = text(&out);
    assert!(!out.status.success(), "{t}");
    assert!(t.contains("already running in the background"), "{t}");
    assert!(t.contains("hedge status") && t.contains("hedge off"), "{t}");

    // --- off: erst die URL, dann der Dienst
    let out = env.hedge(&["off"]).await;
    let t = text(&out);
    assert!(out.status.success(), "{t}");
    assert!(t.contains("Hedge is off."), "{t}");
    assert!(t.contains("will not start at login"), "{t}");
    assert!(t.contains("recorded as entry #"), "{t}");
    assert!(t.contains("until you restart them"), "{t}");
    assert_plain(&t);
    assert_eq!(env.base_url(), None);
    assert_eq!(env.settings()["env"]["FOO"], "bar");
    assert_eq!(env.settings()["model"], "opus");
    assert!(!env.healthy().await);
    assert!(!env.service_file().exists());
    let calls = env.calls();
    match kind {
        Kind::Launchd => {
            assert!(
                calls.iter().any(|c| c.starts_with("bootout gui/")),
                "{calls:?}"
            );
            assert!(!calls.iter().any(|c| c.starts_with("unload")), "{calls:?}");
        }
        Kind::Systemd => {
            assert!(
                calls.contains(&"disable --now hedge.service".to_owned()),
                "{calls:?}"
            );
        }
    }

    // Im Witness steht, wann eingeschaltet und wann ausgeschaltet wurde –
    // und das Ausschalten steht vor dem Ende des Proxys: Er hat es selbst
    // geschrieben, niemand sonst.
    let events = env.events();
    let (start, on, off, stop) = (
        position(&events, "start"),
        position(&events, "on"),
        position(&events, "off"),
        position(&events, "stop"),
    );
    assert!(start < on && on < off && off < stop, "{events:?}");
    let out = env.hedge(&["verify"]).await;
    assert!(out.status.success(), "{}", text(&out));

    // --- off, zum zweiten Mal
    let out = env.hedge(&["off"]).await;
    let t = text(&out);
    assert!(out.status.success(), "{t}");
    assert!(t.contains("Hedge is already off."), "{t}");
    assert!(t.contains("hedge on"), "{t}");
    assert_eq!(env.events(), events, "a second `off` records nothing");

    // --- status: aus, sauber
    let out = env.hedge(&["status"]).await;
    let t = text(&out);
    assert!(out.status.success(), "{t}");
    assert!(t.contains("Hedge is off."), "{t}");
    assert!(t.contains("hedge on"), "{t}");
}

#[tokio::test(flavor = "multi_thread")]
async fn on_starts_hedge_before_it_points_claude_code_and_off_reverses_it_launchd() {
    on_then_off(Kind::Launchd).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn on_starts_hedge_before_it_points_claude_code_and_off_reverses_it_systemd() {
    on_then_off(Kind::Systemd).await;
}

async fn failed_start(kind: Kind) {
    let env = Env::new(kind).await;
    env.write_settings(&json!({ "env": { "FOO": "bar" } }));
    let before = std::fs::read_to_string(env.settings_path()).unwrap();
    // Die Config ist in Ordnung, aber Hedge kann nicht starten.
    std::fs::write(env.home.join(".hedge/witness.key"), "not a key").unwrap();

    let out = env.hedge(&["on"]).await;
    let t = text(&out);
    assert_eq!(out.status.code(), Some(1), "{t}");
    assert!(t.contains("Hedge did not start."), "{t}");
    assert!(t.contains("Claude Code was not changed."), "{t}");
    // Der Grund aus der Logdatei und der nächste Schritt.
    assert!(t.contains("hedge: "), "{t}");
    assert!(t.contains("hedge doctor"), "{t}");
    assert_eq!(
        std::fs::read_to_string(env.settings_path()).unwrap(),
        before
    );
    // Nichts halb Eingerichtetes bleibt zurück.
    assert!(!env.service_file().exists());
    assert!(!env.healthy().await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_start_leaves_claude_code_alone_launchd() {
    failed_start(Kind::Launchd).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_start_leaves_claude_code_alone_systemd() {
    failed_start(Kind::Systemd).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn on_refuses_before_it_starts_anything() {
    // Kaputte settings.json: Fehler mit Pfad, Datei bleibt, nichts gestartet.
    let env = Env::new(Kind::Launchd).await;
    std::fs::create_dir_all(env.settings_path().parent().unwrap()).unwrap();
    std::fs::write(env.settings_path(), "{ broken").unwrap();
    let out = env.hedge(&["on"]).await;
    let t = text(&out);
    assert_eq!(out.status.code(), Some(1), "{t}");
    assert!(
        t.contains(&env.settings_path().display().to_string()),
        "{t}"
    );
    assert!(t.contains("not valid JSON"), "{t}");
    assert_eq!(
        std::fs::read_to_string(env.settings_path()).unwrap(),
        "{ broken"
    );
    assert_eq!(env.starts(), 0);
    let out = env.hedge(&["off"]).await;
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert_eq!(
        std::fs::read_to_string(env.settings_path()).unwrap(),
        "{ broken"
    );

    // Kaputte Config: nichts gestartet, nächster Schritt genannt.
    let env = Env::new(Kind::Systemd).await;
    std::fs::write(env.config_path(), "mode = \"nonsense\"").unwrap();
    let out = env.hedge(&["on"]).await;
    let t = text(&out);
    assert_eq!(out.status.code(), Some(1), "{t}");
    assert!(t.contains("Claude Code was not changed"), "{t}");
    assert!(t.contains("hedge on"), "{t}");
    assert_eq!(env.starts(), 0);
    assert_eq!(env.base_url(), None);

    // Der Port gehört einem anderen Programm.
    let env = Env::new(Kind::Systemd).await;
    let _other = std::net::TcpListener::bind(("127.0.0.1", env.port)).unwrap();
    let out = env.hedge(&["on"]).await;
    let t = text(&out);
    assert_eq!(out.status.code(), Some(1), "{t}");
    assert!(t.contains("already used by another program"), "{t}");
    assert!(t.contains("server.listen"), "{t}");
    assert_eq!(env.starts(), 0);
    assert_eq!(env.base_url(), None);

    // Eine fremde Adresse wird nie angefasst, weder von on noch von off.
    let env = Env::new(Kind::Launchd).await;
    let foreign = json!({ "env": { "ANTHROPIC_BASE_URL": "https://llm.example.com/v1" } });
    env.write_settings(&foreign);
    let out = env.hedge(&["on"]).await;
    let t = text(&out);
    assert_eq!(out.status.code(), Some(1), "{t}");
    assert!(
        t.contains("https://llm.example.com/v1") && t.contains("not Hedge"),
        "{t}"
    );
    assert_eq!(env.starts(), 0);
    let out = env.hedge(&["off"]).await;
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(env.settings(), foreign);
    let out = env.hedge(&["status"]).await;
    let t = text(&out);
    assert!(out.status.success(), "{t}");
    assert!(t.contains("leaves that entry alone"), "{t}");
}

async fn no_background_here(kind: Kind) {
    let env = Env::new(kind).await;
    std::fs::write(env.tools.join("unusable"), "").unwrap();
    let out = env.hedge(&["on"]).await;
    let t = text(&out);
    assert_eq!(out.status.code(), Some(1), "{t}");
    assert!(t.contains("cannot run in the background here"), "{t}");
    assert!(t.contains("Claude Code was not changed"), "{t}");
    assert!(t.contains("hedge run"), "{t}");
    assert_eq!(env.starts(), 0);
    assert_eq!(env.base_url(), None);
    assert!(!env.service_file().exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_way_to_run_in_the_background_on_recommends_hedge_run() {
    no_background_here(Kind::Systemd).await;
    no_background_here(Kind::Launchd).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hedge_in_a_terminal_is_used_as_it_is() {
    let env = Env::new(Kind::Launchd).await;
    let mut run = env
        .command(&["run"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if env.healthy().await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(env.healthy().await);

    let out = env.hedge(&["on"]).await;
    let t = text(&out);
    assert!(out.status.success(), "{t}");
    assert!(t.contains("Hedge is on."), "{t}");
    assert!(t.contains("runs in a terminal"), "{t}");
    assert_eq!(env.base_url().as_deref(), Some(env.agent_url().as_str()));
    assert_eq!(
        env.starts(),
        0,
        "nothing is started next to a running hedge"
    );
    assert!(!env.service_file().exists());

    // Ein zweites `hedge run` sagt, was los ist.
    let out = env.hedge(&["run"]).await;
    let t = text(&out);
    assert!(!out.status.success(), "{t}");
    assert!(
        t.contains("already running") && t.contains("hedge status"),
        "{t}"
    );

    let out = env.hedge(&["off"]).await;
    let t = text(&out);
    assert!(out.status.success(), "{t}");
    assert!(t.contains("Hedge is off."), "{t}");
    assert!(t.contains("still runs in a terminal"), "{t}");
    assert_eq!(env.base_url(), None);
    assert!(
        env.healthy().await,
        "off does not stop a hedge it did not start"
    );
    let events = env.events();
    assert!(
        position(&events, "on") < position(&events, "off"),
        "{events:?}"
    );

    // SAFETY: Beendet den Prozess, den dieser Test gestartet hat.
    unsafe {
        libc::kill(run.id().unwrap() as i32, libc::SIGTERM);
    }
    let _ = run.wait().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn status_and_doctor_name_the_state_and_the_next_step() {
    let env = Env::new(Kind::Launchd).await;

    // Aus, sauber.
    let out = env.hedge(&["status"]).await;
    let t = text(&out);
    assert!(out.status.success(), "{t}");
    assert!(
        t.contains("Hedge is off. Claude Code talks to Anthropic directly."),
        "{t}"
    );

    // Die URL steht von Hand drin, Hedge läuft nicht: der Fehler, um den es geht.
    env.write_settings(&json!({ "env": { "ANTHROPIC_BASE_URL": env.agent_url() } }));
    let out = env.hedge(&["status"]).await;
    let t = text(&out);
    assert_eq!(out.status.code(), Some(1), "{t}");
    assert!(
        t.contains("Claude Code points to Hedge, but Hedge is not running."),
        "{t}"
    );
    assert!(t.contains("hedge on") && t.contains("start Hedge"), "{t}");
    assert!(
        t.contains("hedge off") && t.contains("work without Hedge"),
        "{t}"
    );
    assert_plain(&t);

    let out = env.hedge(&["doctor"]).await;
    let t = text(&out);
    assert_eq!(out.status.code(), Some(1), "{t}");
    assert!(
        t.contains("Claude Code points to Hedge, but Hedge is not running."),
        "{t}"
    );
    // Ein gestoppter Proxy bekommt keinen Haken.
    let port_line = t.lines().find(|l| l.contains(" port ")).unwrap();
    assert!(
        port_line.contains("not running") && !port_line.contains('✓'),
        "{t}"
    );
    assert!(!t.contains("everything looks good"), "{t}");

    // `off` löst es auf – und bezeugt es selbst, weil kein Proxy schreibt.
    let out = env.hedge(&["off"]).await;
    let t = text(&out);
    assert!(out.status.success(), "{t}");
    assert!(t.contains("recorded as entry #"), "{t}");
    assert_eq!(env.base_url(), None);
    assert_eq!(env.events(), ["off"]);
    let out = env.hedge(&["verify"]).await;
    assert!(out.status.success(), "{}", text(&out));

    // Hedge läuft, Claude Code geht daran vorbei: Hinweis, kein Fehler.
    let out = env.hedge(&["on"]).await;
    assert!(out.status.success(), "{}", text(&out));
    env.write_settings(&json!({ "env": {} }));
    let out = env.hedge(&["status"]).await;
    let t = text(&out);
    assert!(out.status.success(), "{t}");
    assert!(t.contains("Claude Code goes past it"), "{t}");
    // `on` setzt dann nur die URL und startet nichts neu.
    let out = env.hedge(&["on"]).await;
    let t = text(&out);
    assert!(out.status.success(), "{t}");
    assert!(t.contains("Hedge is on."), "{t}");
    assert_eq!(env.starts(), 1);
    assert_eq!(env.base_url().as_deref(), Some(env.agent_url().as_str()));
}

async fn listen_changed_while_running(kind: Kind) {
    let mut env = Env::new(kind).await;
    let out = env.hedge(&["on"]).await;
    assert!(out.status.success(), "{}", text(&out));
    let (old, new) = (env.port, free_port());

    // Die Config ändert sich, der Port des laufenden Prozesses nicht.
    env.set_listen(new);
    env.port = new;
    let out = env.hedge(&["status"]).await;
    let t = text(&out);
    assert!(
        t.contains(&format!("Hedge is running on http://127.0.0.1:{old}")),
        "{t}"
    );
    assert!(t.contains(&format!("http://127.0.0.1:{new}")), "{t}");
    assert!(t.contains("hedge on"), "{t}");
    // Die Zähler kommen vom laufenden Prozess, nicht vom leeren neuen Port.
    assert!(t.contains("requests"), "{t}");
    let out = env.hedge(&["doctor"]).await;
    let t = text(&out);
    assert!(
        t.contains(&format!("hedge is running on http://127.0.0.1:{old}")),
        "{t}"
    );

    // `on` zieht Hedge und Claude Code auf die neue Adresse um.
    let out = env.hedge(&["on"]).await;
    let t = text(&out);
    assert!(out.status.success(), "{t}");
    assert!(t.contains("restarted"), "{t}");
    assert!(env.healthy().await);
    assert!(!env.healthy_at(old).await);
    assert_eq!(env.base_url().as_deref(), Some(env.agent_url().as_str()));
    assert_eq!(env.starts(), 2);

    let out = env.hedge(&["off"]).await;
    assert!(out.status.success(), "{}", text(&out));
    let out = env.hedge(&["verify"]).await;
    assert!(out.status.success(), "{}", text(&out));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_changed_listen_address_is_found_and_fixed_by_on_launchd() {
    listen_changed_while_running(Kind::Launchd).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_changed_listen_address_is_found_and_fixed_by_on_systemd() {
    listen_changed_while_running(Kind::Systemd).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_replaced_binary_is_noticed_and_on_restarts_with_it() {
    let mut env = Env::new(Kind::Systemd).await;
    // Ein eigenes Binary, damit der Test das gebaute nicht anfasst.
    let bin = env.tools.join("bin").join("hedge");
    std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
    std::fs::copy(env!("CARGO_BIN_EXE_hedge"), &bin).unwrap();
    env.bin = bin.clone();

    let out = env.hedge(&["on"]).await;
    assert!(out.status.success(), "{}", text(&out));
    let out = env.hedge(&["doctor"]).await;
    assert!(!text(&out).contains("was replaced"), "{}", text(&out));

    // `cargo install --force`: dieselbe Stelle, eine neuere Datei.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let touched = std::process::Command::new("touch")
        .arg(&bin)
        .status()
        .unwrap();
    assert!(touched.success());

    let out = env.hedge(&["doctor"]).await;
    let t = text(&out);
    assert!(
        t.contains("the hedge binary was replaced after the running Hedge started"),
        "{t}"
    );
    assert!(t.contains("hedge on"), "{t}");
    let out = env.hedge(&["status"]).await;
    let t = text(&out);
    assert!(out.status.success(), "{t}");
    assert!(
        t.contains("Hedge is on, but the hedge binary was replaced"),
        "{t}"
    );

    let out = env.hedge(&["on"]).await;
    let t = text(&out);
    assert!(out.status.success(), "{t}");
    assert!(t.contains("restarted"), "{t}");
    assert_eq!(env.starts(), 2);
    assert_eq!(env.base_url().as_deref(), Some(env.agent_url().as_str()));
    let out = env.hedge(&["doctor"]).await;
    assert!(!text(&out).contains("was replaced"), "{}", text(&out));

    let out = env.hedge(&["off"]).await;
    assert!(out.status.success(), "{}", text(&out));
}

#[tokio::test(flavor = "multi_thread")]
async fn init_points_claude_code_at_hedge_only_together_with_a_running_hedge() {
    // Ohne Terminal und ohne Angabe: nichts einrichten, auf `hedge on` verweisen.
    let env = Env::new(Kind::Launchd).await;
    let out = env.hedge(&["init", "--claude-code"]).await;
    let t = text(&out);
    assert!(out.status.success(), "{t}");
    assert!(t.contains("not changed"), "{t}");
    assert!(t.contains("hedge on"), "{t}");
    assert_eq!(env.base_url(), None);
    assert_eq!(env.starts(), 0);
    // Überall `hedge watch`, nirgends mehr `hedge tail -f`.
    assert!(
        t.contains("hedge watch") && !t.contains("hedge tail -f"),
        "{t}"
    );

    // --service: wie `hedge on`.
    let out = env.hedge(&["init", "--claude-code", "--service"]).await;
    let t = text(&out);
    assert!(out.status.success(), "{t}");
    assert!(t.contains("Hedge is on."), "{t}");
    assert!(env.healthy().await);
    assert_eq!(env.base_url().as_deref(), Some(env.agent_url().as_str()));
    let out = env.hedge(&["off"]).await;
    assert!(out.status.success(), "{}", text(&out));

    // --no-service: für Skripte, die `hedge run` selbst starten.
    let out = env.hedge(&["init", "--claude-code", "--no-service"]).await;
    let t = text(&out);
    assert!(out.status.success(), "{t}");
    assert!(t.contains("hedge run"), "{t}");
    assert_eq!(env.base_url().as_deref(), Some(env.agent_url().as_str()));
    assert_eq!(env.starts(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn logs_shows_what_the_background_process_wrote() {
    let env = Env::new(Kind::Systemd).await;
    let out = env.hedge(&["logs"]).await;
    let t = text(&out);
    assert!(out.status.success(), "{t}");
    assert!(t.contains("No log yet") && t.contains("hedge on"), "{t}");

    assert!(env.hedge(&["on"]).await.status.success());
    let out = env.hedge(&["logs", "-n", "5"]).await;
    let t = text(&out);
    assert!(out.status.success(), "{t}");
    assert!(t.contains("hedge started"), "{t}");
    assert!(t.lines().count() <= 5, "{t}");
    assert!(env.hedge(&["off"]).await.status.success());
}
