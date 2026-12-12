//! `hedge on`, `hedge off`, `hedge logs`: Hedge im Hintergrund.
//!
//! Für den Menschen gibt es nur an und aus. Dahinter steht ein Dienst des
//! Nutzers – ein LaunchAgent auf macOS, eine systemd-User-Unit auf Linux –,
//! der Hedge beim Login startet und nach einem Absturz wieder hochholt.
//!
//! Der Kern ist die Reihenfolge: Claude Code zeigt nie auf einen Hedge, der
//! nicht läuft. `on` setzt die URL erst, wenn `/health` antwortet; `off`
//! nimmt sie weg, bevor der Dienst endet.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

use crate::ui::Paint;
use serde_json::Value;

use super::settings::{self, Target};
use super::{Control, Remote, Result, agent_url, fail, hedge_client, ok};
use crate::config::{self, Config};
use crate::witness;

/// Name des LaunchAgents.
pub(crate) const LABEL: &str = "dev.hedge.proxy";
/// Name der systemd-Unit.
pub(crate) const UNIT: &str = "hedge.service";
/// Die Dienst-Definition setzt diese Variable: Dorthin schreibt `hedge run`
/// seine Ausgabe, wenn kein Terminal da ist.
pub(crate) const LOG_ENV: &str = "HEDGE_LOG_FILE";
/// Ab dieser Größe wird die Logdatei abgelegt (eine Generation bleibt).
const LOG_LIMIT: u64 = 5 * 1024 * 1024;
/// So lange darf Hedge nach dem Start brauchen, bis `/health` antwortet.
const START_TIMEOUT: Duration = Duration::from_secs(20);

// ---------- wer den Dienst verwaltet ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Manager {
    Launchd,
    Systemd,
}

/// Das Ergebnis eines Aufrufs von `launchctl` oder `systemctl`.
struct Ran {
    ok: bool,
    stdout: String,
    stderr: String,
}

impl Ran {
    fn says(&self) -> String {
        let text = if self.stderr.trim().is_empty() {
            self.stdout.trim()
        } else {
            self.stderr.trim()
        };
        text.lines().last().unwrap_or("no output").to_owned()
    }
}

fn run_tool(tool: &str, args: &[&str]) -> std::io::Result<Ran> {
    let out = Command::new(tool).args(args).output()?;
    Ok(Ran {
        ok: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

impl Manager {
    /// Was dieses Betriebssystem mitbringt. `HEDGE_SERVICE_MANAGER`
    /// (`launchd`, `systemd`, `none`) überstimmt das – für Tests, die beide
    /// Wege auf einem Rechner prüfen.
    pub(crate) fn detect() -> Option<Manager> {
        match std::env::var("HEDGE_SERVICE_MANAGER").ok().as_deref() {
            Some("launchd") => return Some(Manager::Launchd),
            Some("systemd") => return Some(Manager::Systemd),
            Some("none") => return None,
            _ => {}
        }
        if cfg!(target_os = "macos") {
            Some(Manager::Launchd)
        } else if cfg!(target_os = "linux") {
            Some(Manager::Systemd)
        } else {
            None
        }
    }

    /// Technischer Name, nur für `hedge doctor` und Fehlerdetails.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Manager::Launchd => "launchd agent",
            Manager::Systemd => "systemd user unit",
        }
    }

    pub(crate) fn id(self) -> &'static str {
        match self {
            Manager::Launchd => LABEL,
            Manager::Systemd => UNIT,
        }
    }

    /// Wo die Dienst-Definition liegt.
    pub(crate) fn file(self) -> PathBuf {
        let home = config::home_dir().unwrap_or_else(|| PathBuf::from("."));
        match self {
            Manager::Launchd => home
                .join("Library")
                .join("LaunchAgents")
                .join(format!("{LABEL}.plist")),
            Manager::Systemd => std::env::var_os("XDG_CONFIG_HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".config"))
                .join("systemd")
                .join("user")
                .join(UNIT),
        }
    }

    fn domain() -> String {
        // SAFETY: getuid liest nur die Nutzer-ID des Prozesses.
        format!("gui/{}", unsafe { libc::getuid() })
    }

    fn target() -> String {
        format!("{}/{LABEL}", Self::domain())
    }

    /// Kann dieser Rechner Dienste des Nutzers verwalten? `Err` trägt einen
    /// Satz, der erklärt, warum nicht.
    pub(crate) fn usable(self) -> std::result::Result<(), String> {
        match self {
            Manager::Launchd => match run_tool("launchctl", &["print", &Self::domain()]) {
                Ok(r) if r.ok => Ok(()),
                Ok(_) => Err(
                    "this login has no desktop session (for example over SSH), so nothing can be started at login from here"
                        .into(),
                ),
                Err(_) => Err("launchctl was not found".into()),
            },
            Manager::Systemd => match run_tool("systemctl", &["--user", "show-environment"]) {
                Ok(r) if r.ok => Ok(()),
                Ok(_) => Err(
                    "this system has no systemd for your user (common in containers and some WSL setups)"
                        .into(),
                ),
                Err(_) => Err("this system has no systemd (common in containers)".into()),
            },
        }
    }

    /// Kennt der Dienst-Manager Hedge gerade (geladen oder aktiv)?
    pub(crate) fn loaded(self) -> bool {
        match self {
            Manager::Launchd => {
                run_tool("launchctl", &["print", &Self::target()]).is_ok_and(|r| r.ok)
            }
            Manager::Systemd => run_tool("systemctl", &["--user", "is-active", UNIT])
                .is_ok_and(|r| matches!(r.stdout.trim(), "active" | "activating" | "reloading")),
        }
    }

    /// Lädt die Definition und startet Hedge. Ein schon geladener Dienst
    /// wird dabei durch den neuen ersetzt.
    fn start(self, file: &Path) -> std::result::Result<(), String> {
        let tool_err = |e: std::io::Error| format!("{}: {e}", self.tool());
        match self {
            Manager::Launchd => {
                if self.loaded() {
                    self.stop()?;
                }
                // Ein früher abgeschalteter Dienst ließe sich sonst nicht laden.
                let _ = run_tool("launchctl", &["enable", &Self::target()]);
                let path = file.to_string_lossy();
                let mut last = String::new();
                // Kurz nach einem bootout lehnt launchd das Laden noch ab.
                for _ in 0..10 {
                    let r = run_tool("launchctl", &["bootstrap", &Self::domain(), &path])
                        .map_err(tool_err)?;
                    if r.ok {
                        return Ok(());
                    }
                    last = r.says();
                    std::thread::sleep(Duration::from_millis(300));
                }
                Err(format!("launchctl bootstrap: {last}"))
            }
            Manager::Systemd => {
                let sys = |args: &[&str]| -> std::result::Result<(), String> {
                    let mut full = vec!["--user"];
                    full.extend_from_slice(args);
                    let r = run_tool("systemctl", &full).map_err(tool_err)?;
                    if r.ok {
                        Ok(())
                    } else {
                        Err(format!("systemctl {}: {}", args.join(" "), r.says()))
                    }
                };
                sys(&["daemon-reload"])?;
                // Nach zu vielen Fehlstarts verweigert systemd den nächsten.
                let _ = run_tool("systemctl", &["--user", "reset-failed", UNIT]);
                sys(&["enable", UNIT])?;
                sys(&["restart", UNIT])
            }
        }
    }

    /// Beendet Hedge und meldet den Dienst ab, sodass er nicht neu startet.
    fn stop(self) -> std::result::Result<(), String> {
        match self {
            Manager::Launchd => {
                if !self.loaded() {
                    return Ok(());
                }
                let r = run_tool("launchctl", &["bootout", &Self::target()])
                    .map_err(|e| format!("launchctl: {e}"))?;
                // bootout kehrt manchmal zurück, bevor der Prozess weg ist.
                for _ in 0..100 {
                    if !self.loaded() {
                        return Ok(());
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
                Err(format!("launchctl bootout: {}", r.says()))
            }
            Manager::Systemd => {
                let r = run_tool("systemctl", &["--user", "disable", "--now", UNIT])
                    .map_err(|e| format!("systemctl: {e}"))?;
                if r.ok || !self.loaded() {
                    Ok(())
                } else {
                    Err(format!("systemctl disable --now: {}", r.says()))
                }
            }
        }
    }

    /// Nach dem Löschen der Definition: dem Manager Bescheid sagen.
    fn forget(self) {
        if self == Manager::Systemd {
            let _ = run_tool("systemctl", &["--user", "daemon-reload"]);
        }
    }

    fn tool(self) -> &'static str {
        match self {
            Manager::Launchd => "launchctl",
            Manager::Systemd => "systemctl",
        }
    }
}

// ---------- die Dienst-Definition ----------

/// Alles, was in der Dienst-Definition steht.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Spec {
    pub exe: PathBuf,
    pub config: PathBuf,
    pub log: PathBuf,
    pub home: PathBuf,
    /// Umgebung zum Zeitpunkt von `hedge on`, schon gefiltert und ergänzt.
    pub env: Vec<(String, String)>,
}

/// Variablen, die der Dienst aus der Shell von `hedge on` übernimmt. Ein
/// Dienst startet ohne Shell-Umgebung: Ohne sie fände Hedge weder den
/// Firmen-Proxy noch `docker`.
const INHERITED: &[&str] = &[
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "NO_PROXY",
    "ALL_PROXY",
    "https_proxy",
    "http_proxy",
    "no_proxy",
    "all_proxy",
    "DOCKER_HOST",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
];

pub(crate) fn log_path() -> PathBuf {
    config::default_dir().join("hedge.log")
}

/// `PATH` für den Dienst: der aus der Shell, ergänzt um die Orte, an denen
/// `docker`, `podman` und `hedge` üblicherweise liegen.
fn service_path(current: Option<&str>, home: &Path) -> String {
    let mut dirs: Vec<String> = current
        .unwrap_or("")
        .split(':')
        .filter(|d| d.starts_with('/'))
        .map(str::to_owned)
        .collect();
    let extra = [
        home.join(".cargo/bin").to_string_lossy().into_owned(),
        home.join(".orbstack/bin").to_string_lossy().into_owned(),
        "/opt/homebrew/bin".into(),
        "/usr/local/bin".into(),
        "/usr/bin".into(),
        "/bin".into(),
        "/usr/sbin".into(),
        "/sbin".into(),
    ];
    for d in extra {
        if !dirs.contains(&d) {
            dirs.push(d);
        }
    }
    let mut seen = std::collections::HashSet::new();
    dirs.retain(|d| seen.insert(d.clone()));
    dirs.join(":")
}

impl Spec {
    /// Baut die Definition aus einer Umgebung. `get` liest eine Variable.
    pub(crate) fn build(
        exe: PathBuf,
        config: PathBuf,
        home: PathBuf,
        log: PathBuf,
        get: impl Fn(&str) -> Option<String>,
    ) -> Spec {
        let mut env = vec![
            (
                "PATH".to_owned(),
                service_path(get("PATH").as_deref(), &home),
            ),
            ("HOME".to_owned(), home.to_string_lossy().into_owned()),
            (
                "HEDGE_CONFIG".to_owned(),
                config.to_string_lossy().into_owned(),
            ),
            (LOG_ENV.to_owned(), log.to_string_lossy().into_owned()),
            ("NO_COLOR".to_owned(), "1".to_owned()),
        ];
        for name in INHERITED {
            if let Some(value) = get(name).filter(|v| !v.is_empty()) {
                env.push(((*name).to_owned(), value));
            }
        }
        Spec {
            exe,
            config,
            log,
            home,
            env,
        }
    }

    /// Die Definition für diesen Aufruf von `hedge on`.
    fn current(config_path: &Path) -> Result<Spec> {
        let home = config::home_dir().ok_or("HOME is not set")?;
        let config = absolute(config_path);
        Ok(Spec::build(own_exe()?, config, home, log_path(), |name| {
            std::env::var(name).ok()
        }))
    }

    pub(crate) fn render(&self, manager: Manager) -> String {
        match manager {
            Manager::Launchd => self.plist(),
            Manager::Systemd => self.unit(),
        }
    }

    /// Der LaunchAgent. `KeepAlive` nur nach einem Fehler: Ein sauberes Ende
    /// (`hedge off`) bleibt ein Ende. `ThrottleInterval` bremst die Schleife,
    /// wenn Hedge sofort wieder scheitert (kaputte Config).
    pub(crate) fn plist(&self) -> String {
        let s = |p: &Path| xml(&p.to_string_lossy());
        let env: String = self
            .env
            .iter()
            .map(|(k, v)| {
                format!(
                    "    <key>{}</key>\n    <string>{}</string>\n",
                    xml(k),
                    xml(v)
                )
            })
            .collect();
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- Written by `hedge on`, removed by `hedge off`. Changes are overwritten. -->
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{exe}</string>
    <string>run</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
{env}  </dict>
  <key>WorkingDirectory</key>
  <string>{home}</string>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>ThrottleInterval</key>
  <integer>30</integer>
  <key>StandardOutPath</key>
  <string>{log}</string>
  <key>StandardErrorPath</key>
  <string>{log}</string>
</dict>
</plist>
"#,
            exe = s(&self.exe),
            home = s(&self.home),
            log = s(&self.log),
        )
    }

    /// Die systemd-Unit. Neustart nur nach einem Fehler, und höchstens
    /// fünfmal in zwei Minuten: Eine kaputte Config dreht keine Schleife.
    pub(crate) fn unit(&self) -> String {
        let env: String = self
            .env
            .iter()
            .map(|(k, v)| format!("Environment=\"{}={}\"\n", k, systemd_quoted(v)))
            .collect();
        format!(
            r#"# Written by `hedge on`, removed by `hedge off`. Changes are overwritten.
[Unit]
Description=Hedge - AI Guard Proxy
StartLimitIntervalSec=120
StartLimitBurst=5

[Service]
ExecStart="{exe}" run
WorkingDirectory={home}
{env}Restart=on-failure
RestartSec=2
StandardOutput=append:{log}
StandardError=append:{log}

[Install]
WantedBy=default.target
"#,
            exe = systemd_quoted(&self.exe.to_string_lossy()).replace('$', "$$"),
            home = self.home.to_string_lossy().replace('%', "%%"),
            log = self.log.to_string_lossy().replace('%', "%%"),
        )
    }

    /// Passt eine vorhandene Definition noch zu diesem Binary und dieser
    /// Config? Die Umgebung zählt nicht: Sie ändert sich von Shell zu Shell,
    /// und `hedge on` soll beim zweiten Aufruf nichts tun.
    fn matches(&self, manager: Manager, existing: &str) -> bool {
        let (exe, config) = (self.exe.to_string_lossy(), self.config.to_string_lossy());
        match manager {
            Manager::Launchd => {
                existing.contains(&format!("<string>{}</string>", xml(&exe)))
                    && existing.contains(&format!("<string>{}</string>", xml(&config)))
            }
            Manager::Systemd => {
                existing.contains(&format!(
                    "ExecStart=\"{}\" run",
                    systemd_quoted(&exe).replace('$', "$$")
                )) && existing.contains(&format!("HEDGE_CONFIG={}\"", systemd_quoted(&config)))
            }
        }
    }
}

fn xml(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Ein Wert innerhalb von doppelten Anführungszeichen in einer Unit-Datei.
fn systemd_quoted(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%")
}

fn absolute(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|d| d.join(path))
                .unwrap_or_else(|_| path.to_path_buf())
        }
    })
}

/// Der absolute Pfad zu diesem Binary, so wie er im `PATH` steht. Ein
/// Symlink (Homebrew) wird nicht aufgelöst: Er zeigt nach einem Update auf
/// die neue Version, das aufgelöste Ziel nicht.
fn own_exe() -> Result<PathBuf> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot find the hedge binary: {e}"))?;
    let real = std::fs::canonicalize(&exe).unwrap_or_else(|_| exe.clone());
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path).filter(|d| d.is_absolute()) {
            let candidate = dir.join("hedge");
            if std::fs::canonicalize(&candidate).is_ok_and(|c| c == real) {
                return Ok(candidate);
            }
        }
    }
    Ok(exe)
}

// ---------- läuft Hedge? ----------

/// Was `hedge run` über sich neben die Config schreibt: an welcher Adresse
/// es wirklich lauscht. Die Config kann sich im Betrieb ändern, der Port
/// eines laufenden Prozesses nicht.
pub(crate) fn runtime_path(config_path: &Path) -> PathBuf {
    config_path.with_extension("run.json")
}

pub(crate) fn write_runtime(config_path: &Path, listen: &str, control: Option<&str>) {
    let doc = serde_json::json!({
        "pid": std::process::id(),
        "listen": listen,
        "control_listen": control,
        "version": env!("CARGO_PKG_VERSION"),
    });
    let _ = std::fs::write(runtime_path(config_path), doc.to_string() + "\n");
}

pub(crate) fn remove_runtime(config_path: &Path) {
    let path = runtime_path(config_path);
    // Nur die eigene Datei: Ein zweiter Prozess kann sie inzwischen neu
    // geschrieben haben.
    let own = std::fs::read_to_string(&path)
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .is_some_and(|v| v["pid"].as_u64() == Some(u64::from(std::process::id())));
    if own {
        let _ = std::fs::remove_file(path);
    }
}

/// Adressen (Proxy, Steuer-API) des Prozesses, der sich zuletzt gemeldet hat.
fn runtime_urls(config_path: &Path) -> Option<(String, String)> {
    let text = std::fs::read_to_string(runtime_path(config_path)).ok()?;
    let doc: Value = serde_json::from_str(&text).ok()?;
    let listen = doc["listen"].as_str()?;
    let control = doc["control_listen"].as_str().unwrap_or(listen);
    Some((config::local_url(listen), config::local_url(control)))
}

/// Wo Hedge gerade läuft, von diesem Rechner aus gesehen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Running {
    /// An der Adresse aus der Config.
    Up,
    /// An einer anderen Adresse als der aus der Config: `server.listen`
    /// wurde geändert, während Hedge lief.
    Elsewhere {
        proxy: String,
        control: String,
    },
    Down,
}

impl Running {
    pub(crate) fn is_up(&self) -> bool {
        !matches!(self, Running::Down)
    }
}

async fn healthy(base: &str) -> bool {
    let Ok(http) = hedge_client(base, Duration::from_secs(2)) else {
        return false;
    };
    match http.get(format!("{base}/health")).send().await {
        Ok(r) if r.status().is_success() => r.text().await.is_ok_and(|t| t.trim() == "ok"),
        _ => false,
    }
}

pub(crate) async fn probe(cfg: &Config, config_path: &Path) -> Running {
    if healthy(&cfg.proxy_url()).await {
        return Running::Up;
    }
    if let Some((proxy, control)) = runtime_urls(config_path)
        && proxy != cfg.proxy_url()
        && healthy(&proxy).await
    {
        return Running::Elsewhere { proxy, control };
    }
    Running::Down
}

/// Die Steuer-API des laufenden Hedge, falls er woanders lauscht als die
/// Config sagt. Für alle Befehle, die mit dem laufenden Prozess sprechen.
pub(crate) fn moved_control_url(cfg: &Config, config_path: &Path) -> Option<String> {
    let (_, control) = runtime_urls(config_path)?;
    (control != cfg.control_url()).then_some(control)
}

/// Läuft Hedge mit einem älteren Binary als dem, das jetzt installiert ist?
/// `status` ist die Antwort von `/_hedge/status`. Liefert den Satz dazu.
pub(crate) fn outdated(status: &Value) -> Option<String> {
    let ours = env!("CARGO_PKG_VERSION");
    if let Some(theirs) = status["version"].as_str()
        && theirs != ours
    {
        return Some(format!(
            "the running Hedge is version {theirs}, the installed one is {ours}"
        ));
    }
    let started = super::parse_ts(status["started_at"].as_str()?)?;
    let exe = PathBuf::from(status["exe"].as_str()?);
    let modified: chrono::DateTime<chrono::Utc> =
        std::fs::metadata(&exe).ok()?.modified().ok()?.into();
    outdated_since(started, modified).then(|| {
        format!(
            "the hedge binary was replaced after the running Hedge started ({})",
            super::human_ts(&started.to_rfc3339())
        )
    })
}

/// Ein paar Sekunden Abstand: `started_at` ist auf Sekunden gerundet.
pub(crate) fn outdated_since(
    started: chrono::DateTime<chrono::Utc>,
    binary_modified: chrono::DateTime<chrono::Utc>,
) -> bool {
    binary_modified > started + chrono::Duration::seconds(2)
}

async fn running_status(config_path: &Path) -> Option<Value> {
    Control::new(config_path, Remote::default())
        .ok()?
        .call(reqwest::Method::GET, "/_hedge/status")
        .await
        .ok()
}

// ---------- Diagnose: die Zustandstabelle ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Level {
    /// Claude Code läuft durch Hedge.
    Ok,
    /// Aus, sauber.
    Off,
    /// Es funktioniert, aber nicht so, wie man denkt.
    Hint,
    /// Claude Code scheitert so.
    Error,
}

/// Ein Zustand, ein Satz dazu, ein nächster Schritt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Diagnosis {
    pub level: Level,
    pub headline: String,
    /// (Befehl oder Handgriff, was er bewirkt)
    pub next: Vec<(String, String)>,
}

pub(crate) fn diagnose(
    target: &Target,
    running: &Running,
    outdated: Option<&str>,
    cfg: &Config,
) -> Diagnosis {
    let step = |cmd: &str, what: &str| (cmd.to_owned(), what.to_owned());
    let d = |level, headline: String, next| Diagnosis {
        level,
        headline,
        next,
    };
    match (target, running) {
        (Target::Foreign(url), _) => d(
            Level::Hint,
            format!(
                "Claude Code points to {url}, which is not this Hedge. Hedge leaves that entry alone{}.",
                if running.is_up() {
                    " (Hedge is running, but Claude Code goes past it)"
                } else {
                    ""
                }
            ),
            vec![step(
                "remove env.ANTHROPIC_BASE_URL from settings.json, then: hedge on",
                "route Claude Code through Hedge",
            )],
        ),
        (_, Running::Elsewhere { proxy, .. }) => d(
            if matches!(target, Target::Here(_)) {
                Level::Error
            } else {
                Level::Hint
            },
            format!(
                "Hedge is running on {proxy}, but the config now says {}. A change to server.listen needs a restart.",
                cfg.proxy_url()
            ),
            vec![step("hedge on", "restart Hedge on the new address")],
        ),
        (Target::Here(_) | Target::Moved(_), Running::Down) => d(
            Level::Error,
            "Claude Code points to Hedge, but Hedge is not running.".into(),
            vec![
                step("hedge on", "start Hedge"),
                step("hedge off", "work without Hedge"),
            ],
        ),
        (Target::Moved(url), Running::Up) => d(
            Level::Error,
            format!(
                "Claude Code points to {url}, but Hedge now listens on {}.",
                cfg.proxy_url()
            ),
            vec![step("hedge on", "point Claude Code at the new address")],
        ),
        (Target::Here(_), Running::Up) => match outdated {
            Some(why) => d(
                Level::Hint,
                format!("Hedge is on, but {why}."),
                vec![step("hedge on", "restart Hedge with the new binary")],
            ),
            None => d(
                Level::Ok,
                "Hedge is on. Claude Code goes through Hedge.".into(),
                Vec::new(),
            ),
        },
        (Target::Direct, Running::Up) => d(
            Level::Hint,
            "Hedge is running, but Claude Code goes past it, straight to Anthropic.".into(),
            vec![step("hedge on", "route Claude Code through Hedge")],
        ),
        (Target::Direct, Running::Down) => d(
            Level::Off,
            "Hedge is off. Claude Code talks to Anthropic directly.".into(),
            vec![step("hedge on", "turn Hedge on")],
        ),
    }
}

/// Der Zustand dieses Rechners: wohin Claude Code zeigt und ob Hedge läuft.
pub(crate) struct Local {
    pub target: std::result::Result<Target, String>,
    pub running: Running,
    pub outdated: Option<String>,
}

impl Local {
    pub(crate) async fn look(cfg: &Config, config_path: &Path) -> Local {
        let target = settings::base_url(&settings::path())
            .map(|url| settings::classify(url.as_deref(), cfg, &agent_url(cfg)))
            .map_err(|e| e.to_string());
        let running = probe(cfg, config_path).await;
        let outdated = match running {
            Running::Up => running_status(config_path).await.and_then(|s| outdated(&s)),
            _ => None,
        };
        Local {
            target,
            running,
            outdated,
        }
    }

    pub(crate) fn diagnosis(&self, cfg: &Config) -> Diagnosis {
        match &self.target {
            Ok(target) => diagnose(target, &self.running, self.outdated.as_deref(), cfg),
            Err(e) => Diagnosis {
                level: Level::Error,
                headline: format!("Hedge cannot tell where Claude Code points: {e}"),
                next: Vec::new(),
            },
        }
    }
}

pub(crate) fn mark(level: Level) -> String {
    match level {
        Level::Ok => ok(),
        Level::Off => "·".quiet().to_string(),
        Level::Hint => "!".warn().to_string(),
        Level::Error => fail(),
    }
}

/// Die Diagnose, wie `hedge status` sie zeigt.
pub(crate) fn print_diagnosis(d: &Diagnosis) {
    let headline = match d.level {
        Level::Error => d.headline.bad().strong().to_string(),
        Level::Ok => d.headline.strong().to_string(),
        _ => d.headline.clone(),
    };
    println!("  {} {headline}", mark(d.level));
    let width = d
        .next
        .iter()
        .map(|(c, _)| c.chars().count())
        .max()
        .unwrap_or(0);
    for (cmd, what) in &d.next {
        println!(
            "    → {}   {}",
            super::pad(cmd, width).command(),
            what.quiet()
        );
    }
}

// ---------- hedge on ----------

const RESTART_NOTE: &str = "Open Claude Code sessions: restart them, so they pick up the change.";

fn load_for_on(config_path: &Path) -> Result<Config> {
    let cfg = Config::load(config_path).map_err(|e| {
        if config_path.exists() {
            format!(
                "the config has a problem, so Hedge was not started and Claude Code was not changed:\n       {e}\n       → fix {}, then run `hedge on` again (`hedge check` shows the config)",
                config_path.display()
            )
        } else {
            format!(
                "there is no config at {} yet.\n       → run `hedge init`, then `hedge on`",
                config_path.display()
            )
        }
    })?;
    if cfg.witness.enabled && !cfg.witness_key_path().exists() {
        return Err(format!(
            "there is no signing key at {}, so Hedge cannot start.\n       → run `hedge init`, then `hedge on`",
            cfg.witness_key_path().display()
        )
        .into());
    }
    Ok(cfg)
}

/// Meldet `on` oder `off` dem laufenden Hedge, damit er es bezeugt. Liefert
/// die Zeile für die Ausgabe.
async fn witness_switch(cfg: &Config, config_path: &Path, state: &str) -> (bool, String) {
    if !cfg.witness.enabled {
        return (true, "disabled in the config, nothing recorded".into());
    }
    let control = match Control::new(config_path, Remote::default()) {
        Ok(c) => c,
        Err(_) => {
            return (
                false,
                format!(
                    "not recorded: no control token at {} (run `hedge init`, then `hedge {state}` again)",
                    cfg.control_token_path().display()
                ),
            );
        }
    };
    match control
        .call(reqwest::Method::POST, &format!("/_hedge/switch/{state}"))
        .await
    {
        Ok(v) if v["recorded"].as_bool() == Some(true) => (
            true,
            match v["head"].as_str().and_then(|h| h.split(':').next()) {
                Some(seq) => format!("recorded as entry #{seq}"),
                None => "recorded".into(),
            },
        ),
        Ok(_) => (
            false,
            "not recorded: the witness could not be written (see `hedge status`)".into(),
        ),
        Err(e) => (false, format!("not recorded: {e}")),
    }
}

/// Schreibt `off` selbst in die Kette. Nur erlaubt, wenn kein Hedge läuft:
/// Die Kette hat genau einen Schreiber.
fn witness_off_directly(cfg: &Config) -> (bool, String) {
    if !cfg.witness.enabled {
        return (true, "disabled in the config, nothing recorded".into());
    }
    let record = witness::Record {
        upstream: "-".into(),
        method: "-".into(),
        path: "-".into(),
        mode: cfg.mode.as_str().into(),
        action: "event".into(),
        body_sha256_in: witness::sha256_hex(b""),
        event: Some("off".into()),
        detail: Some(
            "claude code no longer goes through hedge (hedge off, hedge was not running)".into(),
        ),
        ..witness::Record::default()
    };
    match witness::Witness::open(&cfg.witness_path(), &cfg.witness_key_path())
        .and_then(|w| w.record(record))
    {
        Ok(entry) => (true, format!("recorded as entry #{}", entry.seq)),
        Err(e) => (false, format!("not recorded: {e}")),
    }
}

fn last_log_lines(n: usize) -> Vec<String> {
    let text = std::fs::read_to_string(log_path()).unwrap_or_default();
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    lines[lines.len().saturating_sub(n)..]
        .iter()
        .map(|l| (*l).to_owned())
        .collect()
}

/// Was seit `from` neu in der Logdatei steht.
fn log_since(log: &Path, from: u64) -> String {
    let bytes = std::fs::read(log).unwrap_or_default();
    // Die Datei kann inzwischen abgelegt und neu begonnen worden sein.
    let from = if (from as usize) <= bytes.len() {
        from as usize
    } else {
        0
    };
    String::from_utf8_lossy(&bytes[from..]).into_owned()
}

/// Wartet, bis Hedge antwortet. Gibt früh auf, wenn Hedge sich mit einem
/// Fehler beendet hat: `hedge: …` ist die letzte Zeile eines gescheiterten
/// Starts, und niemand soll 20 Sekunden auf etwas warten, das nicht kommt.
async fn wait_until_healthy(base: &str, log: &Path, log_before: u64) -> bool {
    let deadline = tokio::time::Instant::now() + START_TIMEOUT;
    while tokio::time::Instant::now() < deadline {
        if healthy(base).await {
            return true;
        }
        if log_since(log, log_before)
            .lines()
            .any(|l| l.starts_with("hedge: "))
        {
            // Ein letzter Blick: Der Dienst-Manager kann schon neu gestartet haben.
            tokio::time::sleep(Duration::from_millis(300)).await;
            return healthy(base).await;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    false
}

async fn wait_until_down(base: &str) {
    for _ in 0..100 {
        if !healthy(base).await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn settings_line(changed: bool, url: &str) -> String {
    format!(
        "{} → {url}{}",
        tilde(&settings::path()),
        if changed { "" } else { "  (was already set)" }
    )
}

/// `/Users/pd/.hedge/x` → `~/.hedge/x`, zum Lesen.
pub(crate) fn tilde(path: &Path) -> String {
    match config::home_dir() {
        Some(home) => match path.strip_prefix(&home) {
            Ok(rest) => format!("~/{}", rest.display()),
            Err(_) => path.display().to_string(),
        },
        None => path.display().to_string(),
    }
}

pub(crate) async fn cmd_on(config_path: &Path) -> Result<i32> {
    let cfg = load_for_on(config_path)?;
    let expected = agent_url(&cfg);
    let settings_path = settings::path();
    // Zuerst lesen: Ist die Datei kaputt, soll nichts gestartet werden.
    let target = settings::classify(
        settings::base_url(&settings_path)?.as_deref(),
        &cfg,
        &expected,
    );
    if let Target::Foreign(url) = &target {
        println!();
        println!(
            "  {} Claude Code points to {url}, which is not Hedge. Hedge left it alone and did not start.",
            fail()
        );
        println!(
            "    → to put Hedge in front of it: set it as the upstream `url` in {},",
            tilde(config_path)
        );
        println!(
            "      remove env.ANTHROPIC_BASE_URL from {}, then run {}",
            tilde(&settings_path),
            "hedge on".command()
        );
        println!();
        return Ok(1);
    }

    let manager = Manager::detect();
    let running = probe(&cfg, config_path).await;
    let loaded = manager.is_some_and(Manager::loaded);
    let spec = Spec::current(config_path)?;

    // Hedge läuft in einem Terminal (`hedge run`), nicht als Dienst: Dann
    // zeigt `on` Claude Code dorthin und sagt, was das bedeutet.
    if running == Running::Up && !loaded {
        let changed = settings::set_base_url(&settings_path, &expected)?;
        let (recorded, witness_line) = if changed {
            witness_switch(&cfg, config_path, "on").await
        } else {
            (true, String::new())
        };
        println!();
        println!(
            "  {} {}",
            ok(),
            if changed {
                "Hedge is on.".strong()
            } else {
                "Hedge is already on.".strong()
            }
        );
        println!(
            "    running      {}  (in a terminal, `hedge run`)",
            cfg.proxy_url()
        );
        println!("    claude code  {}", settings_line(changed, &expected));
        if changed {
            print_witness_line(recorded, &witness_line);
        }
        println!();
        println!(
            "  {} Hedge runs in a terminal. It stops when that terminal closes, and Claude Code then cannot connect.",
            "!".warn()
        );
        println!(
            "    → stop it there (Ctrl-C), then run {} to keep it in the background and start it at login",
            "hedge on".command()
        );
        if changed {
            println!();
            println!("  {RESTART_NOTE}");
        }
        println!();
        return Ok(0);
    }

    let file = manager.map(Manager::file);
    let file_fits = match (manager, &file) {
        (Some(m), Some(f)) => std::fs::read_to_string(f).is_ok_and(|t| spec.matches(m, &t)),
        _ => false,
    };
    let stale = match running {
        Running::Up => running_status(config_path).await.and_then(|s| outdated(&s)),
        _ => None,
    };

    // Alles ist schon so: nichts anfassen außer der URL, falls sie fehlt.
    if running == Running::Up && loaded && file_fits && stale.is_none() {
        let changed = settings::set_base_url(&settings_path, &expected)?;
        let (recorded, witness_line) = if changed {
            witness_switch(&cfg, config_path, "on").await
        } else {
            (true, String::new())
        };
        println!();
        if changed {
            println!("  {} {}", ok(), "Hedge is on.".strong());
        } else {
            println!("  {} {}", ok(), "Hedge is already on.".strong());
        }
        println!(
            "    running      {}  (starts at login, restarts after a crash)",
            cfg.proxy_url()
        );
        println!("    claude code  {}", settings_line(changed, &expected));
        if changed {
            print_witness_line(recorded, &witness_line);
            println!();
            println!("  {RESTART_NOTE}");
        }
        println!();
        println!(
            "  Watch: {}    Turn off: {}",
            "hedge watch".command(),
            "hedge off".command()
        );
        println!();
        return Ok(0);
    }

    // Ab hier wird (neu) gestartet. Das geht nur mit einem Dienst-Manager.
    let Some(manager) = manager else {
        return Ok(cannot_run_in_background(
            "this operating system has no supported way to start programs at login",
        ));
    };
    if let Err(why) = manager.usable() {
        return Ok(cannot_run_in_background(&why));
    }
    let file = manager.file();
    if running == Running::Down
        && !loaded
        && tokio::net::TcpListener::bind(&cfg.server.listen)
            .await
            .is_err()
    {
        println!();
        println!(
            "  {} {} is already used by another program, so Hedge cannot start. Claude Code was not changed.",
            fail(),
            cfg.server.listen
        );
        println!(
            "    → stop that program, or change server.listen in {}, then run {}",
            tilde(config_path),
            "hedge on".command()
        );
        println!();
        return Ok(1);
    }

    let restarting = running.is_up() && loaded;
    // Ein laufender Hedge geht gleich weg. Vorher die URL wegnehmen, damit
    // Claude Code in der Zwischenzeit nicht ins Leere zeigt.
    if restarting && target.is_hedge() {
        settings::remove_base_url(&settings_path)?;
    }

    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }
    std::fs::write(&file, spec.render(manager))
        .map_err(|e| format!("cannot write {}: {e}", file.display()))?;
    if let Some(dir) = spec.log.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let log_before = std::fs::metadata(&spec.log).map(|m| m.len()).unwrap_or(0);

    let old_proxy = match &running {
        Running::Elsewhere { proxy, .. } if loaded => Some(proxy.clone()),
        _ => None,
    };
    let started = manager.start(&file);
    if let Some(old) = old_proxy {
        wait_until_down(&old).await;
    }
    let came_up = match &started {
        Ok(()) => wait_until_healthy(&cfg.proxy_url(), &spec.log, log_before).await,
        Err(_) => false,
    };

    if !came_up {
        // Nichts halb Eingerichtetes zurücklassen: Der Dienst würde es sonst
        // bei jedem Login wieder versuchen.
        let _ = manager.stop();
        let _ = std::fs::remove_file(&file);
        manager.forget();
        let now_direct = restarting && target.is_hedge();
        println!();
        println!(
            "  {} Hedge did not start. {}",
            fail(),
            if now_direct {
                "Claude Code talks to Anthropic directly for now."
            } else if target.is_hedge() {
                "Claude Code still points to Hedge and cannot connect."
            } else {
                "Claude Code was not changed."
            }
        );
        match &started {
            Err(detail) => println!("    {}", detail.quiet()),
            Ok(()) => {
                let fresh = log_since(&spec.log, log_before);
                let lines: Vec<&str> = fresh.lines().filter(|l| !l.trim().is_empty()).collect();
                if lines.is_empty() {
                    println!(
                        "    {}",
                        format!(
                            "it did not answer on {} within {} seconds and wrote no log",
                            cfg.proxy_url(),
                            START_TIMEOUT.as_secs()
                        )
                        .quiet()
                    );
                }
                for line in &lines[lines.len().saturating_sub(6)..] {
                    println!("    {} {}", "│".quiet(), line);
                }
            }
        }
        println!(
            "    → {}   checks the config, keys and port",
            "hedge doctor".command()
        );
        if target.is_hedge() && !now_direct {
            println!(
                "    → {}      work without Hedge until it is fixed",
                "hedge off".command()
            );
        }
        println!();
        return Ok(1);
    }

    let changed = settings::set_base_url(&settings_path, &expected)?;
    let (recorded, witness_line) = witness_switch(&cfg, config_path, "on").await;
    println!();
    println!(
        "  {} {}",
        ok(),
        match (&stale, restarting) {
            (Some(why), _) => format!("Hedge is on, restarted: {why}."),
            (None, true) => "Hedge is on, restarted.".to_owned(),
            (None, false) => "Hedge is on.".to_owned(),
        }
        .strong()
    );
    println!(
        "    running      {}  (starts at login, restarts after a crash)",
        cfg.proxy_url()
    );
    println!(
        "    claude code  {}",
        settings_line(changed || restarting, &expected)
    );
    print_witness_line(recorded, &witness_line);
    println!();
    println!("  {RESTART_NOTE}");
    println!(
        "  Watch: {}    Turn off: {}",
        "hedge watch".command(),
        "hedge off".command()
    );
    println!();
    Ok(0)
}

fn print_witness_line(recorded: bool, line: &str) {
    if recorded {
        println!("    witness      {line}");
    } else {
        println!("    witness      {} {}", "!".warn(), line.warn());
    }
}

fn cannot_run_in_background(why: &str) -> i32 {
    println!();
    println!(
        "  {} Hedge cannot run in the background here: {why}. Claude Code was not changed.",
        fail()
    );
    println!(
        "    → run {} in a terminal and keep it open, then {} in a second one",
        "hedge run".command(),
        "hedge on".command()
    );
    println!();
    1
}

// ---------- hedge off ----------

pub(crate) async fn cmd_off(config_path: &Path) -> Result<i32> {
    // `off` muss auch dann helfen, wenn die Config kaputt ist.
    let (cfg, config_problem) = match Config::load(config_path) {
        Ok(cfg) => (cfg, None),
        Err(e) => (Config::default(), Some(e.to_string())),
    };
    let settings_path = settings::path();
    let target = settings::classify(
        settings::base_url(&settings_path)?.as_deref(),
        &cfg,
        &agent_url(&cfg),
    );
    let running = probe(&cfg, config_path).await;
    let manager = Manager::detect();
    let loaded = manager.is_some_and(Manager::loaded);
    let file = manager.map(Manager::file).filter(|f| f.exists());

    // 1. Erst die URL, solange Hedge noch läuft.
    let removed = target.is_hedge() && settings::remove_base_url(&settings_path)?;

    // 2. Bezeugen, solange der Proxy noch schreibt.
    let background = loaded || file.is_some();
    let mut witness_line = None;
    if (removed || background) && running.is_up() {
        witness_line = Some(witness_switch(&cfg, config_path, "off").await);
    }

    // 3. Dann den Dienst, sodass er nicht wiederkommt.
    let mut stop_error = None;
    if let Some(m) = manager {
        if loaded && let Err(e) = m.stop() {
            stop_error = Some(e);
        }
        if stop_error.is_none()
            && let Some(f) = &file
        {
            let _ = std::fs::remove_file(f);
            m.forget();
        }
    }
    let still_running = match (&running, stop_error.is_none() && background) {
        (Running::Down, _) => false,
        // Der Dienst ist weg; ein Prozess im Terminal läuft weiter.
        (Running::Up, true) => {
            wait_until_down(&cfg.proxy_url()).await;
            healthy(&cfg.proxy_url()).await
        }
        (Running::Elsewhere { proxy, .. }, true) => {
            wait_until_down(proxy).await;
            healthy(proxy).await
        }
        (_, false) => true,
    };
    if removed && witness_line.is_none() && !still_running && config_problem.is_none() {
        witness_line = Some(witness_off_directly(&cfg));
    }

    println!();
    if let Some(e) = &stop_error {
        println!("  {} Hedge could not be stopped: {}", fail(), e.bad());
        if removed {
            println!(
                "    Claude Code already talks to Anthropic directly (removed env.ANTHROPIC_BASE_URL from {}).",
                tilde(&settings_path)
            );
        }
        println!("    → {}   shows what is running", "hedge doctor".command());
        println!();
        return Ok(1);
    }

    let changed = removed || background;
    if !changed {
        match &target {
            Target::Foreign(url) => {
                println!(
                    "  {} Hedge is off. Claude Code points to {url}, which is not Hedge, so Hedge left it alone.",
                    "·".quiet()
                );
            }
            _ => println!(
                "  {} {} Claude Code talks to Anthropic directly.",
                "·".quiet(),
                "Hedge is already off.".strong()
            ),
        }
        if still_running {
            println!(
                "    {} Hedge still runs in a terminal (`hedge run`); nothing uses it. Stop it there with Ctrl-C.",
                "!".warn()
            );
        }
        println!("    → {}   turn Hedge on", "hedge on".command());
        println!();
        return Ok(0);
    }

    println!("  {} {}", ok(), "Hedge is off.".strong());
    match (&target, removed) {
        (_, true) => println!(
            "    claude code  talks to Anthropic directly (removed env.ANTHROPIC_BASE_URL from {})",
            tilde(&settings_path)
        ),
        (Target::Foreign(url), _) => println!(
            "    claude code  still points to {url}; that is not Hedge, so Hedge left it alone"
        ),
        _ => println!("    claude code  was already talking to Anthropic directly"),
    }
    if background {
        println!("    background   stopped, will not start at login");
    }
    if still_running {
        println!(
            "    {}            Hedge still runs in a terminal (`hedge run`); stop it there with Ctrl-C",
            "!".warn()
        );
    }
    if let Some((recorded, line)) = &witness_line {
        print_witness_line(*recorded, line);
    } else if removed {
        print_witness_line(
            false,
            "not recorded: the config cannot be read, so the witness was not opened",
        );
    }
    if removed {
        println!();
        println!(
            "  {} Open Claude Code sessions still point to Hedge and will fail with",
            "!".warn()
        );
        println!("    \"Connection refused\" until you restart them.");
    }
    println!("  Turn on again: {}", "hedge on".command());
    println!();
    Ok(0)
}

// ---------- hedge run: bin ich schon da? ----------

/// Der Satz für `hedge run`, wenn der Port von einem Hedge belegt ist.
pub(crate) async fn already_running(cfg: &Config) -> Option<String> {
    if !healthy(&cfg.proxy_url()).await {
        return None;
    }
    let background = Manager::detect().is_some_and(Manager::loaded);
    Some(if background {
        format!(
            "Hedge is already running in the background on {}. `hedge status` shows it, `hedge off` stops it.",
            cfg.proxy_url()
        )
    } else {
        format!(
            "Hedge is already running on {} (another terminal?). `hedge status` shows it.",
            cfg.proxy_url()
        )
    })
}

// ---------- die Logdatei ----------

/// Unter einem Dienst gibt es kein Terminal: Die Ausgabe von `hedge run`
/// geht in die Datei aus `HEDGE_LOG_FILE`. Wird sie zu groß, wird sie
/// abgelegt (`hedge.log.1`) und neu begonnen.
#[cfg(unix)]
pub(crate) fn redirect_output_to_log() -> Option<PathBuf> {
    use std::os::fd::AsRawFd;
    let path = PathBuf::from(std::env::var_os(LOG_ENV).filter(|v| !v.is_empty())?);
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > LOG_LIMIT) {
        let mut old = path.as_os_str().to_owned();
        old.push(".1");
        let _ = std::fs::rename(&path, PathBuf::from(old));
    }
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .ok()?;
    // SAFETY: dup2 ersetzt stdout und stderr dieses Prozesses durch die
    // geöffnete Datei; `file` lebt bis nach den Aufrufen.
    unsafe {
        libc::dup2(file.as_raw_fd(), 1);
        libc::dup2(file.as_raw_fd(), 2);
    }
    Some(path)
}

#[cfg(not(unix))]
pub(crate) fn redirect_output_to_log() -> Option<PathBuf> {
    None
}

/// Hält die Logdatei eines lange laufenden Prozesses unter der Grenze.
pub(crate) fn spawn_log_keeper(path: PathBuf) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            if std::fs::metadata(&path).is_ok_and(|m| m.len() > LOG_LIMIT) {
                redirect_output_to_log();
            }
        }
    })
}

pub(crate) async fn cmd_logs(follow: bool, lines: usize) -> Result<i32> {
    let path = log_path();
    if !path.exists() {
        println!(
            "No log yet at {}. Hedge writes it while it runs in the background.",
            tilde(&path)
        );
        println!("→ hedge on   start Hedge in the background");
        return Ok(0);
    }
    for line in last_log_lines(lines) {
        println!("{line}");
    }
    if !follow {
        return Ok(0);
    }
    let mut offset = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    loop {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let len = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if len < offset {
            // Die Datei wurde abgelegt und neu begonnen.
            offset = 0;
        }
        if len > offset {
            use std::io::{Read, Seek, SeekFrom};
            let mut file = std::fs::File::open(&path)?;
            file.seek(SeekFrom::Start(offset))?;
            let mut buf = Vec::new();
            file.take(len - offset).read_to_end(&mut buf)?;
            print!("{}", String::from_utf8_lossy(&buf));
            offset = len;
        }
    }
}

// ---------- hedge doctor ----------

/// Die Zeilen zum Hintergrundbetrieb. Liefert die Zahl der Probleme.
pub(crate) fn doctor(spec_config: &Path, running: &Running) -> usize {
    let mut problems = 0;
    let label = "background";
    let Some(manager) = Manager::detect() else {
        println!(
            "  {} {label}    not available on this operating system – use `hedge run`",
            "·".quiet()
        );
        return 0;
    };
    let file = manager.file();
    let loaded = manager.loaded();
    match (file.exists(), loaded) {
        (true, true) => {
            println!(
                "  {} {label}    {} {} is loaded ({})",
                ok(),
                manager.name(),
                manager.id(),
                tilde(&file)
            );
            if !running.is_up() {
                problems += 1;
                println!(
                    "  {} {label}    it is loaded, but Hedge does not answer – it may be failing at start",
                    fail()
                );
                for line in last_log_lines(3) {
                    println!("                   {} {}", "│".quiet(), line);
                }
                println!("                   → hedge logs   then: hedge on");
            }
        }
        (true, false) => {
            problems += 1;
            println!(
                "  {} {label}    {} is set up ({}) but not loaded – Hedge will not come back by itself",
                fail(),
                manager.name(),
                tilde(&file)
            );
            println!("                   → hedge on");
        }
        (false, true) => {
            println!(
                "  {} {label}    {} {} is loaded, but its file {} is gone",
                "!".warn(),
                manager.name(),
                manager.id(),
                tilde(&file)
            );
            println!("                   → hedge on   writes it again");
        }
        (false, false) => match manager.usable() {
            Ok(()) => println!(
                "  {} {label}    not set up – `hedge on` starts Hedge now and at every login",
                "·".quiet()
            ),
            Err(why) => println!(
                "  {} {label}    not possible here: {why} – use `hedge run`",
                "·".quiet()
            ),
        },
    }
    if let Ok(text) = std::fs::read_to_string(&file)
        && let Ok(spec) = Spec::current(spec_config)
        && !spec.matches(manager, &text)
    {
        println!(
            "  {} {label}    it was set up for another binary or config than this one",
            "!".warn()
        );
        println!("                   → hedge on   sets it up again and restarts Hedge");
    }
    let log = log_path();
    if log.exists() {
        let modified = std::fs::metadata(&log)
            .and_then(|m| m.modified())
            .unwrap_or(SystemTime::UNIX_EPOCH);
        let age = SystemTime::now()
            .duration_since(modified)
            .unwrap_or_default();
        println!(
            "  {} log           {} (last written {} ago; `hedge logs`)",
            "·".quiet(),
            tilde(&log),
            super::human_duration(age.as_millis() as u64)
        );
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(get: impl Fn(&str) -> Option<String>) -> Spec {
        Spec::build(
            PathBuf::from("/Users/pd/.cargo/bin/hedge"),
            PathBuf::from("/Users/pd/.hedge/hedge.toml"),
            PathBuf::from("/Users/pd"),
            PathBuf::from("/Users/pd/.hedge/hedge.log"),
            get,
        )
    }

    fn shell(name: &str) -> Option<String> {
        match name {
            "PATH" => Some("/Users/pd/bin:relative/bin:/usr/bin:/Users/pd/bin".into()),
            "HTTPS_PROXY" => Some("http://proxy.corp:3128".into()),
            "NO_PROXY" => Some("localhost,127.0.0.1".into()),
            "HTTP_PROXY" => Some(String::new()),
            "SECRET_TOKEN" => Some("do-not-copy".into()),
            _ => None,
        }
    }

    #[test]
    fn the_service_gets_the_shells_path_and_proxy_but_nothing_else() {
        let s = spec(shell);
        let get = |k: &str| {
            s.env
                .iter()
                .find(|(name, _)| name == k)
                .map(|(_, v)| v.as_str())
        };
        let path = get("PATH").unwrap();
        // Die eigene Reihenfolge zuerst, ohne Doppelte und ohne relative Einträge.
        assert!(path.starts_with("/Users/pd/bin:/usr/bin:"), "{path}");
        assert_eq!(path.matches("/Users/pd/bin").count(), 1);
        assert!(!path.contains("relative"));
        for dir in [
            "/opt/homebrew/bin",
            "/usr/local/bin",
            "/Users/pd/.cargo/bin",
            "/Users/pd/.orbstack/bin",
        ] {
            assert!(path.split(':').any(|d| d == dir), "{dir} missing in {path}");
        }
        assert_eq!(get("HTTPS_PROXY"), Some("http://proxy.corp:3128"));
        assert_eq!(get("NO_PROXY"), Some("localhost,127.0.0.1"));
        assert_eq!(get("HTTP_PROXY"), None, "empty values are not copied");
        assert_eq!(get("HEDGE_CONFIG"), Some("/Users/pd/.hedge/hedge.toml"));
        assert_eq!(get(LOG_ENV), Some("/Users/pd/.hedge/hedge.log"));
        assert_eq!(get("NO_COLOR"), Some("1"));
        assert_eq!(get("SECRET_TOKEN"), None);
    }

    #[test]
    fn the_plist_has_absolute_paths_the_environment_and_a_throttled_restart() {
        let s = spec(shell);
        let plist = s.plist();
        assert!(plist.contains("<string>dev.hedge.proxy</string>"));
        assert!(plist.contains(
            "<array>\n    <string>/Users/pd/.cargo/bin/hedge</string>\n    <string>run</string>\n  </array>"
        ));
        assert!(
            plist.contains("<key>HTTPS_PROXY</key>\n    <string>http://proxy.corp:3128</string>")
        );
        assert!(
            plist.contains(
                "<key>HEDGE_CONFIG</key>\n    <string>/Users/pd/.hedge/hedge.toml</string>"
            )
        );
        assert!(plist.contains("<key>PATH</key>\n    <string>/Users/pd/bin:/usr/bin:"));
        assert!(plist.contains("<key>RunAtLoad</key>\n  <true/>"));
        // Neustart nach einem Absturz, nicht nach einem sauberen Ende.
        assert!(plist.contains("<key>SuccessfulExit</key>\n    <false/>"));
        assert!(plist.contains("<key>ThrottleInterval</key>\n  <integer>30</integer>"));
        assert!(plist.contains(
            "<key>StandardErrorPath</key>\n  <string>/Users/pd/.hedge/hedge.log</string>"
        ));
        assert!(!plist.contains("do-not-copy"));
        assert!(s.matches(Manager::Launchd, &plist));
    }

    #[test]
    fn the_plist_escapes_what_xml_needs() {
        let s = Spec::build(
            PathBuf::from("/Users/a&b/<bin>/hedge"),
            PathBuf::from("/Users/a&b/hedge.toml"),
            PathBuf::from("/Users/a&b"),
            PathBuf::from("/Users/a&b/hedge.log"),
            |_| None,
        );
        let plist = s.plist();
        assert!(plist.contains("<string>/Users/a&amp;b/&lt;bin&gt;/hedge</string>"));
        assert!(!plist.contains("a&b"));
        assert!(s.matches(Manager::Launchd, &plist));
    }

    #[test]
    fn the_unit_has_absolute_paths_the_environment_and_a_restart_limit() {
        let s = spec(shell);
        let unit = s.unit();
        assert!(unit.contains("ExecStart=\"/Users/pd/.cargo/bin/hedge\" run\n"));
        assert!(unit.contains("Environment=\"HTTPS_PROXY=http://proxy.corp:3128\"\n"));
        assert!(unit.contains("Environment=\"HEDGE_CONFIG=/Users/pd/.hedge/hedge.toml\"\n"));
        assert!(unit.contains("Environment=\"PATH=/Users/pd/bin:/usr/bin:"));
        assert!(unit.contains("Restart=on-failure\n"));
        assert!(unit.contains("StartLimitBurst=5\n"));
        assert!(unit.contains("StartLimitIntervalSec=120\n"));
        assert!(unit.contains("StandardOutput=append:/Users/pd/.hedge/hedge.log\n"));
        assert!(unit.contains("WantedBy=default.target\n"));
        assert!(!unit.contains("do-not-copy"));
        assert!(s.matches(Manager::Systemd, &unit));
    }

    #[test]
    fn the_unit_escapes_quotes_percent_and_dollar() {
        let s = Spec::build(
            PathBuf::from("/opt/my $tools/100%/hedge"),
            PathBuf::from("/home/pd/hedge.toml"),
            PathBuf::from("/home/pd"),
            PathBuf::from("/home/pd/.hedge/hedge.log"),
            |name| (name == "NO_PROXY").then(|| "a\"b\\c".to_owned()),
        );
        let unit = s.unit();
        assert!(unit.contains("ExecStart=\"/opt/my $$tools/100%%/hedge\" run\n"));
        assert!(unit.contains("Environment=\"NO_PROXY=a\\\"b\\\\c\"\n"));
    }

    #[test]
    fn a_definition_for_another_binary_or_config_does_not_match() {
        let s = spec(shell);
        for m in [Manager::Launchd, Manager::Systemd] {
            let mut other = s.clone();
            other.exe = PathBuf::from("/opt/homebrew/bin/hedge");
            assert!(!s.matches(m, &other.render(m)));
            let mut other = s.clone();
            other.config = PathBuf::from("/tmp/other.toml");
            other.env = Spec::build(
                other.exe.clone(),
                other.config.clone(),
                other.home.clone(),
                other.log.clone(),
                shell,
            )
            .env;
            assert!(!s.matches(m, &other.render(m)));
            // Eine andere Shell-Umgebung allein ist kein Grund für einen Neustart.
            let quiet = spec(|_| None);
            assert!(s.matches(m, &quiet.render(m)));
        }
    }

    const HERE: &str = "http://127.0.0.1:18765/anthropic";

    fn here() -> Target {
        Target::Here(HERE.into())
    }

    #[test]
    fn the_state_table_of_status_and_doctor() {
        let cfg = Config::default();
        let elsewhere = Running::Elsewhere {
            proxy: "http://127.0.0.1:9999".into(),
            control: "http://127.0.0.1:9999".into(),
        };
        let cmds = |d: &Diagnosis| d.next.iter().map(|(c, _)| c.clone()).collect::<Vec<_>>();

        // dieser Hedge, läuft: ok, kein Schritt nötig
        let d = diagnose(&here(), &Running::Up, None, &cfg);
        assert_eq!(d.level, Level::Ok);
        assert!(d.next.is_empty());

        // dieser Hedge, läuft nicht: Fehler mit beiden Befehlen
        let d = diagnose(&here(), &Running::Down, None, &cfg);
        assert_eq!(d.level, Level::Error);
        assert_eq!(
            d.headline,
            "Claude Code points to Hedge, but Hedge is not running."
        );
        assert_eq!(cmds(&d), ["hedge on", "hedge off"]);

        // Anthropic direkt, Hedge läuft: Hinweis
        let d = diagnose(&Target::Direct, &Running::Up, None, &cfg);
        assert_eq!(d.level, Level::Hint);
        assert!(d.headline.contains("goes past it"));
        assert_eq!(cmds(&d), ["hedge on"]);

        // Anthropic direkt, Hedge aus: sauber
        let d = diagnose(&Target::Direct, &Running::Down, None, &cfg);
        assert_eq!(d.level, Level::Off);
        assert_eq!(cmds(&d), ["hedge on"]);

        // fremde Adresse: Hinweis, egal ob Hedge läuft
        for running in [Running::Up, Running::Down, elsewhere.clone()] {
            let d = diagnose(
                &Target::Foreign("https://llm.example.com".into()),
                &running,
                None,
                &cfg,
            );
            assert_eq!(d.level, Level::Hint);
            assert!(d.headline.contains("https://llm.example.com"));
            assert!(d.headline.contains("leaves that entry alone"));
            assert_eq!(d.next.len(), 1);
        }

        // dieser Hedge, läuft, aber altes Binary: Hinweis mit dem Befehl
        let d = diagnose(&here(), &Running::Up, Some("the binary is newer"), &cfg);
        assert_eq!(d.level, Level::Hint);
        assert!(d.headline.contains("the binary is newer"));
        assert_eq!(cmds(&d), ["hedge on"]);

        // listen im Betrieb geändert: Hedge läuft am alten Port
        let d = diagnose(&here(), &elsewhere, None, &cfg);
        assert_eq!(d.level, Level::Error);
        assert!(d.headline.contains("http://127.0.0.1:9999"));
        assert!(d.headline.contains("http://127.0.0.1:18765"));
        assert_eq!(cmds(&d), ["hedge on"]);
        let moved = Target::Moved("http://127.0.0.1:9999/anthropic".into());
        assert_eq!(diagnose(&moved, &elsewhere, None, &cfg).level, Level::Hint);
        assert_eq!(
            diagnose(&moved, &Running::Down, None, &cfg).level,
            Level::Error
        );
        assert_eq!(
            diagnose(&moved, &Running::Up, None, &cfg).level,
            Level::Error
        );
    }

    #[test]
    fn every_state_that_is_not_ok_names_a_next_step() {
        let cfg = Config::default();
        let elsewhere = Running::Elsewhere {
            proxy: "http://127.0.0.1:9999".into(),
            control: "http://127.0.0.1:9999".into(),
        };
        for target in [
            Target::Direct,
            here(),
            Target::Moved("http://127.0.0.1:9999/anthropic".into()),
            Target::Foreign("https://x.example".into()),
        ] {
            for running in [Running::Up, Running::Down, elsewhere.clone()] {
                for outdated in [None, Some("old")] {
                    let d = diagnose(&target, &running, outdated, &cfg);
                    assert!(
                        d.level == Level::Ok || !d.next.is_empty(),
                        "{target:?} {running:?}: {d:?}"
                    );
                    for word in ["launchd", "systemd", "daemon", "service"] {
                        assert!(!d.headline.to_lowercase().contains(word), "{d:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_binary_replaced_after_the_start_counts_as_outdated() {
        let started = chrono::Utc::now();
        assert!(!outdated_since(
            started,
            started - chrono::Duration::hours(1)
        ));
        assert!(!outdated_since(
            started,
            started + chrono::Duration::seconds(1)
        ));
        assert!(outdated_since(
            started,
            started + chrono::Duration::minutes(5)
        ));

        let status = serde_json::json!({ "version": "0.0.1" });
        assert!(outdated(&status).unwrap().contains("0.0.1"));
        // Eine ältere Version ohne die neuen Felder: unbekannt, kein Alarm.
        let status = serde_json::json!({ "version": env!("CARGO_PKG_VERSION") });
        assert_eq!(outdated(&status), None);
    }
}
