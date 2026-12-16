//! Die Kommandozeile. Alles, was ein Mensch mit Hedge tut, passiert hier:
//! einrichten, starten, prüfen, zuschauen, freigeben, auswerten.
//!
//! Grundsatz: Jede Ausgabe beantwortet auf einen Blick "Was ist los und was
//! tue ich als Nächstes?". Technische Bezeichner (`kind`, Pfade) werden für
//! Menschen übersetzt, bleiben aber mit `--json` maschinenlesbar.

use std::collections::BTreeMap;
use std::error::Error;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::ui::{self, ColorMode, Paint, ThemeId};
use chrono::{DateTime, Utc};
use clap::{Args, Parser, Subcommand};
use serde_json::Value;
use tracing_subscriber::EnvFilter;

use crate::approvals::ApprovalInfo;
use crate::config::{self, Config, LogFormat, Mode, TEMPLATE, ToolAction};
use crate::detect::describe_kind;
use crate::proxy::{self, AppState, CLIENT_TOKEN_HEADER, router};
use crate::tools::ToolPolicy;
use crate::witness::{self, Anchor, Bundle, Entry, FindingRecord, VerifyReport};

mod presidio;
mod service;
mod settings;

pub(crate) type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Parser, Debug)]
#[command(
    name = "hedge",
    version,
    about = "AI Guard Proxy – sees what your coding agent exchanges with the LLM API, holds back secrets, checks tool calls and records everything.",
    long_about = None,
    after_help = "Quickstart:\n  hedge init --claude-code   # create config and keys, set Claude Code up\n  hedge on                   # start Hedge (now and at every login), point Claude Code at it\n  hedge watch                # watch and approve (terminal view)\n  hedge off                  # work without Hedge\n  hedge presidio enable      # optional: detect names and phone numbers\n\nSomething wrong? `hedge status` says what and names the next step.\n\nWhen a tool call needs approval, Hedge asks in the agent session:\n  approve <id>               # answer there – or in the terminal:\n  hedge approvals            # what is waiting?\n  hedge approve <id>         # approve   |   hedge deny <id>"
)]
pub struct Cli {
    /// Path to hedge.toml (default: ~/.hedge/hedge.toml)
    #[arg(short, long, global = true, env = "HEDGE_CONFIG")]
    pub config: Option<PathBuf>,

    /// Look of the CLI and `hedge watch`: doering-night (default) or signature
    /// [env: HEDGE_THEME, config: ui.theme]
    #[arg(long, global = true, value_name = "THEME")]
    pub theme: Option<ThemeId>,

    /// Colors: auto, truecolor, ansi256, ansi16 or never; NO_COLOR always wins
    /// [env: HEDGE_COLOR, config: ui.color]
    #[arg(long, global = true, value_name = "MODE")]
    pub color: Option<ColorMode>,

    #[command(subcommand)]
    pub command: Option<Command>,
}

/// Wie die Steuer-API eines laufenden Hedge erreicht wird.
#[derive(Args, Debug, Clone, Default)]
pub struct Remote {
    /// Address of a running Hedge (default: from the config)
    #[arg(long, env = "HEDGE_URL")]
    pub url: Option<String>,
    /// Control token (default: the file named in the config)
    #[arg(long, env = "HEDGE_CONTROL_TOKEN", hide_env_values = true)]
    pub token: Option<String>,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Turn Hedge on: start it in the background (now and at every login),
    /// then point Claude Code at it
    On,
    /// Turn Hedge off: point Claude Code back at Anthropic, then stop Hedge
    Off,
    /// Run the proxy in this terminal (the default without a command); for development and containers
    Run,
    /// Create the config, signing key, control token and witness
    Init {
        /// Target directory (default: ~/.hedge)
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Set Claude Code up for Hedge: asks whether Hedge should start at login
        #[arg(long)]
        claude_code: bool,
        /// Overwrite an existing hedge.toml (keys are never overwritten)
        #[arg(long)]
        force: bool,
        /// Only create the signing key and control token if they are missing,
        /// no hedge.toml: at the paths from the config, or with --dir in that
        /// directory (for containers and systemd)
        #[arg(long, conflicts_with_all = ["claude_code", "force"])]
        keys_only: bool,
        /// Start Hedge now and at every login, without asking (same as `hedge on`)
        #[arg(long, requires = "claude_code", conflicts_with = "no_service")]
        service: bool,
        /// Do not start Hedge at login and do not ask; you start it with `hedge run`
        #[arg(long, requires = "claude_code")]
        no_service: bool,
    },
    /// Read, validate and summarise the config
    Check,
    /// Check the setup: config, port, upstreams, keys, chain, background process, Claude Code
    Doctor,
    /// Is Hedge on, and does Claude Code go through it? Then mode, counters, budget, open approvals
    Status {
        #[command(flatten)]
        remote: Remote,
        #[arg(long)]
        json: bool,
    },
    /// Show what Hedge wrote while running in the background
    Logs {
        /// Keep watching
        #[arg(short, long)]
        follow: bool,
        /// Number of lines
        #[arg(short = 'n', long, default_value_t = 50)]
        lines: usize,
    },
    /// Check readiness (for health checks): exit code 0 if Hedge serves
    /// requests the way the config demands, otherwise 1 with the reason
    Ready {
        /// Address of a running Hedge (default: server.listen from the config)
        #[arg(long, env = "HEDGE_URL")]
        url: Option<String>,
    },
    /// Show the latest witness entries in readable form
    Tail {
        /// Number of entries
        #[arg(short = 'n', long, default_value_t = 20)]
        lines: usize,
        /// Keep watching (like tail -f)
        #[arg(short, long)]
        follow: bool,
        /// Only entries of this session (a prefix is enough)
        #[arg(long)]
        session: Option<String>,
        /// Only what stands out: findings, stopped or flagged tool calls, blocks
        #[arg(short, long)]
        alerts: bool,
        /// Show every finding and every tool call on its own line
        #[arg(short, long)]
        verbose: bool,
        /// Raw JSON lines instead of a table
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        remote: Remote,
    },
    /// Live view in the terminal: sessions, approvals by key, live stream
    Watch {
        #[command(flatten)]
        remote: Remote,
    },
    /// Agent sessions with requests, tokens, findings and tool calls
    Sessions {
        /// Time window, e.g. 30m, 24h, 7d (default: everything)
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        remote: Remote,
    },
    /// Summary over all requests (for admins)
    Report {
        /// Time window, e.g. 30m, 24h, 7d (default: everything)
        #[arg(long)]
        since: Option<String>,
        /// Print as JSON
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        remote: Remote,
    },
    /// Show held tool calls that wait for approval
    Approvals {
        #[command(flatten)]
        remote: Remote,
        #[arg(long)]
        json: bool,
    },
    /// Approve a held tool call
    Approve {
        id: String,
        #[command(flatten)]
        remote: Remote,
    },
    /// Reject a held tool call
    Deny {
        id: String,
        #[command(flatten)]
        remote: Remote,
    },
    /// Show the active tool rules, or test a call against them
    Rules {
        /// Show the regex patterns too
        #[arg(long)]
        patterns: bool,
        #[command(subcommand)]
        command: Option<RulesCommand>,
    },
    /// Verify the witness chain offline (hashes, sequence, signatures)
    Verify {
        /// Witness file (default: from the config)
        #[arg(long)]
        witness: Option<PathBuf>,
        /// Public key, .pub or .key (default: from the config)
        #[arg(long)]
        key: Option<PathBuf>,
        /// Verify an exported bundle instead of the local chain
        #[arg(long)]
        bundle: Option<PathBuf>,
        /// Anchor `seq:hash` (from `hedge head`) that must be part of the chain
        #[arg(long)]
        anchor: Option<String>,
    },
    /// Print the current head of the chain as an anchor (to keep somewhere else)
    Head,
    /// Close the active witness segment and begin a new one (the chain continues)
    Rotate {
        #[command(flatten)]
        remote: Remote,
    },
    /// Export a verifiable excerpt of the chain
    Export {
        /// All entries of one session (a prefix is enough)
        #[arg(long)]
        session: Option<String>,
        /// The last N entries
        #[arg(long)]
        last: Option<usize>,
        /// Output file
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Manage clients for central mode
    Client {
        #[command(subcommand)]
        command: ClientCommand,
    },
    /// Presidio (names, phone numbers): enable, check, try out
    Presidio {
        #[command(subcommand)]
        command: PresidioCommand,
    },
    /// Write the files for central operation
    Deploy {
        #[command(subcommand)]
        command: DeployCommand,
    },
    /// Manage admins of the control API (approvals carry their name)
    Admin {
        #[command(subcommand)]
        command: AdminCommand,
    },
}

#[derive(Subcommand, Debug)]
pub enum PresidioCommand {
    /// Enable: get the image, start the container, check it, write it into the config
    Enable {
        /// Build the image on this machine instead of pulling it from the registry
        #[arg(long)]
        build: bool,
        /// Use another image, e.g. from your own registry
        #[arg(long)]
        image: Option<String>,
        /// Port on 127.0.0.1 (default: 5002)
        #[arg(long)]
        port: Option<u16>,
    },
    /// State: ready or not, why, and which command helps
    Status {
        #[command(flatten)]
        remote: Remote,
        #[arg(long)]
        json: bool,
    },
    /// Analyse a text: what Presidio finds and what Hedge would report
    Test {
        /// The text (without it: read from standard input)
        text: Vec<String>,
        /// Set the language instead of detecting it
        #[arg(short, long)]
        language: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Show the output of the container
    Logs {
        /// Keep watching
        #[arg(short, long)]
        follow: bool,
        /// Number of lines
        #[arg(short = 'n', long, default_value_t = 50)]
        lines: usize,
    },
    /// Bring the container to the image that belongs to this Hedge version
    Upgrade {
        /// Build the image on this machine
        #[arg(long)]
        build: bool,
        /// Pull the image again from the registry, even if it is already here
        #[arg(long)]
        pull: bool,
    },
    /// Disable and stop the container
    Disable {
        /// Remove the container instead of only stopping it
        #[arg(long)]
        remove: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum DeployCommand {
    /// Compose directory for central operation: Hedge, Presidio, Grafana
    Compose {
        /// Target directory
        #[arg(short, long, default_value = "hedge-central")]
        output: PathBuf,
        /// Create a client along with it (repeatable); its token is shown once
        #[arg(long = "client", value_name = "NAME")]
        clients: Vec<String>,
        /// Enable Grafana with dashboard and alerts
        #[arg(long)]
        observability: bool,
        /// Put Caddy in front for TLS (certificate and name are in .env)
        #[arg(long)]
        tls: bool,
        /// Refresh an existing directory (hedge.toml and .env are kept)
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum RulesCommand {
    /// Check which rule would apply to a tool call
    Test {
        /// Tool name, e.g. Bash
        tool: String,
        /// Input of the tool (for Bash: the command)
        input: Vec<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum ClientCommand {
    /// Add a client: creates a token and writes its hash into the config
    Add {
        name: String,
        /// Leave the config alone, only print the token and the TOML block
        /// (for configs that come from Git or a ConfigMap)
        #[arg(long)]
        print: bool,
        /// Last valid day, YYYY-MM-DD (UTC)
        #[arg(long)]
        expires: Option<String>,
        /// Own daily budget in tokens instead of [budget] daily_tokens
        #[arg(long)]
        daily_tokens: Option<u64>,
    },
    /// List the known clients
    List,
    /// Remove a client; its token stops working at once
    Remove { name: String },
    /// New token for a client; the old one stops working at once
    Rotate {
        name: String,
        /// Leave the config alone, only print the token and the hash
        #[arg(long)]
        print: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum AdminCommand {
    /// Add an admin: creates a token and writes its hash into the config
    Add {
        name: String,
        /// Leave the config alone, only print the token and the TOML block
        #[arg(long)]
        print: bool,
    },
    /// List the known admins
    List,
    /// Remove an admin; their token stops working at once
    Remove { name: String },
    /// New token for an admin; the old one stops working at once
    Rotate {
        name: String,
        /// Leave the config alone, only print the token and the hash
        #[arg(long)]
        print: bool,
    },
}

/// Liest die Kommandozeile. Die Hilfe (`--help`) entsteht dabei schon,
/// deshalb steht das Theme hier bereits fest – soweit es sich ohne
/// vollständiges Parsen erkennen lässt.
pub fn parse() -> Cli {
    use clap::{CommandFactory, FromArgMatches};
    let args: Vec<String> = std::env::args().collect();
    let value_of = |long: &str, short: Option<&str>| -> Option<String> {
        args.iter().enumerate().find_map(|(i, arg)| {
            if let Some(v) = arg.strip_prefix(&format!("{long}=")) {
                return Some(v.to_owned());
            }
            (arg == long || Some(arg.as_str()) == short)
                .then(|| args.get(i + 1).cloned())
                .flatten()
        })
    };
    let config = value_of("--config", Some("-c"))
        .or_else(|| std::env::var("HEDGE_CONFIG").ok())
        .map(PathBuf::from);
    let over = ui::Overrides {
        cli_theme: value_of("--theme", None).and_then(|v| v.parse().ok()),
        cli_color: value_of("--color", None).and_then(|v| v.parse().ok()),
        ..ui::Overrides::default()
    }
    .with_env();
    // Ein ungültiger Wert wird beim eigentlichen Parsen gemeldet.
    let look = ui::Ui::resolve(
        &over,
        ui::UiConfig::peek(&config::resolve_config_path(config.as_deref())),
        &ui::Env::read(),
    )
    .unwrap_or(ui::Ui::plain());
    let mut command = Cli::command();
    if let Some(styles) = help_styles(look) {
        command = command.styles(styles).color(if look.colors {
            clap::ColorChoice::Always
        } else {
            clap::ColorChoice::Never
        });
        if look.prefs.branding {
            command = command.before_help(format!(
                "{}  {}",
                ui::branding::NAME,
                ui::branding::tagline(look.prefs.unicode)
            ));
        }
    }
    Cli::from_arg_matches(&command.get_matches()).unwrap_or_else(|e| e.exit())
}

/// Die Farben der Hilfe in Signature. Doering Night bleibt bei der Hilfe,
/// wie clap sie von sich aus zeigt.
fn help_styles(look: ui::Ui) -> Option<clap::builder::Styles> {
    use clap::builder::styling::{Ansi256Color, AnsiColor, Color, RgbColor, Style};
    if !look.decor {
        return None;
    }
    let style = |role: ui::Role| -> Style {
        let l = ui::semantic::cli_look(look.theme, look.cli_depth, role);
        let color = l.fg.map(|fg| match fg {
            ui::semantic::Fg::Rgb(r, g, b) => Color::Rgb(RgbColor(r, g, b)),
            ui::semantic::Fg::Indexed(i) => Color::Ansi256(Ansi256Color(i)),
            ui::semantic::Fg::Named(code) => Color::Ansi(match code {
                31 => AnsiColor::Red,
                32 => AnsiColor::Green,
                33 => AnsiColor::Yellow,
                34 => AnsiColor::Blue,
                35 => AnsiColor::Magenta,
                36 => AnsiColor::Cyan,
                95 => AnsiColor::BrightMagenta,
                _ => AnsiColor::White,
            }),
        });
        let style = Style::new().fg_color(color);
        let style = if l.bold { style.bold() } else { style };
        if l.dim { style.dimmed() } else { style }
    };
    Some(
        clap::builder::Styles::styled()
            .header(style(ui::Role::Heading))
            .usage(style(ui::Role::Heading))
            .literal(style(ui::Role::Command))
            .placeholder(style(ui::Role::Label))
            .valid(style(ui::Role::Ok))
            .invalid(style(ui::Role::Warn))
            .error(style(ui::Role::Bad).bold()),
    )
}

/// Führt das Kommando aus und liefert den Exit-Code.
pub async fn run(cli: Cli) -> Result<i32> {
    let config_path = config::resolve_config_path(cli.config.as_deref());
    // Das Erscheinungsbild gilt für den ganzen Aufruf: Kommandozeile vor
    // Umgebung vor `[ui]` in der Config. Es ändert nie, was ein Kommando tut.
    let over = ui::Overrides {
        cli_theme: cli.theme,
        cli_color: cli.color,
        ..ui::Overrides::default()
    }
    .with_env();
    ui::install(ui::Ui::resolve(
        &over,
        ui::UiConfig::peek(&config_path),
        &ui::Env::read(),
    )?);
    match cli.command.unwrap_or(Command::Run) {
        Command::Run => cmd_run(&config_path).await,
        Command::On => service::cmd_on(&config_path).await,
        Command::Off => service::cmd_off(&config_path).await,
        Command::Logs { follow, lines } => service::cmd_logs(follow, lines).await,
        Command::Init {
            keys_only: true,
            dir,
            ..
        } => cmd_init_keys(&config_path, dir),
        Command::Init {
            dir,
            claude_code,
            force,
            keys_only: false,
            service,
            no_service,
        } => {
            let login = match (service, no_service) {
                (true, _) => AtLogin::Yes,
                (_, true) => AtLogin::No,
                _ => AtLogin::Ask,
            };
            cmd_init(dir, claude_code, force, login, &config_path).await
        }
        Command::Ready { url } => cmd_ready(&config_path, url).await,
        Command::Rotate { remote } => cmd_rotate(&config_path, remote).await,
        Command::Admin { command } => cmd_admin(&config_path, command),
        Command::Check => cmd_check(&config_path),
        Command::Doctor => cmd_doctor(&config_path).await,
        Command::Status { remote, json } => cmd_status(&config_path, remote, json).await,
        Command::Tail {
            lines,
            follow,
            session,
            alerts,
            verbose,
            json,
            remote,
        } => {
            let view = TailView {
                session,
                alerts,
                verbose,
                json,
            };
            cmd_tail(&config_path, lines, follow, view, remote).await
        }
        Command::Watch { remote } => crate::tui::run(&config_path, remote).await,
        Command::Sessions {
            since,
            json,
            remote,
        } => cmd_sessions(&config_path, since, json, remote).await,
        Command::Report {
            since,
            json,
            remote,
        } => cmd_report(&config_path, since, json, remote).await,
        Command::Approvals { remote, json } => cmd_approvals(&config_path, remote, json).await,
        Command::Approve { id, remote } => cmd_resolve(&config_path, remote, &id, true).await,
        Command::Deny { id, remote } => cmd_resolve(&config_path, remote, &id, false).await,
        Command::Rules { patterns, command } => cmd_rules(&config_path, command, patterns),
        Command::Verify {
            witness,
            key,
            bundle,
            anchor,
        } => cmd_verify(&config_path, witness, key, bundle, anchor),
        Command::Head => cmd_head(&config_path),
        Command::Export {
            session,
            last,
            output,
        } => cmd_export(&config_path, session, last, &output),
        Command::Client { command } => cmd_client(&config_path, command),
        Command::Presidio { command } => match command {
            PresidioCommand::Enable { build, image, port } => {
                let opts = presidio::EnableOpts {
                    build,
                    pull: false,
                    image,
                    port,
                };
                presidio::enable(&config_path, opts, false).await
            }
            PresidioCommand::Upgrade { build, pull } => {
                let opts = presidio::EnableOpts {
                    build,
                    pull,
                    image: None,
                    port: None,
                };
                presidio::enable(&config_path, opts, true).await
            }
            PresidioCommand::Status { remote, json } => {
                presidio::status(&config_path, remote, json).await
            }
            PresidioCommand::Test {
                text,
                language,
                json,
            } => presidio::test(&config_path, text, language, json).await,
            PresidioCommand::Logs { follow, lines } => {
                presidio::logs(&config_path, follow, lines).await
            }
            PresidioCommand::Disable { remove } => presidio::disable(&config_path, remove).await,
        },
        Command::Deploy { command } => match command {
            DeployCommand::Compose {
                output,
                clients,
                observability,
                tls,
                force,
            } => cmd_deploy_compose(&output, clients, observability, tls, force),
        },
    }
}

// ---------- run ----------

async fn cmd_run(config_path: &Path) -> Result<i32> {
    // Unter einem Dienst gibt es kein Terminal: Alles geht in die Logdatei.
    let log_file = service::redirect_output_to_log();
    let cfg = load_or_hint(config_path)?;
    init_tracing(&cfg);

    let bind = |addr: String| async move {
        tokio::net::TcpListener::bind(&addr)
            .await
            .map_err(|e| format!("cannot listen on {addr}: {e}"))
    };
    let listener = match bind(cfg.server.listen.clone()).await {
        Ok(l) => l,
        Err(e) => {
            // Der Port ist belegt – von einem Hedge? Dann das sagen.
            return Err(match service::already_running(&cfg).await {
                Some(sentence) => sentence.into(),
                None => e.into(),
            });
        }
    };
    let addr = listener.local_addr()?;
    // Die Steuer-API bekommt ihre eigene Adresse, wenn die Config es will.
    let control = match cfg.control_listen() {
        Some(a) => Some(bind(a.to_owned()).await?),
        None => None,
    };
    let control_addr = match &control {
        Some(l) => Some(l.local_addr()?),
        None => None,
    };
    let pretty = cfg.log.format == LogFormat::Pretty;
    let state = Arc::new(AppState::from_config(cfg)?);
    service::write_runtime(
        config_path,
        &addr.to_string(),
        control_addr.map(|a| a.to_string()).as_deref(),
    );
    let log_keeper = log_file.map(service::spawn_log_keeper);

    let rt = state.runtime();
    state.record_event(
        "start",
        format!(
            "version={} mode={} tools_enforce={}",
            env!("CARGO_PKG_VERSION"),
            rt.cfg.mode.as_str(),
            rt.tools.enforce()
        ),
    );

    // Presidio im Blick behalten. Der erste Blick bekommt einen Moment, damit
    // der Banner den echten Zustand zeigt; länger wartet der Start nie.
    let supervisor = proxy::spawn_presidio_supervisor(state.clone());
    for _ in 0..15 {
        match &rt.presidio {
            Some(p) if p.state() == crate::presidio::State::Starting => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            _ => break,
        }
    }

    if pretty {
        print_banner(&state, &addr, control_addr.as_ref(), config_path);
    }
    tracing::info!(listen = %addr, mode = rt.cfg.mode.as_str(), config = %config_path.display(), "hedge started");
    if let Some(c) = &control_addr {
        tracing::info!(listen = %c, "control API on its own address");
    }
    drop(rt);

    let reloader = proxy::spawn_reloader(state.clone(), config_path.to_path_buf());

    // Ein Signal, zwei Folgen: Beide Listener nehmen nichts Neues mehr an,
    // und die Frist für laufende Antworten beginnt.
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    {
        let state = state.clone();
        tokio::spawn(async move {
            shutdown_signal().await;
            state.set_draining();
            let _ = stop_tx.send(true);
        });
    }
    let stopped = |mut rx: tokio::sync::watch::Receiver<bool>| async move {
        let _ = rx.wait_for(|stop| *stop).await;
    };

    let app = match control {
        Some(_) => proxy::proxy_router(state.clone()),
        None => router(state.clone()),
    };
    let serve_proxy = {
        let stop = stopped(stop_rx.clone());
        async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(stop)
                .await
        }
    };
    let serve_control = {
        let stop = stopped(stop_rx.clone());
        let app = proxy::control_router(state.clone());
        async move {
            match control {
                Some(l) => axum::serve(l, app).with_graceful_shutdown(stop).await,
                None => Ok(()),
            }
        }
    };
    let deadline = {
        let state = state.clone();
        let stop = stopped(stop_rx.clone());
        async move {
            stop.await;
            match state.runtime().cfg.server.shutdown_grace_secs {
                0 => std::future::pending::<u64>().await,
                secs => {
                    tokio::time::sleep(Duration::from_secs(secs)).await;
                    secs
                }
            }
        }
    };
    let how = tokio::select! {
        served = async { tokio::try_join!(serve_proxy, serve_control) } => {
            served?;
            "graceful shutdown".to_owned()
        }
        secs = deadline => {
            // Was jetzt noch läuft, wird nicht mehr fertig – aber bezeugt.
            let cut = state.witness_cut_off();
            tracing::warn!("shutdown grace period of {secs}s is over; {cut} running response(s) cut off");
            format!("shutdown after {secs}s grace period, {cut} running response(s) cut off")
        }
    };
    reloader.abort();
    supervisor.abort();
    if let Some(k) = log_keeper {
        k.abort();
    }
    service::remove_runtime(config_path);

    state.record_event("stop", how);
    if let Some(t) = state.telemetry() {
        t.flush();
    }
    tracing::info!("hedge stopped");
    Ok(0)
}

fn init_tracing(cfg: &Config) {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(cfg.log.level.clone()));
    // Farben nur für ein Terminal, nie für eine Logdatei oder eine Pipe.
    let ansi = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(ansi)
        .with_target(false);
    match cfg.log.format {
        LogFormat::Pretty => builder.init(),
        LogFormat::Json => builder.json().flatten_event(true).init(),
    }
}

fn print_banner(
    state: &AppState,
    addr: &std::net::SocketAddr,
    control: Option<&std::net::SocketAddr>,
    config_path: &Path,
) {
    let rt = state.runtime();
    let cfg = &rt.cfg;
    let upstreams = cfg
        .upstreams
        .iter()
        .map(|u| format!("{} → {}", u.name.strong(), u.url))
        .collect::<Vec<_>>()
        .join("\n              ");
    let witness = match state.witness() {
        Some(w) => {
            let head = w.head().map(|a| a.seq).unwrap_or(0);
            format!(
                "{} (key {}, {head} entries)",
                w.path().display(),
                w.key_id()
            )
        }
        None => "disabled".warn().to_string(),
    };
    println!();
    match ui::paint::wordmark(Some(env!("CARGO_PKG_VERSION"))) {
        // Signature: Wortmarke und Slogan, dann der Modus als eigene Zeile.
        Some(mark) => {
            println!("  {mark}   {}", ui::paint::tagline().unwrap_or_default());
            println!("  {} {}", pad("mode", 11).label(), mode_colored(cfg.mode));
        }
        None => println!(
            "  {} {}   mode: {}",
            "hedge".strong(),
            env!("CARGO_PKG_VERSION"),
            mode_colored(cfg.mode)
        ),
    }
    println!(
        "  config      {}  {}",
        config_path.display(),
        "(reloads on change)".quiet()
    );
    println!("  listening   http://{addr}");
    if let Some(c) = control {
        println!(
            "  control     http://{c}  {}",
            "(status, approvals, witness – not on the proxy port)".quiet()
        );
    }
    println!("  upstreams   {upstreams}");
    println!("  detectors   {}", detector_list(cfg));
    println!("  tools       {}", tools_line(cfg, &rt.tools));
    println!("  witness     {witness}");
    if let Some(p) = &rt.presidio {
        let status = p.status();
        if let Some(line) = presidio::one_line(&status) {
            println!("  presidio    {line}");
        }
        if let Some(hint) = status["hint"].as_str() {
            println!("              → {}", hint.command());
        }
    }
    if let Some(extra) = extras_line(cfg, state.has_control_token()) {
        println!("  also        {extra}");
    }
    println!();
    // Im Hintergrund gestartet: Wohin Claude Code zeigt, entscheidet
    // `hedge on` gleich nach diesem Start. Der Stand von jetzt wäre falsch.
    if std::env::var_os(service::LOG_ENV).is_some() {
        return;
    }
    let expected = agent_url(cfg);
    let target = settings::base_url(&settings::path())
        .map(|url| settings::classify(url.as_deref(), cfg, &expected));
    match target {
        Ok(settings::Target::Here(_)) => {
            println!("  claude code {} settings.json points here", ok());
        }
        Ok(settings::Target::Moved(url) | settings::Target::Foreign(url)) => {
            println!(
                "  claude code {} settings.json points to {url}, not here",
                fail()
            );
            println!("              → {}", "hedge status".command());
        }
        Ok(settings::Target::Direct) => {
            println!(
                "  claude code {} goes past Hedge → {}",
                "!".warn(),
                "hedge on".command()
            );
            println!(
                "  other agent {}",
                format!("export ANTHROPIC_BASE_URL={expected}").command()
            );
        }
        Err(e) => println!("  claude code {} {e}", fail()),
    }
    println!("  watch       {}", "hedge watch".command());
    println!();
}

fn tools_line(cfg: &Config, policy: &ToolPolicy) -> String {
    let rules = policy.rule_count();
    if rules == 0 {
        return "no rules".quiet().to_string();
    }
    if cfg.tools.enforce {
        format!(
            "{} {rules} rules, deny stops a call, hold {}",
            "enforce".bad(),
            if cfg.tools.approve_in_chat {
                "asks you in the session (reply `approve <id>`)"
            } else {
                "waits for `hedge approve <id>`"
            }
        )
    } else {
        format!(
            "{} {rules} rules, hits are flagged only {}",
            "observe".info(),
            "(tools.enforce = true to stop them)".quiet()
        )
    }
}

fn extras_line(cfg: &Config, control: bool) -> Option<String> {
    let mut v = Vec::new();
    if cfg.telemetry.enabled {
        v.push(format!("telemetry → {}", cfg.telemetry.endpoint));
    }
    if cfg.budget.daily_tokens > 0 || cfg.budget.session_tokens > 0 {
        v.push(format!(
            "budget {}/day {}/session",
            human_count(cfg.budget.daily_tokens),
            human_count(cfg.budget.session_tokens)
        ));
    }
    if !cfg.models.allow.is_empty() || !cfg.models.deny.is_empty() {
        v.push("model allowlist".into());
    }
    if cfg.server.require_client {
        v.push(format!("{} clients required", cfg.clients.len()));
    }
    if !control {
        v.push(
            "no control token (hold rules reject; run `hedge init`)"
                .warn()
                .to_string(),
        );
    }
    (!v.is_empty()).then(|| v.join(" · "))
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c().await.ok();
    };
    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

// ---------- init ----------

/// Soll `hedge init --claude-code` Hedge beim Login starten?
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AtLogin {
    Yes,
    No,
    /// Im Terminal fragen; ohne Terminal nichts einrichten.
    Ask,
}

fn ask_start_at_login() -> Option<bool> {
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return None;
    }
    print!("  Start Hedge at login? [Y/n] ");
    std::io::stdout().flush().ok()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer).ok()?;
    Some(!matches!(
        answer.trim().to_lowercase().as_str(),
        "n" | "no" | "nein"
    ))
}

async fn cmd_init(
    dir: Option<PathBuf>,
    claude_code: bool,
    force: bool,
    login: AtLogin,
    effective: &Path,
) -> Result<i32> {
    let dir = dir.unwrap_or_else(config::default_dir);
    std::fs::create_dir_all(&dir)?;
    let config_path = dir.join("hedge.toml");
    let key_path = dir.join("witness.key");
    let witness_path = dir.join("witness.jsonl");
    let token_path = dir.join("control.token");

    println!();
    if config_path.exists() && !force {
        println!(
            "  {} config        {} (exists, kept; --force overwrites)",
            "·".quiet(),
            config_path.display()
        );
    } else {
        let mut text = TEMPLATE.to_owned();
        if dir != config::default_dir() {
            // Alles neben die Config legen, wenn ein eigenes Verzeichnis gewählt wurde.
            text = text
                .replace(
                    "# path = \"~/.hedge/witness.jsonl\"",
                    &format!("path = \"{}\"", witness_path.display()),
                )
                .replace(
                    "# key  = \"~/.hedge/witness.key\"",
                    &format!("key  = \"{}\"", key_path.display()),
                )
                .replace(
                    "# token = \"~/.hedge/control.token\"",
                    &format!("token = \"{}\"", token_path.display()),
                );
        }
        std::fs::write(&config_path, text)?;
        println!("  {} config        {}", ok(), config_path.display());
    }

    if key_path.exists() {
        let vk = witness::load_verifying_key(&key_path)?;
        println!(
            "  {} signing key   {} (exists, key id {})",
            "·".quiet(),
            key_path.display(),
            witness::key_id_of(&vk)
        );
    } else {
        let vk = witness::generate_keypair(&key_path)?;
        println!(
            "  {} signing key   {} (key id {})",
            ok(),
            key_path.display(),
            witness::key_id_of(&vk)
        );
        println!(
            "  {} public key    {}",
            ok(),
            witness::pub_path(&key_path).display()
        );
    }

    if token_path.exists() {
        println!(
            "  {} control token {} (exists)",
            "·".quiet(),
            token_path.display()
        );
    } else {
        witness::write_private(&token_path, random_hex(32)?.as_bytes())?;
        println!(
            "  {} control token {} (for hedge approve / status)",
            ok(),
            token_path.display()
        );
    }
    println!(
        "  {} witness log   {} (append-only, starts with the first request)",
        ok(),
        witness_path.display()
    );

    // Die Agent-URL muss zu der Config passen, die `hedge run` von hier aus
    // tatsächlich benutzt – nicht zwingend zu der, die gerade angelegt wurde.
    let same_file = |a: &Path, b: &Path| matches!((std::fs::canonicalize(a), std::fs::canonicalize(b)), (Ok(x), Ok(y)) if x == y);
    let used_path = if effective.exists() && !same_file(effective, &config_path) {
        effective.to_path_buf()
    } else {
        config_path.clone()
    };
    let cfg = Config::load(&used_path)?;
    let base_url = agent_url(&cfg);
    if used_path != config_path {
        println!(
            "  {} agent url     taken from {} (--config / $HEDGE_CONFIG)",
            "·".quiet(),
            used_path.display()
        );
    }

    // Claude Code: entweder ganz (Hedge läuft, dann die URL) oder gar nicht.
    // Eine URL auf einen Hedge, der nicht läuft, ist der Fehler, den es nicht
    // mehr geben soll. Nur wer ausdrücklich `--no-service` sagt (Skripte,
    // Container, die gleich danach `hedge run` starten), bekommt die URL allein.
    #[derive(PartialEq)]
    enum Did {
        Nothing,
        TurnedOn,
        OnFailed,
        UrlOnly,
        Declined,
        Skipped,
    }
    let mut did = Did::Nothing;
    if claude_code {
        let start = match login {
            AtLogin::Yes => Some(true),
            AtLogin::No => Some(false),
            AtLogin::Ask => {
                println!();
                ask_start_at_login()
            }
        };
        did = match start {
            Some(true) => {
                if service::cmd_on(&used_path).await? == 0 {
                    Did::TurnedOn
                } else {
                    Did::OnFailed
                }
            }
            Some(false) if login == AtLogin::Ask => {
                println!(
                    "  {} claude code   not changed yet: it is pointed at Hedge once Hedge runs",
                    "·".quiet()
                );
                Did::Declined
            }
            Some(false) => {
                let path = settings::path();
                settings::set_base_url(&path, &base_url)?;
                println!(
                    "  {} claude code   {} → env.ANTHROPIC_BASE_URL = {base_url}",
                    ok(),
                    path.display()
                );
                Did::UrlOnly
            }
            None => {
                println!(
                    "  {} claude code   not changed: there is no terminal to ask whether Hedge should start at login",
                    "·".quiet()
                );
                Did::Skipped
            }
        };
    }

    if did == Did::OnFailed {
        return Ok(1);
    }
    println!();
    println!("  {}", ui::paint::heading("Next:"));
    let step = |n: usize, cmd: &str, what: &str| {
        println!("    {n}. {}   {what}", pad(cmd, 34).command());
    };
    match did {
        Did::TurnedOn => {
            step(1, "claude", "Claude Code now goes through Hedge");
            step(2, "hedge watch", "watch requests as they happen");
        }
        Did::UrlOnly => {
            step(
                1,
                "hedge run",
                "start the proxy – Claude Code cannot connect until it runs",
            );
            step(2, "claude", "Claude Code now goes through Hedge");
            step(3, "hedge watch", "watch requests as they happen");
            println!(
                "    Or let Hedge start by itself, now and at every login: {}",
                "hedge on".command()
            );
        }
        Did::Declined => {
            step(
                1,
                "hedge run",
                "start the proxy in this terminal, keep it open",
            );
            step(
                2,
                "hedge on",
                "in a second terminal: point Claude Code at the running Hedge",
            );
            step(3, "hedge watch", "watch requests as they happen");
        }
        Did::Nothing | Did::Skipped | Did::OnFailed => {
            step(
                1,
                "hedge on",
                "start Hedge (now and at every login), point Claude Code at it",
            );
            step(2, "claude", "use Claude Code as usual");
            step(3, "hedge watch", "watch requests as they happen");
            println!(
                "    Other agents, or no background process: {} and {}",
                "hedge run".command(),
                format!("export ANTHROPIC_BASE_URL={base_url}").command()
            );
        }
    }
    println!();
    println!(
        "  Optional: {} finds names and phone numbers too",
        "hedge presidio enable".command()
    );
    println!("            (needs Docker or Podman and about 1 GB of memory).");
    println!();
    if config_path != config::default_dir().join("hedge.toml") {
        println!("  Hint: this config is not at the default location. Use:");
        println!("        export HEDGE_CONFIG={}", config_path.display());
        println!();
    }
    Ok(0)
}

// ---------- deploy ----------

fn cmd_deploy_compose(
    dir: &Path,
    clients: Vec<String>,
    observability: bool,
    tls: bool,
    force: bool,
) -> Result<i32> {
    let mut tokens: Vec<(String, String)> = Vec::new();
    let mut new_clients = Vec::new();
    for name in clients {
        if !config::valid_name(&name) {
            return Err(
                "client name must be 1–64 characters of a-z, A-Z, 0-9, '-', '_', '.', '@'".into(),
            );
        }
        if tokens.iter().any(|(n, _)| *n == name) {
            return Err(format!("client {name:?} is named twice").into());
        }
        let token = format!("hc_{}", random_hex(24)?);
        new_clients.push(crate::deploy::NewClient {
            name: name.clone(),
            token_sha256: witness::sha256_hex(token.as_bytes()),
        });
        tokens.push((name, token));
    }
    let opts = crate::deploy::Options {
        clients: new_clients,
        observability,
        tls,
    };
    crate::deploy::validate_central(&crate::deploy::central_config(&opts))
        .map_err(|e| format!("the generated config is not valid (this is a bug in hedge): {e}"))?;
    let written = crate::deploy::write(dir, &opts, force)?;

    println!();
    println!("  {} {}", ok(), dir.display().to_string().strong());
    let kept = |name: &str| written.iter().any(|w| !w.written && w.path.ends_with(name));
    let line = |name: &str, what: &str, was_kept: bool| {
        println!(
            "      {}  {what}{}",
            pad(name, 20),
            if was_kept {
                "  (existed, kept)".warn().to_string()
            } else {
                String::new()
            }
        );
    };
    line(
        "docker-compose.yml",
        "hedge + presidio; caddy (tls) and grafana as profiles",
        false,
    );
    line(
        ".env",
        "image names, ports, profiles, presidio workers",
        kept(".env"),
    );
    line(
        "hedge/hedge.toml",
        "the central policy, reloaded on change",
        kept("hedge.toml"),
    );
    line(
        "presidio/",
        "build context of the presidio image (de, en)",
        false,
    );
    line("grafana/", "dashboard and alert rules", false);
    line(
        "Caddyfile, certs/",
        if tls {
            "TLS in front of hedge (profile tls is on)"
        } else {
            "TLS in front of hedge, off until COMPOSE_PROFILES=tls"
        },
        false,
    );
    line("README.md", "the steps, in order", false);

    if kept("hedge.toml") && !tokens.is_empty() {
        println!();
        println!(
            "  {} hedge/hedge.toml existed and was kept, so the clients were not added.",
            "!".warn().strong()
        );
        println!(
            "    Add them with: {}",
            format!(
                "hedge --config {} client add <name>",
                dir.join("hedge/hedge.toml").display()
            )
            .command()
        );
    } else if !tokens.is_empty() {
        println!();
        println!("  Client tokens (shown once, the config only holds their hashes):");
        for (name, token) in &tokens {
            println!("    {}  {}", pad(name, 16).strong(), token.warn());
        }
        println!(
            "    Each developer sets: {}",
            format!("ANTHROPIC_CUSTOM_HEADERS=\"{CLIENT_TOKEN_HEADER}: <token>\"").command()
        );
    }

    println!();
    println!("  {}", ui::paint::heading("Next:"));
    let mut n = 0;
    let mut step = |what: String, note: &str| {
        n += 1;
        println!("    {n}. {}   {note}", pad(&what, 32).command());
    };
    step(format!("cd {}", dir.display()), "");
    step(
        "docker compose build presidio".into(),
        "until the images are published",
    );
    println!("       {}   (the hedge image: see README.md)", pad("", 32));
    if tls && !kept(".env") {
        step(
            "edit .env".into(),
            "HEDGE_DOMAIN, HEDGE_TLS and HEDGE_ADMIN_CIDRS for caddy",
        );
    }
    step("docker compose up -d".into(), "");
    step(
        "curl -s 127.0.0.1:18765/ready".into(),
        "answers {\"ready\":true} once presidio is up",
    );
    step(
        "hedge status --url http://127.0.0.1:18766".into(),
        "the control API has its own port",
    );
    if tokens.is_empty() && !kept("hedge.toml") {
        step(
            format!(
                "hedge --config {} client add <name>",
                dir.join("hedge/hedge.toml").display()
            ),
            "",
        );
        println!("       then set server.require_client = true");
    }
    println!();
    Ok(0)
}

fn random_hex(bytes: usize) -> Result<String> {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).map_err(|e| format!("no randomness available: {e}"))?;
    Ok(hex::encode(buf))
}

/// Die URL, auf die ein Agent für den ersten Upstream zeigen muss.
fn agent_url(cfg: &Config) -> String {
    let first = cfg
        .upstreams
        .first()
        .map(|u| u.name.as_str())
        .unwrap_or("anthropic");
    format!("http://{}/{first}", cfg.server.listen)
}

// ---------- check ----------

fn cmd_check(config_path: &Path) -> Result<i32> {
    let cfg = match Config::load(config_path) {
        Ok(cfg) => cfg,
        Err(e) => {
            println!("{} {}", fail(), e);
            return Ok(1);
        }
    };
    println!();
    println!("  {} {}", ok(), config_path.display());
    println!();
    print_config_summary(&cfg);
    println!();
    Ok(0)
}

fn print_config_summary(cfg: &Config) {
    extra_heading("configuration");
    println!(
        "  mode        {}  {}",
        mode_colored(cfg.mode),
        mode_help(cfg.mode).quiet()
    );
    let exposure = if cfg.is_loopback() {
        "local only".quiet().to_string()
    } else if cfg.server.require_client {
        "network, client token required".to_string()
    } else {
        "network, NO client token required – anyone who can reach it can use it"
            .warn()
            .to_string()
    };
    println!("  listen      {}  {exposure}", cfg.server.listen);
    for u in &cfg.upstreams {
        println!("  upstream    {}  →  {}", pad(&u.name, 10).strong(), u.url);
    }
    println!("  detectors   {}", detector_list(cfg));
    if cfg.severity.is_empty() {
        println!("  severity    defaults");
    } else {
        let s = cfg
            .severity
            .iter()
            .map(|(k, v)| format!("{k}={}", v.as_str()))
            .collect::<Vec<_>>()
            .join(", ");
        println!("  severity    {s}");
    }
    let allow = cfg.allow.values.len() + cfg.allow.domains.len();
    if allow == 0 {
        println!("  allow       {}", "nothing allowlisted".quiet());
    } else {
        println!(
            "  allow       {} value(s), {} domain(s)",
            cfg.allow.values.len(),
            cfg.allow.domains.len()
        );
    }
    println!(
        "  response    {}",
        if cfg.response.inspect {
            "inspected (tokens, tool calls, findings)"
        } else {
            "not inspected"
        }
    );
    match ToolPolicy::from_config(&cfg.tools) {
        Ok(policy) => println!("  tools       {}", tools_line(cfg, &policy)),
        Err(e) => println!("  tools       {} {e}", fail()),
    }
    if cfg.models.allow.is_empty() && cfg.models.deny.is_empty() {
        println!("  models      {}", "all allowed".quiet());
    } else {
        println!(
            "  models      allow [{}]  deny [{}]",
            cfg.models.allow.join(", "),
            cfg.models.deny.join(", ")
        );
    }
    if cfg.budget.daily_tokens == 0 && cfg.budget.session_tokens == 0 {
        println!("  budget      {}", "unlimited".quiet());
    } else {
        println!(
            "  budget      {} tokens/day per client, {} per session (0 = unlimited)",
            human_count(cfg.budget.daily_tokens),
            human_count(cfg.budget.session_tokens)
        );
    }
    if !cfg.clients.is_empty() || cfg.server.require_client {
        let names: Vec<&str> = cfg.clients.iter().map(|c| c.name.as_str()).collect();
        println!(
            "  clients     {} ({}){}",
            cfg.clients.len(),
            names.join(", "),
            if cfg.server.require_client {
                ", token required"
            } else {
                ", token optional"
            }
        );
    }
    println!(
        "  timeouts    connect {}s, idle {}s, shutdown grace {}",
        cfg.timeouts.connect_secs,
        cfg.timeouts.request_secs,
        match cfg.server.shutdown_grace_secs {
            0 => "unlimited".to_owned(),
            s => format!("{s}s"),
        }
    );
    println!("  body limit  {} MiB", cfg.server.max_body_mb);
    println!(
        "  log         {} / {}",
        match cfg.log.format {
            LogFormat::Pretty => "pretty",
            LogFormat::Json => "json",
        },
        cfg.log.level
    );
    if cfg.witness.enabled {
        let key_state = if cfg.witness_key_path().exists() {
            ok()
        } else {
            format!("{} missing – run hedge init", fail())
        };
        println!(
            "  witness     {}  key {} {key_state}",
            cfg.witness_path().display(),
            cfg.witness_key_path().display()
        );
        println!(
            "              {}",
            match cfg.witness.rotate_mb {
                0 => "one file, never rotated (witness.rotate_mb = 0)".to_owned(),
                mb => format!("a new segment every {mb} MiB"),
            }
            .quiet()
        );
    } else {
        println!("  witness     {}", "disabled".warn());
    }
    let token_state = if cfg.control_token_path().exists() {
        ok()
    } else {
        format!("{} missing – run hedge init", fail())
    };
    println!(
        "  control     {} {token_state}",
        cfg.control_token_path().display()
    );
    let admins: Vec<&str> = cfg.admins.iter().map(|a| a.name.as_str()).collect();
    println!(
        "              {}",
        format!(
            "{}; {}",
            match cfg.control_listen() {
                Some(addr) => format!("on its own address {addr}"),
                None => "on the proxy port".to_owned(),
            },
            if admins.is_empty() {
                "no named admins".to_owned()
            } else {
                format!("admins: {}", admins.join(", "))
            }
        )
        .quiet()
    );
    if cfg.telemetry.enabled {
        println!(
            "  telemetry   OTLP → {} (service {})",
            cfg.telemetry.endpoint, cfg.telemetry.service_name
        );
    } else {
        println!("  telemetry   {}", "off".quiet());
    }
    if cfg.presidio.enabled {
        let p = &cfg.presidio;
        println!(
            "  presidio    {}  {}",
            p.url,
            if p.managed {
                "container managed by hedge"
            } else {
                "external service"
            }
            .quiet()
        );
        println!(
            "              {} · looks for {} in {}",
            p.languages().join(", "),
            p.entities.join(", "),
            p.scope
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
        println!("              findings: {}", presidio::findings_line(cfg));
        println!("              on outage: {}", presidio::outage_line(cfg));
    } else {
        println!(
            "  presidio    {}",
            "off (names and phone numbers: hedge presidio enable)".quiet()
        );
    }
}

// ---------- rules ----------

fn cmd_rules(config_path: &Path, command: Option<RulesCommand>, patterns: bool) -> Result<i32> {
    let cfg = load_or_hint(config_path)?;
    let policy = ToolPolicy::from_config(&cfg.tools)?;
    match command {
        None => {
            println!();
            extra_heading("tool rules");
            println!("  tools       {}", tools_line(&cfg, &policy));
            println!();
            if policy.rules().is_empty() {
                println!("  no rules. Add packs or [[tools.rules]] to the config.");
            }
            for r in policy.rules() {
                println!(
                    "  {}  {}  {}",
                    action_colored(r.action),
                    pad(&r.id, 28).strong(),
                    r.reason
                );
                if patterns {
                    println!("          {} {}", "tool".quiet(), r.tools());
                }
                if let Some(p) = r.pattern().filter(|_| patterns) {
                    println!("          {} {}", "match".quiet(), p.quiet());
                }
            }
            println!();
            println!(
                "  Try one: {}",
                "hedge rules test Bash 'git push --force origin main'".command()
            );
            println!();
            Ok(0)
        }
        Some(RulesCommand::Test { tool, input }) => {
            let input = serde_json::json!({ "command": input.join(" ") });
            println!();
            match policy.evaluate(&tool, &input) {
                None => println!("  {} no rule matches – the call passes untouched", ok()),
                Some(m) => {
                    let effect = match (m.action, cfg.tools.enforce) {
                        (ToolAction::Allow, _) => "explicitly allowed",
                        (ToolAction::Deny, true) => {
                            "DENIED – the model is told why, the agent never sees the call"
                        }
                        (ToolAction::Hold, true) if cfg.tools.approve_in_chat => {
                            "HELD – Hedge asks in the session; reply `approve <id>` there to let it run once"
                        }
                        (ToolAction::Hold, true) => "HELD – waits for `hedge approve <id>`",
                        (_, false) => "flagged only (tools.enforce = false)",
                    };
                    println!(
                        "  {}  {}  {}",
                        action_colored(m.action),
                        m.rule_id.strong(),
                        m.reason
                    );
                    println!("          → {effect}");
                }
            }
            println!();
            Ok(0)
        }
    }
}

fn action_colored(a: ToolAction) -> String {
    match a {
        ToolAction::Allow => pad("allow", 6).good().to_string(),
        ToolAction::Deny => pad("deny", 6).bad().to_string(),
        ToolAction::Hold => pad("hold", 6).warn().to_string(),
    }
}

// ---------- verify / head / export ----------

fn cmd_verify(
    config_path: &Path,
    witness_path: Option<PathBuf>,
    key: Option<PathBuf>,
    bundle: Option<PathBuf>,
    anchor: Option<String>,
) -> Result<i32> {
    let anchor =
        match anchor {
            Some(text) => Some(Anchor::parse(&text).ok_or(
                "invalid --anchor, expected <seq>:<64 hex chars> as printed by `hedge head`",
            )?),
            None => None,
        };

    let (label, entries, vk, pinned) = match bundle {
        Some(path) => {
            let b: Bundle = serde_json::from_str(&std::fs::read_to_string(&path)?)
                .map_err(|e| format!("{} is not a hedge bundle: {e}", path.display()))?;
            let (vk, pinned) = match &key {
                Some(k) => (witness::load_verifying_key(k)?, true),
                None => (b.verifying_key()?, false),
            };
            (path, b.entries, vk, pinned)
        }
        None => {
            let cfg = Config::load(config_path).ok();
            let witness_path = witness_path
                .or_else(|| cfg.as_ref().map(|c| c.witness_path()))
                .ok_or("no witness path: pass --witness or provide a config")?;
            let key = key
                .or_else(|| cfg.as_ref().map(|c| c.witness_key_path()))
                .ok_or("no key path: pass --key or provide a config")?;
            let vk = witness::load_verifying_key(&key)?;
            // Abgelegte Segmente gehören zur Kette und werden mitgeprüft.
            let entries = witness::read_chain(&witness_path)?;
            (witness_path, entries, vk, true)
        }
    };

    let mut report = witness::verify(&entries, &vk);
    if let Some(a) = &anchor
        && let Err(p) = witness::check_anchor(&entries, a)
    {
        report.problems.push(p);
    }
    print_verify_report(&label, &report, pinned, anchor.is_some());
    Ok(if report.is_ok() { 0 } else { 1 })
}

fn print_verify_report(path: &Path, report: &VerifyReport, pinned: bool, anchored: bool) {
    println!();
    extra_heading("witness verification");
    println!("  witness   {}", path.display());
    println!("  entries   {}", report.entries);
    if let (Some(first), Some(last)) = (&report.first_ts, &report.last_ts) {
        println!("  range     {}  →  {}", human_ts(first), human_ts(last));
    }
    if let Some(k) = &report.key_id {
        let note = if pinned {
            String::new()
        } else {
            format!(
                "  {}",
                "(key taken from the bundle itself – compare this id with the one you trust)"
                    .warn()
            )
        };
        println!("  key id    {k}{note}");
    }
    if let Some(from) = report.partial_from {
        println!(
            "  extract   starts at entry #{from} {}",
            "(a slice of a longer chain)".quiet()
        );
    }
    if let Some(head) = &report.head {
        println!("  head      {head}");
    }
    println!();
    if report.is_ok() {
        println!(
            "  {} {}",
            ok(),
            "chain intact: every entry hashed, linked and signed".good()
        );
        if anchored {
            println!(
                "  {} {}",
                ok(),
                "anchor found: the chain was not truncated".good()
            );
        } else if report.entries > 0 {
            println!(
                "  {} cutting off the newest entries cannot be seen from the file alone.",
                "·".quiet()
            );
            println!(
                "    Keep `hedge head` somewhere else and check with `hedge verify --anchor <seq:hash>`."
            );
        }
    } else {
        println!(
            "  {} {}",
            fail(),
            format!("{} problem(s)", report.problems.len())
                .bad()
                .strong()
        );
        for p in &report.problems {
            println!("      entry #{:<6} {}", p.seq, p.reason);
        }
    }
    println!();
}

fn cmd_head(config_path: &Path) -> Result<i32> {
    let cfg = load_or_hint(config_path)?;
    let entries = witness::read_back(&cfg.witness_path(), |e| !e.is_empty())?;
    match entries.last() {
        Some(e) => {
            println!("{}:{}", e.seq, e.hash);
            Ok(0)
        }
        None => {
            eprintln!("hedge: the witness is empty");
            Ok(1)
        }
    }
}

fn cmd_export(
    config_path: &Path,
    session: Option<String>,
    last: Option<usize>,
    output: &Path,
) -> Result<i32> {
    let cfg = load_or_hint(config_path)?;
    let entries = witness::read_chain(&cfg.witness_path())?;
    let vk = witness::load_verifying_key(&cfg.witness_key_path())?;
    let head = entries.last().map(|e| Anchor {
        seq: e.seq,
        hash: e.hash.clone(),
    });
    let slice: &[Entry] = match (&session, last) {
        (Some(s), _) => witness::session_range(&entries, s),
        (None, Some(n)) => &entries[entries.len().saturating_sub(n)..],
        (None, None) => &entries,
    };
    if slice.is_empty() {
        eprintln!("hedge: nothing to export (no matching entries)");
        return Ok(1);
    }
    let bundle = Bundle::new(slice.to_vec(), &vk, head);
    std::fs::write(output, serde_json::to_string_pretty(&bundle)? + "\n")?;
    println!();
    println!(
        "  {} exported {} entries (#{} – #{}) to {}",
        ok(),
        slice.len(),
        slice[0].seq,
        slice[slice.len() - 1].seq,
        output.display()
    );
    println!("  key id    {}", bundle.key_id);
    println!();
    println!(
        "  Anyone can check it: {}",
        format!("hedge verify --bundle {}", output.display()).command()
    );
    println!("  Give them the key id through another channel, so they know which key to trust.");
    println!();
    Ok(0)
}

// ---------- tail ----------

struct TailView {
    session: Option<String>,
    alerts: bool,
    verbose: bool,
    json: bool,
}

impl TailView {
    fn wants(&self, e: &Entry) -> bool {
        if let Some(s) = &self.session
            && !e
                .session
                .as_deref()
                .is_some_and(|x| x.starts_with(s.as_str()))
        {
            return false;
        }
        !self.alerts || severity_of(e) > Level::Known
    }
}

async fn cmd_tail(
    config_path: &Path,
    lines: usize,
    follow: bool,
    view: TailView,
    remote: Remote,
) -> Result<i32> {
    if remote.url.is_some() {
        return tail_remote(config_path, lines, follow, view, remote).await;
    }
    let cfg = load_or_hint(config_path)?;
    let path = cfg.witness_path();
    if !path.exists() {
        println!(
            "  {} no witness yet at {} – turn Hedge on (`hedge on`) and send a request",
            "·".quiet(),
            path.display()
        );
        if !follow {
            return Ok(0);
        }
    }

    let mut follower = witness::Follower::new(&path);
    let (_, mut entries) = follower.poll();
    // Reicht das aktive Segment nicht für die gewünschten Zeilen, kommen
    // die abgelegten davor dazu.
    for seg in witness::segments(&path).iter().rev() {
        if entries.iter().filter(|e| view.wants(e)).count() >= lines {
            break;
        }
        if let Ok(mut older) = witness::read_entries(&seg.path) {
            older.append(&mut entries);
            entries = older;
        }
    }
    let shown: Vec<&Entry> = entries.iter().filter(|e| view.wants(e)).collect();
    for e in &shown[shown.len().saturating_sub(lines)..] {
        print_entry(e, &view);
    }
    if !follow {
        return Ok(0);
    }
    let bell = !view.json && std::io::stdout().is_terminal();
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = tokio::time::sleep(Duration::from_millis(400)) => {}
        }
        let (_, new) = follower.poll();
        print_new(&new, &view, bell);
    }
    Ok(0)
}

/// Zeigt neu angekommene Einträge; was auf einen Menschen wartet, klingelt.
fn print_new(new: &[Entry], view: &TailView, bell: bool) {
    for e in new.iter().filter(|e| view.wants(e)) {
        print_entry(e, view);
        if bell && severity_of(e) == Level::Hold {
            print!("\x07");
            let _ = std::io::stdout().flush();
        }
    }
}

/// `hedge tail --url …`: dieselbe Ansicht, gelesen über die Steuer-API.
async fn tail_remote(
    config_path: &Path,
    lines: usize,
    follow: bool,
    view: TailView,
    remote: Remote,
) -> Result<i32> {
    let control = Control::new(config_path, remote)?;
    // Mit Filtern braucht es mehr Einträge, um `lines` passende zu finden.
    let window = (lines as u64).saturating_mul(50).clamp(2_000, 50_000);
    // Bis zum Kopf lesen: Das Fenster kann über mehrere Segmente reichen.
    let entries = control
        .witness_until_head(&format!("last={window}"))
        .await?;
    let mut last = entries.last().map_or(0, |e| e.seq);
    let shown: Vec<&Entry> = entries.iter().filter(|e| view.wants(e)).collect();
    for e in &shown[shown.len().saturating_sub(lines)..] {
        print_entry(e, &view);
    }
    if !follow {
        return Ok(0);
    }
    let bell = !view.json && std::io::stdout().is_terminal();
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
        // Ein Aussetzer der Verbindung beendet das Zuschauen nicht.
        if let Ok((new, l, _)) = control.witness(&format!("after={last}")).await {
            // Kleiner als zuvor: Dort läuft jetzt eine andere Kette.
            last = l;
            print_new(&new, &view, bell);
        }
    }
    Ok(0)
}

/// Wie wichtig ist ein Eintrag für einen Menschen?
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Level {
    Ok,
    /// Nur Funde, die diese Session schon gezeigt hat (mitgeschickte Historie).
    Known,
    Flag,
    Seen,
    Redact,
    /// Ein Tool-Aufruf wartet auf die Freigabe eines Menschen.
    Hold,
    Stop,
    Block,
}

pub(crate) fn tool_stopped(decision: &str) -> bool {
    matches!(decision, "deny" | "rejected" | "timeout")
}

pub(crate) fn severity_of(e: &Entry) -> Level {
    if e.action == "block" {
        Level::Block
    } else if e.tools.iter().any(|t| tool_stopped(&t.decision)) {
        Level::Stop
    } else if e.tools.iter().any(|t| t.decision == "held") || e.event.as_deref() == Some("hold") {
        Level::Hold
    } else if e.findings.iter().any(|f| !f.repeat) {
        if e.action == "redact" {
            Level::Redact
        } else {
            Level::Seen
        }
    } else if !e.response_findings.is_empty()
        || !e.flags.is_empty()
        || e.tools
            .iter()
            .any(|t| t.rule.is_some() && t.decision != "allow")
        || matches!(
            e.event.as_deref(),
            Some("config_reload_failed")
                | Some("approval")
                | Some("presidio_unavailable")
                | Some("recovered")
        )
    {
        Level::Flag
    } else if !e.findings.is_empty() {
        Level::Known
    } else {
        Level::Ok
    }
}

fn print_entry(e: &Entry, view: &TailView) {
    if view.json {
        println!("{}", serde_json::to_string(e).unwrap_or_default());
        return;
    }
    let time = human_time(&e.ts).quiet();

    if let Some(event) = &e.event {
        let detail = e.detail.as_deref().unwrap_or("");
        match event.as_str() {
            // Jemand muss etwas tun: nicht zu übersehen, mit dem Befehl dazu.
            "hold" => {
                let id = detail.split_whitespace().next().unwrap_or("");
                println!(
                    "{time}  {}  {}  {}",
                    pad("HOLD", 7).warn().strong(),
                    "⏸ waiting for approval".warn().strong(),
                    detail
                );
                println!(
                    "          {} {}   {}",
                    ui::paint::sub_mark().quiet(),
                    format!("hedge approve {id}").good(),
                    format!("hedge deny {id}").bad()
                );
            }
            "approval" => {
                let mark = if detail.contains(" approved ") {
                    "✓".good().to_string()
                } else {
                    "✗".bad().to_string()
                };
                println!("{time}  {}  {mark} {}", pad("·", 7).quiet(), detail);
            }
            // Ab hier läuft der Verkehr ohne Namenserkennung (oder steht).
            "presidio_unavailable" => println!(
                "{time}  {}  {}  {}",
                pad("OUTAGE", 7).bad().strong(),
                "presidio unavailable".bad().strong(),
                detail
            ),
            "presidio_ready" => println!(
                "{time}  {}  {} {}  {}",
                pad("·", 7).quiet(),
                "✓".good(),
                "presidio ready".strong(),
                detail.quiet()
            ),
            _ => {
                let label = match event.as_str() {
                    "config_reload_failed" => pad("CONFIG", 7).bad().strong().to_string(),
                    "recovered" => pad("WITNESS", 7).warn().strong().to_string(),
                    // Ab hier lief Claude Code ohne Guard – oder wieder mit.
                    "off" => pad("OFF", 7).warn().strong().to_string(),
                    "on" => pad("ON", 7).good().to_string(),
                    _ => pad("·", 7).quiet().to_string(),
                };
                println!("{time}  {label}  {}  {}", event.strong(), detail.quiet());
            }
        }
        return;
    }

    let label = match severity_of(e) {
        Level::Block => pad("BLOCK", 7).bad().strong().to_string(),
        Level::Stop => pad("STOP", 7).bad().strong().to_string(),
        Level::Hold => pad("HOLD", 7).warn().strong().to_string(),
        Level::Redact => pad("REDACT", 7).warn().strong().to_string(),
        Level::Seen => pad("SEEN", 7).warn().to_string(),
        Level::Flag => pad("FLAG", 7).warn().to_string(),
        Level::Known if e.action == "redact" => pad("redact", 7).quiet().to_string(),
        Level::Known => pad("seen", 7).quiet().to_string(),
        Level::Ok => pad("ok", 7).quiet().to_string(),
    };
    let status = match e.status {
        Some(s) if s < 400 => s.to_string().good().to_string(),
        Some(s) => s.to_string().bad().to_string(),
        None => "---".bad().to_string(),
    };
    // Bei Modell-Anfragen ist das Modell interessant, sonst der Pfad.
    let what = match &e.model {
        Some(m) => m.clone(),
        None => format!("{} {}", e.method, e.path),
    };
    let tokens = match (e.tokens_in, e.tokens_out) {
        (None, None) => String::new(),
        (i, o) => format!(
            "  {}→{}",
            human_count(i.unwrap_or(0)),
            human_count(o.unwrap_or(0))
        ),
    };
    let who = match (&e.client, &e.session) {
        (Some(c), Some(s)) => format!("{c}/{s}"),
        (Some(c), None) => c.clone(),
        (None, Some(s)) => s.clone(),
        (None, None) => "-".into(),
    };
    let clean_tools: Vec<&str> = e
        .tools
        .iter()
        .filter(|t| t.rule.is_none() || t.decision == "allow")
        .map(|t| t.name.as_str())
        .collect();
    let tools_inline = if clean_tools.is_empty() || view.verbose {
        String::new()
    } else {
        format!("  {} {}", "⚙".quiet(), counted(&clean_tools).quiet())
    };

    println!(
        "{time}  {label}  {}  {}  {}  {status}  {:>6}{tokens}{tools_inline}",
        pad(&e.upstream, 9),
        pad(&truncate(&what, 26), 26),
        pad(&who, 8).quiet(),
        human_duration(e.duration_ms),
    );

    let sub = |text: String| println!("          {} {text}", ui::paint::sub_mark().quiet());
    if let Some(d) = &e.detail {
        sub(format!("{} {d}", pad("why", 7).quiet()));
    }
    for line in finding_lines(&e.findings, view.verbose) {
        sub(format!("{} {line}", pad("prompt", 7).quiet()));
    }
    for line in finding_lines(&e.response_findings, view.verbose) {
        sub(format!("{} {line}", pad("answer", 7).quiet()));
    }
    for t in &e.tools {
        let hit = t.rule.is_some() && t.decision != "allow";
        if !hit && !view.verbose {
            continue;
        }
        let verdict = match t.decision.as_str() {
            "deny" => format!(
                "{} {}",
                "✗ denied".bad().strong(),
                t.rule.as_deref().unwrap_or("")
            ),
            "rejected" => format!(
                "{} {}",
                "✗ rejected by reviewer".bad().strong(),
                t.rule.as_deref().unwrap_or("")
            ),
            "timeout" => format!(
                "{} {}",
                "✗ approval timed out".bad().strong(),
                t.rule.as_deref().unwrap_or("")
            ),
            "approved" => format!(
                "{} {}",
                "✓ approved".good(),
                t.rule.as_deref().unwrap_or("")
            ),
            "held" => {
                let id = t.approval.as_deref().unwrap_or("<id>");
                format!(
                    "{} {}  {} {}",
                    "⏸ needs approval".warn().strong(),
                    t.rule.as_deref().unwrap_or(""),
                    "→".quiet(),
                    format!("reply `approve {id}` in the session, or: hedge approve {id}").good()
                )
            }
            "flag" => format!(
                "{} {}",
                "⚑ would be stopped".warn(),
                t.rule.as_deref().unwrap_or("")
            ),
            _ => String::new(),
        };
        sub(format!(
            "{} {}  {}  {verdict}",
            pad("tool", 7).quiet(),
            t.name.strong(),
            truncate(t.preview.as_deref().unwrap_or(""), 70),
        ));
    }
    for f in &e.flags {
        sub(format!(
            "{} {}  {}",
            pad("flag", 7).quiet(),
            f.warn(),
            flag_help(f).quiet()
        ));
    }
    if e.aborted && e.detail.is_none() {
        sub(format!("{} stream ended early", pad("note", 7).quiet()));
    }
    if view.verbose
        && let Some(c) = e.tokens_cached.filter(|c| *c > 0)
    {
        sub(format!(
            "{} {} tokens read from cache",
            pad("cache", 7).quiet(),
            human_count(c)
        ));
    }
}

/// Funde verdichtet: eine Zeile pro Art und Wert, mit Anzahl und erster
/// Fundstelle. Was die Session schon gezeigt hat, schrumpft auf eine Zeile.
fn finding_lines(findings: &[FindingRecord], verbose: bool) -> Vec<String> {
    let label = |f: &FindingRecord| {
        let name = color_severity(&f.severity, describe_kind(&f.kind));
        let name = match &f.hint {
            Some(h) => format!("{name} {}", h.strong()),
            None => name,
        };
        // Gemeldet, aber nicht maskiert: Presidio ohne `enforce`.
        if f.advisory {
            format!("{name} {}", "(reported only)".quiet())
        } else {
            name
        }
    };
    if verbose {
        return findings
            .iter()
            .map(|f| {
                format!(
                    "{}  {}{}",
                    label(f),
                    f.path.quiet(),
                    if f.repeat {
                        "  (seen before in this session)".quiet().to_string()
                    } else {
                        String::new()
                    }
                )
            })
            .collect();
    }

    let mut groups: Vec<(&FindingRecord, usize)> = Vec::new();
    for f in findings.iter().filter(|f| !f.repeat) {
        match groups
            .iter_mut()
            .find(|(g, _)| g.kind == f.kind && g.hint == f.hint && g.advisory == f.advisory)
        {
            Some((_, n)) => *n += 1,
            None => groups.push((f, 1)),
        }
    }
    let mut lines: Vec<String> = groups
        .into_iter()
        .map(|(f, n)| {
            let more = if n > 1 {
                format!(" (+{} more)", n - 1)
            } else {
                String::new()
            };
            format!(
                "{}{}  {}{}",
                if n > 1 {
                    format!("{n}× ")
                } else {
                    String::new()
                },
                label(f),
                f.path.quiet(),
                more.quiet()
            )
        })
        .collect();
    let known = findings.iter().filter(|f| f.repeat).count();
    if known > 0 {
        lines.push(
            format!("{known} seen before in this session (history resent with every request)")
                .quiet()
                .to_string(),
        );
    }
    lines
}

pub(crate) fn flag_help(flag: &str) -> &'static str {
    match flag {
        "unwitnessed_tool_result" => {
            "the agent reported a tool result for a call hedge never saw the model request"
        }
        "result_for_denied_tool" => "the agent reported a result for a tool call hedge had stopped",
        "presidio_unavailable" => {
            "presidio was not available; this request was not checked for names"
        }
        "presidio_timeout" => {
            "presidio did not finish in time; not every text of this request was checked"
        }
        "response_not_inspected" => "the answer was compressed and could not be read",
        _ => "",
    }
}

/// `["Bash","Read","Bash"]` → `Bash ×2, Read`
pub(crate) fn counted(names: &[&str]) -> String {
    let mut groups: Vec<(&str, usize)> = Vec::new();
    for n in names {
        match groups.iter_mut().find(|(g, _)| g == n) {
            Some((_, c)) => *c += 1,
            None => groups.push((n, 1)),
        }
    }
    groups
        .into_iter()
        .map(|(n, c)| {
            if c > 1 {
                format!("{n} ×{c}")
            } else {
                n.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

// ---------- sessions ----------

#[derive(Default)]
struct SessionRow {
    session: String,
    client: Option<String>,
    first: String,
    last: String,
    requests: usize,
    tokens_in: u64,
    tokens_out: u64,
    findings: usize,
    tools: usize,
    stopped: usize,
    blocked: usize,
    worst: Option<Level>,
    models: Vec<String>,
}

fn select_since<'a>(entries: &'a [Entry], since: &Option<String>) -> Result<Vec<&'a Entry>> {
    let cutoff = match since {
        Some(s) => {
            Some(Utc::now() - chrono::Duration::from_std(parse_duration(s)?).unwrap_or_default())
        }
        None => None,
    };
    Ok(entries
        .iter()
        .filter(|e| match cutoff {
            Some(c) => parse_ts(&e.ts).map(|t| t >= c).unwrap_or(true),
            None => true,
        })
        .collect())
}

async fn cmd_sessions(
    config_path: &Path,
    since: Option<String>,
    json: bool,
    remote: Remote,
) -> Result<i32> {
    let entries = load_chain(config_path, remote).await?;
    let selected = select_since(&entries, &since)?;

    let mut rows: Vec<SessionRow> = Vec::new();
    for e in selected.iter().filter(|e| e.event.is_none()) {
        let Some(session) = &e.session else { continue };
        let row = match rows.iter_mut().find(|r| &r.session == session) {
            Some(r) => r,
            None => {
                rows.push(SessionRow {
                    session: session.clone(),
                    client: e.client.clone(),
                    first: e.ts.clone(),
                    ..Default::default()
                });
                rows.last_mut().expect("just pushed")
            }
        };
        row.last = e.ts.clone();
        row.requests += 1;
        row.tokens_in += e.tokens_in.unwrap_or(0);
        row.tokens_out += e.tokens_out.unwrap_or(0);
        row.findings += e.findings.iter().filter(|f| !f.repeat).count() + e.response_findings.len();
        row.tools += e.tools.len();
        row.stopped += e.tools.iter().filter(|t| tool_stopped(&t.decision)).count();
        row.blocked += usize::from(e.action == "block");
        row.worst = row.worst.max(Some(severity_of(e)));
        if let Some(m) = &e.model
            && !row.models.contains(m)
        {
            row.models.push(m.clone());
        }
    }
    rows.sort_by(|a, b| b.last.cmp(&a.last));

    if json {
        let out: Vec<Value> = rows
            .iter()
            .map(|r| {
                serde_json::json!({
                    "session": r.session, "client": r.client, "first": r.first, "last": r.last,
                    "requests": r.requests, "tokens_in": r.tokens_in, "tokens_out": r.tokens_out,
                    "findings": r.findings, "tool_calls": r.tools, "tool_calls_stopped": r.stopped,
                    "blocked": r.blocked, "models": r.models,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(0);
    }

    println!();
    if rows.is_empty() {
        println!("  no sessions recorded yet");
        println!();
        return Ok(0);
    }
    extra_heading("sessions");
    println!(
        "  {}",
        format!(
            "{}  {}  {}  {:>5}  {:>12}  {:>8}  {:>6}  {}",
            pad("session", 8),
            pad("last seen", 19),
            pad("duration", 8),
            "reqs",
            "tokens in→out",
            "findings",
            "tools",
            "models"
        )
        .quiet()
    );
    for r in rows.iter().take(30) {
        let dur = match (parse_ts(&r.first), parse_ts(&r.last)) {
            (Some(a), Some(b)) => human_duration((b - a).num_milliseconds().max(0) as u64),
            _ => "-".into(),
        };
        let mark = match r.worst {
            Some(Level::Block) | Some(Level::Stop) => "●".bad().to_string(),
            Some(Level::Hold) | Some(Level::Redact) | Some(Level::Seen) | Some(Level::Flag) => {
                "●".warn().to_string()
            }
            _ => "●".good().to_string(),
        };
        let tools = if r.stopped > 0 {
            format!("{} ({} stopped)", r.tools, r.stopped)
                .bad()
                .to_string()
        } else {
            r.tools.to_string()
        };
        println!(
            "{mark} {}  {}  {}  {:>5}  {:>12}  {:>8}  {:>6}  {}",
            pad(&r.session, 8).strong(),
            human_ts(&r.last),
            pad(&dur, 8),
            r.requests,
            format!("{}→{}", human_count(r.tokens_in), human_count(r.tokens_out)),
            r.findings,
            tools,
            truncate(&r.models.join(", "), 40).quiet()
        );
    }
    println!();
    println!(
        "  Look into one: {}   Export as evidence: {}",
        "hedge tail --session <id> -v".command(),
        "hedge export --session <id> -o run.json".command()
    );
    println!();
    Ok(0)
}

// ---------- report ----------

async fn cmd_report(
    config_path: &Path,
    since: Option<String>,
    json: bool,
    remote: Remote,
) -> Result<i32> {
    let source = match &remote.url {
        Some(url) => format!("{} (via control API)", url.trim_end_matches('/')),
        None => load_or_hint(config_path)?
            .witness_path()
            .display()
            .to_string(),
    };
    let entries = load_chain(config_path, remote).await?;
    let selected = select_since(&entries, &since)?;

    let summary = Summary::from(&selected);
    if json {
        println!("{}", serde_json::to_string_pretty(&summary.to_json())?);
        return Ok(0);
    }

    println!();
    println!(
        "  {}  {}",
        if ui::current().decor {
            ui::paint::heading("security report")
        } else {
            "hedge report".strong().to_string()
        },
        match &since {
            Some(s) => format!("last {s}"),
            None => "all time".into(),
        }
        .quiet()
    );
    println!("  witness   {source}");
    if let (Some(f), Some(l)) = (&summary.first_ts, &summary.last_ts) {
        println!("  range     {}  →  {}", human_ts(f), human_ts(l));
    }
    println!();
    println!(
        "  requests  {:>7}   {} session(s)",
        summary.total, summary.sessions
    );
    println!(
        "  forwarded {:>7}   {}",
        summary.forwarded,
        "clean, untouched".quiet()
    );
    println!(
        "  observed  {:>7}   {}",
        summary.observed,
        "findings seen, forwarded unchanged (observe mode)".quiet()
    );
    println!(
        "  redacted  {:>7}   {}",
        summary.redacted,
        "findings masked before forwarding".quiet()
    );
    println!(
        "  blocked   {:>7}   {}",
        summary.blocked,
        "rejected, never reached the upstream".quiet()
    );
    if summary.total > 0 {
        println!(
            "  latency   p50 {}  p95 {}  max {}",
            human_duration(summary.p50),
            human_duration(summary.p95),
            human_duration(summary.max_ms)
        );
    }
    if summary.tokens_in + summary.tokens_out > 0 {
        println!(
            "  tokens    {} in, {} out, {} read from cache",
            human_count(summary.tokens_in),
            human_count(summary.tokens_out),
            human_count(summary.tokens_cached)
        );
    }

    section("findings in prompts, by kind", &summary.by_kind, |k| {
        format!("{}  {}", pad(describe_kind(k), 24), k.quiet())
    });
    if summary.repeated > 0 {
        println!(
            "    {:>6}  {}",
            summary.repeated,
            "more times the same findings came again with the resent conversation history (not counted above)"
                .quiet()
        );
    }
    section("which values (masked)", &summary.by_value, str::to_owned);
    if summary
        .by_value
        .keys()
        .any(|k| k.starts_with("e-mail address"))
    {
        println!();
        println!(
            "    {}",
            "Your own address or company domain? Then it is not a finding – add to hedge.toml:"
                .quiet()
        );
        println!(
            "    {}",
            "[allow]  values = [\"you@example.com\"]  or  domains = [\"example.com\"]".command()
        );
    }
    section(
        "where they sit in requests",
        &summary.by_path,
        str::to_owned,
    );
    section(
        "findings in model answers",
        &summary.by_response_kind,
        |k| format!("{}  {}", pad(describe_kind(k), 24), k.quiet()),
    );
    if summary.tool_calls > 0 {
        println!();
        println!(
            "  {}  {} total, {} stopped, {} asked for approval, {} approved, {} flagged",
            "tool calls".strong(),
            summary.tool_calls,
            summary.tools_stopped,
            summary.tools_held,
            summary.tools_approved,
            summary.tools_flagged
        );
        for (name, n) in sorted_desc(&summary.by_tool).into_iter().take(10) {
            println!("    {n:>6}  {name}");
        }
    }
    section("tool rules that fired", &summary.by_rule, str::to_owned);
    section("flags", &summary.by_flag, |f| {
        format!("{}  {}", pad(f, 26), flag_help(f).quiet())
    });
    section("block reasons", &summary.by_block, str::to_owned);
    section("by client", &summary.by_client, str::to_owned);
    section("by upstream", &summary.by_upstream, str::to_owned);
    section("by model", &summary.by_model, str::to_owned);
    if summary.by_mode.len() > 1 {
        section(
            "modes seen (mode changed in this window)",
            &summary.by_mode,
            str::to_owned,
        );
    }
    section("events", &summary.by_event, str::to_owned);
    println!();
    Ok(0)
}

fn section(title: &str, map: &BTreeMap<String, usize>, show: impl Fn(&str) -> String) {
    if map.is_empty() {
        return;
    }
    println!();
    println!("  {}", ui::paint::heading(title));
    for (k, n) in sorted_desc(map).into_iter().take(10) {
        println!("    {n:>6}  {}", show(k));
    }
}

#[derive(Default)]
struct Summary {
    total: usize,
    sessions: usize,
    forwarded: usize,
    observed: usize,
    redacted: usize,
    blocked: usize,
    first_ts: Option<String>,
    last_ts: Option<String>,
    p50: u64,
    p95: u64,
    max_ms: u64,
    tokens_in: u64,
    tokens_out: u64,
    tokens_cached: u64,
    tool_calls: usize,
    tools_stopped: usize,
    tools_approved: usize,
    /// Aufrufe, die im Gespräch auf eine Freigabe gewartet haben.
    tools_held: usize,
    tools_flagged: usize,
    by_kind: BTreeMap<String, usize>,
    /// Maskierte Werte (`e-mail address  p…@example.com`).
    by_value: BTreeMap<String, usize>,
    /// Funde, die nur wiederholt wurden.
    repeated: usize,
    by_path: BTreeMap<String, usize>,
    by_response_kind: BTreeMap<String, usize>,
    by_tool: BTreeMap<String, usize>,
    by_rule: BTreeMap<String, usize>,
    by_flag: BTreeMap<String, usize>,
    by_block: BTreeMap<String, usize>,
    by_client: BTreeMap<String, usize>,
    by_upstream: BTreeMap<String, usize>,
    by_model: BTreeMap<String, usize>,
    by_mode: BTreeMap<String, usize>,
    by_event: BTreeMap<String, usize>,
}

impl Summary {
    fn from(entries: &[&Entry]) -> Self {
        let mut s = Summary {
            first_ts: entries.first().map(|e| e.ts.clone()),
            last_ts: entries.last().map(|e| e.ts.clone()),
            ..Default::default()
        };
        let mut durations: Vec<u64> = Vec::with_capacity(entries.len());
        let mut sessions = std::collections::BTreeSet::new();
        let bump =
            |m: &mut BTreeMap<String, usize>, k: &str| *m.entry(k.to_owned()).or_default() += 1;

        for e in entries {
            if let Some(event) = &e.event {
                bump(&mut s.by_event, event);
                continue;
            }
            s.total += 1;
            match e.action.as_str() {
                "block" => {
                    s.blocked += 1;
                    bump(&mut s.by_block, &block_category(e));
                }
                "redact" => s.redacted += 1,
                _ if e.findings.is_empty() => s.forwarded += 1,
                _ => s.observed += 1,
            }
            for f in &e.findings {
                // Wiederholungen aus der mitgeschickten Historie nur zählen,
                // nicht als eigene Funde ausweisen.
                if f.repeat {
                    s.repeated += 1;
                    continue;
                }
                bump(&mut s.by_kind, &f.kind);
                bump(&mut s.by_path, &strip_indices(&f.path));
                if let Some(h) = &f.hint {
                    bump(&mut s.by_value, &format!("{}  {h}", describe_kind(&f.kind)));
                }
            }
            for f in &e.response_findings {
                bump(&mut s.by_response_kind, &f.kind);
            }
            for t in &e.tools {
                s.tool_calls += 1;
                bump(&mut s.by_tool, &t.name);
                match t.decision.as_str() {
                    d if tool_stopped(d) => s.tools_stopped += 1,
                    "approved" => s.tools_approved += 1,
                    "held" => s.tools_held += 1,
                    "flag" => s.tools_flagged += 1,
                    _ => {}
                }
                if let Some(rule) = &t.rule {
                    bump(&mut s.by_rule, &format!("{rule}  ({})", t.decision));
                }
            }
            for f in &e.flags {
                bump(&mut s.by_flag, f);
            }
            if let Some(session) = &e.session {
                sessions.insert(session.clone());
            }
            if let Some(c) = &e.client {
                bump(&mut s.by_client, c);
            }
            bump(&mut s.by_upstream, &e.upstream);
            if let Some(m) = &e.model {
                bump(&mut s.by_model, m);
            }
            bump(&mut s.by_mode, &e.mode);
            s.tokens_in += e.tokens_in.unwrap_or(0);
            s.tokens_out += e.tokens_out.unwrap_or(0);
            s.tokens_cached += e.tokens_cached.unwrap_or(0);
            durations.push(e.duration_ms);
        }
        s.sessions = sessions.len();
        durations.sort_unstable();
        if !durations.is_empty() {
            s.p50 = durations[durations.len() / 2];
            s.p95 = durations[(durations.len() * 95 / 100).min(durations.len() - 1)];
            s.max_ms = *durations.last().expect("non-empty");
        }
        s
    }

    fn to_json(&self) -> Value {
        serde_json::json!({
            "total": self.total,
            "sessions": self.sessions,
            "forwarded": self.forwarded,
            "observed": self.observed,
            "redacted": self.redacted,
            "blocked": self.blocked,
            "first_ts": self.first_ts,
            "last_ts": self.last_ts,
            "latency_ms": { "p50": self.p50, "p95": self.p95, "max": self.max_ms },
            "tokens": { "in": self.tokens_in, "out": self.tokens_out, "cached": self.tokens_cached },
            "tool_calls": {
                "total": self.tool_calls, "stopped": self.tools_stopped,
                "held": self.tools_held,
                "approved": self.tools_approved, "flagged": self.tools_flagged,
                "by_tool": self.by_tool, "by_rule": self.by_rule,
            },
            "by_kind": self.by_kind,
            "by_value": self.by_value,
            "findings_repeated": self.repeated,
            "by_path": self.by_path,
            "by_response_kind": self.by_response_kind,
            "by_flag": self.by_flag,
            "by_block": self.by_block,
            "by_client": self.by_client,
            "by_upstream": self.by_upstream,
            "by_model": self.by_model,
            "by_mode": self.by_mode,
            "by_event": self.by_event,
        })
    }
}

/// Grobe Ursache eines Blocks, für die Zusammenfassung.
fn block_category(e: &Entry) -> String {
    let d = e.detail.as_deref().unwrap_or("");
    if d.contains("budget") {
        "token budget exhausted".into()
    } else if d.contains("is not allowed by policy") {
        "model not allowed".into()
    } else if d.contains("client token") {
        "unknown client".into()
    } else {
        "high-severity finding in prompt".into()
    }
}

/// `messages[12].content[0].text` → `messages[].content[].text`, damit sich
/// gleiche Stellen über viele Requests aufsummieren.
fn strip_indices(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut in_bracket = false;
    for c in path.chars() {
        match c {
            '[' => {
                in_bracket = true;
                out.push('[');
            }
            ']' => {
                in_bracket = false;
                out.push(']');
            }
            _ if in_bracket => {}
            _ => out.push(c),
        }
    }
    out
}

fn sorted_desc(map: &BTreeMap<String, usize>) -> Vec<(&str, usize)> {
    let mut v: Vec<(&str, usize)> = map.iter().map(|(k, n)| (k.as_str(), *n)).collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    v
}

// ---------- Steuer-API: status, approvals ----------

pub(crate) struct Control {
    pub(crate) base: String,
    token: String,
    http: reqwest::Client,
}

/// Ein HTTP-Client für Hedge selbst. Zu einer Adresse auf demselben Rechner
/// geht es nie über einen Proxy aus der Umgebung (`HTTP_PROXY`): Der kennt
/// dieses `127.0.0.1` nicht.
fn hedge_client(base: &str, timeout: Duration) -> Result<reqwest::Client> {
    let local = ["http://127.", "http://localhost", "http://[::1]"]
        .iter()
        .any(|p| base.starts_with(p));
    let builder = reqwest::Client::builder().timeout(timeout);
    Ok(if local {
        builder.no_proxy().build()?
    } else {
        builder.build()?
    })
}

impl Control {
    pub(crate) fn new(config_path: &Path, remote: Remote) -> Result<Self> {
        let loaded = Config::load(config_path);
        // Ohne lesbare Config fehlen Adresse und Token. Ist die Datei da,
        // aber kaputt, läuft Hedge mit der vorigen weiter – das soll die
        // Meldung sagen, statt zu `hedge init` zu raten.
        let missing = |flag: &str| -> String {
            match &loaded {
                Err(e) if config_path.exists() => format!(
                    "the config cannot be read, so hedge cannot be found from it (a running hedge keeps its previous config):\n       {e}\n       → fix the file, or pass {flag}"
                ),
                _ => format!("no config found: pass {flag} or run `hedge init`"),
            }
        };
        let cfg = loaded.as_ref().ok();
        let base = match remote.url {
            Some(u) => u.trim_end_matches('/').to_owned(),
            None => cfg
                .map(|c| {
                    service::moved_control_url(c, config_path).unwrap_or_else(|| c.control_url())
                })
                .ok_or_else(|| missing("--url"))?,
        };
        let token = match remote.token {
            Some(t) => t,
            None => {
                let path = cfg
                    .map(|c| c.control_token_path())
                    .ok_or_else(|| missing("--token"))?;
                std::fs::read_to_string(&path)
                    .map_err(|_| {
                        format!(
                            "no control token at {} – run `hedge init`, then restart Hedge (`hedge on`)",
                            path.display()
                        )
                    })?
                    .trim()
                    .to_owned()
            }
        };
        Ok(Self {
            http: hedge_client(&base, Duration::from_secs(5))?,
            base,
            token,
        })
    }

    pub(crate) async fn call(&self, method: reqwest::Method, path: &str) -> Result<Value> {
        let resp = self
            .http
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|e| {
                format!(
                    "cannot reach hedge at {} ({}). Is Hedge running? `hedge status` tells you.",
                    self.base,
                    short_err(&e)
                )
            })?;
        let status = resp.status();
        let body: Value = resp.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            let msg = body["error"]["message"]
                .as_str()
                .unwrap_or("unexpected answer")
                .to_owned();
            return Err(format!("hedge answered {}: {msg}", status.as_u16()).into());
        }
        Ok(body)
    }

    /// Ein Stück des Witness: die Einträge, die Sequenznummer des letzten
    /// gelieferten und der Kopf der Kette. `query` ist `after=<seq>` oder
    /// `last=<n>`.
    pub(crate) async fn witness(&self, query: &str) -> Result<(Vec<Entry>, u64, u64)> {
        let resp = self
            .http
            .get(format!("{}/_hedge/witness?{query}", self.base))
            .bearer_auth(&self.token)
            // Ein Stück kann einige Megabyte groß sein.
            .timeout(Duration::from_secs(60))
            .send()
            .await
            .map_err(|e| {
                format!(
                    "cannot reach hedge at {} ({}). Is Hedge running? `hedge status` tells you.",
                    self.base,
                    short_err(&e)
                )
            })?;
        let status = resp.status();
        if !status.is_success() {
            let body: Value = resp.json().await.unwrap_or(Value::Null);
            let msg = body["error"]["message"].as_str().unwrap_or("");
            return Err(if msg.contains("unknown upstream") {
                format!(
                    "hedge at {} does not serve its witness over the control API (older version, or the control API has its own address – see control.listen)",
                    self.base
                )
                .into()
            } else {
                format!("hedge answered {}: {msg}", status.as_u16()).into()
            });
        }
        let number = |name: &str| -> u64 {
            resp.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse().ok())
                .unwrap_or(0)
        };
        let (last, head) = (
            number(proxy::WITNESS_LAST_HEADER),
            number(proxy::WITNESS_HEAD_HEADER),
        );
        let body = resp.bytes().await?;
        let entries = body
            .split(|b| *b == b'\n')
            .filter(|l| !l.iter().all(u8::is_ascii_whitespace))
            .filter_map(|l| serde_json::from_slice::<Entry>(l).ok())
            .collect();
        Ok((entries, last, head))
    }

    /// Alle Einträge ab `query` bis zum Kopf der Kette.
    pub(crate) async fn witness_until_head(&self, query: &str) -> Result<Vec<Entry>> {
        let (mut entries, mut last, mut head) = self.witness(query).await?;
        while last < head {
            let (more, l, h) = self.witness(&format!("after={last}")).await?;
            if l <= last {
                break;
            }
            entries.extend(more);
            (last, head) = (l, h);
        }
        Ok(entries)
    }
}

/// Die ganze Kette: aus den Dateien auf diesem Rechner oder, mit `--url`,
/// über die Steuer-API eines entfernten Hedge.
async fn load_chain(config_path: &Path, remote: Remote) -> Result<Vec<Entry>> {
    if remote.url.is_some() {
        return Control::new(config_path, remote)?
            .witness_until_head("after=0")
            .await;
    }
    let cfg = load_or_hint(config_path)?;
    Ok(witness::read_chain(&cfg.witness_path()).unwrap_or_default())
}

async fn cmd_status(config_path: &Path, remote: Remote, json: bool) -> Result<i32> {
    // Auf diesem Rechner zuerst die eine Frage: Geht Claude Code durch Hedge,
    // und läuft Hedge? Für einen entfernten Hedge (`--url`) und für `--json`
    // bleibt es beim Zustand des Proxys. Ein zentraler Hedge hat keine Agents
    // auf seinem eigenen Rechner.
    let local = match Config::load(config_path) {
        Ok(cfg) if remote.url.is_none() && !json && !is_gateway(&cfg) => {
            Some((service::Local::look(&cfg, config_path).await, cfg))
        }
        _ => None,
    };
    let mut code = 0;
    if let Some((local, cfg)) = &local {
        let d = local.diagnosis(cfg);
        println!();
        extra_heading("claude code");
        service::print_diagnosis(&d);
        if d.level == service::Level::Error {
            code = 1;
        }
        if !local.running.is_up() {
            println!();
            return Ok(code);
        }
    }
    let control = match Control::new(config_path, remote) {
        Ok(c) => c,
        // Die Diagnose steht schon da; ohne Token fehlen nur die Zähler.
        Err(e) if local.is_some() => {
            println!("    {}", format!("no details: {e}").quiet());
            println!();
            return Ok(code);
        }
        Err(e) => return Err(e),
    };
    let s = match control.call(reqwest::Method::GET, "/_hedge/status").await {
        Ok(s) => s,
        Err(e) if local.is_some() => {
            println!("    {}", format!("no details: {e}").quiet());
            println!();
            return Ok(code);
        }
        Err(e) => return Err(e),
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&s)?);
        return Ok(0);
    }
    print!("{}", status_report(&s));
    println!();
    Ok(code)
}

/// Der Zustand eines laufenden Hedge in Zeilen für Menschen – aus dem, was
/// `/_hedge/status` meldet. Reiner Text: `--json` geht nie hier durch.
pub fn status_report(s: &Value) -> String {
    let mut out = String::new();
    let mut put = |text: String| {
        out.push_str(&text);
        out.push('\n');
    };
    let n = |v: &Value| v.as_u64().unwrap_or(0);
    let since = &s["since_start"];
    let decor = ui::current().decor;
    put(String::new());
    if decor {
        // Signature: Wortmarke, dann die Überschrift mit dem Zustand daneben.
        if let Some(mark) = ui::paint::wordmark(s["version"].as_str()) {
            put(format!("  {mark}"));
        }
        let state = match s["not_ready"].as_str() {
            Some(_) => "✗ NOT READY".bad().strong(),
            None => "● OPERATIONAL".good().strong(),
        };
        put(format!(
            "  {}",
            ui::paint::heading_with("system status", &state)
        ));
        put(format!("  {}", ui::paint::rule()));
        put(format!(
            "  {} {}   up {}",
            pad("policy", 11).label(),
            s["mode"].as_str().unwrap_or("?").to_uppercase().strong(),
            human_duration(n(&s["uptime_secs"]) * 1000)
        ));
    } else {
        put(format!(
            "  {} {}   mode: {}   up {}",
            "hedge".strong(),
            s["version"].as_str().unwrap_or("?"),
            s["mode"].as_str().unwrap_or("?").strong(),
            human_duration(n(&s["uptime_secs"]) * 1000)
        ));
    }
    put(format!(
        "  {} {}",
        pad("listening", 11).label(),
        s["listen"].as_str().unwrap_or("?")
    ));
    if let Some(c) = s["control_listen"].as_str() {
        put(format!(
            "  {} {c}  {}",
            pad("control", 11).label(),
            "(own address)".quiet()
        ));
    }
    if let Some(why) = s["not_ready"].as_str() {
        put(format!(
            "  {} {} {}",
            pad("ready", 11).label(),
            fail(),
            why.bad().strong()
        ));
    }
    put(format!(
        "  {} {} since start – {} blocked, {} redacted, {} findings",
        pad("requests", 11).label(),
        n(&since["requests"]),
        n(&since["blocked"]),
        n(&since["redacted"]),
        n(&since["findings"])
    ));
    put(format!(
        "  {} {} seen, {} stopped   ({} rules, {})",
        pad("tool calls", 11).label(),
        n(&since["tool_calls"]),
        n(&since["tool_calls_stopped"]),
        n(&s["tools"]["rules"]),
        if s["tools"]["enforce"].as_bool().unwrap_or(false) {
            "enforced"
        } else {
            "flag only"
        }
    ));
    let pending = n(&s["tools"]["pending_approvals"]);
    if pending > 0 {
        put(format!(
            "  {} {} → {}",
            pad("approvals", 11).label(),
            format!("{pending} waiting").warn().strong(),
            "hedge approvals".command()
        ));
    } else {
        put(format!(
            "  {} {}",
            pad("approvals", 11).label(),
            "none waiting".quiet()
        ));
    }
    if let Some(w) = s["witness"].as_object() {
        put(format!(
            "  {} {}  head {}",
            pad("witness", 11).label(),
            w["path"].as_str().unwrap_or("?"),
            w["head"]
                .as_str()
                .map(|h| truncate(h, 24))
                .unwrap_or_else(|| "-".into())
        ));
        // Ältere Versionen melden diese Felder nicht; dann bleibt es bei der Zeile oben.
        if w.get("ok").and_then(Value::as_bool) == Some(false) {
            put(format!(
                "              {} {}",
                fail(),
                format!(
                    "last write failed – requests pass without a record: {}",
                    w.get("last_error").and_then(Value::as_str).unwrap_or("?")
                )
                .bad()
            ));
        }
        if let Some(bytes) = w.get("segment_bytes").and_then(Value::as_u64) {
            let closed = w.get("segments").and_then(Value::as_u64).unwrap_or(0);
            let limit = w.get("rotate_mb").and_then(Value::as_u64).unwrap_or(0);
            let mut line = format!(
                "active segment {}, {} entries",
                human_bytes(bytes),
                w.get("segment_entries")
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
            );
            if limit > 0 {
                line.push_str(&format!(" (rotates at {limit} MiB)"));
            }
            if closed > 0 {
                line.push_str(&format!(
                    " · {closed} closed segment(s), {}",
                    human_bytes(w.get("segments_bytes").and_then(Value::as_u64).unwrap_or(0))
                ));
            }
            put(format!("              {}", line.quiet()));
        }
    } else {
        put(format!(
            "  {} {}",
            pad("witness", 11).label(),
            "disabled".warn()
        ));
    }
    match presidio::one_line(&s["presidio"]) {
        Some(line) => {
            put(format!("  {} {line}", pad("presidio", 11).label()));
            if s["presidio"]["state"] != "ready"
                && let Some(hint) = s["presidio"]["hint"].as_str()
            {
                put(format!("              → {}", hint.command()));
            }
        }
        None => put(format!(
            "  {} {}",
            pad("presidio", 11).label(),
            "off".quiet()
        )),
    }
    // Die Zeile "ready" oben nennt den Grund; hier steht, was er bedeutet.
    if s["not_ready"]
        .as_str()
        .is_some_and(|why| why.contains("presidio"))
    {
        put(format!(
            "              {}",
            "requests that need presidio are rejected until it is back"
                .bad()
                .strong()
        ));
    }
    let daily = n(&s["budget"]["daily_tokens"]);
    if let Some(used) = s["budget"]["used_today"]
        .as_array()
        .filter(|u| !u.is_empty())
    {
        for u in used {
            let tokens = n(&u["tokens"]);
            // Ein Client kann ein eigenes Tagesbudget haben.
            let daily = u["limit"].as_u64().unwrap_or(daily);
            let limit = if daily > 0 {
                format!(
                    " of {} ({}%)",
                    human_count(daily),
                    tokens * 100 / daily.max(1)
                )
            } else {
                String::new()
            };
            put(format!(
                "  {} {} today: {}{limit}",
                pad("tokens", 11).label(),
                u["client"].as_str().unwrap_or("?"),
                human_count(tokens)
            ));
        }
    }
    if decor {
        // Was als Nächstes sinnvoll ist – Befehle zum Abtippen.
        put(String::new());
        put(format!("  {}", ui::paint::heading("next")));
        put(format!("  {}", "hedge watch".command()));
        if n(&s["tools"]["pending_approvals"]) > 0 {
            put(format!("  {}", "hedge approvals".command()));
        }
        if s["presidio"]["state"] != "ready"
            && s["presidio"]["state"] != "off"
            && !s["presidio"].is_null()
        {
            put(format!("  {}", "hedge presidio status".command()));
        }
    }
    out
}

async fn cmd_approvals(config_path: &Path, remote: Remote, json: bool) -> Result<i32> {
    let control = Control::new(config_path, remote)?;
    let v = control
        .call(reqwest::Method::GET, "/_hedge/approvals")
        .await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&v)?);
        return Ok(0);
    }
    let list: Vec<ApprovalInfo> = serde_json::from_value(v)?;
    println!();
    if list.is_empty() {
        println!("  {} nothing is waiting for approval", ok());
        println!();
        return Ok(0);
    }
    extra_heading("action required");
    for a in &list {
        let left = human_duration(a.expires_in_secs * 1000);
        let chat = a.kind == "chat";
        println!(
            "  {}  {}  {}  {}",
            a.id.warn().strong(),
            a.tool.strong(),
            a.rule,
            if chat {
                format!("asked in the session, expires in {left}")
            } else {
                format!("the agent is waiting, auto-reject in {left}")
            }
            .quiet()
        );
        println!("          {}", a.preview);
        println!(
            "          {} {}   session {}   {}",
            "why".quiet(),
            a.reason,
            match (&a.client, &a.session) {
                (Some(c), Some(s)) => format!("{c}/{s}"),
                (Some(c), None) => c.clone(),
                (None, Some(s)) => s.clone(),
                (None, None) => "-".into(),
            },
            a.model.as_deref().unwrap_or("").quiet()
        );
        println!(
            "          {}   {}{}",
            format!("hedge approve {}", a.id).good(),
            format!("hedge deny {}", a.id).bad(),
            if chat {
                format!("   or reply `approve {}` in the session", a.id)
                    .quiet()
                    .to_string()
            } else {
                String::new()
            }
        );
        println!();
    }
    Ok(0)
}

async fn cmd_resolve(config_path: &Path, remote: Remote, id: &str, approve: bool) -> Result<i32> {
    let control = Control::new(config_path, remote)?;
    let verdict = if approve { "approve" } else { "deny" };
    let v = control
        .call(
            reqwest::Method::POST,
            &format!("/_hedge/approvals/{id}/{verdict}"),
        )
        .await?;
    let tool = v["resolved"]["tool"].as_str().unwrap_or("tool call");
    let chat = v["resolved"]["kind"] == "chat";
    if approve && chat {
        println!(
            "  {} approved {tool} ({id}) – now tell the agent to continue; this exact call passes once",
            ok()
        );
    } else if approve {
        println!("  {} approved {tool} ({id}) – the agent continues", ok());
    } else {
        println!(
            "  {} rejected {tool} ({id}) – the model is told it was not executed",
            "✗".bad()
        );
    }
    Ok(0)
}

// ---------- client ----------

/// Clients und Admins stehen gleich in der Config: als `[[clients]]` bzw.
/// `[[admins]]` mit Name und Hash des Tokens.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Who {
    Client,
    Admin,
}

impl Who {
    fn table(self) -> &'static str {
        match self {
            Who::Client => "clients",
            Who::Admin => "admins",
        }
    }
    fn word(self) -> &'static str {
        match self {
            Who::Client => "client",
            Who::Admin => "admin",
        }
    }
    /// Am Präfix erkennt ein Mensch, wofür ein Token ist.
    fn token(self) -> Result<String> {
        let prefix = match self {
            Who::Client => "hc",
            Who::Admin => "ha",
        };
        Ok(format!("{prefix}_{}", random_hex(24)?))
    }
    fn exists(self, cfg: &Config, name: &str) -> bool {
        match self {
            Who::Client => cfg.clients.iter().any(|c| c.name == name),
            Who::Admin => cfg.admins.iter().any(|a| a.name == name),
        }
    }
}

/// Byte-Bereich des Blocks `[[table]]`, dessen `name` passt. Der Block
/// reicht bis zur nächsten Tabelle; Kommentare und Leerzeilen direkt davor
/// gehören zu ihr und bleiben stehen.
fn table_block(text: &str, table: &str, name: &str) -> Option<(usize, usize)> {
    let header = format!("[[{table}]]");
    let is_header = |line: &str| line.trim_start().starts_with('[');
    let lines: Vec<(usize, &str)> = text
        .split_inclusive('\n')
        .scan(0, |at, line| {
            let start = *at;
            *at += line.len();
            Some((start, line))
        })
        .collect();
    for (i, (start, line)) in lines.iter().enumerate() {
        if line.split('#').next().unwrap_or("").trim() != header {
            continue;
        }
        let next = lines[i + 1..]
            .iter()
            .position(|(_, l)| is_header(l))
            .map_or(lines.len(), |n| i + 1 + n);
        // Was direkt vor der nächsten Tabelle steht, gehört zu ihr.
        let mut end = next;
        while end > i + 1 {
            let l = lines[end - 1].1.trim();
            if l.is_empty() || l.starts_with('#') {
                end -= 1;
            } else {
                break;
            }
        }
        let stop = lines.get(end).map_or(text.len(), |(at, _)| *at);
        let block = &text[*start..stop];
        let matches = toml::from_str::<toml::Table>(block)
            .ok()
            .and_then(|t| {
                t.get(table)?
                    .as_array()?
                    .first()?
                    .get("name")?
                    .as_str()
                    .map(str::to_owned)
            })
            .is_some_and(|n| n == name);
        if matches {
            return Some((*start, stop));
        }
    }
    None
}

/// Entfernt den Block samt einer angrenzenden Leerzeile: der davor, oder –
/// steht direkt über dem Block ein Kommentar – der danach.
fn without_block(text: &str, table: &str, name: &str) -> Option<String> {
    let (start, stop) = table_block(text, table, name)?;
    let (head, tail) = (&text[..start], &text[stop..]);
    Some(match head.strip_suffix("\n\n") {
        Some(h) => format!("{h}\n{tail}"),
        None => format!("{head}{}", tail.strip_prefix('\n').unwrap_or(tail)),
    })
}

/// Ersetzt den Hash des Tokens im Block.
fn with_new_hash(text: &str, table: &str, name: &str, sha: &str) -> Option<String> {
    let (start, stop) = table_block(text, table, name)?;
    let mut done = false;
    let block: String = text[start..stop]
        .split_inclusive('\n')
        .map(|line| {
            let body = line.trim_start();
            if !done && body.starts_with("token_sha256") {
                done = true;
                let indent = &line[..line.len() - body.len()];
                let ending = if line.ends_with('\n') { "\n" } else { "" };
                format!("{indent}token_sha256 = \"{sha}\"{ending}")
            } else {
                line.to_owned()
            }
        })
        .collect();
    done.then(|| format!("{}{block}{}", &text[..start], &text[stop..]))
}

/// Prüft den neuen Text und schreibt ihn erst dann: Eine kaputte Config
/// darf nie entstehen.
fn write_config(config_path: &Path, text: &str, what: &str) -> Result<()> {
    Config::from_toml(text)
        .map_err(|e| e.to_string())
        .and_then(|c| c.validate().map_err(|e| e.to_string()))
        .map_err(|e| format!("{what} would break the config: {e}"))?;
    std::fs::write(config_path, text).map_err(|e| {
        format!(
            "cannot write {}: {e}\n       → if the config comes from Git or a ConfigMap, use --print and add the block there",
            config_path.display()
        )
        .into()
    })
}

fn cmd_client(config_path: &Path, command: ClientCommand) -> Result<i32> {
    let cfg = load_or_hint(config_path)?;
    match command {
        ClientCommand::List => {
            println!();
            if cfg.clients.is_empty() {
                println!(
                    "  no clients configured. Add one: {}",
                    "hedge client add <name>".command()
                );
            }
            let today = Utc::now().format("%Y-%m-%d").to_string();
            for c in &cfg.clients {
                let mut notes = Vec::new();
                if let Some(n) = c.daily_tokens {
                    notes.push(format!("{} tokens/day", human_count(n)));
                }
                match &c.expires {
                    Some(day) if c.expired_on(&today) => {
                        notes.push(format!("expired {day}").bad().to_string())
                    }
                    Some(day) => notes.push(format!("until {day}")),
                    None => {}
                }
                println!(
                    "  {}  {}…  {}",
                    pad(&c.name, 20).strong(),
                    &c.token_sha256[..12],
                    notes.join(" · ").quiet()
                );
            }
            println!(
                "  token required: {}",
                if cfg.server.require_client {
                    "yes"
                } else {
                    "no (server.require_client = false)"
                }
            );
            println!();
            Ok(0)
        }
        ClientCommand::Add {
            name,
            print,
            expires,
            daily_tokens,
        } => {
            let mut extra = String::new();
            if let Some(n) = daily_tokens {
                extra.push_str(&format!("daily_tokens = {n}\n"));
            }
            if let Some(day) = &expires {
                extra.push_str(&format!("expires = \"{day}\"\n"));
            }
            let token = add_person(config_path, &cfg, Who::Client, &name, &extra, print)?;
            let first = cfg
                .upstreams
                .first()
                .map(|u| u.name.as_str())
                .unwrap_or("anthropic");
            println!("  Give {name} these two lines:");
            println!(
                "    {}",
                format!("export ANTHROPIC_BASE_URL=https://<hedge-host>/{first}").command()
            );
            println!(
                "    {}",
                format!("export ANTHROPIC_CUSTOM_HEADERS=\"{CLIENT_TOKEN_HEADER}: {token}\"")
                    .command()
            );
            if !cfg.server.require_client {
                println!();
                println!(
                    "  {} server.require_client is false: requests without a token are still accepted.",
                    "!".warn().strong()
                );
            }
            println!();
            Ok(0)
        }
        ClientCommand::Remove { name } => remove_person(config_path, &cfg, Who::Client, &name),
        ClientCommand::Rotate { name, print } => {
            rotate_person(config_path, &cfg, Who::Client, &name, print)
        }
    }
}

fn cmd_admin(config_path: &Path, command: AdminCommand) -> Result<i32> {
    let cfg = load_or_hint(config_path)?;
    match command {
        AdminCommand::List => {
            println!();
            if cfg.admins.is_empty() {
                println!(
                    "  no admins configured. Add one: {}",
                    "hedge admin add <name>".command()
                );
                println!(
                    "  {}",
                    "Without admins, only the local control token can approve – and approvals carry no name."
                        .quiet()
                );
            }
            for a in &cfg.admins {
                println!(
                    "  {}  {}…",
                    pad(&a.name, 20).strong(),
                    &a.token_sha256[..12]
                );
            }
            println!();
            Ok(0)
        }
        AdminCommand::Add { name, print } => {
            let token = add_person(config_path, &cfg, Who::Admin, &name, "", print)?;
            println!("  Give {name} these two lines:");
            println!(
                "    {}",
                "export HEDGE_URL=https://<hedge-admin-host>".command()
            );
            println!(
                "    {}",
                format!("export HEDGE_CONTROL_TOKEN={token}").command()
            );
            println!(
                "  Then {}, {}, {} and {} work from their machine,",
                "hedge status".command(),
                "hedge approvals".command(),
                "hedge tail -f".command(),
                "hedge watch".command()
            );
            println!("  and every approval is recorded as “via control api ({name})”.");
            println!();
            Ok(0)
        }
        AdminCommand::Remove { name } => remove_person(config_path, &cfg, Who::Admin, &name),
        AdminCommand::Rotate { name, print } => {
            rotate_person(config_path, &cfg, Who::Admin, &name, print)
        }
    }
}

/// Legt einen Client oder Admin an und liefert das Token (einmal sichtbar).
fn add_person(
    config_path: &Path,
    cfg: &Config,
    who: Who,
    name: &str,
    extra: &str,
    print: bool,
) -> Result<String> {
    if !config::valid_name(name) {
        return Err(format!(
            "{} name must be 1–64 characters of a-z, A-Z, 0-9, '-', '_', '.', '@'",
            who.word()
        )
        .into());
    }
    if who.exists(cfg, name) {
        return Err(format!("{} {name:?} already exists", who.word()).into());
    }
    let token = who.token()?;
    let sha = witness::sha256_hex(token.as_bytes());
    let block = format!(
        "[[{}]]\nname = \"{name}\"\ntoken_sha256 = \"{sha}\"\n{extra}",
        who.table()
    );
    let mut text = std::fs::read_to_string(config_path)?;
    if !text.ends_with('\n') {
        text.push('\n');
    }
    text.push('\n');
    text.push_str(&block);

    println!();
    if print {
        // Auch ohne zu schreiben prüfen, ob der Block zur Config passt.
        Config::from_toml(&text)
            .map_err(|e| e.to_string())
            .and_then(|c| c.validate().map_err(|e| e.to_string()))
            .map_err(|e| format!("this {} would break the config: {e}", who.word()))?;
        println!(
            "  Add this block to the config ({} was not changed):",
            config_path.display()
        );
        println!();
        for line in block.lines() {
            println!("    {line}");
        }
    } else {
        write_config(config_path, &text, &format!("adding the {}", who.word()))?;
        println!(
            "  {} {} {} added to {}",
            ok(),
            who.word(),
            name.strong(),
            config_path.display()
        );
        println!("    A running hedge picks this up within seconds.");
    }
    println!();
    println!("  Token (shown once, hedge only stores its hash):");
    println!("    {}", token.warn());
    println!();
    Ok(token)
}

fn remove_person(config_path: &Path, cfg: &Config, who: Who, name: &str) -> Result<i32> {
    if !who.exists(cfg, name) {
        return Err(format!("no {} named {name:?}", who.word()).into());
    }
    let text = std::fs::read_to_string(config_path)?;
    let text = without_block(&text, who.table(), name).ok_or_else(|| {
        format!(
            "could not find the [[{}]] block of {name:?} in {} – remove it by hand",
            who.table(),
            config_path.display()
        )
    })?;
    write_config(config_path, &text, &format!("removing the {}", who.word()))?;
    println!();
    println!(
        "  {} {} {} removed from {}",
        ok(),
        who.word(),
        name.strong(),
        config_path.display()
    );
    println!("    A running hedge rejects the token within seconds.");
    println!();
    Ok(0)
}

fn rotate_person(
    config_path: &Path,
    cfg: &Config,
    who: Who,
    name: &str,
    print: bool,
) -> Result<i32> {
    if !who.exists(cfg, name) {
        return Err(format!("no {} named {name:?}", who.word()).into());
    }
    let token = who.token()?;
    let sha = witness::sha256_hex(token.as_bytes());
    println!();
    if print {
        println!(
            "  Replace token_sha256 of {} {} with ({} was not changed):",
            who.word(),
            name.strong(),
            config_path.display()
        );
        println!();
        println!("    token_sha256 = \"{sha}\"");
    } else {
        let text = std::fs::read_to_string(config_path)?;
        let text = with_new_hash(&text, who.table(), name, &sha).ok_or_else(|| {
            format!(
                "could not find the [[{}]] block of {name:?} in {} – use --print and edit by hand",
                who.table(),
                config_path.display()
            )
        })?;
        write_config(
            config_path,
            &text,
            &format!("rotating the {} token", who.word()),
        )?;
        println!(
            "  {} new token for {} {} in {}",
            ok(),
            who.word(),
            name.strong(),
            config_path.display()
        );
        println!("    The old token stops working within seconds.");
    }
    println!();
    println!("  Token (shown once, hedge only stores its hash):");
    println!("    {}", token.warn());
    println!();
    Ok(0)
}

// ---------- init --keys-only / ready / rotate ----------

/// Legt an, was geheim ist und deshalb nie aus Git oder einer ConfigMap
/// kommt: Signierschlüssel und Steuer-Token. Ohne `--dir` an den Pfaden der
/// Config, mit `--dir` in diesem Verzeichnis. Vorhandenes bleibt unberührt
/// und der Aufruf ist dann still – er darf vor jedem Start laufen.
fn cmd_init_keys(config_path: &Path, dir: Option<PathBuf>) -> Result<i32> {
    let (key_path, token_path) = match dir {
        Some(dir) => (Some(dir.join("witness.key")), dir.join("control.token")),
        None => {
            let cfg = load_or_hint(config_path)?;
            (
                cfg.witness.enabled.then(|| cfg.witness_key_path()),
                cfg.control_token_path(),
            )
        }
    };
    if let Some(key_path) = key_path
        && !key_path.exists()
    {
        if let Some(dir) = key_path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let vk = witness::generate_keypair(&key_path)?;
        println!(
            "created signing key {} (key id {}) – back it up, the chain is checked against it",
            key_path.display(),
            witness::key_id_of(&vk)
        );
    }
    if !token_path.exists() {
        if let Some(dir) = token_path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        witness::write_private(&token_path, random_hex(32)?.as_bytes())?;
        println!("created control token {}", token_path.display());
    }
    Ok(0)
}

/// Für Healthchecks (Docker, systemd, Monitoring): fragt `/ready` und sagt
/// es mit dem Exit-Code. Braucht kein Token.
async fn cmd_ready(config_path: &Path, url: Option<String>) -> Result<i32> {
    let base = match url {
        Some(u) => u.trim_end_matches('/').to_owned(),
        None => load_or_hint(config_path)?.proxy_url(),
    };
    let http = hedge_client(&base, Duration::from_secs(4))?;
    match http.get(format!("{base}/ready")).send().await {
        Ok(r) if r.status().is_success() => {
            println!("ready");
            Ok(0)
        }
        Ok(r) if r.status().as_u16() == 503 => {
            let body: Value = r.json().await.unwrap_or(Value::Null);
            let waiting: Vec<&str> = body["waiting_for"]
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            if waiting.is_empty() {
                println!("not ready: {base}/ready answered HTTP 503 without a reason");
            } else {
                println!("not ready: {}", waiting.join(", "));
            }
            Ok(1)
        }
        Ok(r) => {
            println!(
                "not ready: {base}/ready answered HTTP {} (is that a hedge of this version?)",
                r.status().as_u16()
            );
            Ok(1)
        }
        Err(e) => {
            println!(
                "not ready: cannot reach hedge at {base} ({})",
                short_err(&e)
            );
            Ok(1)
        }
    }
}

async fn cmd_rotate(config_path: &Path, remote: Remote) -> Result<i32> {
    let control = Control::new(config_path, remote)?;
    let v = control
        .call(reqwest::Method::POST, "/_hedge/witness/rotate")
        .await?;
    println!();
    match v["rotated"].as_object() {
        Some(seg) => {
            println!(
                "  {} segment closed: {}",
                ok(),
                seg["file"].as_str().unwrap_or("?").strong()
            );
            println!(
                "    entries #{} to #{}, {}",
                seg["first"].as_u64().unwrap_or(0),
                seg["last"].as_u64().unwrap_or(0),
                human_bytes(seg["bytes"].as_u64().unwrap_or(0))
            );
            println!(
                "    The chain continues in the active file; `hedge verify` checks all segments."
            );
            println!(
                "    The closed segment never changes again – archive it, and keep `hedge head` somewhere else."
            );
        }
        None => println!(
            "  {} nothing to rotate: the active segment is empty",
            "·".quiet()
        ),
    }
    println!();
    Ok(0)
}

// ---------- doctor ----------

async fn cmd_doctor(config_path: &Path) -> Result<i32> {
    let mut problems = 0;
    println!();
    title_block("hedge doctor", "system diagnostics");
    println!();

    // 1. Config
    let cfg = match Config::load(config_path) {
        Ok(cfg) => {
            println!("  {} config        {}", ok(), config_path.display());
            cfg
        }
        Err(e) => {
            println!("  {} config        {}", fail(), e);
            println!("                   → run `hedge init` or fix the file above");
            println!();
            return Ok(1);
        }
    };
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;

    // 2. Läuft Hedge, und wo? Ein freier Port ist kein Haken wert: Ob das
    // gut oder schlecht ist, sagt erst die Zeile zu Claude Code.
    let local = service::Local::look(&cfg, config_path).await;
    let running = local.running.is_up();
    match &local.running {
        service::Running::Up => println!(
            "  {} port          {} – hedge is running",
            ok(),
            cfg.server.listen
        ),
        service::Running::Elsewhere { proxy, .. } => {
            problems += 1;
            println!(
                "  {} port          hedge is running on {proxy}, but the config says {} – a change to server.listen needs a restart",
                fail(),
                cfg.server.listen
            );
            println!("                   → hedge on   restarts Hedge on the new address");
        }
        service::Running::Down => match tokio::net::TcpListener::bind(&cfg.server.listen).await {
            Ok(_) => println!(
                "  {} port          {} is free – hedge is not running",
                "·".quiet(),
                cfg.server.listen
            ),
            Err(_) => {
                problems += 1;
                println!(
                    "  {} port          {} is taken by something that is not hedge",
                    fail(),
                    cfg.server.listen
                );
                println!(
                    "                   → stop that program or change server.listen in the config"
                );
            }
        },
    }
    if let Some(why) = &local.outdated {
        println!("  {} version       {why}", "!".warn());
        println!("                   → hedge on   restarts Hedge with the new binary");
    }
    if !cfg.is_loopback() && !cfg.server.require_client {
        problems += 1;
        println!(
            "  {} exposure      listening on the network without client tokens",
            fail()
        );
        println!(
            "                   → set server.require_client = true and add clients with `hedge client add`"
        );
    }

    // 3. Upstreams erreichbar. Gefragt wird die nackte Adresse; jede Antwort
    // heißt "erreichbar", auch ein 404 – der Statuscode sagt hier nichts.
    for u in &cfg.upstreams {
        match http.get(&u.url).send().await {
            Ok(r) if r.status().is_server_error() => println!(
                "  {} upstream      {}  {}  reachable, but answers HTTP {} right now",
                "!".warn(),
                pad(&u.name, 10),
                u.url,
                r.status().as_u16()
            ),
            Ok(_) => println!(
                "  {} upstream      {}  {}  reachable",
                ok(),
                pad(&u.name, 10),
                u.url
            ),
            Err(e) => {
                problems += 1;
                println!(
                    "  {} upstream      {}  {}  unreachable: {}",
                    fail(),
                    pad(&u.name, 10),
                    u.url,
                    short_err(&e)
                );
            }
        }
    }

    // 4. Witness
    if cfg.witness.enabled {
        let key = cfg.witness_key_path();
        match witness::load_verifying_key(&key) {
            Ok(vk) => {
                println!(
                    "  {} signing key   {} (key id {})",
                    ok(),
                    key.display(),
                    witness::key_id_of(&vk)
                );
                let path = cfg.witness_path();
                match witness::read_chain(&path) {
                    Ok(entries) => {
                        let report = witness::verify(&entries, &vk);
                        if report.is_ok() {
                            let closed = witness::segments(&path).len();
                            println!(
                                "  {} witness       {} – {} entries, chain intact{}",
                                ok(),
                                path.display(),
                                report.entries,
                                if closed > 0 {
                                    format!(" ({closed} closed segment(s) included)")
                                } else {
                                    String::new()
                                }
                            );
                        } else {
                            problems += 1;
                            println!(
                                "  {} witness       {} – {} problem(s), run `hedge verify`",
                                fail(),
                                path.display(),
                                report.problems.len()
                            );
                        }
                    }
                    Err(witness::WitnessError::Io { source, .. })
                        if source.kind() == std::io::ErrorKind::NotFound =>
                    {
                        println!(
                            "  {} witness       {} – not created yet (first request creates it)",
                            "·".quiet(),
                            path.display()
                        );
                    }
                    Err(e) => {
                        problems += 1;
                        println!("  {} witness       {}", fail(), e);
                    }
                }
            }
            Err(e) => {
                problems += 1;
                println!("  {} signing key   {}", fail(), e);
                println!("                   → run `hedge init`");
            }
        }
    } else {
        println!(
            "  {} witness       disabled in config – requests are not being recorded",
            "!".warn()
        );
    }

    // 5. Steuer-Token und Tool-Policy
    let token_path = cfg.control_token_path();
    let has_token = token_path.exists();
    match ToolPolicy::from_config(&cfg.tools) {
        Ok(policy) => {
            // Im Gespräch freigeben braucht kein Token; nur das Warten auf
            // `hedge approve` hängt an der Steuer-API.
            let needs_token = cfg.tools.enforce
                && !cfg.tools.approve_in_chat
                && policy.rules().iter().any(|r| r.action == ToolAction::Hold);
            if has_token {
                println!("  {} control token {}", ok(), token_path.display());
            } else if needs_token {
                problems += 1;
                println!(
                    "  {} control token missing, but hold rules are enforced – held calls would be rejected",
                    fail()
                );
                println!("                   → run `hedge init`, then restart hedge");
            } else {
                println!(
                    "  {} control token missing – `hedge status` and approvals are unavailable (run `hedge init`)",
                    "!".warn()
                );
            }
            println!("  {} tools         {}", ok(), tools_line(&cfg, &policy));
        }
        Err(e) => {
            problems += 1;
            println!("  {} tools         {e}", fail());
        }
    }
    if running && has_token {
        match Control::new(config_path, Remote::default()) {
            Ok(c) => match c.call(reqwest::Method::GET, "/_hedge/status").await {
                Ok(s) => {
                    let running_mode = s["mode"].as_str().unwrap_or("?");
                    if running_mode == cfg.mode.as_str() {
                        println!(
                            "  {} running       mode {running_mode}, matches this config",
                            ok()
                        );
                    } else {
                        problems += 1;
                        println!(
                            "  {} running       hedge runs in mode {running_mode}, this config says {} – different config file?",
                            fail(),
                            cfg.mode.as_str()
                        );
                    }
                }
                Err(e) => {
                    problems += 1;
                    println!("  {} running       control API: {e}", fail());
                    println!("                   → restart hedge so it picks up the control token");
                }
            },
            Err(e) => println!("  {} running       {e}", "!".warn()),
        }
    }

    // 6. Optionale Dienste
    if cfg.telemetry.enabled {
        match http.get(&cfg.telemetry.endpoint).send().await {
            Ok(_) => println!(
                "  {} telemetry     {} answers",
                ok(),
                cfg.telemetry.endpoint
            ),
            Err(e) => {
                problems += 1;
                println!(
                    "  {} telemetry     {} unreachable: {}",
                    fail(),
                    cfg.telemetry.endpoint,
                    short_err(&e)
                );
                println!(
                    "                   → docker compose -f deploy/compose/docker-compose.yml up -d"
                );
            }
        }
    }
    problems += presidio::doctor(&cfg).await;

    // 7. Agent-Setup. Ein zentraler Hedge hat keine Agents auf seinem
    // eigenen Rechner – deren Einstellungen liegen bei den Entwicklern.
    // Zentral heißt: am Netz, oder hinter einem Reverse Proxy mit Clients
    // und Admins.
    let gateway = is_gateway(&cfg);
    if !gateway {
        problems += service::doctor(config_path, &local.running);
        // Das alte Binary steht schon in der Zeile "version", der falsche
        // Port in der Zeile "port". Hinweise zählen nicht als Problem.
        let d = match &local.target {
            Ok(target) => service::diagnose(target, &local.running, None, &cfg),
            Err(_) => local.diagnosis(&cfg),
        };
        if !matches!(local.running, service::Running::Elsewhere { .. }) {
            if d.level == service::Level::Error {
                problems += 1;
            }
            println!("  {} claude code   {}", service::mark(d.level), d.headline);
            for (cmd, what) in &d.next {
                println!("                   → {cmd}   {what}");
            }
        }
        // Ohne Eintrag in settings.json entscheidet die Shell-Variable.
        if matches!(local.target, Ok(settings::Target::Direct))
            && let Ok(shell) = std::env::var("ANTHROPIC_BASE_URL")
            && settings::classify(Some(&shell), &cfg, &agent_url(&cfg)).is_hedge()
        {
            println!(
                "  {} this shell    ANTHROPIC_BASE_URL={shell} – a claude started from this shell goes through Hedge",
                "·".quiet()
            );
        }
    } else {
        println!(
            "  {} agents        central gateway: {} client(s), {} admin(s) – agents point here from other machines",
            "·".quiet(),
            cfg.clients.len(),
            cfg.admins.len()
        );
        if cfg.control_listen().is_none() {
            println!(
                "  {} control API   shares the proxy port – keep /_hedge/* away from developers at the reverse proxy, or set control.listen",
                "!".warn()
            );
        }
        if cfg.admins.is_empty() {
            println!(
                "  {} admins        none – approvals from other machines need the shared control token and carry no name (hedge admin add <name>)",
                "!".warn()
            );
        }
    }

    println!();
    if problems == 0 {
        println!("  {} {}", ok(), "everything looks good".good());
    } else {
        // Signature nennt beim Namen, dass jetzt jemand etwas tun muss.
        extra_heading("action required");
        println!(
            "  {} {}",
            fail(),
            format!("{problems} thing(s) to fix").bad()
        );
    }
    println!();
    Ok(if problems == 0 { 0 } else { 1 })
}

// ---------- helpers ----------

/// Der Kopf eines Kommandos. Doering Night: der Name, fett. Signature: die
/// Wortmarke (wenn Branding an ist), die Überschrift, eine Linie.
fn title_block(night: &str, signature: &str) {
    if !ui::current().decor {
        println!("  {}", night.strong());
        return;
    }
    if let Some(mark) = ui::paint::wordmark(None) {
        println!("  {mark}");
    }
    println!("  {}", ui::paint::heading(signature));
    println!("  {}", ui::paint::rule());
}

/// Eine Überschrift, die nur Signature zeigt – und nur auf dem Terminal.
fn extra_heading(title: &str) {
    if let Some(heading) = ui::paint::extra_heading(title) {
        println!("  {heading}");
    }
}

/// Ein zentraler Hedge: am Netz, oder hinter einem Reverse Proxy mit Clients
/// und Admins. Seine Agents laufen auf anderen Rechnern.
fn is_gateway(cfg: &Config) -> bool {
    !cfg.is_loopback()
        || cfg.server.require_client
        || !cfg.clients.is_empty()
        || !cfg.admins.is_empty()
}

pub(crate) fn load_or_hint(path: &Path) -> Result<Config> {
    Config::load(path).map_err(|e| {
        if !path.exists() {
            format!(
                "{e}\n       → no config found. Run `hedge init` to create one at {}",
                config::default_dir().join("hedge.toml").display()
            )
            .into()
        } else {
            e.into()
        }
    })
}

fn ok() -> String {
    "✓".good().to_string()
}

fn fail() -> String {
    "✗".bad().to_string()
}

fn pad(s: &str, width: usize) -> String {
    let n = s.chars().count();
    if n >= width {
        s.to_owned()
    } else {
        format!("{s}{}", " ".repeat(width - n))
    }
}

pub(crate) fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_owned()
    } else {
        let cut: String = s.chars().take(max.saturating_sub(1)).collect();
        format!("{cut}…")
    }
}

fn mode_colored(mode: Mode) -> String {
    match mode {
        Mode::Observe => "observe".info().to_string(),
        Mode::Redact => "redact".warn().to_string(),
        Mode::Block => "block".bad().to_string(),
    }
}

fn mode_help(mode: Mode) -> &'static str {
    match mode {
        Mode::Observe => "report only, nothing is changed",
        Mode::Redact => "findings are masked before forwarding",
        Mode::Block => "high-severity findings reject the request, others are masked",
    }
}

fn detector_list(cfg: &Config) -> String {
    let mut v = Vec::new();
    if cfg.detectors.secrets {
        v.push("secrets");
    }
    if cfg.detectors.pii {
        v.push("pii");
    }
    if cfg.presidio.enabled {
        v.push("presidio");
    }
    if v.is_empty() {
        "none (!)".bad().to_string()
    } else {
        v.join(", ")
    }
}

fn color_severity(severity: &str, text: &str) -> String {
    match severity {
        "high" => text.bad().to_string(),
        "medium" => text.warn().to_string(),
        _ => text.to_string(),
    }
}

pub(crate) fn parse_ts(ts: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(ts)
        .ok()
        .map(|t| t.with_timezone(&Utc))
}

/// `2026-11-09T13:20:11.123Z` → `2026-11-09 13:20:11` in lokaler Zeit.
pub(crate) fn human_ts(ts: &str) -> String {
    parse_ts(ts)
        .map(|t| {
            t.with_timezone(&chrono::Local)
                .format("%Y-%m-%d %H:%M:%S")
                .to_string()
        })
        .unwrap_or_else(|| ts.to_owned())
}

pub(crate) fn human_time(ts: &str) -> String {
    parse_ts(ts)
        .map(|t| {
            t.with_timezone(&chrono::Local)
                .format("%H:%M:%S")
                .to_string()
        })
        .unwrap_or_else(|| ts.to_owned())
}

pub(crate) fn human_duration(ms: u64) -> String {
    if ms >= 3_600_000 {
        format!("{:.1}h", ms as f64 / 3_600_000.0)
    } else if ms >= 60_000 {
        format!("{:.1}m", ms as f64 / 60_000.0)
    } else if ms >= 1000 {
        format!("{:.1}s", ms as f64 / 1000.0)
    } else {
        format!("{ms}ms")
    }
}

/// 1234 → `1.2k`, 3_400_000 → `3.4M`
pub(crate) fn human_bytes(n: u64) -> String {
    const KIB: f64 = 1024.0;
    let n = n as f64;
    if n >= KIB * KIB * KIB {
        format!("{:.1} GiB", n / (KIB * KIB * KIB))
    } else if n >= KIB * KIB {
        format!("{:.1} MiB", n / (KIB * KIB))
    } else if n >= KIB {
        format!("{:.0} KiB", n / KIB)
    } else {
        format!("{n:.0} B")
    }
}

pub(crate) fn human_count(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{:.1}M", n as f64 / 1_000_000.0)
    } else if n >= 1_000 {
        format!("{:.1}k", n as f64 / 1_000.0)
    } else {
        n.to_string()
    }
}

/// "30m", "24h", "7d"
fn parse_duration(s: &str) -> Result<Duration> {
    let s = s.trim();
    let bad = || format!("invalid duration {s:?}, use e.g. 30m, 24h, 7d");
    let unit = s.chars().last().ok_or_else(bad)?;
    let num = &s[..s.len() - unit.len_utf8()];
    let n: u64 = num.parse().map_err(|_| bad())?;
    let secs = match unit {
        's' => n,
        'm' => n * 60,
        'h' => n * 3600,
        'd' => n * 86_400,
        _ => return Err(bad().into()),
    };
    Ok(Duration::from_secs(secs))
}

fn short_err(e: &reqwest::Error) -> String {
    let mut source: &dyn Error = e;
    while let Some(next) = source.source() {
        source = next;
    }
    source.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::witness::ToolRecord;

    #[test]
    fn parse_duration_units() {
        assert_eq!(parse_duration("30m").unwrap(), Duration::from_secs(1800));
        assert_eq!(parse_duration("24h").unwrap(), Duration::from_secs(86_400));
        assert_eq!(
            parse_duration("7d").unwrap(),
            Duration::from_secs(7 * 86_400)
        );
        assert!(parse_duration("7x").is_err());
        assert!(parse_duration("").is_err());
        assert!(parse_duration("7ä").is_err());
    }

    #[test]
    fn strip_indices_collapses_array_positions() {
        assert_eq!(
            strip_indices("messages[12].content[0].text"),
            "messages[].content[].text"
        );
        assert_eq!(strip_indices("system"), "system");
    }

    #[test]
    fn human_formats() {
        assert_eq!(human_duration(42), "42ms");
        assert_eq!(human_duration(1234), "1.2s");
        assert_eq!(human_duration(90_000), "1.5m");
        assert_eq!(human_count(999), "999");
        assert_eq!(human_count(1234), "1.2k");
        assert_eq!(human_count(3_400_000), "3.4M");
        assert_eq!(truncate("abcdef", 4), "abc…");
        assert_eq!(truncate("äöü", 3), "äöü");
        assert_eq!(counted(&["Bash", "Read", "Bash"]), "Bash ×2, Read");
    }

    fn entry() -> Entry {
        Entry {
            seq: 1,
            ts: "2026-11-10T10:00:00.000Z".into(),
            upstream: "anthropic".into(),
            method: "POST".into(),
            path: "/v1/messages".into(),
            model: Some("claude-x".into()),
            mode: "observe".into(),
            action: "forward".into(),
            findings: vec![],
            body_sha256_in: String::new(),
            body_sha256_out: None,
            status: Some(200),
            duration_ms: 100,
            session: Some("abcd1234".into()),
            client: None,
            tokens_in: Some(1200),
            tokens_out: Some(340),
            tokens_cached: None,
            stop_reason: None,
            tools: vec![],
            response_findings: vec![],
            flags: vec![],
            stream: true,
            aborted: false,
            event: None,
            detail: None,
            key_id: String::new(),
            prev: String::new(),
            hash: String::new(),
            sig: String::new(),
        }
    }

    fn tool(decision: &str, rule: Option<&str>) -> ToolRecord {
        ToolRecord {
            id: "t".into(),
            name: "Bash".into(),
            input_sha256: String::new(),
            preview: Some("x".into()),
            rule: rule.map(str::to_owned),
            decision: decision.into(),
            approval: None,
        }
    }

    fn finding(kind: &str) -> FindingRecord {
        FindingRecord::new(kind, "high", "messages[0].content")
    }

    #[test]
    fn a_call_waiting_for_a_human_outranks_findings_but_not_a_stop() {
        let mut e = entry();
        e.findings = vec![finding("email")];
        e.action = "redact".into();
        e.tools = vec![tool("held", Some("HEDGE-SHELL-003"))];
        assert_eq!(severity_of(&e), Level::Hold);
        e.tools.push(tool("deny", Some("HEDGE-SHELL-001")));
        assert_eq!(severity_of(&e), Level::Stop);

        let mut hold = entry();
        hold.action = "event".into();
        hold.event = Some("hold".into());
        assert_eq!(severity_of(&hold), Level::Hold);
        hold.event = Some("approval".into());
        assert_eq!(
            severity_of(&hold),
            Level::Flag,
            "decisions show up under --alerts"
        );
        hold.event = Some("start".into());
        assert_eq!(severity_of(&hold), Level::Ok);

        let mut held = entry();
        held.tools = vec![tool("held", Some("R")), tool("approved", Some("R"))];
        let s = Summary::from(&[&held]);
        assert_eq!((s.tools_held, s.tools_approved, s.tools_stopped), (1, 1, 0));
        assert_eq!(s.to_json()["tool_calls"]["held"], 1);
    }

    #[test]
    fn severity_ranks_what_a_human_must_see_first() {
        let mut e = entry();
        assert_eq!(severity_of(&e), Level::Ok);
        e.tools = vec![tool("allow", None)];
        assert_eq!(severity_of(&e), Level::Ok);
        e.tools = vec![tool("flag", Some("R"))];
        assert_eq!(severity_of(&e), Level::Flag);
        e.findings = vec![finding("email")];
        assert_eq!(severity_of(&e), Level::Seen);
        e.action = "redact".into();
        assert_eq!(severity_of(&e), Level::Redact);
        e.tools = vec![tool("deny", Some("R"))];
        assert_eq!(severity_of(&e), Level::Stop);
        e.action = "block".into();
        assert_eq!(severity_of(&e), Level::Block);
    }

    #[test]
    fn summary_counts_outcomes_tools_and_tokens() {
        let clean = entry();
        let mut seen = entry();
        seen.findings = vec![finding("email"), finding("email")];
        let mut stopped = entry();
        stopped.session = Some("other".into());
        stopped.tools = vec![tool("deny", Some("HEDGE-SHELL-001")), tool("allow", None)];
        let mut blocked = entry();
        blocked.action = "block".into();
        blocked.detail = Some("daily token budget exhausted for local".into());
        let mut event = entry();
        event.event = Some("config_reload".into());
        event.action = "event".into();
        let all = [clean, seen, stopped, blocked, event];
        let refs: Vec<&Entry> = all.iter().collect();

        let s = Summary::from(&refs);

        assert_eq!(s.total, 4, "events are not requests");
        assert_eq!(
            (s.forwarded, s.observed, s.redacted, s.blocked),
            (2, 1, 0, 1)
        );
        assert_eq!(s.sessions, 2);
        assert_eq!(s.by_kind["email"], 2);
        assert_eq!(s.tool_calls, 2);
        assert_eq!(s.tools_stopped, 1);
        assert_eq!(s.by_rule["HEDGE-SHELL-001  (deny)"], 1);
        assert_eq!(s.by_block["token budget exhausted"], 1);
        assert_eq!(s.by_event["config_reload"], 1);
        assert_eq!(s.tokens_in, 4800);
        assert_eq!(s.to_json()["tool_calls"]["stopped"], 1);
    }

    #[test]
    fn finding_lines_group_by_kind_and_value_and_fold_repeats() {
        let hinted = |kind: &str, hint: &str, repeat: bool| FindingRecord {
            hint: Some(hint.into()),
            repeat,
            ..finding(kind)
        };
        let f = vec![
            hinted("email", "p…@a.org", false),
            finding("anthropic_api_key"),
            hinted("email", "p…@a.org", false),
            hinted("email", "x…@b.org", false),
            hinted("email", "p…@a.org", true),
            hinted("email", "x…@b.org", true),
        ];

        let lines = finding_lines(&f, false);

        assert_eq!(lines.len(), 4, "{lines:?}");
        assert!(
            lines[0].starts_with("2× e-mail address p…@a.org"),
            "{}",
            lines[0]
        );
        assert!(lines[0].contains("(+1 more)"));
        assert!(lines[1].starts_with("Anthropic API key"));
        assert!(lines[2].starts_with("e-mail address x…@b.org"));
        assert!(lines[3].starts_with("2 seen before in this session"));
        assert_eq!(finding_lines(&f, true).len(), 6);
    }

    #[test]
    fn repeated_findings_do_not_raise_the_level() {
        let mut e = entry();
        e.action = "redact".into();
        e.findings = vec![FindingRecord {
            repeat: true,
            ..finding("email")
        }];
        assert_eq!(severity_of(&e), Level::Known);
        let view = TailView {
            session: None,
            alerts: true,
            verbose: false,
            json: false,
        };
        assert!(!view.wants(&e), "--alerts hides requests with nothing new");

        e.findings.push(finding("email"));
        assert_eq!(severity_of(&e), Level::Redact);
        assert!(view.wants(&e));
    }

    const CONFIG: &str = r#"mode = "observe"

[server]
listen = "0.0.0.0:18765"
require_client = true

# Die Entwickler
[[clients]]
name = "alice"
token_sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
daily_tokens = 5000

[[clients]]
name = "bob"
  token_sha256 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"   # eingerückt
expires = "2027-01-31"

# Wer freigeben darf
[[admins]]
name = "anna"
token_sha256 = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

# [[clients]]
# name = "alice"
# token_sha256 = "…"

[budget]
daily_tokens = 1000
"#;

    #[test]
    fn a_block_is_found_by_table_and_name_only() {
        let (a, b) = table_block(CONFIG, "clients", "alice").expect("alice");
        let block = &CONFIG[a..b];
        assert!(block.starts_with("[[clients]]\nname = \"alice\""));
        assert!(block.ends_with("daily_tokens = 5000\n"), "{block:?}");

        let (a, b) = table_block(CONFIG, "admins", "anna").expect("anna");
        assert!(
            CONFIG[a..b].ends_with("cccc\"\n"),
            "the commented example is not hers"
        );

        assert!(table_block(CONFIG, "admins", "alice").is_none());
        assert!(table_block(CONFIG, "clients", "anna").is_none());
        assert!(table_block(CONFIG, "clients", "nobody").is_none());
    }

    #[test]
    fn removing_a_block_leaves_the_rest_as_it_was() {
        let text = without_block(CONFIG, "clients", "alice").expect("removed");
        let cfg = Config::from_toml(&text).expect("still valid toml");
        assert_eq!(
            cfg.clients
                .iter()
                .map(|c| c.name.as_str())
                .collect::<Vec<_>>(),
            ["bob"]
        );
        assert_eq!(cfg.admins.len(), 1);
        assert_eq!(cfg.budget.daily_tokens, 1000);
        assert!(text.contains("# Die Entwickler\n[[clients]]\nname = \"bob\""));
        assert!(text.contains("# Wer freigeben darf\n[[admins]]"));
        assert!(
            text.contains("# [[clients]]\n# name = \"alice\""),
            "comments stay"
        );
        let (a, b) = table_block(CONFIG, "clients", "alice").unwrap();
        assert_eq!(
            text.len(),
            CONFIG.len() - (b - a) - 1,
            "exactly the block and one blank line"
        );

        // Der letzte Block der Datei.
        let tail = "[[clients]]\nname = \"x\"\ntoken_sha256 = \"dd\"\n\n[[clients]]\nname = \"y\"\ntoken_sha256 = \"ee\"\n";
        assert_eq!(
            without_block(tail, "clients", "y").unwrap(),
            "[[clients]]\nname = \"x\"\ntoken_sha256 = \"dd\"\n"
        );
    }

    #[test]
    fn rotating_replaces_only_the_hash_of_that_block() {
        let new = "f".repeat(64);
        let text = with_new_hash(CONFIG, "clients", "bob", &new).expect("rotated");
        let cfg = Config::from_toml(&text).expect("still valid toml");
        assert_eq!(cfg.clients[1].token_sha256, new);
        assert_eq!(cfg.clients[1].expires.as_deref(), Some("2027-01-31"));
        assert!(
            cfg.clients[0].token_sha256.starts_with("aaaa"),
            "alice keeps hers"
        );
        assert!(cfg.admins[0].token_sha256.starts_with("cccc"));
        assert!(
            text.contains(&format!("  token_sha256 = \"{new}\"\n")),
            "indent kept"
        );
        assert!(with_new_hash(CONFIG, "clients", "nobody", &new).is_none());
    }

    #[test]
    fn sizes_read_like_a_human_would_say_them() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(64 * 1024), "64 KiB");
        assert_eq!(human_bytes(64 * 1024 * 1024), "64.0 MiB");
        assert_eq!(human_bytes(3 * 1024 * 1024 * 1024 / 2), "1.5 GiB");
    }
}
