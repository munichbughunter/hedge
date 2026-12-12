//! Claude Codes `settings.json`: der eine Schlüssel, über den Hedge sich
//! ein- und ausschaltet (`env.ANTHROPIC_BASE_URL`).
//!
//! Die Datei gehört dem Nutzer. Hedge fasst genau diesen Schlüssel an, lässt
//! alles andere stehen, schreibt atomar und überschreibt nie etwas, das es
//! nicht lesen konnte.

use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::Value;

use super::Result;
use crate::config::{self, Config};

/// Wohin Claude Code laut `settings.json` spricht.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Target {
    /// Kein Eintrag (oder Anthropic selbst): Claude Code geht an Hedge vorbei.
    Direct,
    /// Auf diesen Hedge, an der Adresse aus der Config.
    Here(String),
    /// Auf einen Hedge auf diesem Rechner, aber an einer anderen Adresse als
    /// der aus der Config (`server.listen` wurde geändert).
    Moved(String),
    /// Auf etwas, das Hedge nicht gehört. Wird nie angefasst.
    Foreign(String),
}

impl Target {
    /// Gehört der Eintrag Hedge, darf also ersetzt oder entfernt werden?
    pub(crate) fn is_hedge(&self) -> bool {
        matches!(self, Target::Here(_) | Target::Moved(_))
    }
}

pub(crate) fn path() -> PathBuf {
    config::home_dir()
        .map(|h| h.join(".claude").join("settings.json"))
        .unwrap_or_else(|| PathBuf::from(".claude/settings.json"))
}

/// Ordnet eine Base-URL ein. `expected` ist die URL, die `hedge on` setzt.
pub(crate) fn classify(url: Option<&str>, cfg: &Config, expected: &str) -> Target {
    let Some(raw) = url.map(str::trim).filter(|u| !u.is_empty()) else {
        return Target::Direct;
    };
    let trimmed = raw.trim_end_matches('/');
    if trimmed == expected.trim_end_matches('/') {
        return Target::Here(raw.to_owned());
    }
    let Ok(parsed) = reqwest::Url::parse(trimmed) else {
        return Target::Foreign(raw.to_owned());
    };
    let host = parsed.host_str().unwrap_or("");
    if host == "api.anthropic.com" {
        return Target::Direct;
    }
    let local = matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "::1");
    if !local {
        return Target::Foreign(raw.to_owned());
    }
    let first_segment = parsed
        .path_segments()
        .and_then(|mut s| s.next())
        .unwrap_or("");
    if cfg.upstream(first_segment).is_none() {
        return Target::Foreign(raw.to_owned());
    }
    let listen_port = cfg
        .server
        .listen
        .parse::<std::net::SocketAddr>()
        .map(|a| a.port())
        .ok();
    if parsed.port_or_known_default() == listen_port {
        Target::Here(raw.to_owned())
    } else {
        Target::Moved(raw.to_owned())
    }
}

/// Liest die Datei. Fehlt sie oder ist sie leer, ist das ein leeres Objekt.
/// Ist sie kein gültiges JSON, ist das ein Fehler mit Pfad – und die Datei
/// bleibt, wie sie ist.
fn read(settings: &Path) -> Result<Value> {
    let doc: Value = match std::fs::read_to_string(settings) {
        Ok(text) if !text.trim().is_empty() => serde_json::from_str(&text).map_err(|e| {
            format!(
                "{} is not valid JSON ({e}).\n       Hedge did not change it. → fix the file, then run this command again",
                settings.display()
            )
        })?,
        Ok(_) => serde_json::json!({}),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => serde_json::json!({}),
        Err(e) => return Err(format!("cannot read {}: {e}", settings.display()).into()),
    };
    if !doc.is_object() {
        return Err(format!(
            "{} does not contain a JSON object.\n       Hedge did not change it. → fix the file, then run this command again",
            settings.display()
        )
        .into());
    }
    if doc.get("env").is_some_and(|e| !e.is_object()) {
        return Err(format!(
            "{}: \"env\" is not an object.\n       Hedge did not change it. → fix the file, then run this command again",
            settings.display()
        )
        .into());
    }
    Ok(doc)
}

/// `env.ANTHROPIC_BASE_URL`, falls gesetzt. `Err`, wenn die Datei nicht
/// lesbar ist: Dann weiß niemand, wohin Claude Code spricht.
pub(crate) fn base_url(settings: &Path) -> Result<Option<String>> {
    Ok(read(settings)?["env"]["ANTHROPIC_BASE_URL"]
        .as_str()
        .map(str::to_owned))
}

/// Setzt `env.ANTHROPIC_BASE_URL`. `Ok(false)`: stand schon so da, nichts
/// geschrieben.
pub(crate) fn set_base_url(settings: &Path, url: &str) -> Result<bool> {
    let mut doc = read(settings)?;
    if doc["env"]["ANTHROPIC_BASE_URL"].as_str() == Some(url) {
        return Ok(false);
    }
    let env = doc
        .as_object_mut()
        .expect("read() only returns objects")
        .entry("env")
        .or_insert_with(|| serde_json::json!({}));
    env["ANTHROPIC_BASE_URL"] = Value::String(url.to_owned());
    write(settings, &doc)?;
    Ok(true)
}

/// Entfernt `env.ANTHROPIC_BASE_URL` – nur diesen Schlüssel. `Ok(false)`:
/// war nicht gesetzt, nichts geschrieben.
pub(crate) fn remove_base_url(settings: &Path) -> Result<bool> {
    let mut doc = read(settings)?;
    let removed = doc
        .get_mut("env")
        .and_then(Value::as_object_mut)
        .and_then(|env| env.shift_remove("ANTHROPIC_BASE_URL"))
        .is_some();
    if removed {
        write(settings, &doc)?;
    }
    Ok(removed)
}

/// Schreibt atomar: erst eine Datei daneben, dann umbenennen. Die Rechte der
/// alten Datei bleiben, ein Symlink (Dotfiles) bleibt ein Symlink, und beim
/// ersten Mal bleibt ein Backup.
fn write(settings: &Path, doc: &Value) -> Result<()> {
    // Bei einem Symlink das Ziel ersetzen, nicht den Link.
    let target = std::fs::canonicalize(settings).unwrap_or_else(|_| settings.to_path_buf());
    let dir = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    std::fs::create_dir_all(&dir)?;
    let existing = std::fs::metadata(&target).ok();
    if existing.is_some() {
        let mut bak = target.as_os_str().to_owned();
        bak.push(".bak");
        let bak = PathBuf::from(bak);
        if !bak.exists() {
            std::fs::copy(&target, &bak)?;
        }
    }
    let tmp = dir.join(format!(".settings.json.hedge-{}", std::process::id()));
    let result = (|| -> Result<()> {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all((serde_json::to_string_pretty(doc)? + "\n").as_bytes())?;
        if let Some(meta) = &existing {
            file.set_permissions(meta.permissions())?;
        }
        file.sync_all()?;
        std::fs::rename(&tmp, &target)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result.map_err(|e| format!("cannot write {}: {e}", target.display()).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "hedge-settings-{name}-{}-{}",
            std::process::id(),
            getrandom::u64().unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("settings.json")
    }

    const HERE: &str = "http://127.0.0.1:18765/anthropic";

    #[test]
    fn a_missing_or_empty_file_becomes_one_with_just_the_url() {
        for content in [None, Some(""), Some("  \n")] {
            let path = tmp("missing");
            if let Some(c) = content {
                std::fs::write(&path, c).unwrap();
            }
            assert_eq!(base_url(&path).unwrap(), None);
            assert!(set_base_url(&path, HERE).unwrap());
            let doc: Value =
                serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            assert_eq!(
                doc,
                serde_json::json!({"env": {"ANTHROPIC_BASE_URL": HERE}})
            );
        }
    }

    #[test]
    fn other_entries_and_their_order_survive_set_and_remove() {
        let path = tmp("others");
        let before = r#"{
  "model": "opus",
  "env": {
    "FOO": "bar",
    "ANTHROPIC_BASE_URL": "http://old",
    "ZED": "1"
  },
  "permissions": {
    "allow": [
      "Bash(ls:*)"
    ]
  }
}
"#;
        std::fs::write(&path, before).unwrap();
        assert!(set_base_url(&path, HERE).unwrap());
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            before.replace("http://old", HERE)
        );
        // Zweimal ist wie einmal: nichts geschrieben.
        assert!(!set_base_url(&path, HERE).unwrap());

        assert!(remove_base_url(&path).unwrap());
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            before.replace("    \"ANTHROPIC_BASE_URL\": \"http://old\",\n", "")
        );
        assert!(!remove_base_url(&path).unwrap());
        assert_eq!(base_url(&path).unwrap(), None);
    }

    #[test]
    fn broken_json_is_an_error_with_the_path_and_the_file_stays() {
        for broken in ["{ not json", "[1, 2]", r#"{"env": "text"}"#] {
            let path = tmp("broken");
            std::fs::write(&path, broken).unwrap();
            for err in [
                set_base_url(&path, HERE).unwrap_err().to_string(),
                remove_base_url(&path).unwrap_err().to_string(),
                base_url(&path).unwrap_err().to_string(),
            ] {
                assert!(err.contains(&path.display().to_string()), "{err}");
                assert!(err.contains("did not change it"), "{err}");
            }
            assert_eq!(std::fs::read_to_string(&path).unwrap(), broken);
        }
    }

    #[cfg(unix)]
    #[test]
    fn permissions_symlinks_and_the_first_backup_are_kept() {
        use std::os::unix::fs::PermissionsExt;
        let real = tmp("perm");
        std::fs::write(&real, r#"{"model":"opus"}"#).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = real.with_file_name("link.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        set_base_url(&link, HERE).unwrap();
        assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(
            std::fs::metadata(&real).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(base_url(&real).unwrap().as_deref(), Some(HERE));

        // Das Backup zeigt den Stand vor Hedge, auch nach weiteren Änderungen.
        remove_base_url(&link).unwrap();
        let bak = real.with_file_name("settings.json.bak");
        assert_eq!(std::fs::read_to_string(bak).unwrap(), r#"{"model":"opus"}"#);
        // Keine Reste der Zwischendatei.
        let leftovers: Vec<_> = std::fs::read_dir(real.parent().unwrap())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains("hedge-"))
            .collect();
        assert!(leftovers.is_empty());
    }

    #[test]
    fn classify_tells_this_hedge_from_everything_else() {
        let cfg = Config::default();
        let c = |url: Option<&str>| classify(url, &cfg, HERE);
        assert_eq!(c(None), Target::Direct);
        assert_eq!(c(Some("")), Target::Direct);
        assert_eq!(c(Some("https://api.anthropic.com")), Target::Direct);
        assert!(matches!(c(Some(HERE)), Target::Here(_)));
        assert!(matches!(
            c(Some("http://127.0.0.1:18765/anthropic/")),
            Target::Here(_)
        ));
        assert!(matches!(
            c(Some("http://localhost:18765/anthropic")),
            Target::Here(_)
        ));
        // Derselbe Hedge vor einer Änderung von server.listen.
        assert!(matches!(
            c(Some("http://127.0.0.1:9999/anthropic")),
            Target::Moved(_)
        ));
        // Fremd: ein Gateway, ein anderer lokaler Proxy.
        for foreign in [
            "https://llm.example.com/anthropic",
            "http://127.0.0.1:4000",
            "http://127.0.0.1:18765/v1",
            "not a url",
        ] {
            assert!(matches!(c(Some(foreign)), Target::Foreign(_)), "{foreign}");
        }
        assert!(c(Some(HERE)).is_hedge());
        assert!(!c(Some("http://127.0.0.1:4000")).is_hedge());
    }
}
