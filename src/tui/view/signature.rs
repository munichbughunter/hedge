//! Das Layout von „Signature“.
//!
//! Eigene Sprache statt anderer Farben: Block-Wortmarke und Slogan im Kopf,
//! nummerierte Reiter, Kennzahlen als Karten, Überschriften mit Diagonale,
//! und die Freigabe als Karte mit Amber-Rand. Was gezeigt wird – Zähler,
//! Spalten, Fristen, Tasten – kommt aus denselben Daten und denselben
//! Bausteinen wie in Doering Night; hier steht nur, wo es steht.
//!
//! Vorrang hat immer, was jemand wissen muss: Wird es eng, weicht zuerst
//! die Wortmarke, dann der Slogan, dann die Luft – nie Verbindung, Kette
//! oder eine wartende Freigabe.

use super::*;
use crate::ui::branding::{Tier, Variant};

pub(super) fn draw(
    f: &mut Frame,
    screen: Rect,
    area: Rect,
    app: &App,
    t: &Theme,
    now: DateTime<Local>,
) {
    let urgent = pending(app).is_some();
    let variant = Variant::pick(screen.width, screen.height, t.prefs, urgent);
    // Luft unter der Navigation, wenn Platz ist.
    let air = u16::from(!t.compact() && screen.height >= 30);
    let action_h = action_height(app, t, screen.height);
    let [head, nav, _, action, body, foot] = Layout::vertical([
        Constraint::Length(variant.rows()),
        Constraint::Length(1),
        Constraint::Length(air),
        Constraint::Length(action_h),
        Constraint::Min(0),
        Constraint::Length(1),
    ])
    .areas(area);

    let status = status_items(app, t, now, variant);
    brand(f, head, t, variant, &status);
    navigation(f, nav, app, t, variant, &status);
    if action_h > 0 {
        action_required(f, action, app, t);
    }
    match app.tab {
        Tab::Overview => overview(f, body, app, t, now),
        Tab::Live => live_tab(f, body, app, t, now),
        Tab::Approvals => approvals(f, body, app, t, now),
        Tab::Permissions => permissions_tab(f, body, app, t, now),
    }
    footer(f, foot, app, t);
}

/// Links eine Zeile, rechts bündig eine zweite – in einer Reihe.
fn split_row(f: &mut Frame, row: Rect, left: Line<'static>, right: Vec<Span<'static>>) {
    let w = width_of(&right).min(row.width);
    let [l, r] = Layout::horizontal([Constraint::Min(0), Constraint::Length(w)]).areas(row);
    f.render_widget(Paragraph::new(left), l);
    f.render_widget(Paragraph::new(Line::from(right)), r);
}

// ---------- Kopf: Marke und Zustand ----------

/// Der Zustand rechts im Kopf – drei verschiedene Fragen, drei Angaben:
/// Erreicht die Ansicht den Proxy (Verbindung)? Stimmt die Kette
/// (Integrität)? In welchem Modus entscheidet Hedge (Policy)?
struct StatusItems {
    link: Vec<Span<'static>>,
    chain: Vec<Span<'static>>,
    policy: Option<Vec<Span<'static>>>,
    presidio: Option<Vec<Span<'static>>>,
    waiting: Option<Vec<Span<'static>>>,
    clock: Vec<Span<'static>>,
}

fn status_items(app: &App, t: &Theme, now: DateTime<Local>, variant: Variant) -> StatusItems {
    // Ohne eigene Kopfzeilen muss alles neben die Reiter passen: kurz.
    let short = matches!(variant, Variant::Minimal | Variant::Off);
    let link = match &app.link {
        Link::Up if short => s("● LIVE", t.bold(Tone::Ok)),
        Link::Up => s("● PROXY LIVE", t.bold(Tone::Ok)),
        Link::Down(_) if short => s("○ OFFLINE", t.bold(Tone::Bad)),
        Link::Down(_) => s("○ PROXY OFFLINE", t.bold(Tone::Bad)),
        Link::Unknown => s("◌ CONNECTING", t.tone(Tone::Dim)),
    };
    // „Verified“ steht nur da, wenn die Kette wirklich geprüft wurde.
    let chain = &app.model.chain;
    let chain = if chain.unchecked {
        vec![s(
            if short {
                "? CHAIN"
            } else {
                "? CHAIN UNVERIFIED · no public key"
            },
            t.tone(Tone::Warn),
        )]
    } else if chain.problems.is_empty() {
        let mut spans = vec![s(
            if short {
                "✓ CHAIN"
            } else {
                "✓ CHAIN VERIFIED"
            },
            t.tone(Tone::Ok),
        )];
        if !short {
            spans.push(s(
                format!(" · {} records", chain.records),
                t.tone(Tone::Muted),
            ));
        }
        spans
    } else {
        vec![s(
            if short {
                " ✗ CHAIN ".to_owned()
            } else {
                format!(" ✗ CHAIN BROKEN · {} problems ", chain.problems.len())
            },
            t.chip(t.bad),
        )]
    };
    let policy = app
        .status
        .as_ref()
        .and_then(|st| st["mode"].as_str())
        .map(|mode| {
            vec![
                s("POLICY ", t.tone(Tone::Muted)),
                s(mode.to_uppercase(), t.bold(Tone::Ink)),
            ]
        });
    // Presidio: still, solange alles gut ist; laut, wenn Namen gerade
    // unbemerkt durchgehen.
    let presidio = app
        .status
        .as_ref()
        .and_then(|st| match st["presidio"]["state"].as_str()? {
            "ready" => Some(vec![s("● PRESIDIO READY", t.tone(Tone::Ok))]),
            "starting" => Some(vec![s("◌ PRESIDIO STARTING", t.tone(Tone::Warn))]),
            "unavailable" => Some(vec![s(" ○ PRESIDIO DOWN ", t.chip(t.bad))]),
            _ => None,
        });
    let waiting = (!app.approvals.is_empty()).then(|| {
        vec![s(
            format!(" {} WAITING ", app.approvals.len()),
            t.chip(t.warn),
        )]
    });
    StatusItems {
        link: vec![link],
        chain,
        policy,
        presidio,
        waiting,
        clock: vec![s(now.format("%H:%M:%S").to_string(), t.time())],
    }
}

/// Mehrere Angaben in einer Zeile, mit Abstand; was nicht in `room` passt,
/// entfällt von hinten.
fn joined(items: &[Option<&Vec<Span<'static>>>], room: u16) -> Vec<Span<'static>> {
    let mut out: Vec<Span<'static>> = Vec::new();
    for item in items.iter().flatten() {
        let gap = if out.is_empty() { 0 } else { 3 };
        if width_of(&out) + gap + width_of(item) > room {
            continue;
        }
        if gap > 0 {
            out.push(s("   ", Style::new()));
        }
        out.extend(item.iter().cloned());
    }
    out
}

fn brand(f: &mut Frame, area: Rect, t: &Theme, variant: Variant, st: &StatusItems) {
    let unicode = t.prefs.unicode;
    match variant {
        Variant::Full => {
            let rows = Layout::vertical([Constraint::Length(1); 7]).split(area);
            let stack = [
                Some(&st.link),
                Some(&st.chain),
                st.policy.as_ref(),
                st.presidio.as_ref(),
                Some(&st.clock),
            ];
            let room = area.width.saturating_sub(branding::WORDMARK_WIDTH + 4);
            let mut stack = stack
                .into_iter()
                .flatten()
                .filter(|item| width_of(item) <= room);
            for (i, row) in rows.iter().take(5).enumerate() {
                let mark = Line::from(s(
                    branding::wordmark_row(i, unicode),
                    t.fg(t.mark[0]).add_modifier(Modifier::BOLD),
                ));
                split_row(f, *row, mark, stack.next().cloned().unwrap_or_default());
            }
            f.render_widget(
                Paragraph::new(Line::from(s(branding::tagline(unicode), t.tagline()))),
                rows[5],
            );
            gradient_rule(f, rows[6], t);
        }
        Variant::Compact => {
            let [top, bottom] = Layout::vertical([Constraint::Length(1); 2]).areas(area);
            let name = Line::from(s(
                branding::NAME,
                t.fg(t.mark[0]).add_modifier(Modifier::BOLD),
            ));
            let room = area.width.saturating_sub(branding::NAME.len() as u16 + 3);
            split_row(
                f,
                top,
                name,
                joined(&[Some(&st.link), st.policy.as_ref(), Some(&st.clock)], room),
            );
            let tagline = branding::tagline(unicode);
            let room = area
                .width
                .saturating_sub(tagline.chars().count() as u16 + 3);
            split_row(
                f,
                bottom,
                Line::from(s(tagline, t.tagline())),
                joined(&[Some(&st.chain), st.presidio.as_ref()], room),
            );
        }
        Variant::Minimal | Variant::Off => {}
    }
}

/// Die Zierlinie unter der Wortmarke: der Markenverlauf, Zelle für Zelle.
/// Reine Zierde – sie sagt nichts über den Zustand.
fn gradient_rule(f: &mut Frame, area: Rect, t: &Theme) {
    let glyph = if t.prefs.unicode { "━" } else { "=" };
    let width = area.width.max(2);
    let spans: Vec<Span> = (0..area.width)
        .map(|x| {
            s(
                glyph,
                t.fg(t.gradient_at(f32::from(x) / f32::from(width - 1))),
            )
        })
        .collect();
    f.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn navigation(f: &mut Frame, area: Rect, app: &App, t: &Theme, variant: Variant, st: &StatusItems) {
    // Schmal entfallen die Nummern, nicht die Namen.
    let numbered = Tier::of(area.width + 2) >= Tier::Compact;
    let mut tabs: Vec<Span> = Vec::new();
    for (i, tab) in Tab::ALL.into_iter().enumerate() {
        let on = tab == app.tab;
        let style = t.tab(on);
        let label = if numbered {
            format!(" {:02} {} ", i + 1, tab.title())
        } else {
            format!(" {} ", tab.title())
        };
        tabs.push(s(label, style));
        if tab == Tab::Approvals && !app.approvals.is_empty() {
            let count = format!("[{}] ", app.approvals.len());
            tabs.push(if on {
                s(count, style)
            } else {
                s(count, t.bold(Tone::Warn).bg(t.surface))
            });
        }
        tabs.push(s(" ", Style::new()));
    }
    tabs.pop();

    let inline = matches!(variant, Variant::Minimal | Variant::Off);
    let room = area.width.saturating_sub(width_of(&tabs) + 2);
    // Nach Wichtigkeit: Verbindung, Kette, wer wartet, Presidio, Modus, Uhr.
    let right = if inline {
        joined(
            &[
                Some(&st.link),
                Some(&st.chain),
                st.waiting.as_ref(),
                st.presidio.as_ref(),
                st.policy.as_ref(),
                Some(&st.clock),
            ],
            room,
        )
    } else {
        Vec::new()
    };
    // Der Name steht nur da, wenn er nichts verdrängt.
    let name_w = branding::NAME.len() as u16 + 2;
    let mut left: Vec<Span> = Vec::new();
    if variant == Variant::Minimal && width_of(&tabs) + width_of(&right) + name_w + 2 <= area.width
    {
        left.push(s(
            format!("{}  ", branding::NAME),
            t.fg(t.mark[0]).add_modifier(Modifier::BOLD),
        ));
    }
    left.extend(tabs);
    split_row(f, area, Line::from(left), right);
}

// ---------- „Action required“ ----------

/// Die Freigabe, die gerade eine Antwort braucht, und ob `y` erwartet wird.
fn pending(app: &App) -> Option<(&ApprovalInfo, bool)> {
    match (&app.mode, app.current_approval()) {
        (Mode::Confirm(a), _) => Some((a.as_ref(), true)),
        (_, Some(a)) => Some((a, false)),
        _ => None,
    }
}

fn action_height(app: &App, t: &Theme, screen_height: u16) -> u16 {
    let Some((a, _)) = pending(app) else {
        return 0;
    };
    // Im Reiter Approvals steht die Freigabe als Karte da – samt Rückfrage.
    if app.tab == Tab::Approvals && app.approvals.iter().any(|x| x.id == a.id) {
        return 0;
    }
    // Großzügig: Überschrift, Karte und eine Zeile Luft darunter.
    match (screen_height >= 30, t.compact()) {
        (false, _) => 3,
        (true, true) => 5,
        (true, false) => 7,
    }
}

/// Die Tasten einer Freigabe. Approve und Deny stehen gleich groß und
/// gleich fett da; nur die Statusfarbe unterscheidet sie – und das Wort.
fn answer_keys(confirming: bool, t: &Theme) -> Vec<Span<'static>> {
    if confirming {
        vec![
            s("[y] YES, RUN IT ONCE", t.bold(Tone::Ok)),
            s("   ", Style::new()),
            s("[any other key] CANCEL", t.bold(Tone::Ink)),
            s(" ", Style::new()),
        ]
    } else {
        vec![
            s("[a] APPROVE", t.bold(Tone::Ok)),
            s("   ", Style::new()),
            s("[d] DENY", t.bold(Tone::Bad)),
            s(" ", Style::new()),
        ]
    }
}

/// `HOLD` – oder die Rückfrage, solange `y` erwartet wird.
fn hold_label(confirming: bool, t: &Theme) -> Span<'static> {
    if confirming {
        s(" APPROVE? ", t.chip(t.warn))
    } else {
        s(" HOLD ", t.bold(Tone::Warn))
    }
}

fn expiry(a: &ApprovalInfo, app: &App) -> String {
    let left = countdown(app.expires_in(a));
    if a.kind == "chat" {
        format!("expires in {left}")
    } else {
        format!("agent waits · auto-reject in {left}")
    }
}

fn action_required(f: &mut Frame, area: Rect, app: &App, t: &Theme) {
    let Some((a, confirming)) = pending(app) else {
        return;
    };
    if area.height <= 3 {
        action_line(f, area, app, t, a, confirming);
        return;
    }
    let boxed = if area.height >= 6 {
        let [head, rest, _] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(5),
            Constraint::Min(0),
        ])
        .areas(area);
        let title = branding::heading("ACTION REQUIRED", t.prefs.unicode);
        let count = format!("{:02} PENDING", app.approvals.len().max(1));
        split_row(
            f,
            head,
            Line::from(s(title, t.heading())),
            vec![s(count, t.bold(Tone::Warn))],
        );
        rest
    } else {
        area
    };
    let block = Block::new()
        .borders(Borders::ALL)
        .border_style(t.fg(t.warn).bg(t.raised))
        .style(t.elevated());
    let inner = block.inner(boxed);
    f.render_widget(block, boxed);
    let [first, second, third] = Layout::vertical([Constraint::Length(1); 3]).areas(inner);

    // Der Befehl ist das Wichtigste: Er bekommt die Zeile.
    let label = hold_label(confirming, t);
    let lead = label.width() + 2 + a.tool.chars().count() + 2;
    let room = (first.width as usize).saturating_sub(lead + 1);
    f.render_widget(
        Paragraph::new(Line::from(vec![
            label,
            s("  ", Style::new()),
            s(a.tool.clone(), t.tone(Tone::Muted)),
            s("  ", Style::new()),
            s(truncate(&a.preview, room), t.bold(Tone::Ink)),
        ])),
        first,
    );
    let clock = expiry(a, app);
    let rest = format!(
        " · {} · {}",
        who(a.client.as_deref(), a.session.as_deref()),
        a.reason
    );
    let used = 8 + a.rule.chars().count() + 3 + clock.chars().count();
    f.render_widget(
        Paragraph::new(Line::from(vec![
            s(format!("        {}", a.rule), t.tone(Tone::Muted)),
            s(" · ", t.tone(Tone::Dim)),
            s(clock, t.tone(Tone::Ink)),
            s(
                truncate(&rest, (second.width as usize).saturating_sub(used + 1)),
                t.tone(Tone::Muted),
            ),
        ])),
        second,
    );
    let more = app.approvals.len().saturating_sub(1);
    let note = if more > 0 && !confirming {
        format!("        +{more} more · press 3")
    } else {
        String::new()
    };
    split_row(
        f,
        third,
        Line::from(s(note, t.tone(Tone::Muted))),
        answer_keys(confirming, t),
    );
}

/// Niedriges Terminal: Rahmen und eine Zeile. Der Befehl bekommt zuerst
/// Platz, dann die Frist; Herkunft und Begründung stehen in Approvals.
fn action_line(
    f: &mut Frame,
    area: Rect,
    app: &App,
    t: &Theme,
    a: &ApprovalInfo,
    confirming: bool,
) {
    let block = Block::new()
        .borders(Borders::ALL)
        .border_style(t.fg(t.warn).bg(t.raised))
        .style(t.elevated());
    let inner = block.inner(area);
    f.render_widget(block, area);
    let keys: Vec<Span> = if confirming {
        vec![
            s("y", t.bold(Tone::Ok)),
            s(" yes, run it once  ", t.tone(Tone::Ink)),
            s("any other key", t.bold(Tone::Ink)),
            s(" cancel ", t.tone(Tone::Ink)),
        ]
    } else {
        vec![
            s("a", t.bold(Tone::Ok)),
            s(" approve  ", t.tone(Tone::Ink)),
            s("d", t.bold(Tone::Bad)),
            s(" deny ", t.tone(Tone::Ink)),
        ]
    };
    let label = hold_label(confirming, t);
    let lead = label.width() + 1 + a.tool.chars().count() + 2;
    let room = (inner.width as usize).saturating_sub(lead + width_of(&keys) as usize + 1);
    let preview_w = a.preview.chars().count().min(room);
    let clock = format!("  {}", expiry(a, app));
    let short = format!("  {}", countdown(app.expires_in(a)));
    let left_over = room.saturating_sub(preview_w);
    let clock = if clock.chars().count() <= left_over {
        clock
    } else if short.chars().count() <= left_over {
        short
    } else {
        String::new()
    };
    split_row(
        f,
        inner,
        Line::from(vec![
            label,
            s(" ", Style::new()),
            s(a.tool.clone(), t.tone(Tone::Muted)),
            s("  ", Style::new()),
            s(truncate(&a.preview, preview_w), t.bold(Tone::Ink)),
            s(clock, t.tone(Tone::Muted)),
        ]),
        keys,
    );
}

// ---------- Übersicht ----------

fn overview(f: &mut Frame, area: Rect, app: &App, t: &Theme, now: DateTime<Local>) {
    if remote_note(f, area, app, t) {
        return;
    }
    let rows = app.visible_sessions();
    // Große Ziffern nur, wo sie nichts kosten.
    let big = !t.compact()
        && t.prefs.unicode
        && Tier::of(area.width + 2) >= Tier::Standard
        && area.height >= 34;
    let cards_h = if big {
        5
    } else if t.compact() || area.height < 12 {
        2
    } else {
        3
    };
    let air = u16::from(!t.compact() && area.height >= 16);
    let rest = area.height.saturating_sub(cards_h + air);
    // Überschrift (1) + Spaltenkopf (1) + Zeilen; der Live-Strom behält
    // mindestens ein Drittel.
    let want = rows.len().max(1) as u16 + 2 + air;
    let most = rest.saturating_sub(rest / 3).max(4);
    let [cards, _, top, bottom] = Layout::vertical([
        Constraint::Length(cards_h),
        Constraint::Length(air),
        Constraint::Length(want.min(most)),
        Constraint::Min(0),
    ])
    .areas(area);
    metrics(f, cards, app, t, now, big);
    let [table, _] = Layout::vertical([Constraint::Min(0), Constraint::Length(air)]).areas(top);
    sessions_panel(f, table, app, t, &rows, now, false);
    live_stream(f, bottom, app, t, now);
}

/// Ziffern aus Halbblöcken, drei Zellen breit und drei hoch. Terminals
/// kennen keine Schriftgrößen – Größe entsteht aus Zellen.
fn big_glyph(c: char) -> Option<[&'static str; 3]> {
    Some(match c {
        '0' => ["█▀█", "█ █", "▀▀▀"],
        '1' => ["▀█ ", " █ ", "▀▀▀"],
        '2' => ["▀▀█", "█▀▀", "▀▀▀"],
        '3' => ["▀▀█", " ▀█", "▀▀▀"],
        '4' => ["█ █", "▀▀█", "  ▀"],
        '5' => ["█▀▀", "▀▀█", "▀▀▀"],
        '6' => ["█▀▀", "█▀█", "▀▀▀"],
        '7' => ["▀▀█", "  █", "  ▀"],
        '8' => ["█▀█", "█▀█", "▀▀▀"],
        '9' => ["█▀█", "▀▀█", "▀▀▀"],
        'k' => ["█ ▄", "█▀▄", "▀ ▀"],
        'M' => ["█▄█", "█ █", "▀ ▀"],
        '.' => [" ", " ", "▀"],
        _ => return None,
    })
}

/// Der Wert in großen Ziffern, falls er in `width` passt und nur aus
/// bekannten Zeichen besteht.
fn big_value(value: &str, width: usize) -> Option<[String; 3]> {
    let glyphs: Vec<[&str; 3]> = value.chars().map(big_glyph).collect::<Option<_>>()?;
    let rows = [0, 1, 2].map(|r| glyphs.iter().map(|g| g[r]).collect::<Vec<_>>().join(" "));
    (rows[0].chars().count() <= width).then_some(rows)
}

/// Eine Kennzahl: Beschriftung (lang, kurz), Wert mit „auffällig“, und die
/// Bedeutung, in deren Farbe der Streifen steht.
type Metric = (&'static str, &'static str, (String, bool), Option<Tone>);

/// Die Zähler der Übersicht als Karten: links ein Streifen in der Farbe
/// der Bedeutung, daneben Beschriftung und Wert. Der Streifen ist nie die
/// einzige Auskunft – die Beschriftung sagt, was gezählt wird.
fn metrics(f: &mut Frame, area: Rect, app: &App, t: &Theme, now: DateTime<Local>, big: bool) {
    let m = &app.model;
    let narrow = Tier::of(area.width + 2) == Tier::Minimal;
    let count = |n: usize| (n.to_string(), n > 0);
    let tokens = m.tokens_on(now.date_naive());
    // Beschriftung (lang, kurz), Wert, „auffällig“, Farbe des Streifens.
    let cards: [Metric; 6] = [
        ("REQUESTS", "REQUESTS", count(m.totals.requests), None),
        (
            "BLOCKED",
            "BLOCKED",
            count(m.totals.blocked),
            Some(Tone::Bad),
        ),
        ("HELD", "HELD", count(m.totals.held), Some(Tone::Warn)),
        (
            "FLAGGED",
            "FLAGGED",
            count(m.totals.flagged),
            Some(Tone::Warn),
        ),
        (
            "NEW FINDINGS",
            "FINDINGS",
            count(m.totals.findings),
            Some(t.masked()),
        ),
        (
            "TOKENS TODAY",
            "TOKENS",
            (human_count(tokens), tokens > 0),
            None,
        ),
    ];
    // Gleich breite Karten mit einer Spalte Abstand; die Reihe endet, wo
    // auch die Panels enden.
    let total = area.width.saturating_sub(1);
    let n = cards.len() as u16;
    let width = total.saturating_sub(n - 1) / n;
    let mut spare = total.saturating_sub(n - 1) % n;
    let mut x = area.x;
    for (long, short, (value, some), tone) in cards {
        let w = width + u16::from(spare > 0);
        spare = spare.saturating_sub(1);
        let card = Rect {
            x,
            width: w,
            ..area
        };
        x += w + 1;
        f.render_widget(Block::new().style(t.panel()), card);
        let stripe = match tone {
            Some(tone) if some => t.tone(tone),
            _ => t.fg(t.line),
        };
        let inner = (w as usize).saturating_sub(2);
        let label = if narrow { short } else { long };
        // Der Wert ist die Hauptsache: Tinte. Eine Null tritt zurück.
        let ink = if some || tone.is_none() {
            t.bold(Tone::Ink)
        } else {
            t.bold(Tone::Dim)
        };
        let mut lines: Vec<Line> = Vec::new();
        let row = |text: String, style: Style| {
            Line::from(vec![
                s("▌", stripe),
                s(" ", Style::new()),
                s(fit(&text, inner), style),
            ])
        };
        lines.push(row(label.to_owned(), t.tone(Tone::Muted)));
        match big.then(|| big_value(&value, inner)).flatten() {
            Some(rows) => lines.extend(rows.into_iter().map(|r| row(r, ink))),
            None => lines.push(row(value, ink)),
        }
        while lines.len() < area.height as usize {
            lines.push(row(String::new(), Style::new()));
        }
        f.render_widget(Paragraph::new(lines), card);
    }
}

// ---------- Freigaben ----------

/// Eine Zeile der Karte mit ihrem Rang: 0 bleibt immer, höhere Ränge
/// weichen zuerst, wenn die Karte nicht ganz hinpasst.
struct CardRow {
    rank: u8,
    line: Line<'static>,
}

fn approvals(f: &mut Frame, area: Rect, app: &App, t: &Theme, now: DateTime<Local>) {
    let inner = open_panel(
        f,
        area,
        &branding::heading("ACTION REQUIRED", t.prefs.unicode),
        format!(
            "{:02} PENDING · {} answered",
            app.approvals.len(),
            app.model.answers.len()
        ),
        t,
    );
    let intro = "Calls hedge is holding until a person answers. An answer binds to the exact call, is signed into the witness and works once.";
    // Die Erklärung weicht zuerst, wenn die Karte den Platz braucht.
    let intro = if inner.height >= 24 {
        wrap(intro, (inner.width as usize).saturating_sub(2), 2)
    } else {
        Vec::new()
    };
    let intro_h = if intro.is_empty() {
        0
    } else {
        intro.len() as u16 + 1
    };
    let full: u16 = if t.compact() { 10 } else { 12 };
    // Karten für so viele Anfragen, wie Platz ist; die Historie behält ein Drittel.
    let room = inner.height.saturating_sub(intro_h);
    let most = room.saturating_sub(room / 3).max(5);
    let card_h = full.min(most);
    let shown = ((most / card_h).max(1) as usize).min(app.approvals.len().max(1));
    let cards_h = if app.approvals.is_empty() {
        2
    } else {
        shown as u16 * card_h
    };
    let [text, cards, answered] = Layout::vertical([
        Constraint::Length(intro_h),
        Constraint::Length(cards_h),
        Constraint::Min(0),
    ])
    .areas(inner);
    f.render_widget(
        Paragraph::new(
            intro
                .into_iter()
                .map(|x| Line::from(s(format!(" {x}"), t.tone(Tone::Muted))))
                .collect::<Vec<_>>(),
        ),
        text,
    );

    if app.approvals.is_empty() {
        f.render_widget(Paragraph::new(nothing_waiting(app, t)), cards);
    } else {
        let first = app.sel_approval.saturating_sub(shown - 1);
        let slots = Layout::vertical(vec![Constraint::Length(card_h); shown]).split(cards);
        for (slot, (i, a)) in slots
            .iter()
            .zip(app.approvals.iter().enumerate().skip(first))
        {
            approval_card(f, *slot, a, app, t, i == app.sel_approval, now);
        }
    }

    let mut lines = vec![Line::from(s(
        format!(" {}", branding::heading("ANSWERED", t.prefs.unicode)),
        t.heading(),
    ))];
    lines.extend(answered_lines(
        app,
        t,
        now,
        answered.width as usize,
        answered.height.saturating_sub(1) as usize,
    ));
    f.render_widget(Paragraph::new(lines), answered);
}

fn approval_card(
    f: &mut Frame,
    area: Rect,
    a: &ApprovalInfo,
    app: &App,
    t: &Theme,
    selected: bool,
    now: DateTime<Local>,
) {
    // Die gewählte Karte trägt den Amber-Rand: auf sie wirken a und d.
    let edge = if selected { t.warn } else { t.line };
    let block = Block::new()
        .borders(Borders::ALL)
        .border_style(t.fg(edge).bg(t.raised))
        .style(t.elevated());
    let inner = block.inner(area);
    f.render_widget(block, area);
    let width = inner.width as usize;
    let confirming = selected && matches!(&app.mode, Mode::Confirm(c) if c.id == a.id);

    let left = app.expires_in(a);
    let until = (now + chrono::Duration::seconds(left as i64)).format("%H:%M:%S");
    let how = if a.kind == "chat" {
        "asked in the agent session"
    } else {
        "the agent is waiting"
    };
    let field = |rank: u8, key: &str, value: Vec<Span<'static>>| {
        let mut spans = vec![s(format!(" {}", fit(key, 11)), t.tone(Tone::Muted))];
        spans.extend(value);
        CardRow {
            rank,
            line: Line::from(spans),
        }
    };
    let ink = |text: String| {
        vec![s(
            truncate(&text, width.saturating_sub(13)),
            t.tone(Tone::Ink),
        )]
    };
    let blank = || CardRow {
        rank: 6,
        line: Line::from(""),
    };
    let mut expires = format!("{until} (in {}) · {how}", countdown(left));
    if a.kind == "chat" {
        expires.push_str(&format!(" · or reply `approve {}` there", a.id));
    }
    let rows = vec![
        CardRow {
            rank: 0,
            line: Line::from(vec![
                hold_label(confirming, t),
                s("  ", Style::new()),
                s(a.tool.clone(), t.tone(Tone::Muted)),
            ]),
        },
        CardRow {
            rank: 0,
            line: Line::from(s(
                format!(" {}", truncate(&a.preview, width.saturating_sub(2))),
                t.bold(Tone::Ink),
            )),
        },
        blank(),
        field(2, "Rule", ink(a.rule.clone())),
        field(
            4,
            "Session",
            ink(format!(
                "{} · {} · asked {}",
                who(a.client.as_deref(), a.session.as_deref()),
                a.model.as_deref().unwrap_or("–"),
                when(&a.created, now)
            )),
        ),
        field(1, "Expires", ink(expires)),
        field(3, "Reason", ink(a.reason.clone())),
        field(
            5,
            "Approval",
            vec![
                s(format!("{} · ", a.id), t.tone(Tone::Ink)),
                s(format!("hedge approve {}", a.id), t.command()),
                s(" · ", t.tone(Tone::Dim)),
                s(format!("hedge deny {}", a.id), t.command()),
            ],
        ),
        blank(),
    ];
    // Die Zeile mit den Tasten steht immer da: Sie ist die Antwort.
    let keep = (inner.height as usize).saturating_sub(1);
    let mut cut = 6;
    while rows.iter().filter(|r| r.rank <= cut).count() > keep && cut > 0 {
        cut -= 1;
    }
    let lines: Vec<Line> = rows
        .into_iter()
        .filter(|r| r.rank <= cut)
        .map(|r| r.line)
        .take(keep)
        .collect();
    let [body, keys] = Layout::vertical([Constraint::Min(0), Constraint::Length(1)]).areas(inner);
    f.render_widget(Paragraph::new(lines), body);

    if !selected {
        f.render_widget(
            Paragraph::new(Line::from(s(" ↑↓ select to answer", t.tone(Tone::Dim)))),
            keys,
        );
        return;
    }
    // Approve links, Deny rechts – gleich fett, gleich groß.
    let pair = answer_keys(confirming, t);
    let (yes, no) = (pair[0].clone(), pair[2].clone());
    split_row(
        f,
        keys,
        Line::from(vec![s(" ", Style::new()), yes]),
        vec![no, s(" ", Style::new())],
    );
}
