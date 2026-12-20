//! Tiny ANSI styling helpers for stderr diagnostics.
//!
//! Colors are emitted only when stderr is a terminal, or when
//! `CLICOLOR_FORCE` is set (and `NO_COLOR` is not set).

use std::io::IsTerminal;
use std::sync::OnceLock;

pub fn color_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
        if no_color {
            return false;
        }
        let force = std::env::var_os("CLICOLOR_FORCE").is_some_and(|v| v != "0");
        force || std::io::stderr().is_terminal()
    })
}

pub fn paint(code: &str, text: impl AsRef<str>) -> String {
    if color_enabled() {
        format!("\x1b[{}m{}\x1b[0m", code, text.as_ref())
    } else {
        text.as_ref().to_owned()
    }
}

pub fn dim(text: impl AsRef<str>) -> String {
    paint("2", text)
}

pub fn bold(text: impl AsRef<str>) -> String {
    paint("1", text)
}

pub fn red(text: impl AsRef<str>) -> String {
    paint("1;31", text)
}

pub fn green(text: impl AsRef<str>) -> String {
    paint("1;32", text)
}

pub fn yellow(text: impl AsRef<str>) -> String {
    paint("1;33", text)
}

pub fn blue(text: impl AsRef<str>) -> String {
    paint("1;34", text)
}

pub fn cyan(text: impl AsRef<str>) -> String {
    paint("1;36", text)
}

fn style_body(body: &str) -> String {
    if !color_enabled() {
        return body.to_owned();
    }
    if let Some(rest) = body.strip_prefix('>') {
        return format!("{}{}", green(">"), rest);
    }
    if let Some(rest) = body.strip_prefix('<') {
        return format!("{}{}", blue("<"), rest);
    }
    if let Some(rest) = body.strip_prefix('*') {
        return format!("{}{}", dim("*"), rest);
    }
    if body.starts_with("...") {
        return dim(body);
    }
    body.to_owned()
}

/// Format a stderr diagnostic line like `[gw1] > ...`, coloring the label and
/// the leading direction marker.
pub fn labeled(label: &str, args: std::fmt::Arguments<'_>) -> String {
    let body = args.to_string();
    let body = style_body(&body);
    if label.is_empty() {
        body
    } else {
        format!("{} {}", cyan(format!("[{label}]")), body)
    }
}

pub fn error(msg: impl AsRef<str>) -> String {
    red(format!("error: {}", msg.as_ref()))
}

pub fn not_found(msg: impl AsRef<str>) -> String {
    yellow(format!("not found: {}", msg.as_ref()))
}

pub fn status(value: &str) -> String {
    match value {
        "found" | "response" | "connected" | "ok" => green(value),
        "not-found" | "rejected" | "aborted" | "no-response" | "not-attempted" => yellow(value),
        "connect-failed" | "failed" => red(value),
        _ => value.to_owned(),
    }
}
