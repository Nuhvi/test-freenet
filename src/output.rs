//! State output formatting (text preview, hexdump, or raw bytes).

use crate::log::{max_bytes, raw, verbose};
use crate::term;

pub(crate) fn emit_state(bytes: &[u8]) {
    if verbose() {
        let preview: String = bytes.iter().take(120).map(|b| format!("{b:02x}")).collect();
        let suffix = if bytes.len() > 120 { "..." } else { "" };
        crate::vlog!("< state_preview: {preview}{suffix}");
    }

    use std::io::Write;
    let mut out = std::io::stdout().lock();

    if raw() {
        let _ = out.write_all(bytes);
        return;
    }

    let max = max_bytes();
    let truncated = bytes.len() > max;
    let slice = if truncated { &bytes[..max] } else { bytes };

    if std::str::from_utf8(bytes).is_ok() {
        // Text: print as-is (up to limit).
        let _ = out.write_all(slice);
        if truncated || !slice.ends_with(b"\n") {
            let _ = out.write_all(b"\n");
        }
        drop(out);
        if truncated {
            eprintln!(
                "{}",
                term::dim(format!(
                    "... ({} bytes total, truncated to {max}; use --raw or --max-bytes N)",
                    bytes.len()
                ))
            );
        }
    } else {
        // Binary: don't dump raw bytes to terminal by default; show a safe hexdump preview.
        let _ = writeln!(out, "[binary state: {} bytes]", bytes.len());
        let show = slice.len().min(256);
        for (i, chunk) in bytes[..show].chunks(16).enumerate() {
            let _ = write!(out, "{:08x}  ", i * 16);
            for (j, b) in chunk.iter().enumerate() {
                let _ = write!(out, "{b:02x} ");
                if j == 7 {
                    let _ = write!(out, " ");
                }
            }
            for j in chunk.len()..16 {
                let _ = write!(out, "   ");
                if j == 7 {
                    let _ = write!(out, " ");
                }
            }
            let _ = write!(out, " |");
            for b in chunk {
                let c = if *b >= 0x20 && *b <= 0x7e {
                    *b as char
                } else {
                    '.'
                };
                let _ = write!(out, "{c}");
            }
            let _ = writeln!(out, "|");
        }
        drop(out);
        if bytes.len() > show {
            eprintln!(
                "{}",
                term::dim(format!(
                    "... ({} bytes total; use --raw to dump full bytes, or --max-bytes N for a larger preview)",
                    bytes.len()
                ))
            );
        }
    }
}
