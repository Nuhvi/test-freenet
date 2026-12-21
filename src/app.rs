//! Top-level gateway query orchestration and outcome reporting.

use crate::cli::{self, Invocation, RequestMode};
use crate::config::Gateway;
use crate::gateway::query::query_gateway;
use crate::log::{configure, set_gateway_label};
use crate::output::emit_state;
use crate::query::QueryResult;
use crate::term;
use crate::transport::BoxError;
use crate::vlog;

pub fn run() -> Result<(), BoxError> {
    let Some(Invocation {
        verbose,
        raw,
        max_bytes,
        contract,
        gateways,
        connect_mode,
        dial_acceptor,
        mode,
        query_options,
    }) = cli::parse()?
    else {
        return Ok(());
    };
    configure(verbose, raw, max_bytes);

    let multi = gateways.len() > 1;
    let mut outcomes: Vec<(Gateway, Result<QueryResult, String>)> = Vec::new();
    for gw in &gateways {
        set_gateway_label(&gw.label);
        if connect_mode {
            if let RequestMode::Connect { desired_location } = &mode {
                match desired_location {
                    Some(d) => vlog!("* CONNECT desired_location={d}"),
                    None => vlog!("* CONNECT desired_location=self (from observed address)"),
                }
            }
            if let Some(ref s) = contract {
                vlog!("* target argument: {s}");
            } else {
                vlog!("* CONNECT with random target location");
            }
        } else if let Some(ref s) = contract {
            vlog!("* querying contract: {s}");
        } else {
            vlog!("* querying random contract (pass a base58 contract id arg to query a real one)");
        }
        let res = query_gateway(gw, &mode, query_options).map_err(|e| e.to_string());
        let dial_succeeded = matches!(res.as_ref().ok().and_then(|r| r.dial.as_ref()), Some(Ok(_)));
        outcomes.push((gw.clone(), res));
        if connect_mode && dial_acceptor && dial_succeeded {
            break;
        }
    }

    if connect_mode {
        if !multi {
            set_gateway_label(&gateways[0].label);
            return match &outcomes[0].1 {
                Ok(r) => {
                    if r.connect_status.is_none() {
                        eprintln!("{}", term::error("no CONNECT response"));
                        std::process::exit(1);
                    }
                    if dial_acceptor {
                        match &r.dial {
                            Some(Ok(_)) => {}
                            Some(Err(e)) => {
                                eprintln!("{}", term::error(format!("direct dial failed: {e}")));
                                std::process::exit(1);
                            }
                            None => {
                                eprintln!("{}", term::error("no acceptor to dial"));
                                std::process::exit(1);
                            }
                        }
                    }
                    Ok(())
                }
                Err(e) => {
                    eprintln!("{}", term::error(e));
                    if e.contains("timed out") {
                        std::process::exit(2);
                    }
                    std::process::exit(1);
                }
            };
        }
        set_gateway_label("");
        for (gw, res) in &outcomes {
            match res {
                Ok(r) => {
                    let dial_text = if dial_acceptor {
                        match &r.dial {
                            Some(Ok(info)) => format!(
                                " dial={} via={} peer={} pong={}",
                                term::status("connected"),
                                info.via,
                                info.remote_addr,
                                info.pong
                            ),
                            Some(Err(e)) => {
                                format!(" dial={}:{e}", term::status("failed"))
                            }
                            None => format!(" dial={}", term::status("not-attempted")),
                        }
                    } else {
                        String::new()
                    };
                    let status = r.connect_status.unwrap_or("no-response");
                    eprintln!(
                        "{}",
                        term::labeled(
                            &gw.label,
                            format_args!(
                                "endpoint={} status=connect-{}{}",
                                r.endpoint.as_deref().unwrap_or(&gw.host),
                                term::status(status),
                                dial_text
                            )
                        )
                    );
                }
                Err(e) => eprintln!(
                    "{}",
                    term::labeled(
                        &gw.label,
                        format_args!("endpoint={} {}", gw.host, term::error(e))
                    )
                ),
            }
        }
        let any_ok = outcomes.iter().any(|(_, res)| match res {
            Ok(r) => {
                if dial_acceptor {
                    matches!(r.dial, Some(Ok(_)))
                } else {
                    r.connect_status.is_some()
                }
            }
            _ => false,
        });
        return if any_ok {
            Ok(())
        } else {
            std::process::exit(1);
        };
    }

    if !multi {
        set_gateway_label(&gateways[0].label);
        return match &outcomes[0].1 {
            Ok(r) if r.aborted => {
                eprintln!(
                    "{}",
                    term::error(format!(
                        "request aborted by network tx={}",
                        r.key.as_deref().unwrap_or("?")
                    ))
                );
                std::process::exit(1);
            }
            Ok(r) if r.not_found => {
                let shown = contract.clone().unwrap_or_else(|| match &mode {
                    RequestMode::Get { instance_id } => hex::encode(instance_id),
                    RequestMode::Connect { desired_location } => desired_location
                        .map(|d| d.to_string())
                        .unwrap_or_else(|| "self".into()),
                });
                eprintln!("{}", term::not_found(shown));
                std::process::exit(1);
            }
            Ok(r) => {
                if let Some(state) = &r.state {
                    emit_state(state);
                }
                Ok(())
            }
            Err(e) => {
                eprintln!("{}", term::error(e));
                if e.contains("timed out") {
                    std::process::exit(2);
                }
                std::process::exit(1);
            }
        };
    }

    set_gateway_label("");
    for (gw, res) in &outcomes {
        match res {
            Ok(r) => {
                let status = if r.aborted {
                    "aborted"
                } else if r.not_found {
                    "not-found"
                } else if r.found {
                    "found"
                } else {
                    "no-response"
                };
                let bytes = r.state.as_ref().map(|s| s.len()).unwrap_or(0);
                let digest = r
                    .state
                    .as_ref()
                    .map(|s| hex::encode(&blake3::hash(s).as_bytes()[..8]))
                    .unwrap_or_else(|| "-".into());
                let hops = r.hops.map(|h| h.to_string()).unwrap_or_else(|| "?".into());
                eprintln!(
                    "{}",
                    term::labeled(
                        &gw.label,
                        format_args!(
                            "endpoint={} status={} hops={} bytes={} digest={}",
                            r.endpoint.as_deref().unwrap_or(&gw.host),
                            term::status(status),
                            hops,
                            bytes,
                            digest
                        )
                    )
                );
            }
            Err(e) => eprintln!(
                "{}",
                term::labeled(
                    &gw.label,
                    format_args!("endpoint={} {}", gw.host, term::error(e))
                )
            ),
        }
    }

    let mut all_agree = true;
    let mut first_state: Option<&[u8]> = None;
    let mut mismatch = false;
    for (_, res) in &outcomes {
        match res {
            Ok(r) if r.found && r.state.is_some() => {
                let state = r.state.as_deref().unwrap();
                match first_state {
                    None => first_state = Some(state),
                    Some(prev) if prev != state => mismatch = true,
                    _ => {}
                }
            }
            _ => all_agree = false,
        }
    }
    if mismatch {
        eprintln!("{}", term::error("gateways returned different state"));
        all_agree = false;
    }
    if let Some(state) = first_state {
        emit_state(state);
    }
    if all_agree {
        Ok(())
    } else {
        std::process::exit(1);
    }
}
