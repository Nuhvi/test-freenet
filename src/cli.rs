//! Command-line parsing and probe mode resolution.

use std::time::Duration;

use crate::config::{
    DEFAULT_DIAL_ATTEMPTS, DEFAULT_DIAL_INTERVAL, DEFAULT_DIAL_TIMEOUT, DEFAULT_ROUND_DELAY,
    DEFAULT_ROUNDS, DialOptions, Gateway, QueryOptions, default_gateways, parse_gateway_arg,
};
use crate::ring::location::location_from_bytes;
use crate::transport::{BoxError, getrandom};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Get,
    Connect,
}

pub enum RequestMode {
    Get { instance_id: [u8; 32] },
    Connect { desired_location: Option<f64> },
}

pub struct Invocation {
    pub verbose: bool,
    pub raw: bool,
    pub max_bytes: usize,
    pub contract: Option<String>,
    pub gateways: Vec<Gateway>,
    pub connect_mode: bool,
    pub dial_acceptor: bool,
    pub mode: RequestMode,
    pub query_options: QueryOptions,
}

fn print_help() {
    println!("Usage:");
    println!("  test-freenet [options] [<contract-id-base58>]                     # default: GET");
    println!(
        "  test-freenet get [options] [<contract-id-base58>]                 # GET contract state"
    );
    println!(
        "  test-freenet connect [options] [<contract-id-base58|location|self>] # CONNECT probe"
    );
    println!(
        "  test-freenet node [options]                                  # experimental UDP node"
    );
    println!(
        "  test-freenet node get [options] <contract-id-base58>         # GET through running node"
    );
    println!(
        "  test-freenet node status|connections|ring|peers|events ...   # inspect running node"
    );
    println!();
    println!(
        "Fetches a contract's state from Freenet gateways over UDP (no websocket),\n\
         or sends a CONNECT join request and prints the returned messages.\n\
         By default queries all known public gateways and compares GET state."
    );
    println!();
    println!("Options:");
    println!("  -v, --verbose      Show handshake/request/response details on stderr");
    println!("      --raw          Write full raw state bytes to stdout");
    println!("      --max-bytes N  Max bytes to output (default: 1024, ignored with --raw)");
    println!("      --gateway H:P,K  Query this gateway (HOST:PORT,PUBKEYHEX); repeatable");
    println!("      --htl N        Hops-to-live (default: 10; TTL for connect)");
    println!("      --timeout SECS Per-gateway wait deadline (default: 15)");
    println!("      --dial         After CONNECT Response, dial the acceptor directly");
    println!("      --dial-timeout SECS      Per-acceptor direct dial deadline (default: 3)");
    println!(
        "      --dial-interval-ms N     Intro retry interval during direct dial (default: 200)"
    );
    println!(
        "      --dial-attempts N        Max acceptors to dial per gateway transaction (default: 3)"
    );
    println!(
        "      --rounds N               CONNECT transactions per gateway when dialing fails (default: 2)"
    );
    println!("      --round-delay-ms N       Pause between failed CONNECT rounds (default: 500)");
    println!();
    println!(
        "For connect, the positional argument can be a contract id (location derived\n\
         from it), an explicit location in [0, 1], 'self' (location from\n\
         the gateway-observed source address), or omitted for a random location."
    );
}

pub fn parse() -> Result<Option<Invocation>, BoxError> {
    let mut verbose = false;
    let mut raw = false;
    let mut command: Option<Command> = None;
    let mut dial_acceptor = false;
    let mut max_bytes: usize = 1024;
    let mut contract: Option<String> = None;
    let mut gateways: Vec<Gateway> = Vec::new();
    let mut htl: usize = 10;
    let mut timeout_secs: u64 = 15;
    let mut dial_timeout = DEFAULT_DIAL_TIMEOUT;
    let mut dial_interval = DEFAULT_DIAL_INTERVAL;
    let mut dial_attempts = DEFAULT_DIAL_ATTEMPTS;
    let mut rounds = DEFAULT_ROUNDS;
    let mut round_delay = DEFAULT_ROUND_DELAY;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-v" | "--verbose" => verbose = true,
            "--raw" => raw = true,
            "--dial" => dial_acceptor = true,
            "--max-bytes" => {
                let v = args.next().ok_or("--max-bytes requires a value")?;
                max_bytes = v.parse().map_err(|_| format!("invalid --max-bytes: {v}"))?;
            }
            "--gateway" => {
                let v = args
                    .next()
                    .ok_or("--gateway requires HOST:PORT,PUBKEYHEX")?;
                gateways.push(parse_gateway_arg(&v)?);
            }
            "--htl" => {
                let v = args.next().ok_or("--htl requires a value")?;
                htl = v.parse().map_err(|_| format!("invalid --htl: {v}"))?;
            }
            "--timeout" => {
                let v = args.next().ok_or("--timeout requires seconds")?;
                timeout_secs = v.parse().map_err(|_| format!("invalid --timeout: {v}"))?;
                if timeout_secs == 0 {
                    return Err("--timeout must be >= 1".into());
                }
            }
            "--dial-timeout" => {
                let v = args.next().ok_or("--dial-timeout requires seconds")?;
                let secs: f64 = v
                    .parse()
                    .map_err(|_| format!("invalid --dial-timeout: {v}"))?;
                if !secs.is_finite() || secs <= 0.0 {
                    return Err("--dial-timeout must be > 0".into());
                }
                dial_timeout = Duration::from_secs_f64(secs);
            }
            "--dial-interval-ms" => {
                let v = args
                    .next()
                    .ok_or("--dial-interval-ms requires milliseconds")?;
                let ms: u64 = v
                    .parse()
                    .map_err(|_| format!("invalid --dial-interval-ms: {v}"))?;
                if ms == 0 {
                    return Err("--dial-interval-ms must be >= 1".into());
                }
                dial_interval = Duration::from_millis(ms);
            }
            "--dial-attempts" => {
                let v = args.next().ok_or("--dial-attempts requires a number")?;
                let n: usize = v
                    .parse()
                    .map_err(|_| format!("invalid --dial-attempts: {v}"))?;
                if n == 0 {
                    return Err("--dial-attempts must be >= 1".into());
                }
                dial_attempts = n;
            }
            "--rounds" => {
                let v = args.next().ok_or("--rounds requires a number")?;
                let n: usize = v.parse().map_err(|_| format!("invalid --rounds: {v}"))?;
                if n == 0 {
                    return Err("--rounds must be >= 1".into());
                }
                rounds = n;
            }
            "--round-delay-ms" => {
                let v = args
                    .next()
                    .ok_or("--round-delay-ms requires milliseconds")?;
                let ms: u64 = v
                    .parse()
                    .map_err(|_| format!("invalid --round-delay-ms: {v}"))?;
                round_delay = Duration::from_millis(ms);
            }
            "-h" | "--help" => {
                print_help();
                return Ok(None);
            }
            s if s.starts_with('-') => return Err(format!("unknown option: {s}").into()),
            s => {
                if command.is_none() && contract.is_none() && (s == "get" || s == "connect") {
                    command = Some(if s == "get" {
                        Command::Get
                    } else {
                        Command::Connect
                    });
                } else if contract.is_some() {
                    return Err("only one contract id / location argument expected".into());
                } else {
                    contract = Some(s.to_string());
                }
            }
        }
    }

    if gateways.is_empty() {
        gateways = default_gateways();
    }

    let connect_mode = matches!(command.unwrap_or(Command::Get), Command::Connect);
    if dial_acceptor && !connect_mode {
        return Err("--dial requires the connect command".into());
    }
    let mode = if connect_mode {
        let desired_location = match &contract {
            Some(s) if s == "self" => None,
            Some(s) => match bs58_decode(s) {
                Ok(bytes) if bytes.len() == 32 => Some(location_from_bytes(&bytes)),
                _ => match s.parse::<f64>() {
                    Ok(v) if v.is_finite() && (0.0..=1.0).contains(&v) => {
                        Some(if v == 0.0 { 0.0 } else { v })
                    }
                    _ => {
                        return Err(format!(
                            "connect expects a 32-byte base58 contract id, a location in [0, 1], or 'self', got {s:?}"
                        )
                        .into())
                    }
                },
            },
            None => {
                let mut b = [0u8; 32];
                getrandom(&mut b);
                Some(location_from_bytes(&b))
            }
        };
        RequestMode::Connect { desired_location }
    } else {
        let instance_id: [u8; 32] = if let Some(ref s) = contract {
            let bytes = bs58_decode(s)?;
            bytes
                .as_slice()
                .try_into()
                .map_err(|_| format!("contract id must decode to 32 bytes, got {}", bytes.len()))?
        } else {
            let mut b = [0u8; 32];
            getrandom(&mut b);
            b
        };
        RequestMode::Get { instance_id }
    };

    let query_options = QueryOptions {
        htl,
        timeout_secs,
        dial: dial_acceptor.then_some(DialOptions {
            timeout: dial_timeout,
            interval: dial_interval,
            attempts: dial_attempts,
            rounds,
            round_delay,
        }),
    };

    Ok(Some(Invocation {
        verbose,
        raw,
        max_bytes,
        contract,
        gateways,
        connect_mode,
        dial_acceptor,
        mode,
        query_options,
    }))
}

pub(crate) fn bs58_decode(s: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut result: Vec<u8> = vec![0];
    for c in s.bytes() {
        let mut val = ALPHABET
            .iter()
            .position(|&x| x == c)
            .ok_or_else(|| format!("invalid base58 char: {}", c as char))?
            as u32;
        for byte in result.iter_mut() {
            val += (*byte as u32) * 58;
            *byte = (val & 0xff) as u8;
            val >>= 8;
        }
        while val > 0 {
            result.push((val & 0xff) as u8);
            val >>= 8;
        }
    }
    for c in s.bytes() {
        if c == b'1' {
            result.push(0);
        } else {
            break;
        }
    }
    result.reverse();
    Ok(result)
}
