use std::ffi::OsString;
use std::path::PathBuf;

pub const USAGE: &str = "\
DNSRivet — lightweight encrypted DNS forwarding daemon for macOS (DoH/DoH3/DoT/DoQ)

USAGE:
    dnsrivet <command> [options]

COMMANDS:
    run          Run the proxy in the foreground
    start        Install + start the launchd service, take over system DNS
    stop         Stop the service and restore system DNS
    restart      Restart the service, optionally installing a new config
    status       Show service and DNS health
    stats        Show live daemon telemetry (cache, upstreams, routes)
    cache flush  Flush the running daemon's DNS cache
    doctor       Inspect macOS DNS and probe each upstream (installed config or -c PATH)
    uninstall    Remove the service and restore system DNS
    config init  Write a TOML config from command-line options
    config check Validate a TOML config without starting the proxy
    config explain DOMAIN  Preview DNS routing without sending a query
    version      Print version

OPTIONS:
    -c, --config <PATH>       Config file (default: ./dnsrivet.toml, then
                              /Library/Application Support/DNSRivet/config.toml)
    -v, --verbose             Debug logging for foreground mode
        --control-socket <P>  Enable local Unix control socket in `run` mode
        --socket <PATH>       Control socket path for stats / cache flush
        --json                JSON output for `stats`
    -h, --help                Show this help

QUICK CONFIG OPTIONS (run, start, restart, config init):
        --listen <IP:PORT>    Listener; repeat for multiple listeners
        --upstream <SPEC>     Upstream as TYPE=ENDPOINT; repeat for failover
                              TYPE: doh, doh3, dot, doq, legacy
        --split-dns <RULE>    Route suffix as SUFFIX=TARGET; repeat for multiple
        --timeout <MS>        Timeout for each quick-config upstream (default: 5000)
        --cache-size <COUNT>  Enable a cache with this capacity (default: 4096)
        --no-cache            Disable the cache

CONFIG INIT OPTIONS:
    -o, --output <PATH>       Destination (default: ./dnsrivet.toml)
        --force               Replace an existing destination";

#[derive(Debug, Default, PartialEq, Eq)]
pub struct QuickArgs {
    pub listeners: Vec<String>,
    pub upstreams: Vec<String>,
    pub split_dns: Vec<String>,
    pub timeout_ms: Option<u64>,
    pub cache_size: Option<usize>,
    pub no_cache: bool,
}

impl QuickArgs {
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }
}

pub enum Command {
    Run {
        config: Option<PathBuf>,
        verbose: bool,
        control_socket: Option<PathBuf>,
        quick: QuickArgs,
    },
    Start {
        config: Option<PathBuf>,
        quick: QuickArgs,
    },
    Stop,
    Restart {
        config: Option<PathBuf>,
        quick: QuickArgs,
    },
    Status,
    Stats {
        socket: Option<PathBuf>,
        json: bool,
    },
    CacheFlush {
        socket: Option<PathBuf>,
    },
    Doctor {
        config: Option<PathBuf>,
    },
    Uninstall,
    ConfigInit {
        output: PathBuf,
        force: bool,
        quick: QuickArgs,
    },
    ConfigExplain {
        config: Option<PathBuf>,
        domain: String,
    },
    ConfigCheck {
        config: Option<PathBuf>,
    },
    Version,
    Help,
}

pub fn parse() -> Result<Command, lexopt::Error> {
    parse_args(std::env::args_os().skip(1))
}

fn parse_args<I>(args: I) -> Result<Command, lexopt::Error>
where
    I: IntoIterator,
    I::Item: Into<OsString>,
{
    use lexopt::prelude::*;

    let mut parser = lexopt::Parser::from_args(args);
    let mut positionals = Vec::new();
    let mut config: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut socket: Option<PathBuf> = None;
    let mut control_socket: Option<PathBuf> = None;
    let mut verbose = false;
    let mut force = false;
    let mut json = false;
    let mut quick = QuickArgs::default();

    while let Some(arg) = parser.next()? {
        match arg {
            Value(value) => positionals.push(value.string()?),
            Short('c') | Long("config") => config = Some(PathBuf::from(parser.value()?)),
            Short('o') | Long("output") => output = Some(PathBuf::from(parser.value()?)),
            Long("socket") => socket = Some(PathBuf::from(parser.value()?)),
            Long("control-socket") => control_socket = Some(PathBuf::from(parser.value()?)),
            Short('v') | Long("verbose") => verbose = true,
            Short('h') | Long("help") => return Ok(Command::Help),
            Long("listen") => quick.listeners.push(parser.value()?.string()?),
            Long("upstream") => quick.upstreams.push(parser.value()?.string()?),
            Long("split-dns") => quick.split_dns.push(parser.value()?.string()?),
            Long("timeout") => {
                quick.timeout_ms = Some(parse_number(parser.value()?.string()?, "timeout")?)
            }
            Long("cache-size") => {
                quick.cache_size = Some(parse_number(parser.value()?.string()?, "cache-size")?)
            }
            Long("no-cache") => quick.no_cache = true,
            Long("force") => force = true,
            Long("json") => json = true,
            _ => return Err(arg.unexpected()),
        }
    }

    let command = positionals.first().map(String::as_str);
    let action = positionals.get(1).map(String::as_str);
    if positionals.len() > 2
        && !(command == Some("config") && action == Some("explain") && positionals.len() == 3)
    {
        return Err(custom("too many command arguments"));
    }

    let no_options = |command| {
        if config.is_some()
            || output.is_some()
            || socket.is_some()
            || control_socket.is_some()
            || verbose
            || force
            || json
            || !quick.is_empty()
        {
            Err(custom("this command does not accept options"))
        } else {
            Ok(command)
        }
    };
    let check_options = |name: &str| {
        if output.is_some() || force || socket.is_some() || json {
            return Err(custom(&format!(
                "{name} does not accept --output, --force, --socket, or --json"
            )));
        }
        if (verbose || control_socket.is_some()) && name != "run" {
            return Err(custom(&format!(
                "{name} does not accept --verbose or --control-socket"
            )));
        }
        Ok(())
    };
    let check_control_options = |name: &str, allow_json: bool| {
        if config.is_some()
            || output.is_some()
            || control_socket.is_some()
            || verbose
            || force
            || !quick.is_empty()
            || (json && !allow_json)
        {
            return Err(custom(&format!(
                "{name} only accepts --socket{}",
                if allow_json { " and --json" } else { "" }
            )));
        }
        Ok(())
    };

    match (command, action) {
        (None, None) => no_options(Command::Help),
        (Some(name @ ("run" | "start" | "restart")), None) => {
            check_options(name)?;
            if config.is_some() && !quick.is_empty() {
                return Err(custom(
                    "--config cannot be combined with quick-config options",
                ));
            }
            require_upstream_if_quick(&quick)?;
            Ok(match name {
                "run" => Command::Run {
                    config,
                    verbose,
                    control_socket,
                    quick,
                },
                "start" => Command::Start { config, quick },
                "restart" => Command::Restart { config, quick },
                _ => unreachable!(),
            })
        }
        (Some("stats"), None) => {
            check_control_options("stats", true)?;
            Ok(Command::Stats { socket, json })
        }
        (Some("cache"), Some("flush")) => {
            check_control_options("cache flush", false)?;
            Ok(Command::CacheFlush { socket })
        }
        (Some("cache"), None) => Err(custom("cache requires flush")),
        (Some("config"), Some("init")) => {
            let rejected = if config.is_some() {
                Some("--config")
            } else if verbose {
                Some("--verbose")
            } else if socket.is_some() {
                Some("--socket")
            } else if control_socket.is_some() {
                Some("--control-socket")
            } else if json {
                Some("--json")
            } else {
                None
            };
            if let Some(option) = rejected {
                return Err(custom(&format!("config init does not accept {option}")));
            }
            require_upstream_if_quick(&quick)?;
            if quick.is_empty() {
                return Err(custom("config init requires at least one --upstream"));
            }
            Ok(Command::ConfigInit {
                output: output.unwrap_or_else(|| PathBuf::from("dnsrivet.toml")),
                force,
                quick,
            })
        }
        (Some("config"), Some("explain")) => {
            check_options("config explain")?;
            if !quick.is_empty() {
                return Err(custom(
                    "config explain does not accept quick-config options",
                ));
            }
            let domain = positionals
                .get(2)
                .cloned()
                .ok_or_else(|| custom("config explain requires a domain"))?;
            Ok(Command::ConfigExplain { config, domain })
        }
        (Some("config"), Some("check")) => {
            check_options("config check")?;
            if !quick.is_empty() {
                return Err(custom("config check does not accept quick-config options"));
            }
            Ok(Command::ConfigCheck { config })
        }
        (Some("doctor"), None) => {
            check_options("doctor")?;
            if !quick.is_empty() {
                return Err(custom("doctor only accepts --config"));
            }
            Ok(Command::Doctor { config })
        }
        (Some("stop"), None) => no_options(Command::Stop),
        (Some("status"), None) => no_options(Command::Status),
        (Some("uninstall"), None) => no_options(Command::Uninstall),
        (Some("version"), None) => no_options(Command::Version),
        (Some("config"), None) => Err(custom("config requires init, check or explain")),
        (Some(other), None) => Err(custom(&format!("unknown command: {other}"))),
        (Some(command), Some(action)) => {
            Err(custom(&format!("unknown command: {command} {action}")))
        }
        (None, Some(_)) => unreachable!(),
    }
}

fn parse_number<T>(value: String, option: &str) -> Result<T, lexopt::Error>
where
    T: std::str::FromStr,
{
    value
        .parse()
        .map_err(|_| custom(&format!("--{option} requires a non-negative integer")))
}

fn require_upstream_if_quick(quick: &QuickArgs) -> Result<(), lexopt::Error> {
    if !quick.is_empty() && quick.upstreams.is_empty() {
        return Err(custom(
            "quick configuration requires at least one --upstream TYPE=ENDPOINT",
        ));
    }
    if quick.no_cache && quick.cache_size.is_some() {
        return Err(custom("--no-cache conflicts with --cache-size"));
    }
    Ok(())
}

fn custom(message: &str) -> lexopt::Error {
    lexopt::Error::Custom(message.to_string().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quick_args_detect_any_override() {
        assert!(QuickArgs::default().is_empty());
        assert!(
            !QuickArgs {
                timeout_ms: Some(5000),
                ..QuickArgs::default()
            }
            .is_empty()
        );
    }

    #[test]
    fn parses_one_line_service_configuration() {
        let command = parse_args([
            "start",
            "--upstream",
            "doh3=https://resolver.example/profile",
            "--timeout=700",
            "--cache-size=256",
        ])
        .unwrap();
        let Command::Start { config, quick } = command else {
            panic!("expected start command");
        };
        assert!(config.is_none());
        assert_eq!(quick.upstreams.len(), 1);
        assert_eq!(quick.timeout_ms, Some(700));
        assert_eq!(quick.cache_size, Some(256));
    }

    #[test]
    fn config_file_and_quick_options_are_mutually_exclusive() {
        let err = parse_args([
            "restart",
            "--config",
            "dnsrivet.toml",
            "--upstream",
            "doh=https://resolver.example/dns-query",
        ])
        .err()
        .unwrap();
        assert!(err.to_string().contains("cannot be combined"));
    }

    #[test]
    fn parses_config_init_destination() {
        let command = parse_args([
            "config",
            "init",
            "--upstream",
            "doq=resolver.example",
            "--output",
            "custom.toml",
        ])
        .unwrap();
        let Command::ConfigInit { output, .. } = command else {
            panic!("expected config init command");
        };
        assert_eq!(output, PathBuf::from("custom.toml"));
    }

    #[test]
    fn parses_split_dns_quick_options() {
        let with_split = QuickArgs {
            split_dns: vec!["home.arpa=system".into()],
            ..QuickArgs::default()
        };
        assert!(!with_split.is_empty());

        let command = parse_args([
            "run",
            "--upstream",
            "doh=https://1.1.1.1/dns-query",
            "--split-dns",
            "corp.internal=10.0.0.53",
            "--split-dns",
            "home.arpa=system",
        ])
        .unwrap();
        let Command::Run { quick, .. } = command else {
            panic!("expected run command");
        };
        assert_eq!(
            quick.split_dns,
            vec!["corp.internal=10.0.0.53", "home.arpa=system"]
        );
    }

    #[test]
    fn parses_control_socket_commands() {
        let cmd = parse_args(["stats", "--json", "--socket", "/tmp/dr.sock"]).unwrap();
        let Command::Stats { socket, json } = cmd else {
            panic!("expected stats command");
        };
        assert!(json);
        assert_eq!(socket, Some(PathBuf::from("/tmp/dr.sock")));

        let cmd = parse_args(["cache", "flush", "--socket", "/tmp/dr.sock"]).unwrap();
        assert!(matches!(cmd, Command::CacheFlush { socket: Some(_) }));

        let cmd = parse_args([
            "run",
            "--config",
            "dnsrivet.toml",
            "--control-socket",
            "/tmp/dr.sock",
        ])
        .unwrap();
        let Command::Run { control_socket, .. } = cmd else {
            panic!("expected run command");
        };
        assert_eq!(control_socket, Some(PathBuf::from("/tmp/dr.sock")));

        assert!(parse_args(["reload"]).is_err());
    }
}
