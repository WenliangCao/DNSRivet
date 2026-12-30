use http::Uri;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

// ---------- raw TOML layer ----------

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(default)]
struct RawConfig {
    service: RawService,
    listener: BTreeMap<String, RawListener>,
    upstream: BTreeMap<String, RawUpstream>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    split_dns: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(default)]
struct RawService {
    log_level: String,
    log_path: String,
    cache_enable: bool,
    cache_size: usize,
    serve_stale_ttl: u32,
    system_fallback: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    control_socket: String,
    split_negative_ttl: Option<u32>,
    nat64_discovery: bool,
    vpn_split_dns: bool,
}

impl Default for RawService {
    fn default() -> Self {
        Self {
            log_level: "info".into(),
            log_path: String::new(),
            cache_enable: true,
            cache_size: 4096,
            serve_stale_ttl: 300,
            system_fallback: true,
            control_socket: String::new(),
            split_negative_ttl: None,
            nat64_discovery: false,
            vpn_split_dns: false,
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(default)]
struct RawListener {
    ip: String,
    port: u16,
}

impl Default for RawListener {
    fn default() -> Self {
        Self {
            ip: "127.0.0.1".into(),
            port: 53,
        }
    }
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(default)]
struct RawUpstream {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    endpoint: String,
    bootstrap_ip: String,
    /// None (omitted) = DEFAULT_TIMEOUT_MS; explicit 0 = no overall query deadline.
    timeout: Option<u64>,
    ip_stack: String,
}

/// Applied when an upstream omits `timeout`. An omitted field must never mean
/// "wait forever": a silent single-address legacy server could hang every query
/// and exhaust the in-flight budget. Only an explicit `timeout = 0` opts into
/// that behavior.
const DEFAULT_TIMEOUT_MS: u64 = 5000;

// ---------- validated layer ----------

#[derive(Debug)]
pub struct Loaded {
    pub config: Config,
    /// Deferred to the caller so they can be emitted once the logger is up.
    pub warnings: Vec<String>,
}

#[derive(Debug)]
pub struct Config {
    pub service: Service,
    pub listeners: Vec<SocketAddr>,
    pub upstreams: Vec<Upstream>,
    pub upstream_keys: Vec<String>,
    pub split_dns: Vec<SplitRule>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitTarget {
    System,
    Upstream(usize),
    Direct(SocketAddr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitRule {
    pub suffix: String,
    pub target: SplitTarget,
}

impl AsRef<str> for SplitRule {
    fn as_ref(&self) -> &str {
        &self.suffix
    }
}

/// The rules and the index built from them. Nothing can hold one without the
/// other: a stale or empty index would send split names to the public upstream.
pub struct SplitRules {
    rules: Vec<SplitRule>,
    table: crate::wire::SuffixTable,
}

impl SplitRules {
    pub fn new(rules: Vec<SplitRule>) -> Self {
        let table = crate::wire::SuffixTable::new(&rules);
        Self { rules, table }
    }

    pub fn match_qname(&self, qname: &[u8]) -> Option<SplitTarget> {
        Some(self.rules[self.table.match_qname(qname)?].target)
    }

    pub fn match_query(&self, query: &[u8]) -> Option<SplitTarget> {
        Some(self.rules[self.table.match_query(query)?].target)
    }
}

impl std::ops::Deref for SplitRules {
    type Target = [SplitRule];

    fn deref(&self) -> &[SplitRule] {
        &self.rules
    }
}

#[derive(Debug)]
pub struct Service {
    pub log_level: log::LevelFilter,
    pub log_path: Option<String>,
    pub cache_enable: bool,
    pub cache_size: usize,
    pub serve_stale_ttl: u32,
    pub system_fallback: bool,
    pub control_socket: Option<String>,
    pub split_negative_ttl: Option<u32>,
    pub nat64_discovery: bool,
    pub vpn_split_dns: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Doh,
    Doh3,
    Dot,
    Doq,
    Legacy,
}

impl Proto {
    pub fn as_str(self) -> &'static str {
        match self {
            Proto::Doh => "doh",
            Proto::Doh3 => "doh3",
            Proto::Dot => "dot",
            Proto::Doq => "doq",
            Proto::Legacy => "legacy",
        }
    }

    fn default_port(self) -> u16 {
        match self {
            Proto::Doh | Proto::Doh3 => 443,
            Proto::Dot | Proto::Doq => 853,
            Proto::Legacy => 53,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpStack {
    Both,
    V4,
    V6,
}

#[derive(Debug, Clone)]
pub struct Upstream {
    pub name: String,
    pub proto: Proto,
    /// Hostname or IP literal: TLS server name and connect target.
    pub host: String,
    pub port: u16,
    /// URL path + query for doh/doh3; empty otherwise.
    pub path: String,
    /// Pre-resolved address; filled from `bootstrap_ip` or an IP-literal host.
    pub bootstrap_ip: Option<IpAddr>,
    /// Milliseconds before this upstream is abandoned for the next one.
    /// 0 = no overall query deadline (explicit opt-in only; omitted fields become 5000).
    pub timeout_ms: u64,
    pub ip_stack: IpStack,
}

impl Config {
    /// Explain routing for a conventional query without touching any resolver.
    pub fn explain(&self, domain: &str) -> Result<String, String> {
        let name = domain
            .strip_suffix('.')
            .unwrap_or(domain)
            .to_ascii_lowercase();
        if domain != "." && !valid_dns_name(&name.replace('_', "x")) {
            return Err("invalid domain (use an ASCII DNS name)".into());
        }
        let rule = crate::wire::match_suffix(name.as_bytes(), &self.split_dns)
            .map(|index| &self.split_dns[index]);
        let routes =
            if rule.is_none() && (self.service.nat64_discovery || self.service.vpn_split_dns) {
                crate::proxy::scoped_routes(self)?
            } else {
                Vec::new()
            };
        let scoped = crate::wire::match_suffix(name.as_bytes(), &routes).filter(|&i| {
            routes[i].suffix != crate::osdns::NAT64_NAME || name == crate::osdns::NAT64_NAME
        });
        let matched = match (rule, scoped) {
            (Some(rule), _) => rule.suffix.as_str(),
            (_, Some(index)) => &routes[index].suffix,
            _ => "default",
        };
        let target = rule.map(|rule| rule.target);
        let split = target.is_some() || scoped.is_some();
        let (destination, transport) = match (target, scoped) {
            (Some(SplitTarget::Direct(addr)), _) => (addr.to_string(), "UDP/TCP".into()),
            (Some(SplitTarget::System), _) => ("system".into(), "UDP/TCP".into()),
            (None, Some(index)) => {
                let route = &routes[index];
                let destination = if route.servers.is_empty() {
                    "unavailable".into()
                } else {
                    format!("{:?}", route.servers)
                };
                let kind = if route.suffix == crate::osdns::NAT64_NAME {
                    "NAT64 (AAAA only)"
                } else {
                    "VPN"
                };
                (format!("{kind} {destination}"), "UDP/TCP".into())
            }
            (Some(SplitTarget::Upstream(index)), _) => (
                self.upstream_keys[index].clone(),
                self.upstreams[index].proto.as_str().to_string(),
            ),
            (None, None) => (
                self.upstream_keys.join(" -> "),
                self.upstreams
                    .iter()
                    .map(|up| up.proto.as_str())
                    .collect::<Vec<_>>()
                    .join(" -> "),
            ),
        };
        let cache = if self.service.cache_enable
            && scoped.is_none()
            && !matches!(target, Some(SplitTarget::System | SplitTarget::Direct(_)))
        {
            "eligible"
        } else {
            "bypass"
        };
        let fallback = if split || !self.service.system_fallback {
            "disabled"
        } else {
            "system if all upstreams fail to answer"
        };
        let mut output = format!(
            "Domain       {domain}\nMatched      {matched}\nTarget       {destination}\nTransport    {transport}\nCache        {cache}\nFallback     {fallback}"
        );
        if split && let Some(cap) = self.service.split_negative_ttl {
            output.push_str(&format!("\nNegative TTL <= {cap}s"));
        }
        Ok(output)
    }
}

pub fn load(path: &Path) -> Result<Loaded, String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    load_text(&text)
}

pub fn load_text(text: &str) -> Result<Loaded, String> {
    let table: toml::Table = text.parse().map_err(|err: toml::de::Error| {
        // TOML's Display includes the offending source line (possibly an endpoint).
        let offset = err.span().map_or(0, |span| span.start.min(text.len()));
        let line = text.as_bytes()[..offset]
            .iter()
            .filter(|&&b| b == b'\n')
            .count()
            + 1;
        format!("TOML parse error on line {line}")
    })?;

    let mut warnings = Vec::new();
    scan_unknown(&table, &mut warnings);

    let raw: RawConfig = table
        .try_into()
        .map_err(|_| "invalid config: check field types and table structure".to_string())?;

    let service = parse_service(raw.service, &mut warnings)?;

    let mut listeners = Vec::new();
    for (key, listener) in sorted_numeric(raw.listener) {
        if listener.port == 0 {
            return Err(format!("[listener.{key}] port must not be 0"));
        }
        let ip: IpAddr = listener
            .ip
            .parse()
            .map_err(|_| format!("[listener.{key}] invalid ip: {:?}", listener.ip))?;
        // An IPv4-mapped address is an IPv4 endpoint. On an IPv6 socket bound to
        // one, macOS reports IPv4 peers but rejects UDP replies to them (EINVAL).
        let ip = ip.to_canonical();
        if !ip.is_loopback() {
            warnings.push(format!("[listener.{key}] {ip} exposes DNS to other hosts; bind a specific trusted interface address and restrict access"));
        }
        let address = SocketAddr::new(ip, listener.port);
        if listeners.contains(&address) {
            return Err(format!("[listener.{key}] duplicate listener {address}"));
        }
        listeners.push(address);
    }
    if listeners.is_empty() {
        listeners.push("127.0.0.1:53".parse().unwrap());
    }

    let mut upstreams = Vec::new();
    let mut keys = Vec::new();
    for (key, upstream) in sorted_numeric(raw.upstream) {
        let parsed = parse_upstream(&key, upstream, &mut warnings)?;
        if let Some(ip) = parsed.bootstrap_ip {
            let address = SocketAddr::new(ip, parsed.port);
            if crate::upstream::is_self_address(address, &listeners) {
                return Err(format!(
                    "[upstream.{key}] fixed address {address} points at a local listener"
                ));
            }
        }
        upstreams.push(parsed);
        keys.push(format!("upstream.{key}"));
    }
    if upstreams.is_empty() {
        return Err("at least one [upstream.N] section is required".into());
    }
    // Names also serve as display labels. Only a rule that uses a name
    // needs to resolve it unambiguously; a default alias equals its own key.
    let mut targets: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    if !raw.split_dns.is_empty() {
        for (index, key) in keys.iter().enumerate() {
            targets.entry(key).or_default().push(index);
            let name = split_target_key(&upstreams[index].name);
            if name != key {
                targets.entry(name).or_default().push(index);
            }
        }
    }
    let mut split_dns = Vec::with_capacity(raw.split_dns.len());
    for (raw_suffix, raw_target) in raw.split_dns {
        let suffix = raw_suffix.trim_matches('.').to_ascii_lowercase();
        if !valid_dns_name(&suffix) {
            return Err(format!("[split_dns] invalid suffix {raw_suffix:?}"));
        }
        let key = split_target_key(&raw_target);
        let matches = targets.get(key).map(Vec::as_slice).unwrap_or_default();
        let direct = split_host_port(&raw_target, 53)
            .and_then(|(host, port)| Some(SocketAddr::new(host.parse().ok()?, port)));
        if matches.len() > 1 || (!matches.is_empty() && (key == "system" || direct.is_some())) {
            let entries = matches
                .iter()
                .map(|&i| format!("[{}]", keys[i]))
                .collect::<Vec<_>>()
                .join(", ");
            let reason = if key == "system" || direct.is_some() {
                " conflicts with a reserved system or IP target"
            } else {
                ""
            };
            return Err(format!(
                "[split_dns] {raw_suffix:?}: ambiguous target: {entries}{reason}"
            ));
        }
        let target = if key == "system" {
            SplitTarget::System
        } else if let [index] = matches {
            SplitTarget::Upstream(*index)
        } else if let Some(addr) = direct
            .filter(|addr| addr.port() != 0 && !crate::upstream::is_self_address(*addr, &listeners))
        {
            SplitTarget::Direct(addr)
        } else {
            return Err(format!("[split_dns] invalid target for {suffix:?}"));
        };
        split_dns.push(SplitRule { suffix, target });
    }
    split_dns.sort_unstable_by(|a, b| {
        crate::wire::suffix_order(a.suffix.as_bytes(), b.suffix.as_bytes())
    });
    if split_dns
        .windows(2)
        .any(|pair| pair[0].suffix == pair[1].suffix)
    {
        return Err("[split_dns] duplicate suffix".into());
    }

    Ok(Loaded {
        config: Config {
            service,
            listeners,
            upstreams,
            upstream_keys: keys,
            split_dns,
        },
        warnings,
    })
}

/// Render the quick CLI surface to canonical TOML, then validate that TOML
/// through the same parser used for hand-written configuration files.
pub fn quick_toml(
    listeners: &[String],
    upstreams: &[String],
    split_dns: &[String],
    timeout_ms: Option<u64>,
    cache_size: Option<usize>,
    no_cache: bool,
) -> Result<(String, Loaded), String> {
    if upstreams.is_empty() {
        return Err("quick configuration requires at least one upstream".into());
    }

    let mut raw = RawConfig::default();
    raw.service.cache_enable = !no_cache;
    raw.service.cache_size = cache_size.unwrap_or(4096);

    if listeners.is_empty() {
        raw.listener.insert("0".into(), RawListener::default());
    }
    for (index, value) in listeners.iter().enumerate() {
        let addr: SocketAddr = value
            .parse()
            .map_err(|_| format!("invalid --listen address {value:?}; expected IP:PORT"))?;
        raw.listener.insert(
            index.to_string(),
            RawListener {
                ip: addr.ip().to_string(),
                port: addr.port(),
            },
        );
    }

    for (index, spec) in upstreams.iter().enumerate() {
        let (kind, endpoint) = match (spec.find('='), spec.find("://")) {
            (Some(eq_pos), scheme_pos)
                if scheme_pos.is_none_or(|pos| eq_pos < pos)
                    && eq_pos > 0
                    && eq_pos + 1 < spec.len() =>
            {
                (&spec[..eq_pos], &spec[eq_pos + 1..])
            }
            (Some(eq_pos), Some(scheme_pos)) if scheme_pos < eq_pos => ("", spec.as_str()),
            (None, _) if !spec.is_empty() => ("", spec.as_str()),
            _ => {
                return Err("invalid --upstream; expected TYPE=ENDPOINT".into());
            }
        };
        raw.upstream.insert(
            index.to_string(),
            RawUpstream {
                name: format!("upstream.{index}"),
                kind: kind.into(),
                endpoint: endpoint.into(),
                bootstrap_ip: String::new(),
                timeout: Some(timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS)),
                ip_stack: "both".into(),
            },
        );
    }

    for rule in split_dns {
        let (suffix, target) = rule
            .split_once('=')
            .ok_or_else(|| format!("invalid --split-dns {rule:?}"))?;
        if raw.split_dns.insert(suffix.into(), target.into()).is_some() {
            return Err(format!("duplicate --split-dns suffix {suffix:?}"));
        }
    }

    let text =
        toml::to_string_pretty(&raw).map_err(|e| format!("serialize quick configuration: {e}"))?;
    let loaded = load_text(&text)?;
    Ok((text, loaded))
}

/// Unknown or intentionally unsupported config sections/fields: warn instead
/// of silently swallowing them so migrating users know what changed.
fn scan_unknown(root: &toml::Table, warnings: &mut Vec<String>) {
    for key in root.keys() {
        if !["service", "listener", "upstream", "split_dns"].contains(&key.as_str()) {
            warnings.push(format!("section [{key}] is not supported and was ignored"));
        }
    }

    if let Some(service) = root.get("service").and_then(|v| v.as_table()) {
        for field in service.keys() {
            if !matches!(
                field.as_str(),
                "log_level"
                    | "log_path"
                    | "cache_enable"
                    | "cache_size"
                    | "serve_stale_ttl"
                    | "system_fallback"
                    | "control_socket"
                    | "split_negative_ttl"
                    | "nat64_discovery"
                    | "vpn_split_dns"
            ) {
                warnings.push(format!(
                    "[service] field {field:?} is not supported and was ignored"
                ));
            }
        }
    }

    for (section, allowed) in [
        ("listener", &["ip", "port"][..]),
        (
            "upstream",
            &[
                "name",
                "type",
                "endpoint",
                "bootstrap_ip",
                "timeout",
                "ip_stack",
            ][..],
        ),
    ] {
        let Some(entries) = root.get(section).and_then(|v| v.as_table()) else {
            continue;
        };
        for (key, entry) in entries {
            let Some(table) = entry.as_table() else {
                continue;
            };
            for field in table.keys() {
                if !allowed.contains(&field.as_str()) {
                    warnings.push(format!(
                        "[{section}.{key}] field {field:?} is not supported and was ignored"
                    ));
                }
            }
        }
    }
}

/// "0", "1", "10" should order numerically, not lexically.
fn sorted_numeric<T>(map: BTreeMap<String, T>) -> Vec<(String, T)> {
    let mut entries: Vec<_> = map.into_iter().collect();
    // Stable sort preserves BTreeMap's lexical tie-break without cloning keys.
    entries.sort_by_key(|(k, _)| k.parse::<u64>().unwrap_or(u64::MAX));
    entries
}

fn parse_service(raw: RawService, warnings: &mut Vec<String>) -> Result<Service, String> {
    if raw
        .split_negative_ttl
        .is_some_and(|ttl| ttl > crate::wire::MAX_NEGATIVE_TTL)
    {
        return Err(format!(
            "[service] split_negative_ttl must be between 0 and {} seconds",
            crate::wire::MAX_NEGATIVE_TTL
        ));
    }
    if raw.cache_size > 16_384 {
        return Err("[service] cache_size must not exceed 16384 entries".into());
    }
    if raw.serve_stale_ttl > 3600 {
        return Err("[service] serve_stale_ttl must not exceed 3600 seconds".into());
    }
    let log_level = match raw.log_level.to_ascii_lowercase().as_str() {
        "" | "info" => log::LevelFilter::Info,
        "trace" => log::LevelFilter::Trace,
        "debug" => log::LevelFilter::Debug,
        "warn" | "warning" => log::LevelFilter::Warn,
        "error" => log::LevelFilter::Error,
        other => return Err(format!("[service] invalid log_level: {other:?}")),
    };
    let cache_enable = raw.cache_enable && raw.cache_size > 0;
    if raw.cache_enable && raw.cache_size == 0 {
        warnings.push("[service] cache_size must be positive; cache disabled".into());
    }
    Ok(Service {
        log_level,
        log_path: (!raw.log_path.is_empty()).then_some(raw.log_path),
        cache_enable,
        cache_size: raw.cache_size.max(1),
        serve_stale_ttl: raw.serve_stale_ttl,
        system_fallback: raw.system_fallback,
        control_socket: (!raw.control_socket.is_empty()).then_some(raw.control_socket),
        split_negative_ttl: raw.split_negative_ttl,
        nat64_discovery: raw.nat64_discovery,
        vpn_split_dns: raw.vpn_split_dns,
    })
}

fn parse_upstream(
    key: &str,
    raw: RawUpstream,
    warnings: &mut Vec<String>,
) -> Result<Upstream, String> {
    let ctx = format!("[upstream.{key}]");
    if raw.endpoint.is_empty() {
        return Err(format!("{ctx} endpoint is required"));
    }

    // Protocol: explicit `type` wins; otherwise inferred from the endpoint scheme.
    let explicit = match raw.kind.to_ascii_lowercase().as_str() {
        "" => None,
        "doh" => Some(Proto::Doh),
        "doh3" => Some(Proto::Doh3),
        "dot" => Some(Proto::Dot),
        "doq" => Some(Proto::Doq),
        "legacy" => Some(Proto::Legacy),
        _ => {
            return Err(format!(
                "{ctx} invalid type (expected doh, doh3, dot, doq or legacy)"
            ));
        }
    };

    let (scheme, rest) = match raw.endpoint.split_once("://") {
        Some((scheme, rest)) => (Some(scheme), rest),
        None => (None, raw.endpoint.as_str()),
    };
    let normalized_scheme = scheme.map(str::to_ascii_lowercase);
    let inferred = match normalized_scheme.as_deref() {
        Some("https") => Some(Proto::Doh),
        Some("h3") => Some(Proto::Doh3),
        Some("quic") => Some(Proto::Doq),
        Some("tls") | Some("dot") => Some(Proto::Dot),
        Some(_) => return Err(format!("{ctx} unsupported endpoint scheme")),
        None => None,
    };

    // https:// carries both DoH and DoH3. A bare IP defaults to legacy DNS.
    let proto = match (explicit, inferred) {
        (Some(t), Some(i)) if i != t && !(i == Proto::Doh && t == Proto::Doh3) => {
            return Err(format!(
                "{ctx} endpoint scheme {}:// conflicts with type {:?}",
                scheme.unwrap(),
                raw.kind
            ));
        }
        (Some(t), _) | (None, Some(t)) => t,
        (None, None)
            if split_host_port(rest, 53)
                .is_some_and(|(host, _)| host.parse::<IpAddr>().is_ok()) =>
        {
            Proto::Legacy
        }
        (None, None) => {
            return Err(format!("{ctx} type is required for this endpoint"));
        }
    };

    // Split host[:port] and, for DoH/DoH3, the URL path.
    let (hostport, path) = if matches!(proto, Proto::Doh | Proto::Doh3) {
        let path_start = rest.find(['/', '?']);
        let (hostport, path) = rest.split_at(path_start.unwrap_or(rest.len()));
        let path = if path.is_empty() || path == "/" {
            if scheme.is_none() {
                warnings.push(format!(
                    "{ctx} bare {} endpoint; assuming /dns-query",
                    proto.as_str()
                ));
            }
            "/dns-query".to_string()
        } else {
            if path.starts_with('?') {
                format!("/{path}")
            } else {
                path.to_string()
            }
        };
        (hostport, path)
    } else {
        if rest.contains('/') {
            return Err(format!(
                "{ctx} {} endpoint must be host[:port], not a URL",
                proto.as_str()
            ));
        }
        (rest, String::new())
    };

    let (mut host, port) = split_host_port(hostport, proto.default_port())
        .ok_or_else(|| format!("{ctx} invalid endpoint host"))?;
    if port == 0 {
        return Err(format!("{ctx} port must not be 0"));
    }

    let ip_literal = host.parse::<IpAddr>().ok();
    if ip_literal.is_none() {
        host = host.strip_suffix('.').unwrap_or(host);
        if !valid_dns_name(host)
            || host
                .rsplit('.')
                .next()
                .is_some_and(|label| label.bytes().all(|byte| byte.is_ascii_digit()))
        {
            return Err(format!("{ctx} invalid endpoint hostname"));
        }
    }
    if matches!(proto, Proto::Doh | Proto::Doh3) && matches!(ip_literal, Some(IpAddr::V6(_))) {
        return Err(format!(
            "{ctx} IPv6 literal {host:?} is not supported in {} URLs; use a hostname with bootstrap_ip = {host:?}",
            proto.as_str()
        ));
    }
    if matches!(proto, Proto::Doh | Proto::Doh3) {
        let authority = if port == proto.default_port() {
            host.to_string()
        } else {
            format!("{host}:{port}")
        };
        Uri::builder()
            .scheme("https")
            .authority(authority)
            .path_and_query(path.as_str())
            .build()
            .map_err(|_| format!("{ctx} invalid DoH URL"))?;
    }

    let bootstrap_ip = if raw.bootstrap_ip.is_empty() {
        ip_literal
    } else {
        Some(
            raw.bootstrap_ip
                .parse::<IpAddr>()
                .map_err(|_| format!("{ctx} invalid bootstrap_ip"))?,
        )
    };

    let ip_stack = match raw.ip_stack.to_ascii_lowercase().as_str() {
        "" | "both" => IpStack::Both,
        "v4" => IpStack::V4,
        "v6" => IpStack::V6,
        other => return Err(format!("{ctx} invalid ip_stack: {other:?}")),
    };

    Ok(Upstream {
        name: if raw.name.is_empty() {
            format!("upstream.{key}")
        } else {
            raw.name
        },
        proto,
        host: host.into(),
        port,
        path,
        bootstrap_ip,
        timeout_ms: raw.timeout.unwrap_or(DEFAULT_TIMEOUT_MS),
        ip_stack,
    })
}

fn split_target_key(name: &str) -> &str {
    if name.eq_ignore_ascii_case("system") {
        "system"
    } else {
        name
    }
}

pub(crate) fn valid_dns_name(name: &str) -> bool {
    (1..=253).contains(&name.len())
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

/// `host`, `host:port`, `[v6]`, `[v6]:port`, bare `v6` (no port).
fn split_host_port(s: &str, default_port: u16) -> Option<(&str, u16)> {
    if let Some(rest) = s.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        return match tail.strip_prefix(':') {
            Some(port) => Some((host, port.parse().ok()?)),
            None if tail.is_empty() => Some((host, default_port)),
            None => None,
        };
    }
    match s.split_once(':') {
        Some((host, port)) if !port.contains(':') => Some((host, port.parse().ok()?)),
        _ if !s.is_empty() => Some((s, default_port)), // bare hostname or IPv6
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_hostname_and_ipv6_endpoints() {
        assert_eq!(
            split_host_port("dns.example:853", 53),
            Some(("dns.example", 853))
        );
        assert_eq!(split_host_port("[::1]:5354", 53), Some(("::1", 5354)));
        assert_eq!(
            split_host_port("2606:4700::1111", 53),
            Some(("2606:4700::1111", 53))
        );
    }

    #[test]
    fn infers_protocol_and_default_doh_path() {
        let raw = RawUpstream {
            endpoint: "https://dns.example".into(),
            ..RawUpstream::default()
        };
        let upstream = parse_upstream("0", raw, &mut Vec::new()).unwrap();
        assert_eq!(upstream.proto, Proto::Doh);
        assert_eq!(upstream.host, "dns.example");
        assert_eq!(upstream.port, 443);
        assert_eq!(upstream.path, "/dns-query");
    }

    #[test]
    fn rejects_invalid_doh_url_path_during_config_validation() {
        let raw = RawUpstream {
            kind: "doh".into(),
            endpoint: "https://resolver.example/dns query".into(),
            ..RawUpstream::default()
        };
        let error = parse_upstream("0", raw, &mut Vec::new()).unwrap_err();
        assert!(error.contains("invalid DoH URL"), "{error}");
    }

    #[test]
    fn doh_query_after_authority_gets_an_empty_path_prefix() {
        for (endpoint, expected_host, expected_port, expected_path, protocol) in [
            (
                "https://resolver.test?profile=work",
                "resolver.test",
                443,
                "/?profile=work",
                Proto::Doh,
            ),
            (
                "https://resolver.test:444?profile=work",
                "resolver.test",
                444,
                "/?profile=work",
                Proto::Doh,
            ),
            (
                "https://resolver.test/?profile=work",
                "resolver.test",
                443,
                "/?profile=work",
                Proto::Doh,
            ),
            (
                "h3://resolver.test?profile=work",
                "resolver.test",
                443,
                "/?profile=work",
                Proto::Doh3,
            ),
        ] {
            let loaded = load_text(&format!(
                "[upstream.0]\ntype = \"{}\"\nendpoint = \"{endpoint}\"\n",
                protocol.as_str()
            ))
            .unwrap_or_else(|error| panic!("{endpoint}: {error}"));
            let upstream = &loaded.config.upstreams[0];
            assert_eq!(upstream.host, expected_host);
            assert_eq!(upstream.port, expected_port);
            assert_eq!(upstream.path, expected_path);
            assert_eq!(upstream.proto, protocol);
        }
    }

    #[test]
    fn infers_protocol_from_case_insensitive_uri_schemes() {
        for (scheme, rest, expected) in [
            ("https", "dns.example/dns-query", Proto::Doh),
            ("h3", "dns.example/profile", Proto::Doh3),
            ("quic", "dns.example:8853", Proto::Doq),
            ("tls", "dns.example:853", Proto::Dot),
            ("dot", "dns.example:853", Proto::Dot),
        ] {
            let raw = RawUpstream {
                endpoint: format!("{}://{rest}", scheme.to_ascii_uppercase()),
                ..RawUpstream::default()
            };
            let upstream = parse_upstream("0", raw, &mut Vec::new()).unwrap();
            assert_eq!(upstream.proto, expected, "{scheme}");
        }
    }

    #[test]
    fn system_fallback_defaults_to_enabled_and_requires_a_boolean() {
        let upstream = "[upstream.0]\nendpoint = 'tls://resolver.test'\n";
        for settings in ["", "[service]\n", "[service]\nsystem_fallback = true\n"] {
            let loaded = load_text(&format!("{settings}{upstream}")).unwrap();
            assert!(loaded.warnings.is_empty());
            assert!(loaded.config.service.system_fallback);
            let route = loaded.config.explain("a.test").unwrap();
            assert!(route.contains("Fallback     system if all upstreams fail to answer"));
        }
        assert!(load_text(&format!("[service]\nsystem_fallback = 'false'\n{upstream}")).is_err());
    }

    #[test]
    fn zero_cache_size_disables_cache_with_warning() {
        let raw = RawService {
            cache_enable: true,
            cache_size: 0,
            ..RawService::default()
        };
        let mut warnings = Vec::new();
        let service = parse_service(raw, &mut warnings).unwrap();
        assert!(!service.cache_enable);
        assert_eq!(service.cache_size, 1);
        assert!(
            warnings
                .iter()
                .any(|warning| warning.contains("cache_size"))
        );
    }

    #[test]
    fn numeric_order_keeps_lexical_ties_and_non_numeric_keys() {
        let map = [
            "1",
            "10",
            "001",
            "z",
            "2",
            "a",
            "01",
            "18446744073709551615",
        ]
        .map(|s| (s.to_owned(), s))
        .into();
        let sorted: Vec<_> = sorted_numeric(map).into_iter().map(|(_, v)| v).collect();
        assert_eq!(
            sorted,
            [
                "001",
                "01",
                "1",
                "2",
                "10",
                "18446744073709551615",
                "a",
                "z"
            ]
        );
    }

    #[test]
    fn quick_config_round_trips_through_toml_parser() {
        let (text, _) = quick_toml(
            &["127.0.0.1:5354".into()],
            &[
                "doh3=https://resolver.example/profile".into(),
                "dot=resolver-backup.example".into(),
            ],
            &[],
            Some(750),
            Some(128),
            false,
        )
        .unwrap();
        let loaded = load_text(&text).unwrap();
        assert_eq!(loaded.config.listeners[0].port(), 5354);
        assert_eq!(loaded.config.upstreams.len(), 2);
        assert_eq!(loaded.config.upstreams[0].proto, Proto::Doh3);
        assert_eq!(loaded.config.upstreams[0].timeout_ms, 750);
        assert_eq!(loaded.config.service.cache_size, 128);
    }

    #[test]
    fn quick_config_rejects_ambiguous_hostname_without_type() {
        let err =
            quick_toml(&[], &["resolver.example".into()], &[], None, None, false).unwrap_err();
        assert!(err.contains("type is required"));
    }

    #[test]
    fn omitted_timeout_defaults_to_5000() {
        let loaded = load_text(
            "[upstream.0]\ntype = \"doh\"\nendpoint = \"https://resolver.example/dns-query\"\n",
        )
        .unwrap();
        assert_eq!(loaded.config.upstreams[0].timeout_ms, 5000);
    }

    #[test]
    fn explicit_zero_timeout_stays_disabled() {
        let loaded = load_text(
            "[upstream.0]\ntype = \"doh\"\nendpoint = \"https://resolver.example/dns-query\"\ntimeout = 0\n",
        )
        .unwrap();
        assert_eq!(loaded.config.upstreams[0].timeout_ms, 0);
    }

    #[test]
    fn explicit_timeout_is_preserved() {
        let loaded = load_text(
            "[upstream.0]\ntype = \"doh\"\nendpoint = \"https://resolver.example/dns-query\"\ntimeout = 800\n",
        )
        .unwrap();
        assert_eq!(loaded.config.upstreams[0].timeout_ms, 800);
    }
    #[test]
    fn validates_cache_capacity_hostnames_and_exposed_listeners() {
        for host in [
            "bad host name!",
            "-bad.example",
            "bad..example",
            "bad_.example",
        ] {
            assert!(quick_toml(&[], &[format!("dot={host}")], &[], None, None, false).is_err());
        }
        assert!(
            quick_toml(
                &[],
                &["dot=dns.example".into()],
                &[],
                None,
                Some(99_999_999),
                false
            )
            .is_err()
        );
        let (text, _) = quick_toml(
            &["0.0.0.0:5354".into()],
            &["dot=dns.example".into()],
            &[],
            None,
            None,
            false,
        )
        .unwrap();
        assert!(
            load_text(&text)
                .unwrap()
                .warnings
                .iter()
                .any(|warning| warning.contains("exposes DNS"))
        );
    }

    #[test]
    fn ipv4_mapped_listeners_become_ipv4() {
        let load = |listeners: &[&str]| {
            let listeners: Vec<_> = listeners.iter().map(|s| (*s).to_string()).collect();
            let upstream = ["dot=dns.example".to_string()];
            quick_toml(&listeners, &upstream, &[], None, None, false).map(|(_, loaded)| loaded)
        };
        let loaded = load(&["[::ffff:127.0.0.1]:5354", "[::1]:5354"]).unwrap();
        assert_eq!(
            loaded.config.listeners,
            [
                "127.0.0.1:5354".parse().unwrap(),
                "[::1]:5354".parse().unwrap()
            ]
        );
        assert!(loaded.warnings.is_empty(), "{:?}", loaded.warnings);

        let exposed = load(&["[::ffff:192.0.2.1]:5354"]).unwrap();
        assert!(exposed.warnings[0].contains("192.0.2.1 exposes DNS"));
        let duplicate = load(&["127.0.0.1:5354", "[::ffff:127.0.0.1]:5354"]);
        assert!(duplicate.err().unwrap().contains("duplicate listener"));
    }

    #[test]
    fn rejects_zero_ports_numeric_tlds_ipv6_doh_and_preserves_query_equals() {
        assert!(
            quick_toml(
                &["127.0.0.1:0".into()],
                &["dot=dns.example".into()],
                &[],
                None,
                None,
                false
            )
            .is_err()
        );
        assert!(quick_toml(&[], &["dot=dns.example:0".into()], &[], None, None, false).is_err());

        let (trailing, _) =
            quick_toml(&[], &["dot=dns.example.".into()], &[], None, None, false).unwrap();
        let loaded = load_text(&trailing).unwrap();
        assert_eq!(loaded.config.upstreams[0].host, "dns.example");

        assert!(quick_toml(&[], &["dot=127.0.0.1.999".into()], &[], None, None, false).is_err());
        assert!(quick_toml(&[], &["dot=foo.123".into()], &[], None, None, false).is_err());

        for spec in ["https://[::1]/dns-query", "doh3=[2606:4700:4700::1111]"] {
            let err = quick_toml(&[], &[spec.into()], &[], None, None, false).unwrap_err();
            assert!(err.contains("bootstrap_ip"), "{spec}: {err}");
        }

        let (query_eq, _) = quick_toml(
            &[],
            &["https://dns.example/dns-query?a=1".into()],
            &[],
            None,
            None,
            false,
        )
        .unwrap();
        let loaded = load_text(&query_eq).unwrap();
        assert_eq!(loaded.config.upstreams[0].proto, Proto::Doh);
        assert_eq!(loaded.config.upstreams[0].path, "/dns-query?a=1");
    }

    #[test]
    fn split_dns_reports_only_ambiguity_used_by_a_rule() {
        let config = |alias: &str, target: &str| {
            format!(
                "[upstream.0]\nname = {alias:?}\nendpoint = '192.0.2.1'\n\
             [upstream.1]\nname = 'office'\nendpoint = '192.0.2.2'\n\
             [split_dns]\n'corp.test' = {target:?}\n"
            )
        };
        for alias in ["office", "upstream.1"] {
            let error = load_text(&config(alias, alias)).unwrap_err();
            assert!(
                error.contains("[upstream.0]") && error.contains("[upstream.1]"),
                "{error}"
            );
        }
        for alias in ["System", "192.0.2.4", "[2001:db8::1]:5353", "2001:db8::1"] {
            let error = load_text(&config(alias, &alias.to_ascii_lowercase())).unwrap_err();
            assert!(
                error.contains("[upstream.0]") && error.contains("reserved"),
                "{error}"
            );
        }
        for alias in ["upstream.0", "office", "upstream.1", "System", "1.1.1.1"] {
            let loaded = load_text(&config(alias, "upstream.0")).unwrap();
            assert_eq!(loaded.config.split_dns[0].target, SplitTarget::Upstream(0));
        }
    }

    #[test]
    fn parses_normalizes_and_sorts_split_dns_rules() {
        let loaded = load_text(
            "[listener.0]\nip = \"127.0.0.1\"\nport = 53\n\
             [upstream.0]\nname = \"cloudflare\"\nendpoint = \"https://1.1.1.1/dns-query\"\n\
             [upstream.10]\nname = \"quad9\"\nendpoint = \"https://9.9.9.9/dns-query\"\n\
             [split_dns]\n\
             \"local\" = \"SYSTEM\"\n\
             \".Corp.Internal.\" = \"10.0.0.1\"\n\
             \"sub.corp.internal\" = \"cloudflare\"\n\
             \"b.home.arpa\" = \"upstream.10\"\n\
             \"c.home.arpa\" = \"[2001:db8::53]\"\n\
             \"a.home.arpa\" = \"[fd00::53]:5353\"\n",
        )
        .unwrap();
        assert!(loaded.warnings.is_empty(), "{:?}", loaded.warnings);
        assert_eq!(
            loaded.config.split_dns,
            vec![
                SplitRule {
                    suffix: "sub.corp.internal".into(),
                    target: SplitTarget::Upstream(0),
                },
                SplitRule {
                    suffix: "corp.internal".into(),
                    target: SplitTarget::Direct("10.0.0.1:53".parse().unwrap()),
                },
                SplitRule {
                    suffix: "a.home.arpa".into(),
                    target: SplitTarget::Direct("[fd00::53]:5353".parse().unwrap()),
                },
                SplitRule {
                    suffix: "b.home.arpa".into(),
                    target: SplitTarget::Upstream(1),
                },
                SplitRule {
                    suffix: "c.home.arpa".into(),
                    target: SplitTarget::Direct("[2001:db8::53]:53".parse().unwrap()),
                },
                SplitRule {
                    suffix: "local".into(),
                    target: SplitTarget::System,
                },
            ]
        );
    }

    #[test]
    fn rejects_invalid_duplicate_and_self_loop_split_dns_rules() {
        let base = "[listener.0]\nip = \"127.0.0.1\"\nport = 53\n\
                    [upstream.0]\nendpoint = \"https://1.1.1.1/dns-query\"\n";

        for bad_suffix in ["", ".", "..", "a..b", "-bad.local", "bad_.local", "*.local"] {
            let err = load_text(&format!("{base}[split_dns]\n{bad_suffix:?} = \"system\"\n"))
                .unwrap_err();
            assert!(err.contains("[split_dns]"), "{bad_suffix:?}: {err}");
        }

        let dup = load_text(&format!(
            "{base}[split_dns]\n\"corp.local\" = \"system\"\n\".CORP.LOCAL.\" = \"10.0.0.1\"\n"
        ))
        .unwrap_err();
        assert!(dup.contains("duplicate"), "{dup}");

        for bad_target in [
            "unknown-upstream",
            "10.0.0.1:0",
            "[fd00::53]:0",
            "127.0.0.1",
            "127.0.0.1:53",
            "[::ffff:127.0.0.1]:53",
            "0.0.0.0:53",
            "[::1]:53",
        ] {
            let err = load_text(&format!(
                "{base}[split_dns]\n\"corp.local\" = {bad_target:?}\n"
            ))
            .unwrap_err();
            assert!(err.contains("[split_dns]"), "{bad_target:?}: {err}");
        }

        let non_loop = load_text(&format!(
            "{base}[split_dns]\n\"corp.local\" = \"127.0.0.1:5353\"\n"
        ))
        .unwrap();
        assert_eq!(
            non_loop.config.split_dns[0].target,
            SplitTarget::Direct("127.0.0.1:5353".parse().unwrap())
        );
    }

    #[test]
    fn quick_toml_validates_split_dns() {
        let (text, _) = quick_toml(
            &["127.0.0.1:5354".into()],
            &["doh=https://1.1.1.1/dns-query".into()],
            &[
                "corp.local=10.0.0.1".into(),
                "home.arpa=system".into(),
                "ts.net=upstream.0".into(),
            ],
            None,
            None,
            false,
        )
        .unwrap();
        let loaded = load_text(&text).unwrap();
        assert_eq!(loaded.config.split_dns.len(), 3);
        assert!(
            quick_toml(
                &[],
                &["doh=https://1.1.1.1/dns-query".into()],
                &["missing_equals".into()],
                None,
                None,
                false,
            )
            .is_err()
        );
        assert!(
            quick_toml(
                &[],
                &["doh=https://1.1.1.1/dns-query".into()],
                &["corp.local=system".into(), "corp.local=10.0.0.1".into()],
                None,
                None,
                false,
            )
            .is_err()
        );
    }

    #[test]
    fn every_field_the_parser_reads_is_accepted_and_documented() {
        let mut raw = RawConfig::default();
        raw.service.control_socket = "/tmp/dnsrivet.sock".into();
        raw.service.split_negative_ttl = Some(5);
        raw.listener.insert("0".into(), RawListener::default());
        let upstream = RawUpstream {
            timeout: Some(1),
            ..RawUpstream::default()
        };
        raw.upstream.insert("0".into(), upstream);
        let table = toml::Table::try_from(&raw).unwrap();
        let mut warnings = Vec::new();
        scan_unknown(&table, &mut warnings);
        assert!(warnings.is_empty(), "{warnings:?}");
        let example = include_str!("../example.config.toml").replace("\n# ", "\n");
        let entries = [
            &table["service"],
            &table["listener"]["0"],
            &table["upstream"]["0"],
        ];
        for field in entries
            .iter()
            .flat_map(|entry| entry.as_table().unwrap().keys())
        {
            assert!(
                example.contains(&format!("\n{field} = ")),
                "example.config.toml: {field}"
            );
        }
    }
}
