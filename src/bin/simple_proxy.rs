use std::{
    collections::HashMap,
    convert::Infallible,
    fs, io,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, Version, header};
use http_body_util::{BodyExt, Empty, Full, combinators::BoxBody};
use hyper::{
    body::{Body as HyperBody, Frame, Incoming, SizeHint},
    service::service_fn,
    upgrade::OnUpgrade,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, CrlDistributionPoint, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, SerialNumber,
};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
};
use serde::Deserialize;
use time::{Duration as TimeDuration, OffsetDateTime};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tun2proxy::{ArgVerbosity, BoxError};

const DEFAULT_CA_NAME: &str = "tun2proxy simple_proxy MITM CA";
const MOCK_MOONSHOT_HOST: &str = "api.moonshot.cn";
const REWRITE_FROM_OPENAI_HOST: &str = "api.openai.com";
const REWRITE_TO_MOONSHOT_HOST: &str = "api.moonshot.cn";
const MOCK_MOONSHOT_JSON: &str = r#"{"ok":true,"source":"simple_proxy","host":"api.moonshot.cn","message":"mocked by simple_proxy"}"#;
const DEFAULT_CRL_PATH: &str = "/simple-proxy.crl";
const MAX_BODY_LOG_BYTES: usize = 4096;

type ProxyBody = BoxBody<Bytes, hyper::Error>;

fn about_info() -> &'static str {
    concat!("Simple HTTP proxy for tun2proxy debugging\nVersion: ", tun2proxy::version_info!())
}

#[derive(Debug, Clone, clap::Parser)]
#[command(author, version = tun2proxy::version_info!(), about = about_info(), long_about = None)]
struct SimpleProxyArgs {
    /// Proxy listen address
    #[arg(short, long, value_name = "IP:PORT", default_value = "127.0.0.1:8080")]
    listen_addr: SocketAddr,

    /// Enable TLS MITM for CONNECT tunnels and log decrypted HTTPS request headers
    #[arg(long)]
    mitm: bool,

    /// Root CA certificate PEM used to sign forged leaf certificates in MITM mode
    #[arg(long, value_name = "FILE", requires = "mitm", requires = "mitm_ca_key")]
    mitm_ca_cert: Option<PathBuf>,

    /// Root CA private key PEM used to sign forged leaf certificates in MITM mode
    #[arg(long, value_name = "FILE", requires = "mitm", requires = "mitm_ca_cert")]
    mitm_ca_key: Option<PathBuf>,

    /// Generate a new root CA cert/key pair into this directory and exit
    #[arg(long, value_name = "DIR", conflicts_with = "mitm")]
    generate_ca_dir: Option<PathBuf>,

    /// Common Name used when generating a new root CA
    #[arg(long, value_name = "NAME", default_value = DEFAULT_CA_NAME, requires = "generate_ca_dir")]
    generate_ca_name: String,

    /// Automatically import the MITM root CA into Windows Trusted Root Certification Authorities
    #[arg(long)]
    install_ca_to_system: bool,

    /// Local HTTP endpoint used to publish the CRL referenced by dynamically issued MITM certificates
    #[arg(long, value_name = "IP:PORT", default_value = "127.0.0.1:18080", requires = "mitm")]
    crl_listen_addr: SocketAddr,

    /// Verbosity level
    #[arg(short, long, value_name = "level", value_enum, default_value = "info")]
    verbosity: ArgVerbosity,

    /// YAML file used to configure host rewrite rules and request header rewrites
    #[arg(long, value_name = "FILE")]
    rewrite_rules_yaml: Option<PathBuf>,
}

#[derive(Debug, Clone)]
struct ParsedTarget {
    host: String,
    port: u16,
    path_and_query: String,
    authority: String,
}

#[derive(Debug, Clone)]
struct RequestSnapshot {
    method: String,
    version: Version,
    target: ParsedTarget,
    headers: Vec<(String, String)>,
}

#[derive(Clone)]
struct LogLabel {
    client_addr: SocketAddr,
    is_tls: bool,
    request: Arc<RequestSnapshot>,
}

struct TeeBody {
    inner: ProxyBody,
    label: LogLabel,
    preview: Arc<Mutex<Vec<u8>>>,
    truncated: Arc<AtomicBool>,
    saw_data: Arc<AtomicBool>,
    logged: bool,
}

impl TeeBody {
    fn log_once(&mut self) {
        if self.logged {
            return;
        }
        self.logged = true;
        if !request_expects_body(&self.label.request) && !self.saw_data.load(Ordering::Relaxed) {
            return;
        }
        let body = self.preview.lock().unwrap().clone();
        let truncated = self.truncated.load(Ordering::Relaxed);
        log_request_body(self.label.client_addr, &self.label.request, &body, truncated, self.label.is_tls);
    }
}

impl Drop for TeeBody {
    fn drop(&mut self) {
        self.log_once();
    }
}

impl HyperBody for TeeBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let result = Pin::new(&mut self.inner).poll_frame(cx);
        match &result {
            Poll::Ready(None) => self.log_once(),
            Poll::Ready(Some(Err(_))) => self.log_once(),
            _ => {}
        }
        result
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

struct MitmConfig {
    ca_cert_pem: String,
    ca_key_pem: String,
    crl_distribution_uri: String,
    tls_connector: TlsConnector,
    server_config_cache: Mutex<HashMap<String, Arc<ServerConfig>>>,
}

#[derive(Clone)]
struct CrlServerConfig {
    listen_addr: SocketAddr,
    path: String,
    response_body: Arc<Vec<u8>>,
}

#[derive(Debug, Clone)]
struct RewriteRule {
    from_host: String,
    to_host: String,
    header_overrides: Vec<(HeaderName, HeaderValue)>,
    header_rewrites: Vec<HeaderValueRewriteRule>,
}

#[derive(Debug, Clone)]
struct HeaderValueRewriteRule {
    name: HeaderName,
    from: String,
    to: String,
}

#[derive(Debug, Clone)]
struct RewriteConfig {
    rules: Vec<RewriteRule>,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct RewriteConfigFile {
    #[serde(default, rename = "rewrite_rules")]
    rules: Vec<RewriteRuleFile>,

    #[serde(default, rename = "REWRITE_FROM_OPENAI_HOST")]
    legacy_from_host: Option<String>,

    #[serde(default, rename = "REWRITE_TO_MOONSHOT_HOST")]
    legacy_to_host: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct RewriteRuleFile {
    from_host: String,
    to_host: String,

    #[serde(default)]
    headers: HeaderRewriteFile,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct HeaderRewriteFile {
    #[serde(default, alias = "overwrite", alias = "override")]
    set: HashMap<String, String>,

    #[serde(default)]
    rewrite: Vec<HeaderValueRewriteRuleFile>,
}

#[derive(Debug, Clone, Deserialize)]
struct HeaderValueRewriteRuleFile {
    name: String,
    from: String,
    to: String,
}

enum UpstreamSender {
    H1(hyper::client::conn::http1::SendRequest<ProxyBody>),
    H2(hyper::client::conn::http2::SendRequest<ProxyBody>),
}

#[derive(Clone, Copy)]
enum UpstreamProtocol {
    Http1,
    Http2,
}

impl UpstreamSender {
    fn protocol(&self) -> UpstreamProtocol {
        match self {
            Self::H1(_) => UpstreamProtocol::Http1,
            Self::H2(_) => UpstreamProtocol::Http2,
        }
    }

    async fn send_request(&mut self, req: Request<ProxyBody>) -> Result<Response<Incoming>, hyper::Error> {
        match self {
            Self::H1(sender) => sender.send_request(req).await,
            Self::H2(sender) => {
                sender.ready().await?;
                sender.send_request(req).await
            }
        }
    }
}

fn setup_logging(args: &SimpleProxyArgs) {
    let default = format!("{:?}", args.verbosity);
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(default)).init();
}

fn to_io_error(err: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, err.to_string())
}

fn split_host_port(authority: &str, default_port: u16) -> io::Result<(String, u16)> {
    if let Some(host) = authority.strip_prefix('[') {
        let Some((host, rest)) = host.split_once(']') else {
            return Err(to_io_error(format!("invalid IPv6 authority `{authority}`")));
        };
        let port = rest
            .strip_prefix(':')
            .and_then(|value| value.parse::<u16>().ok())
            .unwrap_or(default_port);
        return Ok((host.to_string(), port));
    }

    if let Some((host, port)) = authority.rsplit_once(':') {
        if !host.contains(':') {
            return Ok((host.to_string(), port.parse::<u16>().map_err(to_io_error)?));
        }
    }

    Ok((authority.to_string(), default_port))
}

fn get_header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(header_name, _)| header_name.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn path_and_query_from_uri(uri: &Uri) -> String {
    uri.path_and_query()
        .map(|value| value.as_str())
        .filter(|value| !value.is_empty())
        .unwrap_or("/")
        .to_string()
}

fn get_host_header<B>(req: &Request<B>) -> Option<String> {
    req.headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.to_string())
}

fn parse_non_connect_target<B>(req: &Request<B>) -> io::Result<ParsedTarget> {
    if req.uri().scheme().is_some() {
        let host = req
            .uri()
            .host()
            .ok_or_else(|| to_io_error(format!("request URI `{}` does not contain a host", req.uri())))?
            .to_string();
        let default_port = if req.uri().scheme_str() == Some("https") { 443 } else { 80 };
        let port = req.uri().port_u16().unwrap_or(default_port);
        let path_and_query = path_and_query_from_uri(req.uri());
        return Ok(ParsedTarget {
            authority: format!("{host}:{port}"),
            host,
            port,
            path_and_query,
        });
    }

    let authority = get_host_header(req).ok_or_else(|| to_io_error("request does not contain a Host header"))?;
    let (host, port) = split_host_port(&authority, 80)?;
    Ok(ParsedTarget {
        authority: format!("{host}:{port}"),
        host,
        port,
        path_and_query: path_and_query_from_uri(req.uri()),
    })
}

fn parse_connect_target<B>(req: &Request<B>) -> io::Result<ParsedTarget> {
    let authority = req
        .uri()
        .authority()
        .map(|value| value.as_str().to_string())
        .filter(|value| !value.is_empty())
        .or_else(|| {
            let path = req.uri().path();
            if path.is_empty() || path == "/" {
                None
            } else {
                Some(path.to_string())
            }
        })
        .or_else(|| get_host_header(req))
        .ok_or_else(|| to_io_error("CONNECT request is missing authority target"))?;
    let (host, port) = split_host_port(&authority, 443)?;
    Ok(ParsedTarget {
        authority: format!("{host}:{port}"),
        host,
        port,
        path_and_query: String::new(),
    })
}

fn parse_tunnel_request_target<B>(req: &Request<B>, fallback: &ParsedTarget) -> ParsedTarget {
    match parse_non_connect_target(req) {
        Ok(mut parsed) => {
            // Inside a CONNECT tunnel, browser requests are usually origin-form
            // (for example `GET /`) with `Host` lacking an explicit port.
            // In that case, inherit the tunnel port (typically 443) instead of
            // defaulting to 80.
            if req.uri().scheme().is_none()
                && req.uri().authority().is_none()
                && parsed.port == 80
                && fallback.port != 80
                && get_host_header(req).is_some_and(|h| !host_header_has_explicit_port(&h))
            {
                parsed.port = fallback.port;
                parsed.authority = format!("{}:{}", parsed.host, parsed.port);
            }
            parsed
        }
        Err(_) => ParsedTarget {
            host: fallback.host.clone(),
            port: fallback.port,
            authority: fallback.authority.clone(),
            path_and_query: path_and_query_from_uri(req.uri()),
        },
    }
}

fn host_header_has_explicit_port(host: &str) -> bool {
    if let Some(inner) = host.strip_prefix('[') {
        return inner
            .split_once(']')
            .and_then(|(_, rest)| rest.strip_prefix(':'))
            .is_some_and(|port| port.parse::<u16>().is_ok());
    }

    if let Some((name, port)) = host.rsplit_once(':') {
        return !name.contains(':') && port.parse::<u16>().is_ok();
    }

    false
}

impl RewriteConfig {
    fn default_rules() -> Self {
        Self {
            rules: vec![RewriteRule {
                from_host: REWRITE_FROM_OPENAI_HOST.to_string(),
                to_host: REWRITE_TO_MOONSHOT_HOST.to_string(),
                header_overrides: Vec::new(),
                header_rewrites: Vec::new(),
            }],
        }
    }

    fn from_args(args: &SimpleProxyArgs) -> io::Result<Self> {
        let Some(path) = args.rewrite_rules_yaml.as_deref() else {
            return Ok(Self::default_rules());
        };
        let raw = fs::read_to_string(path)
            .map_err(|err| io::Error::new(err.kind(), format!("failed to read rewrite YAML `{}`: {err}", path.display())))?;
        let file: RewriteConfigFile =
            serde_yaml::from_str(&raw).map_err(|err| to_io_error(format!("failed to parse rewrite YAML `{}`: {err}", path.display())))?;
        Self::from_file(file)
    }

    fn from_file(file: RewriteConfigFile) -> io::Result<Self> {
        let mut rules = Vec::new();
        for (idx, item) in file.rules.into_iter().enumerate() {
            rules.push(Self::build_rule(item).map_err(|err| to_io_error(format!("invalid rewrite_rules[{idx}]: {err}")))?);
        }

        if let (Some(from_host), Some(to_host)) = (file.legacy_from_host, file.legacy_to_host) {
            rules.push(RewriteRule {
                from_host,
                to_host,
                header_overrides: Vec::new(),
                header_rewrites: Vec::new(),
            });
        }

        if rules.is_empty() {
            return Ok(Self::default_rules());
        }

        Ok(Self { rules })
    }

    fn build_rule(raw: RewriteRuleFile) -> io::Result<RewriteRule> {
        let mut header_overrides = Vec::with_capacity(raw.headers.set.len());
        for (name, value) in raw.headers.set {
            let name = HeaderName::from_bytes(name.as_bytes()).map_err(to_io_error)?;
            let value = HeaderValue::from_str(&value).map_err(to_io_error)?;
            header_overrides.push((name, value));
        }

        let mut header_rewrites = Vec::with_capacity(raw.headers.rewrite.len());
        for item in raw.headers.rewrite {
            let name = HeaderName::from_bytes(item.name.as_bytes()).map_err(to_io_error)?;
            header_rewrites.push(HeaderValueRewriteRule {
                name,
                from: item.from,
                to: item.to,
            });
        }

        Ok(RewriteRule {
            from_host: raw.from_host,
            to_host: raw.to_host,
            header_overrides,
            header_rewrites,
        })
    }

    fn rewrite_upstream_target<'a>(&'a self, target: &ParsedTarget) -> (ParsedTarget, Option<&'a RewriteRule>) {
        if let Some(rule) = self.rules.iter().find(|rule| target.host.eq_ignore_ascii_case(&rule.from_host)) {
            return (
                ParsedTarget {
                    authority: format!("{}:{}", rule.to_host, target.port),
                    host: rule.to_host.clone(),
                    port: target.port,
                    path_and_query: target.path_and_query.clone(),
                },
                Some(rule),
            );
        }
        (target.clone(), None)
    }

    fn apply_request_header_rules(&self, headers: &mut HeaderMap, rule: Option<&RewriteRule>) -> io::Result<()> {
        let Some(rule) = rule else {
            return Ok(());
        };

        for rewrite in &rule.header_rewrites {
            let mut new_values = Vec::new();
            for value in headers.get_all(&rewrite.name) {
                let Ok(raw) = value.to_str() else {
                    continue;
                };
                let replaced = raw.replace(&rewrite.from, &rewrite.to);
                new_values.push(HeaderValue::from_str(&replaced).map_err(to_io_error)?);
            }
            if !new_values.is_empty() {
                headers.remove(&rewrite.name);
                for value in new_values {
                    headers.append(rewrite.name.clone(), value);
                }
            }
        }

        for (name, value) in &rule.header_overrides {
            headers.insert(name.clone(), value.clone());
        }

        Ok(())
    }
}

fn snapshot_request<B>(req: &Request<B>, target: ParsedTarget) -> RequestSnapshot {
    let headers = req
        .headers()
        .iter()
        .map(|(name, value)| (name.as_str().to_string(), value.to_str().unwrap_or("<non-utf8>").to_string()))
        .collect();
    RequestSnapshot {
        method: req.method().as_str().to_string(),
        version: req.version(),
        target,
        headers,
    }
}

fn log_request(client_addr: SocketAddr, req: &RequestSnapshot, is_tls: bool) {
    let scheme = if is_tls { "https" } else { "http" };
    let path = if req.method.eq_ignore_ascii_case("CONNECT") {
        "-"
    } else {
        req.target.path_and_query.as_str()
    };
    log::info!("{client_addr} -> {} {} {}", req.method, req.target.authority, path);
    log::info!("scheme: {scheme}");
    log::info!("domain: {}", req.target.host);
    log::debug!("version: {:?}", req.version);
    for (name, value) in &req.headers {
        log::info!("header: {name}: {value}");
    }
}

fn content_type(req: &RequestSnapshot) -> Option<&str> {
    get_header_value(&req.headers, "Content-Type")
}

fn request_expects_body(req: &RequestSnapshot) -> bool {
    if let Some(value) = get_header_value(&req.headers, "Content-Length")
        && value.trim().parse::<usize>().unwrap_or(0) > 0
    {
        return true;
    }
    if let Some(value) = get_header_value(&req.headers, "Transfer-Encoding")
        && value.split(',').any(|part| part.trim().eq_ignore_ascii_case("chunked"))
    {
        return true;
    }
    matches!(req.method.as_str(), "POST" | "PUT" | "PATCH")
}

fn is_likely_text_body(req: &RequestSnapshot, body: &[u8]) -> bool {
    if let Some(content_type) = content_type(req) {
        let content_type = content_type.to_ascii_lowercase();
        if content_type.starts_with("text/")
            || content_type.contains("json")
            || content_type.contains("xml")
            || content_type.contains("javascript")
            || content_type.contains("x-www-form-urlencoded")
            || content_type.contains("graphql")
        {
            return true;
        }
    }

    std::str::from_utf8(body)
        .map(|text| {
            !text.chars().any(|ch| {
                let cp = ch as u32;
                cp < 0x20 && ch != '\r' && ch != '\n' && ch != '\t'
            })
        })
        .unwrap_or(false)
}

fn format_body_preview(req: &RequestSnapshot, body: &[u8], truncated: bool) -> String {
    let suffix = if truncated { " [truncated]" } else { "" };
    if is_likely_text_body(req, body) {
        let text = String::from_utf8_lossy(body);
        return format!("{}{}", text.escape_debug(), suffix);
    }

    let hex = body.iter().map(|byte| format!("{byte:02x}")).collect::<Vec<_>>().join(" ");
    format!("<binary {} bytes: {}>{suffix}", body.len(), hex)
}

fn log_request_body(client_addr: SocketAddr, req: &RequestSnapshot, body: &[u8], truncated: bool, is_tls: bool) {
    if body.is_empty() {
        log::info!(
            "{client_addr} -> {} {} body: <empty>",
            if is_tls { "https" } else { "http" },
            req.target.authority
        );
        return;
    }

    log::info!(
        "{client_addr} -> {} {} body: {}",
        if is_tls { "https" } else { "http" },
        req.target.authority,
        format_body_preview(req, body, truncated)
    );
}

fn empty_body() -> ProxyBody {
    Empty::<Bytes>::new().map_err(|never| match never {}).boxed()
}

fn full_body(body: impl Into<Bytes>) -> ProxyBody {
    Full::new(body.into()).map_err(|never| match never {}).boxed()
}

fn text_response(status: StatusCode, message: &str) -> Response<ProxyBody> {
    let mut resp = Response::new(full_body(Bytes::from(format!("{message}\n"))));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    resp
}

fn strip_hop_by_hop_headers(headers: &mut HeaderMap) {
    let mut extra_tokens = Vec::new();
    for value in headers.get_all(header::CONNECTION) {
        if let Ok(text) = value.to_str() {
            for token in text.split(',') {
                let token = token.trim();
                if !token.is_empty() {
                    extra_tokens.push(token.to_ascii_lowercase());
                }
            }
        }
    }

    headers.remove(header::CONNECTION);
    for name in [
        "proxy-connection",
        "proxy-authorization",
        "proxy-authenticate",
        "keep-alive",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
    for token in extra_tokens {
        if let Ok(name) = HeaderName::from_bytes(token.as_bytes()) {
            headers.remove(name);
        }
    }
}

fn build_origin_form_uri(path_and_query: &str) -> io::Result<Uri> {
    let pq = if path_and_query.is_empty() { "/" } else { path_and_query };
    Uri::builder().path_and_query(pq).build().map_err(to_io_error)
}

fn authority_for_uri(host: &str, port: u16, is_https: bool) -> String {
    let host_for_uri = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let default_port = if is_https { 443 } else { 80 };
    if port == default_port {
        host_for_uri
    } else {
        format!("{host_for_uri}:{port}")
    }
}

fn build_absolute_https_uri(target: &ParsedTarget) -> io::Result<Uri> {
    let authority = authority_for_uri(&target.host, target.port, true);
    let path_and_query = if target.path_and_query.is_empty() {
        "/"
    } else {
        target.path_and_query.as_str()
    };
    format!("https://{authority}{path_and_query}").parse::<Uri>().map_err(to_io_error)
}

fn apply_origin_form_and_strip(parts: &mut http::request::Parts, target: &ParsedTarget) -> io::Result<()> {
    parts.uri = build_origin_form_uri(&target.path_and_query)?;
    strip_hop_by_hop_headers(&mut parts.headers);
    parts
        .headers
        .insert(header::HOST, HeaderValue::from_str(&target.authority).map_err(to_io_error)?);
    Ok(())
}

fn apply_upstream_request_target_and_strip(
    parts: &mut http::request::Parts,
    target: &ParsedTarget,
    protocol: UpstreamProtocol,
) -> io::Result<()> {
    match protocol {
        UpstreamProtocol::Http1 => apply_origin_form_and_strip(parts, target),
        UpstreamProtocol::Http2 => {
            parts.uri = build_absolute_https_uri(target)?;
            strip_hop_by_hop_headers(&mut parts.headers);
            let authority = authority_for_uri(&target.host, target.port, true);
            parts
                .headers
                .insert(header::HOST, HeaderValue::from_str(&authority).map_err(to_io_error)?);
            Ok(())
        }
    }
}

fn tee_body(body: Incoming, label: LogLabel) -> ProxyBody {
    let preview = Arc::new(Mutex::new(Vec::with_capacity(MAX_BODY_LOG_BYTES.min(512))));
    let truncated = Arc::new(AtomicBool::new(false));
    let saw_data = Arc::new(AtomicBool::new(false));

    let preview_for_map = preview.clone();
    let truncated_for_map = truncated.clone();
    let saw_for_map = saw_data.clone();
    let mapped = body
        .map_frame(move |frame| {
            if let Some(data) = frame.data_ref() {
                saw_for_map.store(true, Ordering::Relaxed);
                let mut guard = preview_for_map.lock().unwrap();
                let remaining = MAX_BODY_LOG_BYTES.saturating_sub(guard.len());
                if remaining > 0 {
                    let take = remaining.min(data.len());
                    guard.extend_from_slice(&data[..take]);
                    if take < data.len() {
                        truncated_for_map.store(true, Ordering::Relaxed);
                    }
                } else if !data.is_empty() {
                    truncated_for_map.store(true, Ordering::Relaxed);
                }
            }
            frame
        })
        .boxed();

    TeeBody {
        inner: mapped,
        label,
        preview,
        truncated,
        saw_data,
        logged: false,
    }
    .boxed()
}

fn clamp_preview(bytes: &[u8]) -> (Vec<u8>, bool) {
    if bytes.len() <= MAX_BODY_LOG_BYTES {
        return (bytes.to_vec(), false);
    }
    (bytes[..MAX_BODY_LOG_BYTES].to_vec(), true)
}

fn load_ca_pem(path: &Path) -> io::Result<String> {
    fs::read_to_string(path).map_err(|err| io::Error::new(err.kind(), format!("failed to read `{}`: {err}", path.display())))
}

fn cert_path_for_generated_ca(dir: &Path) -> PathBuf {
    dir.join("simple_proxy_ca_cert.pem")
}

fn key_path_for_generated_ca(dir: &Path) -> PathBuf {
    dir.join("simple_proxy_ca_key.pem")
}

fn build_crl_distribution_uri(listen_addr: SocketAddr) -> String {
    format!("http://{}:{}{}", listen_addr.ip(), listen_addr.port(), DEFAULT_CRL_PATH)
}

#[cfg(target_os = "windows")]
fn install_ca_to_system(cert_path: &Path) -> io::Result<()> {
    let output = std::process::Command::new("certutil")
        .args(["-addstore", "-f", "Root"])
        .arg(cert_path)
        .output()?;

    if output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            if !line.trim().is_empty() {
                log::info!("certutil: {}", line.trim());
            }
        }
        log::info!(
            "installed CA certificate into Windows Trusted Root Certification Authorities: {}",
            cert_path.display()
        );
        return Ok(());
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "failed to import `{}` into LocalMachine Root store. Run an elevated shell. certutil stdout: {} stderr: {}",
            cert_path.display(),
            stdout.trim(),
            stderr.trim()
        ),
    ))
}

#[cfg(not(target_os = "windows"))]
fn install_ca_to_system(cert_path: &Path) -> io::Result<()> {
    let _ = cert_path;
    Err(to_io_error("--install-ca-to-system is currently supported only on Windows"))
}

impl MitmConfig {
    fn from_args(args: &SimpleProxyArgs) -> io::Result<Option<Arc<Self>>> {
        if !args.mitm {
            return Ok(None);
        }

        let ca_cert_path = args
            .mitm_ca_cert
            .as_deref()
            .ok_or_else(|| to_io_error("--mitm requires --mitm-ca-cert"))?;
        let ca_key_path = args
            .mitm_ca_key
            .as_deref()
            .ok_or_else(|| to_io_error("--mitm requires --mitm-ca-key"))?;
        let ca_cert_pem = load_ca_pem(ca_cert_path)?;
        let ca_key_pem = load_ca_pem(ca_key_path)?;
        let crl_distribution_uri = build_crl_distribution_uri(args.crl_listen_addr);

        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let native_result = rustls_native_certs::load_native_certs();
        let native_count = native_result.certs.len();
        if !native_result.errors.is_empty() {
            log::warn!(
                "encountered {} errors while loading native root certificates",
                native_result.errors.len()
            );
        }
        let mut native_added = 0usize;
        for cert in native_result.certs {
            if roots.add(cert).is_ok() {
                native_added += 1;
            }
        }
        log::info!("loaded {native_added}/{native_count} native root certificates for upstream TLS validation");
        let mut client_config = ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
        // Prefer interoperability in MITM mode: some origins are sensitive to
        // h2 framing/normalization when traversing middleboxes, so force h1 upstream.
        client_config.alpn_protocols = vec![b"http/1.1".to_vec()];

        Ok(Some(Arc::new(Self {
            ca_cert_pem,
            ca_key_pem,
            crl_distribution_uri,
            tls_connector: TlsConnector::from(Arc::new(client_config)),
            server_config_cache: Mutex::new(HashMap::new()),
        })))
    }

    fn server_config_for_host(&self, host: &str) -> io::Result<Arc<ServerConfig>> {
        if let Some(config) = self.server_config_cache.lock().unwrap().get(host).cloned() {
            return Ok(config);
        }

        let ca_key = KeyPair::from_pem(&self.ca_key_pem).map_err(to_io_error)?;
        let issuer = Issuer::from_ca_cert_pem(&self.ca_cert_pem, ca_key).map_err(to_io_error)?;

        let mut params = CertificateParams::new(vec![host.to_string()]).map_err(to_io_error)?;
        params.is_ca = IsCa::NoCa;
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, host.to_string());
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::KeyEncipherment];
        params.crl_distribution_points = vec![CrlDistributionPoint {
            uris: vec![self.crl_distribution_uri.clone()],
        }];

        let leaf_key = KeyPair::generate().map_err(to_io_error)?;
        let cert = params.signed_by(&leaf_key, &issuer).map_err(to_io_error)?;
        let key_der: PrivateKeyDer<'static> = PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into();
        let mut server_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key_der)
            .map_err(to_io_error)?;
        server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let config = Arc::new(server_config);

        self.server_config_cache.lock().unwrap().insert(host.to_string(), config.clone());
        Ok(config)
    }

    async fn connect_upstream_tls(&self, host: &str, port: u16) -> io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let upstream = connect_target(host, port).await?;
        let server_name = server_name_for_host(host)?;
        self.tls_connector.connect(server_name, upstream).await.map_err(to_io_error)
    }
}

fn server_name_for_host(host: &str) -> io::Result<ServerName<'static>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(host.to_string()).map_err(to_io_error)
}

fn generate_ca_files(dir: &Path, common_name: &str) -> io::Result<PathBuf> {
    fs::create_dir_all(dir)?;

    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, common_name);
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
    ];

    let key = KeyPair::generate().map_err(to_io_error)?;
    let cert = params.self_signed(&key).map_err(to_io_error)?;

    let cert_path = cert_path_for_generated_ca(dir);
    let key_path = key_path_for_generated_ca(dir);
    fs::write(&cert_path, cert.pem())?;
    fs::write(&key_path, key.serialize_pem())?;

    println!("Generated CA certificate: {}", cert_path.display());
    println!("Generated CA private key: {}", key_path.display());
    println!("Install the CA certificate into the client trust store before using --mitm.");
    Ok(cert_path)
}

fn build_empty_crl_der(ca_cert_pem: &str, ca_key_pem: &str) -> io::Result<Vec<u8>> {
    let ca_key = KeyPair::from_pem(ca_key_pem).map_err(to_io_error)?;
    let issuer = Issuer::from_ca_cert_pem(ca_cert_pem, ca_key).map_err(to_io_error)?;
    let now = OffsetDateTime::now_utc();
    let next = now + TimeDuration::days(7);
    let crl = CertificateRevocationListParams {
        this_update: now,
        next_update: next,
        crl_number: SerialNumber::from(1u64),
        issuing_distribution_point: None,
        revoked_certs: Vec::new(),
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(&issuer)
    .map_err(to_io_error)?;
    Ok(crl.der().as_ref().to_vec())
}

async fn connect_target(host: &str, port: u16) -> io::Result<TcpStream> {
    let mut addrs = tokio::net::lookup_host((host, port)).await?;
    let addr = addrs
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("no address found for {host}:{port}")))?;
    TcpStream::connect(addr).await
}

fn looks_like_tls_client_hello(buf: &[u8]) -> bool {
    if buf.len() < 3 {
        return false;
    }
    let content_type = buf[0];
    let major = buf[1];
    let minor = buf[2];

    if content_type != 22 {
        return false;
    }
    if major != 3 {
        return false;
    }

    matches!(minor, 0..=4)
}

async fn handle_client_request(
    req: Request<Incoming>,
    client_addr: SocketAddr,
    mitm: Option<Arc<MitmConfig>>,
    rewrite_config: Arc<RewriteConfig>,
) -> Result<Response<ProxyBody>, Infallible> {
    let result = if req.method() == Method::CONNECT {
        handle_connect(req, client_addr, mitm, rewrite_config).await
    } else {
        handle_plain_http(req, client_addr, rewrite_config).await
    };

    Ok(match result {
        Ok(response) => response,
        Err(err) => {
            log::warn!("{client_addr} proxy error: {err}");
            text_response(StatusCode::BAD_GATEWAY, &err.to_string())
        }
    })
}

async fn handle_plain_http(
    req: Request<Incoming>,
    client_addr: SocketAddr,
    rewrite_config: Arc<RewriteConfig>,
) -> io::Result<Response<ProxyBody>> {
    let parsed_target = parse_non_connect_target(&req)?;
    let (target, matched_rule) = rewrite_config.rewrite_upstream_target(&parsed_target);
    if target.host != parsed_target.host {
        log::info!("{client_addr} rewrite upstream host: {} -> {}", parsed_target.host, target.host);
    }
    let snapshot = Arc::new(snapshot_request(&req, target.clone()));
    log_request(client_addr, &snapshot, false);

    let upstream = connect_target(&target.host, target.port).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(upstream))
        .await
        .map_err(to_io_error)?;
    tokio::spawn(async move {
        if let Err(err) = conn.await {
            log::debug!("upstream http1 connection ended with error: {err}");
        }
    });

    let (mut parts, body) = req.into_parts();
    apply_origin_form_and_strip(&mut parts, &target)?;
    rewrite_config.apply_request_header_rules(&mut parts.headers, matched_rule)?;
    let body = tee_body(
        body,
        LogLabel {
            client_addr,
            is_tls: false,
            request: snapshot,
        },
    );
    let forward_req = Request::from_parts(parts, body);
    let response = sender.send_request(forward_req).await.map_err(to_io_error)?;
    Ok(response.map(|body| body.boxed()))
}

async fn handle_connect(
    req: Request<Incoming>,
    client_addr: SocketAddr,
    mitm: Option<Arc<MitmConfig>>,
    rewrite_config: Arc<RewriteConfig>,
) -> io::Result<Response<ProxyBody>> {
    let target = parse_connect_target(&req)?;
    let snapshot = snapshot_request(&req, target.clone());
    log_request(client_addr, &snapshot, true);

    let on_upgrade = hyper::upgrade::on(req);
    tokio::spawn(async move {
        if let Err(err) = handle_connect_upgrade(on_upgrade, client_addr, target, mitm, rewrite_config).await {
            log::warn!("{client_addr} CONNECT tunnel error: {err}");
        }
    });

    let mut response = Response::new(empty_body());
    *response.status_mut() = StatusCode::OK;
    Ok(response)
}

async fn handle_connect_upgrade(
    on_upgrade: OnUpgrade,
    client_addr: SocketAddr,
    target: ParsedTarget,
    mitm: Option<Arc<MitmConfig>>,
    rewrite_config: Arc<RewriteConfig>,
) -> io::Result<()> {
    let upgraded = on_upgrade.await.map_err(to_io_error)?;
    let upgraded = TokioIo::new(upgraded);

    let Some(mitm) = mitm else {
        return tunnel_bidirectional(upgraded, &target).await;
    };

    if target.host.parse::<IpAddr>().is_ok() {
        log::info!(
            "{client_addr} -> {} bypassing MITM because CONNECT target is an IP literal",
            target.authority
        );
        return tunnel_bidirectional(upgraded, &target).await;
    }

    let mut client_io = tokio::io::BufReader::new(upgraded);
    let default_for_https = target.port == 443;
    let should_mitm = {
        let preview = client_io.fill_buf().await?;
        if preview.is_empty() {
            default_for_https
        } else {
            looks_like_tls_client_hello(preview)
        }
    };

    if !should_mitm {
        log::info!(
            "{client_addr} -> {} bypassing MITM because tunnel payload does not look like TLS",
            target.authority
        );
        return tunnel_bidirectional(client_io, &target).await;
    }

    handle_connect_mitm(client_io, client_addr, target, mitm, rewrite_config).await
}

async fn tunnel_bidirectional<S>(mut client_io: S, target: &ParsedTarget) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut upstream = connect_target(&target.host, target.port).await?;
    let _ = tokio::io::copy_bidirectional(&mut client_io, &mut upstream).await?;
    Ok(())
}

async fn handle_connect_mitm<S>(
    client_stream: S,
    client_addr: SocketAddr,
    target: ParsedTarget,
    mitm: Arc<MitmConfig>,
    rewrite_config: Arc<RewriteConfig>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let server_config = mitm.server_config_for_host(&target.host)?;
    let acceptor = TlsAcceptor::from(server_config);
    let client_tls = acceptor.accept(client_stream).await.map_err(to_io_error)?;

    if target.host.eq_ignore_ascii_case(MOCK_MOONSHOT_HOST) {
        return serve_mock_json_over_tls(client_tls, client_addr, target).await;
    }

    let (upstream_target, _) = rewrite_config.rewrite_upstream_target(&target);
    if upstream_target.host != target.host {
        log::info!("{client_addr} rewrite upstream host: {} -> {}", target.host, upstream_target.host);
    }

    let upstream_tls = mitm.connect_upstream_tls(&upstream_target.host, upstream_target.port).await?;
    let upstream_h2 = upstream_tls.get_ref().1.alpn_protocol().map(|alpn| alpn == b"h2").unwrap_or(false);

    let sender = if upstream_h2 {
        let (sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .handshake(TokioIo::new(upstream_tls))
            .await
            .map_err(to_io_error)?;
        tokio::spawn(async move {
            if let Err(err) = conn.await {
                log::debug!("upstream http2 connection ended with error: {err}");
            }
        });
        UpstreamSender::H2(sender)
    } else {
        let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(upstream_tls))
            .await
            .map_err(to_io_error)?;
        tokio::spawn(async move {
            if let Err(err) = conn.await {
                log::debug!("upstream http1 connection ended with error: {err}");
            }
        });
        UpstreamSender::H1(sender)
    };
    let sender = Arc::new(tokio::sync::Mutex::new(sender));
    let tunnel_target = upstream_target.clone();

    let service = service_fn(move |req| {
        let sender = sender.clone();
        let tunnel_target = tunnel_target.clone();
        let rewrite_config = rewrite_config.clone();
        async move { handle_mitm_request(req, client_addr, tunnel_target, sender, rewrite_config).await }
    });
    let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
    builder
        .serve_connection_with_upgrades(TokioIo::new(client_tls), service)
        .await
        .map_err(to_io_error)?;
    Ok(())
}

async fn handle_mitm_request(
    req: Request<Incoming>,
    client_addr: SocketAddr,
    tunnel_target: ParsedTarget,
    sender: Arc<tokio::sync::Mutex<UpstreamSender>>,
    rewrite_config: Arc<RewriteConfig>,
) -> Result<Response<ProxyBody>, Infallible> {
    let result = async {
        let parsed_target = parse_tunnel_request_target(&req, &tunnel_target);
        let (target, matched_rule) = rewrite_config.rewrite_upstream_target(&parsed_target);
        if target.host != parsed_target.host {
            log::info!("{client_addr} rewrite request host: {} -> {}", parsed_target.host, target.host);
        }
        let snapshot = Arc::new(snapshot_request(&req, target.clone()));
        log_request(client_addr, &snapshot, true);

        let upstream_protocol = {
            let lock = sender.lock().await;
            lock.protocol()
        };
        let (mut parts, body) = req.into_parts();
        apply_upstream_request_target_and_strip(&mut parts, &target, upstream_protocol)?;
        rewrite_config.apply_request_header_rules(&mut parts.headers, matched_rule)?;
        if let Some(host) = parts.headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
            log::info!("{client_addr} upstream host header: {host}");
        }
        let body = tee_body(
            body,
            LogLabel {
                client_addr,
                is_tls: true,
                request: snapshot,
            },
        );
        let forward = Request::from_parts(parts, body);
        let upstream_response = {
            let mut lock = sender.lock().await;
            lock.send_request(forward).await
        }
        .map_err(to_io_error)?;
        Ok::<Response<ProxyBody>, io::Error>(upstream_response.map(|body| body.boxed()))
    }
    .await;

    Ok(match result {
        Ok(response) => response,
        Err(err) => {
            log::warn!("{client_addr} MITM request error: {err}; debug={err:?}");
            text_response(StatusCode::BAD_GATEWAY, &err.to_string())
        }
    })
}

async fn serve_mock_json_over_tls<S>(
    client_tls: tokio_rustls::server::TlsStream<S>,
    client_addr: SocketAddr,
    target: ParsedTarget,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = service_fn(move |req| {
        let target = target.clone();
        async move { handle_mock_moonshot_request(req, client_addr, target).await }
    });
    let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
    builder
        .serve_connection_with_upgrades(TokioIo::new(client_tls), service)
        .await
        .map_err(to_io_error)?;
    Ok(())
}

async fn handle_mock_moonshot_request(
    req: Request<Incoming>,
    client_addr: SocketAddr,
    target: ParsedTarget,
) -> Result<Response<ProxyBody>, Infallible> {
    let result = async {
        let parsed = parse_tunnel_request_target(&req, &target);
        let snapshot = snapshot_request(&req, parsed);
        log_request(client_addr, &snapshot, true);
        let (parts, body) = req.into_parts();
        let _ = parts;
        let collected = body.collect().await.map_err(to_io_error)?;
        let bytes = collected.to_bytes();
        if request_expects_body(&snapshot) || !bytes.is_empty() {
            let (preview, truncated) = clamp_preview(bytes.as_ref());
            log_request_body(client_addr, &snapshot, &preview, truncated, true);
        }

        let mut response = Response::new(full_body(Bytes::from_static(MOCK_MOONSHOT_JSON.as_bytes())));
        *response.status_mut() = StatusCode::OK;
        response
            .headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json; charset=utf-8"));
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        Ok::<Response<ProxyBody>, io::Error>(response)
    }
    .await;

    Ok(match result {
        Ok(response) => response,
        Err(err) => text_response(StatusCode::BAD_GATEWAY, &err.to_string()),
    })
}

async fn serve_crl_http(config: CrlServerConfig, shutdown_token: tokio_util::sync::CancellationToken) -> io::Result<()> {
    let listener = TcpListener::bind(config.listen_addr).await?;
    log::info!(
        "CRL server listening on http://{}:{}{}",
        config.listen_addr.ip(),
        config.listen_addr.port(),
        config.path
    );

    loop {
        let (stream, peer) = tokio::select! {
            accept = listener.accept() => accept?,
            _ = shutdown_token.cancelled() => break,
        };
        let path = config.path.clone();
        let body = config.response_body.clone();
        tokio::spawn(async move {
            let service = service_fn(move |req| {
                let path = path.clone();
                let body = body.clone();
                async move { Ok::<_, Infallible>(handle_crl_request(req, &path, body.as_ref())) }
            });
            if let Err(err) = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await
            {
                log::debug!("CRL server request failed from {peer}: {err}");
            }
        });
    }

    Ok(())
}

fn handle_crl_request(req: Request<Incoming>, path: &str, body: &[u8]) -> Response<ProxyBody> {
    if req.method() != Method::GET && req.method() != Method::HEAD {
        return Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .body(empty_body())
            .unwrap_or_else(|_| Response::new(empty_body()));
    }

    if req.uri().path() != path {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(empty_body())
            .unwrap_or_else(|_| Response::new(empty_body()));
    }

    let mut response = Response::new(if req.method() == Method::HEAD {
        empty_body()
    } else {
        full_body(Bytes::copy_from_slice(body))
    });
    *response.status_mut() = StatusCode::OK;
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("application/pkix-crl"));
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=300"));
    response.headers_mut().insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&body.len().to_string()).unwrap_or_else(|_| HeaderValue::from_static("0")),
    );
    response
}

async fn serve_connection(
    stream: TcpStream,
    client_addr: SocketAddr,
    mitm: Option<Arc<MitmConfig>>,
    rewrite_config: Arc<RewriteConfig>,
) -> io::Result<()> {
    let service = service_fn(move |req| handle_client_request(req, client_addr, mitm.clone(), rewrite_config.clone()));
    let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
    builder
        .serve_connection_with_upgrades(TokioIo::new(stream), service)
        .await
        .map_err(to_io_error)?;
    Ok(())
}

async fn run(
    args: SimpleProxyArgs,
    mitm: Option<Arc<MitmConfig>>,
    rewrite_config: Arc<RewriteConfig>,
    crl_server: Option<CrlServerConfig>,
    shutdown_token: tokio_util::sync::CancellationToken,
) -> io::Result<()> {
    if let Some(crl_server) = crl_server {
        tokio::spawn({
            let shutdown_token = shutdown_token.clone();
            async move {
                if let Err(err) = serve_crl_http(crl_server, shutdown_token).await {
                    log::error!("CRL server error: {err}");
                }
            }
        });
    }

    let listener = TcpListener::bind(args.listen_addr).await?;
    if mitm.is_some() {
        log::info!("simple proxy listening on {} with MITM enabled", args.listen_addr);
    } else {
        log::info!("simple proxy listening on {}", args.listen_addr);
    }

    loop {
        let (stream, client_addr) = tokio::select! {
            accept = listener.accept() => accept?,
            _ = shutdown_token.cancelled() => break,
        };
        let mitm = mitm.clone();
        let rewrite_config = rewrite_config.clone();
        tokio::spawn(async move {
            if let Err(err) = serve_connection(stream, client_addr, mitm, rewrite_config).await {
                log::debug!("{client_addr} connection closed with error: {err}");
            }
        });
    }

    Ok(())
}

async fn main_async(args: SimpleProxyArgs) -> Result<(), BoxError> {
    if let Some(dir) = &args.generate_ca_dir {
        let cert_path = generate_ca_files(dir, &args.generate_ca_name)?;
        if args.install_ca_to_system {
            install_ca_to_system(&cert_path)?;
        }
        return Ok(());
    }

    if args.install_ca_to_system {
        let cert_path = args
            .mitm_ca_cert
            .as_deref()
            .ok_or_else(|| to_io_error("--install-ca-to-system requires --generate-ca-dir or --mitm-ca-cert"))?;
        install_ca_to_system(cert_path)?;
    }

    let mitm = MitmConfig::from_args(&args)?;
    let rewrite_config = Arc::new(RewriteConfig::from_args(&args)?);
    log::info!("loaded {} rewrite rule(s)", rewrite_config.rules.len());
    let crl_server = if let Some(mitm) = &mitm {
        Some(CrlServerConfig {
            listen_addr: args.crl_listen_addr,
            path: DEFAULT_CRL_PATH.to_string(),
            response_body: Arc::new(build_empty_crl_der(&mitm.ca_cert_pem, &mitm.ca_key_pem)?),
        })
    } else {
        None
    };
    let shutdown_token = tokio_util::sync::CancellationToken::new();
    let main_loop_handle = tokio::spawn(run(args, mitm, rewrite_config, crl_server, shutdown_token.clone()));

    let ctrlc_fired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let ctrlc_fired_clone = ctrlc_fired.clone();
    let ctrlc_handler = ctrlc2::AsyncCtrlC::new(move || {
        log::info!("Ctrl-C received, exiting...");
        ctrlc_fired_clone.store(true, std::sync::atomic::Ordering::SeqCst);
        shutdown_token.cancel();
        true
    })?;

    main_loop_handle.await??;

    if ctrlc_fired.load(std::sync::atomic::Ordering::SeqCst) {
        ctrlc_handler.await?;
    }

    Ok(())
}

fn main() -> Result<(), BoxError> {
    dotenvy::dotenv().ok();
    let args = <SimpleProxyArgs as clap::Parser>::parse();
    setup_logging(&args);

    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    rt.block_on(main_async(args))
}

#[cfg(test)]
mod tests {
    use super::{
        HeaderRewriteFile, HeaderValueRewriteRuleFile, ParsedTarget, RewriteConfig, RewriteConfigFile, RewriteRuleFile, UpstreamProtocol,
        apply_origin_form_and_strip, apply_upstream_request_target_and_strip, parse_non_connect_target, parse_tunnel_request_target,
    };
    use bytes::Bytes;
    use http::{HeaderMap, HeaderValue, Request};
    use http_body_util::Empty;

    #[test]
    fn strips_proxy_headers_and_uses_origin_form_uri() {
        let req = Request::builder()
            .method("GET")
            .uri("http://example.com/demo?x=1")
            .header("Host", "example.com")
            .header("Proxy-Connection", "keep-alive")
            .header("Connection", "keep-alive, x-custom")
            .header("x-custom", "1")
            .body(Empty::<Bytes>::new())
            .unwrap();

        let target = parse_non_connect_target(&req).unwrap();
        let (mut parts, _body) = req.into_parts();
        apply_origin_form_and_strip(&mut parts, &target).unwrap();

        assert_eq!(parts.uri.to_string(), "/demo?x=1");
        assert!(parts.headers.get("Proxy-Connection").is_none());
        assert!(parts.headers.get("Connection").is_none());
        assert!(parts.headers.get("x-custom").is_none());
    }

    #[test]
    fn uses_absolute_https_uri_for_http2_upstream() {
        let req = Request::builder()
            .method("GET")
            .uri("/")
            .header("Host", "api.openai.com:443")
            .header("Connection", "keep-alive")
            .body(Empty::<Bytes>::new())
            .unwrap();

        let target = super::ParsedTarget {
            authority: "api.openai.com:443".to_string(),
            host: "api.openai.com".to_string(),
            port: 443,
            path_and_query: "/".to_string(),
        };
        let (mut parts, _body) = req.into_parts();
        apply_upstream_request_target_and_strip(&mut parts, &target, UpstreamProtocol::Http2).unwrap();

        assert_eq!(parts.uri.to_string(), "https://api.openai.com/");
        assert_eq!(parts.headers.get("host").unwrap(), "api.openai.com");
        assert!(parts.headers.get("Connection").is_none());
    }

    #[test]
    fn rewrites_openai_host_to_moonshot_host() {
        let target = ParsedTarget {
            authority: "api.openai.com:443".to_string(),
            host: "api.openai.com".to_string(),
            port: 443,
            path_and_query: "/v1/models".to_string(),
        };
        let config = RewriteConfig::default_rules();
        let (rewritten, _) = config.rewrite_upstream_target(&target);

        assert_eq!(rewritten.host, "api.moonshot.cn");
        assert_eq!(rewritten.authority, "api.moonshot.cn:443");
        assert_eq!(rewritten.path_and_query, "/v1/models");
    }

    #[test]
    fn keeps_non_openai_host_unchanged() {
        let target = ParsedTarget {
            authority: "example.com:443".to_string(),
            host: "example.com".to_string(),
            port: 443,
            path_and_query: "/".to_string(),
        };
        let config = RewriteConfig::default_rules();
        let (rewritten, rule) = config.rewrite_upstream_target(&target);

        assert_eq!(rewritten.host, "example.com");
        assert_eq!(rewritten.authority, "example.com:443");
        assert!(rule.is_none());
    }

    #[test]
    fn tunnel_origin_form_inherits_connect_port_when_host_has_no_port() {
        let req = Request::builder()
            .method("GET")
            .uri("/")
            .header("Host", "api.openai.com")
            .body(Empty::<Bytes>::new())
            .unwrap();

        let fallback = ParsedTarget {
            authority: "api.openai.com:443".to_string(),
            host: "api.openai.com".to_string(),
            port: 443,
            path_and_query: String::new(),
        };

        let parsed = parse_tunnel_request_target(&req, &fallback);
        assert_eq!(parsed.host, "api.openai.com");
        assert_eq!(parsed.port, 443);
        assert_eq!(parsed.authority, "api.openai.com:443");
    }

    #[test]
    fn supports_multiple_rewrite_rules_from_yaml_shape() {
        let cfg = RewriteConfig::from_file(RewriteConfigFile {
            rules: vec![
                RewriteRuleFile {
                    from_host: "a.com".to_string(),
                    to_host: "b.com".to_string(),
                    headers: HeaderRewriteFile::default(),
                },
                RewriteRuleFile {
                    from_host: "x.com".to_string(),
                    to_host: "y.com".to_string(),
                    headers: HeaderRewriteFile::default(),
                },
            ],
            legacy_from_host: None,
            legacy_to_host: None,
        })
        .unwrap();

        let target = ParsedTarget {
            authority: "x.com:443".to_string(),
            host: "x.com".to_string(),
            port: 443,
            path_and_query: "/".to_string(),
        };
        let (rewritten, _) = cfg.rewrite_upstream_target(&target);
        assert_eq!(rewritten.host, "y.com");
    }

    #[test]
    fn rewrites_and_overrides_headers() {
        let cfg = RewriteConfig::from_file(RewriteConfigFile {
            rules: vec![RewriteRuleFile {
                from_host: "api.openai.com".to_string(),
                to_host: "api.moonshot.cn".to_string(),
                headers: HeaderRewriteFile {
                    set: [("x-fixed".to_string(), "fixed".to_string())].into_iter().collect(),
                    rewrite: vec![HeaderValueRewriteRuleFile {
                        name: "authorization".to_string(),
                        from: "sk-".to_string(),
                        to: "mk-".to_string(),
                    }],
                },
            }],
            legacy_from_host: None,
            legacy_to_host: None,
        })
        .unwrap();

        let target = ParsedTarget {
            authority: "api.openai.com:443".to_string(),
            host: "api.openai.com".to_string(),
            port: 443,
            path_and_query: "/".to_string(),
        };
        let (_rewritten, rule) = cfg.rewrite_upstream_target(&target);
        let mut headers = HeaderMap::new();
        headers.insert("authorization", HeaderValue::from_static("Bearer sk-123"));

        cfg.apply_request_header_rules(&mut headers, rule).unwrap();

        assert_eq!(headers.get("authorization").unwrap(), "Bearer mk-123");
        assert_eq!(headers.get("x-fixed").unwrap(), "fixed");
    }
}
