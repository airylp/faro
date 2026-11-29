//! «¿Por qué no conecta?»: prueba un destino paso a paso —nombre (DNS), conexión
//! TCP a cada dirección, saludo TLS con su certificado y, si es web, la respuesta
//! HTTP— y explica cada fallo con palabras.

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(5);
/// Direcciones que se prueban como máximo.
const MAX_ADDRS: usize = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Ok,
    Warn,
    Err,
    Info,
}

#[derive(Clone, Debug)]
pub struct Step {
    pub level: Level,
    pub title: String,
    pub detail: String,
    pub ms: Option<u128>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsMode {
    Auto,
    Yes,
    No,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Target {
    pub host: String,
    pub port: u16,
    /// Hay que hablar TLS (por el esquema o el puerto).
    pub tls: bool,
    /// Es web: se pide la cabecera de `path`.
    pub http: bool,
    pub path: String,
    /// No se dio puerto ni esquema: se supuso 443.
    pub assumed_port: bool,
}

/// `host`, `host:puerto`, `[ipv6]:puerto`, `https://host/ruta`, `jdbc:…//host:puerto/…`,
/// `ldaps://…`, `smtp://…`…
pub fn parse_target(input: &str) -> Result<Target, String> {
    let mut s = input.trim();
    if s.is_empty() {
        return Err(t!("escribe un host o una URL").into());
    }
    if let Some(rest) = s.strip_prefix("jdbc:") {
        s = rest.find("//").map(|i| &rest[i + 2..]).unwrap_or(rest);
    }
    let (scheme, rest) = match s.split_once("://") {
        Some((sc, r)) => (Some(sc.to_ascii_lowercase()), r),
        None => (None, s),
    };
    let (def_port, tls, http) = match scheme.as_deref() {
        Some("https") | Some("wss") => (443, true, true),
        Some("http") | Some("ws") => (80, false, true),
        Some("ldaps") => (636, true, false),
        Some("ldap") => (389, false, false),
        Some("smtps") => (465, true, false),
        Some("smtp") => (25, false, false),
        Some("imaps") => (993, true, false),
        Some("imap") => (143, false, false),
        Some("pop3s") => (995, true, false),
        Some("ftp") => (21, false, false),
        Some("ssh") => (22, false, false),
        Some("postgresql") | Some("postgres") => (5432, false, false),
        Some("mysql") | Some("mariadb") => (3306, false, false),
        Some("sqlserver") => (1433, false, false),
        Some("oracle") => (1521, false, false),
        Some("redis") => (6379, false, false),
        Some("mongodb") => (27017, false, false),
        Some("amqp") => (5672, false, false),
        Some("amqps") => (5671, true, false),
        Some(_) | None => (0, false, false),
    };
    let hostport = rest.split(['/', '?', '#', ';']).next().unwrap_or("");
    let path = rest.get(hostport.len()..).filter(|p| p.starts_with('/')).map(|p| p.split('#').next().unwrap_or(p).to_string()).unwrap_or_else(|| "/".into());
    let hostport = hostport.rsplit('@').next().unwrap_or("");
    // Oracle «@host:1521:SID» y similares: solo host y primer puerto.
    let (host, port) = if let Some(v6) = hostport.strip_prefix('[') {
        let (h, after) = v6.split_once(']').ok_or_else(|| t!("dirección IPv6 mal escrita").to_string())?;
        (h.to_string(), after.strip_prefix(':').map(|p| p.split(':').next().unwrap_or(p)))
    } else if hostport.parse::<std::net::Ipv6Addr>().is_ok() {
        (hostport.to_string(), None)
    } else {
        let mut it = hostport.splitn(3, ':');
        (it.next().unwrap_or("").to_string(), it.next())
    };
    if host.is_empty() || host.contains(char::is_whitespace) {
        return Err(t!("falta un host válido").into());
    }
    let (port, assumed_port) = match port {
        Some(p) => (p.parse::<u16>().ok().filter(|&p| p > 0).ok_or_else(|| t!("el puerto no es válido").to_string())?, false),
        None if def_port > 0 => (def_port, false),
        None => (443, true),
    };
    let tls_port = matches!(port, 443 | 8443 | 9443 | 636 | 993 | 995 | 465 | 5671 | 6443 | 5986);
    let http_port = matches!(port, 80 | 443 | 8080 | 8443 | 8000 | 8008 | 8081 | 9443 | 3000 | 5000 | 9090);
    Ok(Target { host: host.to_lowercase(), port, tls: tls || (scheme.is_none() && tls_port), http: http || (scheme.is_none() && http_port), path, assumed_port })
}

/// Una prueba en curso (los pasos llegan según se completan).
pub struct Probe {
    pub input: String,
    pub steps: Mutex<Vec<Step>>,
    pub done: AtomicBool,
    /// Detalle del certificado del servidor (líneas «etiqueta: valor»).
    pub cert: Mutex<Vec<(String, String)>>,
}

impl Probe {
    pub fn start(input: &str, tls: TlsMode, ctx: Option<eframe::egui::Context>) -> Arc<Probe> {
        let p = Arc::new(Probe { input: input.trim().to_string(), steps: Mutex::new(Vec::new()), done: AtomicBool::new(false), cert: Mutex::new(Vec::new()) });
        let p2 = p.clone();
        std::thread::spawn(move || {
            run(&p2, tls, ctx.as_ref());
            p2.done.store(true, Ordering::Release);
            if let Some(c) = ctx {
                c.request_repaint();
            }
        });
        p
    }

    pub fn is_done(&self) -> bool {
        self.done.load(Ordering::Acquire)
    }

    fn push(&self, ctx: Option<&eframe::egui::Context>, level: Level, title: impl Into<String>, detail: impl Into<String>, ms: Option<u128>) {
        self.steps.lock().unwrap().push(Step { level, title: title.into(), detail: detail.into(), ms });
        if let Some(c) = ctx {
            c.request_repaint();
        }
    }

    /// El peor resultado (para el resumen).
    pub fn verdict(&self) -> Level {
        let s = self.steps.lock().unwrap();
        if s.iter().any(|s| s.level == Level::Err) {
            Level::Err
        } else if s.iter().any(|s| s.level == Level::Warn) {
            Level::Warn
        } else {
            Level::Ok
        }
    }

    /// Texto para copiar y pegar (en un ticket, un chat…).
    pub fn report(&self) -> String {
        let mut out = tf!("Prueba de conexión a {t}\n", t = self.input);
        for s in self.steps.lock().unwrap().iter() {
            let m = match s.level {
                Level::Ok => "✔",
                Level::Warn => "⚠",
                Level::Err => "✖",
                Level::Info => "·",
            };
            let ms = s.ms.map(|m| format!(" ({m} ms)")).unwrap_or_default();
            out += &format!("{m} {}{ms}\n", s.title);
            if !s.detail.is_empty() {
                for l in s.detail.lines() {
                    out += &format!("    {l}\n");
                }
            }
        }
        let cert = self.cert.lock().unwrap();
        if !cert.is_empty() {
            out += &format!("{}\n", t!("Certificado:"));
            for (k, v) in cert.iter() {
                out += &format!("    {k}: {v}\n");
            }
        }
        out
    }
}

fn run(p: &Probe, tls_mode: TlsMode, ctx: Option<&eframe::egui::Context>) {
    let t = match parse_target(&p.input) {
        Ok(t) => t,
        Err(e) => return p.push(ctx, Level::Err, e, "", None),
    };
    let tls = match tls_mode {
        TlsMode::Auto => t.tls,
        TlsMode::Yes => true,
        TlsMode::No => false,
    };
    if t.assumed_port {
        p.push(ctx, Level::Info, tf!("Sin puerto: se prueba el {p}", p = t.port), t!("Escribe «host:puerto» para probar otro."), None);
    }
    // 1. Nombre → direcciones.
    let start = Instant::now();
    let addrs: Vec<SocketAddr> = if let Ok(ip) = t.host.parse::<IpAddr>() {
        p.push(ctx, Level::Info, tf!("{h} es una dirección IP: no hace falta DNS", h = t.host), "", None);
        vec![SocketAddr::new(ip, t.port)]
    } else {
        match (t.host.as_str(), t.port).to_socket_addrs() {
            Ok(a) => {
                let mut a: Vec<SocketAddr> = a.collect();
                a.dedup();
                let ms = start.elapsed().as_millis();
                let list = a.iter().map(|s| s.ip().to_string()).collect::<Vec<_>>().join(", ");
                let slow = ms > 1000;
                p.push(
                    ctx,
                    if slow { Level::Warn } else { Level::Ok },
                    if a.len() == 1 { tf!("DNS: {h} → 1 dirección", h = t.host) } else { tf!("DNS: {h} → {n} direcciones", h = t.host, n = a.len()) },
                    if slow { format!("{list}\n{}", t!("La resolución tardó más de 1 s: el servidor DNS va lento o no responde el primero.")) } else { list },
                    Some(ms),
                );
                a
            }
            Err(e) => {
                let ms = start.elapsed().as_millis();
                p.push(
                    ctx,
                    Level::Err,
                    tf!("DNS: no se encontró {h}", h = t.host),
                    tf!("{e}\nRevisa que el nombre esté bien escrito. Si es un nombre interno, puede que necesites la VPN o el DNS de la empresa.", e = e),
                    Some(ms),
                );
                return;
            }
        }
    };
    // 2. TCP a cada dirección (en paralelo).
    let addrs: Vec<SocketAddr> = addrs.into_iter().take(MAX_ADDRS).collect();
    let results: Vec<(SocketAddr, Result<(TcpStream, u128), std::io::Error>)> = std::thread::scope(|s| {
        let hs: Vec<_> = addrs
            .iter()
            .map(|a| {
                let a = *a;
                s.spawn(move || {
                    let st = Instant::now();
                    (a, TcpStream::connect_timeout(&a, TIMEOUT).map(|c| (c, st.elapsed().as_millis())))
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let mut stream: Option<(TcpStream, SocketAddr)> = None;
    for (a, r) in results {
        match r {
            Ok((c, ms)) => {
                p.push(ctx, Level::Ok, tf!("TCP: {a} acepta conexiones", a = a), "", Some(ms));
                if stream.is_none() || stream.as_ref().is_some_and(|(_, s)| s.is_ipv6() && a.is_ipv4()) {
                    stream = Some((c, a));
                }
            }
            Err(e) => {
                let (title, why) = explain_tcp(&e);
                p.push(ctx, Level::Err, tf!("TCP: {a} {w}", a = a, w = title), why, None);
            }
        }
    }
    let Some((tcp, addr)) = stream else { return };
    tcp.set_read_timeout(Some(TIMEOUT)).ok();
    tcp.set_write_timeout(Some(TIMEOUT)).ok();
    // 3. TLS.
    if tls {
        match tls_step(p, ctx, &t, tcp) {
            Some(conn) if t.http => http_step(p, ctx, &t, conn),
            _ => {}
        }
    } else if t.http {
        http_step(p, ctx, &t, tcp);
    } else {
        p.push(ctx, Level::Info, tf!("Conectado a {a}", a = addr), t!("No se prueba TLS ni HTTP con este puerto (elige «TLS: sí» si el servicio lo usa)."), None);
    }
}

fn explain_tcp(e: &std::io::Error) -> (String, String) {
    match e.kind() {
        ErrorKind::ConnectionRefused => (t!("rechaza la conexión").into(), t!("El equipo responde, pero nada escucha en ese puerto (servicio parado o puerto equivocado), o un cortafuegos la rechaza.").into()),
        ErrorKind::TimedOut | ErrorKind::WouldBlock => (
            tf!("no responde en {s} s", s = TIMEOUT.as_secs()),
            t!("Un cortafuegos descarta los paquetes, el equipo está apagado o no hay ruta hasta él (¿falta la VPN?).").into(),
        ),
        ErrorKind::HostUnreachable | ErrorKind::NetworkUnreachable => (t!("no es alcanzable").into(), t!("No hay ruta hasta esa red desde este equipo (¿falta la VPN o no hay salida IPv6?).").into()),
        ErrorKind::PermissionDenied => (t!("conexión no permitida").into(), t!("El sistema o un programa de seguridad bloqueó la conexión.").into()),
        _ => (t!("falló").into(), e.to_string()),
    }
}

#[derive(Debug)]
struct AcceptAny(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

type Tls = StreamOwned<ClientConnection, TcpStream>;

/// Saludo TLS sin validar (para ver siempre el certificado) y después la validación
/// con los certificados de confianza del sistema.
fn tls_step(p: &Probe, ctx: Option<&eframe::egui::Context>, t: &Target, mut tcp: TcpStream) -> Option<Tls> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .ok()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(provider.clone())))
        .with_no_client_auth();
    let Ok(name) = ServerName::try_from(t.host.clone()) else {
        p.push(ctx, Level::Err, t!("TLS: el nombre no sirve para TLS"), "", None);
        return None;
    };
    let mut conn = ClientConnection::new(Arc::new(config), name.clone()).ok()?;
    let st = Instant::now();
    while conn.is_handshaking() {
        if let Err(e) = conn.complete_io(&mut tcp) {
            p.push(
                ctx,
                Level::Err,
                t!("TLS: falló el saludo"),
                tf!("{e}\nPuede que el servicio no use TLS en este puerto (elige «TLS: no»), que solo acepte versiones antiguas (TLS 1.0/1.1) o que pida certificado de cliente.", e = e),
                Some(st.elapsed().as_millis()),
            );
            return None;
        }
    }
    let ms = st.elapsed().as_millis();
    let version = match conn.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_3) => "TLS 1.3".to_string(),
        Some(rustls::ProtocolVersion::TLSv1_2) => "TLS 1.2".to_string(),
        Some(v) => format!("{v:?}"),
        None => "TLS".into(),
    };
    let suite = conn.negotiated_cipher_suite().map(|c| format!("{:?}", c.suite())).unwrap_or_default();
    p.push(ctx, Level::Ok, tf!("TLS: {v}", v = version), suite, Some(ms));
    let chain: Vec<CertificateDer<'static>> = conn.peer_certificates().unwrap_or_default().iter().map(|c| c.clone().into_owned()).collect();
    if let Some(leaf) = chain.first() {
        cert_step(p, ctx, t, &chain);
        // ¿Lo acepta el sistema?
        let mut roots = rustls::RootCertStore::empty();
        let native = rustls_native_certs::load_native_certs();
        roots.add_parsable_certificates(native.certs);
        if roots.is_empty() {
            p.push(ctx, Level::Warn, t!("Confianza: no se pudieron leer los certificados del sistema"), "", None);
        } else if let Ok(v) = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider).build() {
            match v.verify_server_cert(leaf, &chain[1..], &name, &[], UnixTime::now()) {
                Ok(_) => p.push(ctx, Level::Ok, t!("Confianza: el sistema acepta el certificado"), "", None),
                Err(e) => {
                    let unknown = matches!(e, rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer));
                    let detail = if unknown {
                        tf!("{e}\nSi es una CA interna, hay que añadirla a los certificados de confianza; para Java, con keyutil («De un servidor…»).", e = tls_error(&e))
                    } else {
                        tls_error(&e)
                    };
                    p.push(ctx, Level::Err, t!("Confianza: el sistema NO acepta el certificado"), detail, None)
                }
            }
        }
    }
    Some(StreamOwned::new(conn, tcp))
}

fn tls_error(e: &rustls::Error) -> String {
    use rustls::CertificateError as C;
    match e {
        rustls::Error::InvalidCertificate(C::UnknownIssuer) => t!("lo firmó una autoridad que el sistema no conoce (CA interna o falta un intermedio)").into(),
        rustls::Error::InvalidCertificate(C::Expired | C::ExpiredContext { .. }) => t!("está vencido").into(),
        rustls::Error::InvalidCertificate(C::NotValidForName | C::NotValidForNameContext { .. }) => t!("no es para este nombre").into(),
        rustls::Error::InvalidCertificate(C::NotValidYet | C::NotValidYetContext { .. }) => t!("aún no es válido (¿la hora del equipo está mal?)").into(),
        rustls::Error::InvalidCertificate(C::Revoked) => t!("está revocado").into(),
        other => other.to_string(),
    }
}

/// Resumen del certificado del servidor: para quién es, quién lo firmó y cuándo vence.
fn cert_step(p: &Probe, ctx: Option<&eframe::egui::Context>, t: &Target, chain: &[CertificateDer<'static>]) {
    use x509_parser::prelude::*;
    let Ok((_, c)) = X509Certificate::from_der(chain[0].as_ref()) else { return };
    let cn = |n: &X509Name| {
        n.iter_common_name().next().and_then(|a| a.as_str().ok()).map(String::from).unwrap_or_else(|| {
            let full = n.to_string();
            full.rsplit_once("CN=").map(|(_, c)| c.split(',').next().unwrap_or(c).trim().to_string()).unwrap_or(full)
        })
    };
    let sans: Vec<String> = c
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|s| {
            s.value
                .general_names
                .iter()
                .filter_map(|g| match g {
                    GeneralName::DNSName(d) => Some(d.to_string()),
                    GeneralName::IPAddress(b) if b.len() == 4 => Some(IpAddr::from(<[u8; 4]>::try_from(*b).unwrap()).to_string()),
                    GeneralName::IPAddress(b) if b.len() == 16 => Some(IpAddr::from(<[u8; 16]>::try_from(*b).unwrap()).to_string()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
    let until = c.validity().not_after.timestamp();
    let days = (until - now).div_euclid(86_400);
    let fecha = c.validity().not_after.to_datetime().date().to_string();
    let mut lines = vec![
        (t!("Para").to_string(), cn(c.subject())),
        (t!("Emitido por").to_string(), cn(c.issuer())),
        (t!("Vence").to_string(), fecha.clone()),
        (t!("Cadena enviada").to_string(), tf!("{n} certificados", n = chain.len())),
    ];
    if !sans.is_empty() {
        lines.push((t!("Nombres").to_string(), sans.join(", ")));
    }
    *p.cert.lock().unwrap() = lines;
    if days < 0 {
        p.push(ctx, Level::Err, tf!("Certificado vencido el {f}", f = fecha), "", None);
    } else if days < 30 {
        p.push(ctx, Level::Warn, tf!("El certificado vence en {d} días ({f})", d = days, f = fecha), "", None);
    } else {
        p.push(ctx, Level::Ok, tf!("Certificado vigente: vence en {d} días", d = days), "", None);
    }
    if !sans.is_empty() && !sans.iter().any(|s| name_matches(s, &t.host)) {
        p.push(ctx, Level::Warn, tf!("El certificado no menciona {h}", h = t.host), tf!("Es para: {l}", l = sans.join(", ")), None);
    }
    if chain.len() == 1 && c.subject() != c.issuer() {
        p.push(ctx, Level::Warn, t!("El servidor no envía los certificados intermedios"), t!("Los navegadores suelen arreglarlo solos, pero Java y otros clientes fallan con «unable to find valid certification path»."), None);
    }
}

/// «*.ejemplo.com» vale para «a.ejemplo.com» (un nivel).
fn name_matches(pattern: &str, host: &str) -> bool {
    let (p, h) = (pattern.to_ascii_lowercase(), host.to_ascii_lowercase());
    match p.strip_prefix("*.") {
        Some(rest) => h.split_once('.').is_some_and(|(_, hr)| hr == rest),
        None => p == h,
    }
}

/// Pide la cabecera de la página (HEAD) y muestra el estado.
fn http_step<S: Read + Write>(p: &Probe, ctx: Option<&eframe::egui::Context>, t: &Target, mut s: S) {
    let st = Instant::now();
    let host = if t.host.contains(':') { format!("[{}]", t.host) } else { t.host.clone() };
    let req = format!("HEAD {} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: faro\r\nAccept: */*\r\nConnection: close\r\n\r\n", t.path);
    if let Err(e) = s.write_all(req.as_bytes()) {
        return p.push(ctx, Level::Err, t!("HTTP: no se pudo enviar la petición"), e.to_string(), None);
    }
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    while buf.len() < 16 << 10 && !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        match s.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) if !buf.is_empty() => break,
            Err(e) => return p.push(ctx, Level::Err, t!("HTTP: no llegó respuesta"), e.to_string(), Some(st.elapsed().as_millis())),
        }
    }
    let ms = st.elapsed().as_millis();
    let text = String::from_utf8_lossy(&buf);
    let mut lines = text.lines();
    let status = lines.next().unwrap_or("").trim().to_string();
    if !status.starts_with("HTTP/") {
        return p.push(ctx, Level::Warn, t!("HTTP: la respuesta no es HTTP"), status.chars().take(120).collect::<String>(), Some(ms));
    }
    let code: u16 = status.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    let header = |name: &str| text.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case(name)).map(|(_, v)| v.trim().to_string()));
    let mut detail = Vec::new();
    if let Some(v) = header("server") {
        detail.push(tf!("Servidor: {v}", v = v));
    }
    if let Some(v) = header("location") {
        detail.push(tf!("Redirige a: {v}", v = v));
    }
    let level = match code {
        200..=399 => Level::Ok,
        401 | 403 => {
            detail.push(t!("El servidor responde pero pide autenticación o no da permiso.").into());
            Level::Warn
        }
        400..=499 => Level::Warn,
        _ => {
            detail.push(t!("El servidor responde con un error propio: la red funciona, el problema está en la aplicación.").into());
            Level::Err
        }
    };
    p.push(ctx, level, tf!("HTTP: {s}", s = status), detail.join("\n"), Some(ms));
}

/// Respuesta de `http_get`.
#[derive(Clone, Debug)]
pub struct HttpReply {
    pub status: u16,
    pub body: String,
    pub ms: u128,
}

/// GET sencillo (HTTP/1.0, sin redirecciones) a `http://` o `https://` (TLS sin validar:
/// es para servicios propios), con usuario y contraseña opcionales (Basic). Lee como
/// mucho `max` bytes del cuerpo. Bloquea: llamar desde un hilo.
pub fn http_get(url: &str, auth: Option<(&str, &str)>, max: usize) -> Result<HttpReply, String> {
    use base64::Engine;
    let (tls, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(tf!("dirección no compatible: {u}", u = url));
    };
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match hostport.rsplit_once(':').filter(|(h, _)| !h.ends_with(':')) {
        Some((h, p)) => (h.trim_start_matches('[').trim_end_matches(']').to_string(), p.parse::<u16>().map_err(|_| t!("el puerto no es válido").to_string())?),
        None => (hostport.to_string(), if tls { 443 } else { 80 }),
    };
    let st = Instant::now();
    let addr = (host.as_str(), port).to_socket_addrs().map_err(|e| e.to_string())?.min_by_key(|a| a.is_ipv6()).ok_or_else(|| t!("sin direcciones").to_string())?;
    let tcp = TcpStream::connect_timeout(&addr, TIMEOUT).map_err(|e| explain_tcp(&e).0)?;
    tcp.set_read_timeout(Some(TIMEOUT)).ok();
    tcp.set_write_timeout(Some(TIMEOUT)).ok();
    let mut req = format!("GET {path} HTTP/1.0\r\nHost: {hostport}\r\nUser-Agent: faro\r\nAccept: */*\r\n");
    if let Some((u, p)) = auth {
        req += &format!("Authorization: Basic {}\r\n", base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}")));
    }
    req += "\r\n";
    let mut buf = Vec::new();
    let read_all = |s: &mut dyn ReadWrite, buf: &mut Vec<u8>| -> Result<(), String> {
        s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
        let mut chunk = [0u8; 8192];
        while buf.len() < max + 16384 {
            match s.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(_) if !buf.is_empty() => break,
                Err(e) => return Err(e.to_string()),
            }
        }
        Ok(())
    };
    if tls {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
            .with_no_client_auth();
        let name = ServerName::try_from(host.clone()).map_err(|_| t!("falta un host válido").to_string())?;
        let conn = ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
        let mut s = StreamOwned::new(conn, tcp);
        read_all(&mut s, &mut buf)?;
    } else {
        let mut s = tcp;
        read_all(&mut s, &mut buf)?;
    }
    let text = String::from_utf8_lossy(&buf);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head.split_whitespace().nth(1).and_then(|c| c.parse().ok()).ok_or_else(|| t!("HTTP: la respuesta no es HTTP").to_string())?;
    Ok(HttpReply { status, body: body.chars().take(max).collect(), ms: st.elapsed().as_millis() })
}

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

/// Certificado que presenta un puerto TLS: (para quién, vence en segundos desde 1970).
pub fn tls_leaf(host: &str, port: u16) -> Result<(String, i64), String> {
    let addr = (host, port).to_socket_addrs().map_err(|e| e.to_string())?.min_by_key(|a| a.is_ipv6()).ok_or_else(|| t!("sin direcciones").to_string())?;
    let mut tcp = TcpStream::connect_timeout(&addr, TIMEOUT).map_err(|e| explain_tcp(&e).0)?;
    tcp.set_read_timeout(Some(TIMEOUT)).ok();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_string()).map_err(|_| t!("falta un host válido").to_string())?;
    let mut conn = ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
    while conn.is_handshaking() {
        conn.complete_io(&mut tcp).map_err(|e| e.to_string())?;
    }
    let der = conn.peer_certificates().and_then(|c| c.first()).map(|c| c.to_vec()).ok_or_else(|| t!("el servidor no presentó ningún certificado").to_string())?;
    cert_summary(&der)
}

/// (para quién, vence) de un certificado DER.
pub fn cert_summary(der: &[u8]) -> Result<(String, i64), String> {
    use x509_parser::prelude::*;
    let (_, c) = X509Certificate::from_der(der).map_err(|e| e.to_string())?;
    let cn = c.subject().iter_common_name().next().and_then(|a| a.as_str().ok()).map(String::from).unwrap_or_else(|| c.subject().to_string());
    Ok((cn, c.validity().not_after.timestamp()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destinos() {
        let t = parse_target("https://ejemplo.com/api?x=1").unwrap();
        assert_eq!((t.host.as_str(), t.port, t.tls, t.http, t.path.as_str()), ("ejemplo.com", 443, true, true, "/api?x=1"));
        let t = parse_target("db.interna:5432").unwrap();
        assert_eq!((t.port, t.tls, t.http, t.assumed_port), (5432, false, false, false));
        let t = parse_target("jdbc:postgresql://pg.local:6543/base").unwrap();
        assert_eq!((t.host.as_str(), t.port), ("pg.local", 6543));
        let t = parse_target("jdbc:oracle:thin:@ora.local:1521:ORCL").unwrap();
        assert_eq!((t.host.as_str(), t.port), ("ora.local", 1521));
        let t = parse_target("[::1]:8443").unwrap();
        assert_eq!((t.host.as_str(), t.port, t.tls), ("::1", 8443, true));
        let t = parse_target("ejemplo.com").unwrap();
        assert!(t.assumed_port && t.tls);
        assert!(parse_target("host:99999").is_err());
        assert!(parse_target("  ").is_err());
        assert!(name_matches("*.a.com", "x.a.com") && !name_matches("*.a.com", "a.com") && !name_matches("*.a.com", "x.y.a.com"));
    }

    fn wait(p: &Probe) {
        while !p.is_done() {
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn puerto_cerrado_y_abierto() {
        // Abierto: un servidor HTTP mínimo.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                let mut b = [0u8; 1024];
                let _ = s.read(&mut b);
                let _ = s.write_all(b"HTTP/1.1 204 No Content\r\nServer: prueba\r\n\r\n");
            }
        });
        let p = Probe::start(&format!("http://127.0.0.1:{port}/"), TlsMode::Auto, None);
        wait(&p);
        let steps = p.steps.lock().unwrap().clone();
        assert!(steps.iter().any(|s| s.title.contains("204") && s.detail.contains("prueba")), "{steps:?}");
        assert_eq!(p.verdict(), Level::Ok);
        // Cerrado: el mismo puerto ya sin nadie escuchando (o uno que nunca se abrió).
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let p = Probe::start(&format!("127.0.0.1:{port}"), TlsMode::No, None);
        wait(&p);
        assert_eq!(p.verdict(), Level::Err);
        assert!(p.report().contains("✖"));
    }

    #[test]
    fn get_con_usuario() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                let mut b = [0u8; 2048];
                let n = s.read(&mut b).unwrap_or(0);
                let req = String::from_utf8_lossy(&b[..n]).to_string();
                let ok = req.contains("Authorization: Basic dTpw"); // «u:p»
                let _ = s.write_all(if ok { b"HTTP/1.0 200 OK\r\n\r\nOK - Listed\n/:running:0:ROOT\n" } else { b"HTTP/1.0 401 No\r\n\r\n" });
            }
        });
        let r = http_get(&format!("http://127.0.0.1:{port}/manager/text/list"), Some(("u", "p")), 1000).unwrap();
        assert_eq!(r.status, 200);
        assert!(r.body.contains("/:running:0:ROOT"));
    }
}
