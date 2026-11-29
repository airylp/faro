//! Puertos abiertos y conexiones del equipo, con el proceso dueño de cada uno.
//!
//! Linux: `/proc/net/{tcp,tcp6,udp,udp6}` y los descriptores de `/proc/<pid>/fd`.
//! macOS: `lsof -nP -i`. Windows: `netstat -ano`. Sin permisos de administrador
//! no siempre se sabe el proceso de los puertos de otros usuarios (`pid = None`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn name(self) -> &'static str {
        match self {
            Proto::Tcp => "TCP",
            Proto::Udp => "UDP",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum State {
    /// Esperando conexiones (TCP LISTEN o UDP sin conectar).
    Listen,
    Established,
    TimeWait,
    CloseWait,
    Other,
}

impl State {
    pub fn name(self) -> &'static str {
        match self {
            State::Listen => t!("escuchando"),
            State::Established => t!("conectada"),
            State::TimeWait => t!("cerrándose (TIME_WAIT)"),
            State::CloseWait => t!("esperando cierre (CLOSE_WAIT)"),
            State::Other => t!("otro estado"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sock {
    pub proto: Proto,
    pub local: IpAddr,
    pub port: u16,
    pub remote: Option<(IpAddr, u16)>,
    pub state: State,
    pub pid: Option<u32>,
}

impl Sock {
    /// Quién puede conectarse: todas las interfaces, solo este equipo o una dirección concreta.
    pub fn scope(&self) -> Scope {
        if self.local.is_unspecified() {
            Scope::All
        } else if self.local.is_loopback() {
            Scope::Local
        } else {
            Scope::One
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    All,
    Local,
    One,
}

/// Todos los sockets TCP y UDP del equipo.
pub fn list() -> Result<Vec<Sock>, String> {
    let mut v = imp::list()?;
    // Sin duplicados (IPv4 e IPv6 de la misma escucha se conservan: son distintos).
    v.sort_by_key(|a| (a.port, a.proto, a.state, a.local, a.remote, a.pid));
    v.dedup();
    Ok(v)
}

/// «1.2.3.4:80», «[::1]:80».
pub fn addr(ip: IpAddr, port: u16) -> String {
    match ip {
        IpAddr::V4(a) => format!("{a}:{port}"),
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => format!("{v4}:{port}"),
            None => format!("[{a}]:{port}"),
        },
    }
}

/// Servicio habitual de un puerto (para orientar, no es una garantía).
pub fn well_known(port: u16) -> Option<&'static str> {
    Some(match port {
        20 | 21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 | 587 => "SMTP",
        53 => "DNS",
        67 | 68 => "DHCP",
        80 => "HTTP",
        110 => "POP3",
        123 => "NTP",
        135 => "RPC",
        137..=139 => "NetBIOS",
        143 => "IMAP",
        389 => "LDAP",
        443 => "HTTPS",
        445 => "SMB",
        465 => "SMTPS",
        631 => "IPP",
        636 => "LDAPS",
        993 => "IMAPS",
        995 => "POP3S",
        1433 => "SQL Server",
        1521 => "Oracle",
        2049 => "NFS",
        2181 => "ZooKeeper",
        3000 => "Node / Grafana",
        3306 => "MySQL",
        3389 => "RDP",
        4200 => "Angular",
        5000 => "Flask",
        5005 => "Java debug",
        5173 => "Vite",
        5353 => "mDNS",
        5432 => "PostgreSQL",
        5601 => "Kibana",
        5672 => "RabbitMQ",
        5900 => "VNC",
        6379 => "Redis",
        6443 => "Kubernetes",
        7001 => "WebLogic",
        8000 | 8008 => "HTTP alt",
        8080 => "HTTP alt / Tomcat",
        8081 => "HTTP alt",
        8443 => "HTTPS alt",
        8888 => "Jupyter",
        9000 => "SonarQube / PHP-FPM",
        9042 => "Cassandra",
        9090 => "Prometheus",
        9092 => "Kafka",
        9200 | 9300 => "Elasticsearch",
        9418 => "Git",
        11211 => "Memcached",
        15672 => "RabbitMQ admin",
        27017 => "MongoDB",
        _ => return None,
    })
}

// ------------------------------------------------------------------ Linux

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::collections::HashMap;

    pub fn list() -> Result<Vec<Sock>, String> {
        let owners = inode_owners();
        let mut out = Vec::new();
        for (file, proto, v6) in [("tcp", Proto::Tcp, false), ("tcp6", Proto::Tcp, true), ("udp", Proto::Udp, false), ("udp6", Proto::Udp, true)] {
            let Ok(text) = std::fs::read_to_string(format!("/proc/net/{file}")) else { continue };
            out.extend(text.lines().skip(1).filter_map(|l| parse_line(l, proto, v6, &owners)));
        }
        if out.is_empty() {
            return Err(t!("no se pudo leer /proc/net").into());
        }
        Ok(out)
    }

    /// inodo del socket → pid (solo los procesos cuyos descriptores se pueden leer).
    fn inode_owners() -> HashMap<u64, u32> {
        let mut m = HashMap::new();
        let Ok(rd) = std::fs::read_dir("/proc") else { return m };
        for e in rd.flatten() {
            let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
            let Ok(fds) = std::fs::read_dir(e.path().join("fd")) else { continue };
            for fd in fds.flatten() {
                if let Ok(t) = std::fs::read_link(fd.path()) {
                    let t = t.to_string_lossy();
                    if let Some(n) = t.strip_prefix("socket:[").and_then(|r| r.strip_suffix(']')).and_then(|n| n.parse().ok()) {
                        m.entry(n).or_insert(pid);
                    }
                }
            }
        }
        m
    }

    /// Una línea de /proc/net/tcp: `sl local rem st … uid timeout inode`.
    pub(super) fn parse_line(l: &str, proto: Proto, v6: bool, owners: &HashMap<u64, u32>) -> Option<Sock> {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 10 {
            return None;
        }
        let (local, port) = hex_addr(f[1], v6)?;
        let (rip, rport) = hex_addr(f[2], v6)?;
        let st = u8::from_str_radix(f[3], 16).ok()?;
        let state = match (proto, st) {
            (Proto::Tcp, 0x0A) => State::Listen,
            (Proto::Tcp, 0x01) => State::Established,
            (Proto::Tcp, 0x06) => State::TimeWait,
            (Proto::Tcp, 0x08) => State::CloseWait,
            (Proto::Udp, 0x07) => State::Listen,
            (Proto::Udp, 0x01) => State::Established,
            _ => State::Other,
        };
        let inode: u64 = f[9].parse().ok()?;
        let remote = (rport != 0).then_some((rip, rport));
        Some(Sock { proto, local, port, remote, state, pid: owners.get(&inode).copied() })
    }

    /// «0100007F:1F90» (IPv4, palabra en orden del equipo) o 32 dígitos (IPv6, 4 palabras).
    fn hex_addr(s: &str, v6: bool) -> Option<(IpAddr, u16)> {
        let (a, p) = s.split_once(':')?;
        let port = u16::from_str_radix(p, 16).ok()?;
        let word = |i: usize| u32::from_str_radix(a.get(i * 8..i * 8 + 8)?, 16).ok().map(|w| w.swap_bytes().to_be_bytes());
        let ip = if v6 {
            let mut b = [0u8; 16];
            for i in 0..4 {
                b[i * 4..i * 4 + 4].copy_from_slice(&word(i)?);
            }
            IpAddr::V6(Ipv6Addr::from(b))
        } else {
            IpAddr::V4(Ipv4Addr::from(word(0)?))
        };
        Some((ip, port))
    }
}

// ------------------------------------------------------------------ macOS

#[cfg(target_os = "macos")]
mod imp {
    use super::*;

    pub fn list() -> Result<Vec<Sock>, String> {
        let out = std::process::Command::new("lsof").args(["-nP", "-i", "-F", "pPnT"]).output().map_err(|e| tf!("no se pudo ejecutar lsof: {e}", e = e))?;
        Ok(parse_lsof(&String::from_utf8_lossy(&out.stdout)))
    }

    /// Salida `-F pPnT`: `p<pid>`, y por cada archivo `P<proto>`, `n<dir>`, `TST=<estado>`.
    pub(super) fn parse_lsof(text: &str) -> Vec<Sock> {
        let mut v = Vec::new();
        let mut pid = None;
        let mut proto = Proto::Tcp;
        let mut name: Option<String> = None;
        let mut state = None;
        let mut flush = |name: &mut Option<String>, state: &mut Option<String>, proto: Proto, pid: Option<u32>, v: &mut Vec<Sock>| {
            if let Some(n) = name.take() {
                if let Some(s) = parse_name(&n, proto, state.take().as_deref(), pid) {
                    v.push(s);
                }
            }
            *state = None;
        };
        for l in text.lines() {
            let (k, rest) = l.split_at(l.len().min(1));
            match k {
                "p" => {
                    flush(&mut name, &mut state, proto, pid, &mut v);
                    pid = rest.parse().ok();
                }
                "f" => flush(&mut name, &mut state, proto, pid, &mut v),
                "P" => {
                    flush(&mut name, &mut state, proto, pid, &mut v);
                    proto = if rest.eq_ignore_ascii_case("UDP") { Proto::Udp } else { Proto::Tcp };
                }
                "n" => name = Some(rest.to_string()),
                "T" => {
                    if let Some(s) = rest.strip_prefix("ST=") {
                        state = Some(s.to_string());
                    }
                }
                _ => {}
            }
        }
        flush(&mut name, &mut state, proto, pid, &mut v);
        v
    }

    fn parse_name(n: &str, proto: Proto, st: Option<&str>, pid: Option<u32>) -> Option<Sock> {
        let (l, r) = match n.split_once("->") {
            Some((l, r)) => (l, Some(r)),
            None => (n, None),
        };
        let (local, port) = super::parse_hostport(l)?;
        let remote = r.and_then(super::parse_hostport);
        let state = match st {
            Some("LISTEN") => State::Listen,
            Some("ESTABLISHED") => State::Established,
            Some("TIME_WAIT") => State::TimeWait,
            Some("CLOSE_WAIT") => State::CloseWait,
            Some(_) => State::Other,
            None if proto == Proto::Udp && remote.is_none() => State::Listen,
            None => State::Established,
        };
        Some(Sock { proto, local, port, remote, state, pid })
    }
}

// ------------------------------------------------------------------ Windows

#[cfg(windows)]
mod imp {
    use super::*;

    pub fn list() -> Result<Vec<Sock>, String> {
        use std::os::windows::process::CommandExt;
        let out = std::process::Command::new("netstat").arg("-ano").creation_flags(0x0800_0000).output().map_err(|e| tf!("no se pudo ejecutar netstat: {e}", e = e))?;
        Ok(parse_netstat(&String::from_utf8_lossy(&out.stdout)))
    }

    pub(super) fn parse_netstat(text: &str) -> Vec<Sock> {
        text.lines()
            .filter_map(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                let proto = match f.first().copied()? {
                    "TCP" => Proto::Tcp,
                    "UDP" => Proto::Udp,
                    _ => return None,
                };
                let (local, port) = super::parse_hostport(f.get(1)?)?;
                let remote = super::parse_hostport(f.get(2)?).filter(|(ip, p)| *p != 0 && !ip.is_unspecified());
                let (state, pid) = match proto {
                    Proto::Tcp => {
                        let st = match *f.get(3)? {
                            "LISTENING" => State::Listen,
                            "ESTABLISHED" => State::Established,
                            "TIME_WAIT" => State::TimeWait,
                            "CLOSE_WAIT" => State::CloseWait,
                            _ => State::Other,
                        };
                        (st, f.get(4).and_then(|p| p.parse().ok()))
                    }
                    Proto::Udp => (if remote.is_none() { State::Listen } else { State::Established }, f.get(3).and_then(|p| p.parse().ok())),
                };
                Some(Sock { proto, local, port, remote, state, pid: pid.filter(|&p| p != 0) })
            })
            .collect()
    }
}

/// «*:80», «127.0.0.1:80», «[::1]:80», «[fe80::1%en0]:80».
#[allow(dead_code)]
fn parse_hostport(s: &str) -> Option<(IpAddr, u16)> {
    let (h, p) = s.rsplit_once(':')?;
    let port = if p == "*" { 0 } else { p.parse().ok()? };
    let h = h.trim_start_matches('[').trim_end_matches(']');
    let h = h.split('%').next().unwrap_or(h);
    let ip = if h == "*" { IpAddr::V4(Ipv4Addr::UNSPECIFIED) } else { h.parse().ok()? };
    Some((ip, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direcciones() {
        assert_eq!(parse_hostport("*:8080"), Some((IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080)));
        assert_eq!(parse_hostport("[::1]:443"), Some((IpAddr::V6(Ipv6Addr::LOCALHOST), 443)));
        assert_eq!(parse_hostport("[fe80::1%en0]:22").map(|a| a.1), Some(22));
        assert_eq!(addr("::ffff:127.0.0.1".parse().unwrap(), 5), "127.0.0.1:5");
        assert_eq!(well_known(5432), Some("PostgreSQL"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linea_de_proc() {
        let owners = [(12345u64, 42u32)].into_iter().collect();
        let l = "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0";
        let s = imp::parse_line(l, Proto::Tcp, false, &owners).unwrap();
        assert_eq!((s.local, s.port, s.state, s.pid, s.remote), (IpAddr::V4(Ipv4Addr::LOCALHOST), 8080, State::Listen, Some(42), None));
        let l6 = "   0: 00000000000000000000000001000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 999 1";
        let s = imp::parse_line(l6, Proto::Tcp, true, &owners).unwrap();
        assert_eq!((s.local, s.port, s.pid), (IpAddr::V6(Ipv6Addr::LOCALHOST), 22, None));
    }

    /// Un puerto que abrimos aparece escuchando y con nuestro pid.
    #[test]
    fn ve_un_puerto_propio() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let v = list().unwrap();
        let s = v.iter().find(|s| s.port == port && s.proto == Proto::Tcp && s.state == State::Listen).expect("no aparece");
        assert_eq!(s.pid, Some(std::process::id()));
        assert_eq!(s.scope(), Scope::Local);
    }
}
