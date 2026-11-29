//! Diagnóstico de Tomcat: encuentra las instalaciones (procesos en marcha, variables
//! CATALINA_HOME/BASE y carpetas habituales), lee `server.xml` y los descriptores de
//! contexto, y hace el inventario de aplicaciones (WAR, carpetas, contextos) con sus
//! servlets y los servicios web que publican (Axis2, Axis 1, CXF, JAX-WS…).
//!
//! Solo lee: nunca modifica nada. Los WAR se leen sin descomprimirlos al disco.

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Seek};
use std::path::{Path, PathBuf};

/// Dónde se encontró la instalación.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Origin {
    /// Un proceso en marcha (pid).
    Process(u32),
    /// La variable CATALINA_BASE / CATALINA_HOME.
    Env,
    /// Una carpeta habitual o la que se añadió a mano.
    Folder,
}

#[derive(Clone, Debug)]
pub struct Found {
    /// CATALINA_BASE: donde están conf/, webapps/, logs/.
    pub base: PathBuf,
    /// CATALINA_HOME: donde están bin/ y lib/ (igual a `base` si no se separan).
    pub home: PathBuf,
    pub origin: Origin,
    pub pid: Option<u32>,
}

#[derive(Clone, Debug, Default)]
pub struct Connector {
    pub port: u16,
    pub protocol: String,
    pub tls: bool,
    pub address: Option<String>,
    pub redirect: Option<u16>,
    pub keystore: Option<String>,
}

impl Connector {
    pub fn is_ajp(&self) -> bool {
        self.protocol.to_ascii_lowercase().contains("ajp")
    }

    pub fn scheme(&self) -> &'static str {
        if self.is_ajp() {
            "ajp"
        } else if self.tls {
            "https"
        } else {
            "http"
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Host {
    pub name: String,
    pub app_base: PathBuf,
    pub auto_deploy: bool,
    pub unpack_wars: bool,
    /// Engine (para los descriptores de conf/<engine>/<host>/).
    pub engine: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppKind {
    /// Un .war en appBase (puede estar desplegado en una carpeta del mismo nombre).
    War,
    /// Una carpeta en appBase.
    Dir,
    /// Un descriptor conf/<engine>/<host>/<nombre>.xml.
    Descriptor,
    /// Un `<Context>` dentro de server.xml.
    ServerXml,
}

#[derive(Clone, Debug, Default)]
pub struct Servlet {
    pub name: String,
    pub class: String,
    pub patterns: Vec<String>,
}

/// Un servicio web publicado por la aplicación.
#[derive(Clone, Debug, Default)]
pub struct Service {
    pub name: String,
    /// Operaciones declaradas (en Axis2, las de services.xml; puede estar vacío si las
    /// saca de la clase).
    pub operations: Vec<String>,
    /// Clase que lo implementa (`ServiceClass`).
    pub class: Option<String>,
    /// De dónde salió («Calc.aar», «server-config.wsdd»…).
    pub source: String,
    /// Ruta dentro de la aplicación («/services/Calc»).
    pub url_path: String,
}

#[derive(Clone, Debug)]
pub struct App {
    pub host: String,
    /// Ruta del contexto («/» para ROOT, «/api/v1» para api#v1.war).
    pub path: String,
    /// Versión de despliegue paralelo (`app##2.war`).
    pub version: Option<String>,
    pub kind: AppKind,
    pub war: Option<PathBuf>,
    pub dir: Option<PathBuf>,
    /// Descriptor o docBase de un `<Context>`.
    pub doc_base: Option<String>,
    pub size: u64,
    pub modified: Option<i64>,
    pub display_name: Option<String>,
    pub servlets: Vec<Servlet>,
    /// «Axis2 1.8.2», «Spring MVC», «Jersey»…
    pub frameworks: Vec<String>,
    pub services: Vec<Service>,
    pub libs: usize,
    /// Notas de esta aplicación: (es un aviso, texto) — WAR sin desplegar, descriptor que apunta a nada…
    pub notes: Vec<(bool, String)>,
}

impl App {
    fn new(host: &str, path: String, version: Option<String>, kind: AppKind) -> App {
        App {
            host: host.into(),
            path,
            version,
            kind,
            war: None,
            dir: None,
            doc_base: None,
            size: 0,
            modified: None,
            display_name: None,
            servlets: vec![],
            frameworks: vec![],
            services: vec![],
            libs: 0,
            notes: vec![],
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Report {
    pub base: PathBuf,
    pub home: PathBuf,
    pub pid: Option<u32>,
    pub version: Option<String>,
    pub shutdown_port: Option<i32>,
    pub connectors: Vec<Connector>,
    pub hosts: Vec<Host>,
    pub apps: Vec<App>,
    /// Usuarios de tomcat-users.xml y sus roles (sin contraseñas).
    pub users: Vec<(String, String)>,
    pub warnings: Vec<String>,
}

// ------------------------------------------------------------------ buscar

/// `-Dcatalina.base=/x` o `-Dcatalina.base="/x y"` en una línea de comando.
fn sys_prop(cmd: &str, key: &str) -> Option<String> {
    let at = cmd.find(&format!("-D{key}="))?;
    let rest = &cmd[at + key.len() + 3..];
    // El argumento entero entre comillas («"-Dx=C:\Program Files\T"», como lo arma procs) o solo el valor.
    let whole_quoted = cmd[..at].ends_with('"');
    let v = if whole_quoted {
        rest.split('"').next()?
    } else if let Some(r) = rest.strip_prefix('"') {
        r.split('"').next()?
    } else {
        rest.split_whitespace().next()?
    };
    Some(v.to_string()).filter(|v| !v.is_empty())
}

fn is_base(p: &Path) -> bool {
    p.join("conf/server.xml").is_file()
}

fn is_home(p: &Path) -> bool {
    p.join("lib/catalina.jar").is_file() || p.join("bin/catalina.sh").is_file() || p.join("bin/catalina.bat").is_file()
}

/// Carpetas donde suele haber Tomcat (cada una o sus hijas).
fn roots() -> Vec<PathBuf> {
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from).unwrap_or_default();
    let mut r = vec![home.clone(), home.join("opt"), home.join("servers"), home.join("tools"), home.join("Downloads"), home.join("Descargas")];
    if cfg!(windows) {
        for pf in ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"] {
            if let Some(p) = std::env::var_os(pf).map(PathBuf::from) {
                r.push(p.join("Apache Software Foundation"));
                r.push(p);
            }
        }
        r.push("C:\\".into());
        r.push("C:\\tomcat".into());
        r.push("D:\\".into());
    } else {
        r.extend(["/opt", "/usr/share", "/var/lib", "/usr/local", "/srv", "/opt/homebrew/opt", "/usr/local/opt", "/Library", "/Applications"].map(PathBuf::from));
    }
    r
}

/// Todas las instalaciones encontradas (sin repetir la misma CATALINA_BASE).
/// `procs` = (pid, línea de comando) de los procesos en marcha.
pub fn find(procs: &[(u32, String)], extra: &[PathBuf]) -> Vec<Found> {
    let mut out: Vec<Found> = Vec::new();
    let add = |base: PathBuf, home: Option<PathBuf>, origin: Origin, pid: Option<u32>, out: &mut Vec<Found>| {
        if !is_base(&base) {
            return;
        }
        let real = std::fs::canonicalize(&base).unwrap_or(base.clone());
        if let Some(f) = out.iter_mut().find(|f| std::fs::canonicalize(&f.base).unwrap_or(f.base.clone()) == real) {
            if f.pid.is_none() && pid.is_some() {
                f.pid = pid;
                f.origin = origin;
            }
            return;
        }
        let home = home.filter(|h| is_home(h)).unwrap_or_else(|| guess_home(&base));
        out.push(Found { base, home, origin, pid });
    };
    // 1. Procesos en marcha.
    for (pid, cmd) in procs {
        if !cmd.contains("org.apache.catalina.startup.Bootstrap") && !cmd.contains("catalina.base") {
            continue;
        }
        let base = sys_prop(cmd, "catalina.base").or_else(|| sys_prop(cmd, "catalina.home"));
        if let Some(b) = base {
            add(b.into(), sys_prop(cmd, "catalina.home").map(PathBuf::from), Origin::Process(*pid), Some(*pid), &mut out);
        }
    }
    // 2. Variables de entorno.
    for v in ["CATALINA_BASE", "CATALINA_HOME"] {
        if let Some(p) = std::env::var_os(v).filter(|v| !v.is_empty()) {
            add(p.into(), std::env::var_os("CATALINA_HOME").map(PathBuf::from), Origin::Env, None, &mut out);
        }
    }
    // 3. Añadidas a mano y carpetas habituales (la carpeta, sus hijas y nietas con nombre de tomcat).
    for p in extra {
        add(p.clone(), None, Origin::Folder, None, &mut out);
    }
    for root in roots() {
        let Ok(rd) = std::fs::read_dir(&root) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            let name = e.file_name().to_string_lossy().to_lowercase();
            if !p.is_dir() {
                continue;
            }
            if name.contains("tomcat") || name.contains("catalina") {
                add(p.clone(), None, Origin::Folder, None, &mut out);
                add(p.join("libexec"), None, Origin::Folder, None, &mut out); // Homebrew
                if let Ok(rd2) = std::fs::read_dir(&p) {
                    for e2 in rd2.flatten() {
                        add(e2.path(), None, Origin::Folder, None, &mut out);
                    }
                }
            } else if root.as_os_str().len() > 3 {
                // /opt/app/tomcat, ~/servers/x/apache-tomcat-9
                if let Ok(rd2) = std::fs::read_dir(&p) {
                    for e2 in rd2.flatten().take(200) {
                        let n2 = e2.file_name().to_string_lossy().to_lowercase();
                        if n2.contains("tomcat") || n2.contains("catalina") {
                            add(e2.path(), None, Origin::Folder, None, &mut out);
                        }
                    }
                }
            }
        }
    }
    out
}

/// CATALINA_HOME de una base: la misma si tiene lib/catalina.jar; si no (Debian:
/// /var/lib/tomcat9 → /usr/share/tomcat9), la carpeta hermana en /usr/share.
fn guess_home(base: &Path) -> PathBuf {
    if is_home(base) {
        return base.to_path_buf();
    }
    if let Some(name) = base.file_name() {
        let deb = Path::new("/usr/share").join(name);
        if is_home(&deb) {
            return deb;
        }
    }
    base.to_path_buf()
}

// ------------------------------------------------------------------ leer

fn attr<'a>(n: &roxmltree::Node<'a, '_>, k: &str) -> Option<&'a str> {
    n.attributes().find(|a| a.name().eq_ignore_ascii_case(k)).map(|a| a.value())
}

fn is_true(v: Option<&str>, default: bool) -> bool {
    v.map(|v| v.eq_ignore_ascii_case("true")).unwrap_or(default)
}

fn children<'a, 'i>(n: roxmltree::Node<'a, 'i>, tag: &'static str) -> impl Iterator<Item = roxmltree::Node<'a, 'i>> {
    n.children().filter(move |c| c.is_element() && c.tag_name().name() == tag)
}

fn child_text(n: roxmltree::Node, tag: &str) -> Option<String> {
    n.children().find(|c| c.is_element() && c.tag_name().name() == tag).and_then(|c| c.text()).map(|t| t.trim().to_string()).filter(|t| !t.is_empty())
}

/// Sustituye `${catalina.base}` y `${catalina.home}`.
fn expand(v: &str, base: &Path, home: &Path) -> String {
    v.replace("${catalina.base}", &base.display().to_string()).replace("${catalina.home}", &home.display().to_string())
}

fn resolve(v: &str, rel_to: &Path, base: &Path, home: &Path) -> PathBuf {
    let p = PathBuf::from(expand(v, base, home));
    if p.is_absolute() { p } else { rel_to.join(p) }
}

/// Versión: RELEASE-NOTES («Apache Tomcat Version 9.0.85») o ServerInfo.properties de catalina.jar.
fn version(home: &Path) -> Option<String> {
    if let Ok(t) = std::fs::read_to_string(home.join("RELEASE-NOTES")) {
        if let Some(l) = t.lines().find(|l| l.contains("Apache Tomcat Version")) {
            return l.split("Version").nth(1).map(|v| v.trim().to_string());
        }
    }
    let f = std::fs::File::open(home.join("lib/catalina.jar")).ok()?;
    let mut z = zip::ZipArchive::new(f).ok()?;
    let mut s = String::new();
    z.by_name("org/apache/catalina/util/ServerInfo.properties").ok()?.read_to_string(&mut s).ok()?;
    s.lines().find_map(|l| l.strip_prefix("server.number=")).map(|v| v.trim().to_string())
}

/// «ROOT» → «/», «api#v1» → «/api/v1», «app##2» → («/app», «2»).
pub fn context_path(name: &str) -> (String, Option<String>) {
    let (n, ver) = match name.split_once("##") {
        Some((n, v)) => (n, Some(v.to_string())),
        None => (name, None),
    };
    let path = if n == "ROOT" { "/".to_string() } else { format!("/{}", n.replace('#', "/")) };
    (path, ver)
}

fn mtime(p: &Path) -> Option<i64> {
    std::fs::metadata(p).ok()?.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs() as i64)
}

fn dir_size(p: &Path, budget: &mut usize) -> u64 {
    let mut total = 0;
    let Ok(rd) = std::fs::read_dir(p) else { return 0 };
    for e in rd.flatten() {
        if *budget == 0 {
            break;
        }
        *budget -= 1;
        let Ok(m) = e.metadata() else { continue };
        if m.is_dir() {
            total += dir_size(&e.path(), budget);
        } else {
            total += m.len();
        }
    }
    total
}

/// Lee el contenido de una aplicación, en carpeta o dentro del WAR.
trait Source {
    fn read(&mut self, path: &str) -> Option<Vec<u8>>;
    /// Nombres de archivos bajo `prefix` (relativos a la raíz de la aplicación).
    fn list(&mut self, prefix: &str) -> Vec<String>;
}

struct DirSource(PathBuf);

impl Source for DirSource {
    fn read(&mut self, path: &str) -> Option<Vec<u8>> {
        std::fs::read(self.0.join(path)).ok()
    }
    fn list(&mut self, prefix: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut stack = vec![self.0.join(prefix)];
        while let Some(d) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&d) else { continue };
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    if out.len() < 5000 {
                        stack.push(p);
                    }
                } else if let Ok(rel) = p.strip_prefix(&self.0) {
                    out.push(rel.to_string_lossy().replace('\\', "/"));
                }
            }
        }
        out
    }
}

struct ZipSource<R: Read + Seek>(zip::ZipArchive<R>);

impl<R: Read + Seek> Source for ZipSource<R> {
    fn read(&mut self, path: &str) -> Option<Vec<u8>> {
        let mut f = self.0.by_name(path).ok()?;
        let mut v = Vec::new();
        f.by_ref().take(64 << 20).read_to_end(&mut v).ok()?;
        Some(v)
    }
    fn list(&mut self, prefix: &str) -> Vec<String> {
        self.0.file_names().filter_map(|n| n.ok().map(|n| n.into_owned())).filter(|n| n.starts_with(prefix) && !n.ends_with('/')).collect()
    }
}

fn parse_xml(bytes: &[u8]) -> Option<String> {
    let s = String::from_utf8_lossy(bytes).trim_start_matches('\u{feff}').to_string();
    Some(s)
}

/// web.xml: nombre, servlets y sus rutas.
fn read_web_xml(src: &mut dyn Source, app: &mut App) {
    let Some(text) = src.read("WEB-INF/web.xml").and_then(|b| parse_xml(&b)) else { return };
    let opts = roxmltree::ParsingOptions { allow_dtd: true, ..Default::default() };
    let Ok(doc) = roxmltree::Document::parse_with_options(&text, opts) else {
        app.notes.push((true, t!("WEB-INF/web.xml no es XML válido").into()));
        return;
    };
    let root = doc.root_element();
    app.display_name = child_text(root, "display-name");
    let mut map: BTreeMap<String, Servlet> = BTreeMap::new();
    for s in children(root, "servlet") {
        let name = child_text(s, "servlet-name").unwrap_or_default();
        let class = child_text(s, "servlet-class").or_else(|| child_text(s, "jsp-file")).unwrap_or_default();
        map.insert(name.clone(), Servlet { name, class, patterns: vec![] });
    }
    for m in children(root, "servlet-mapping") {
        let name = child_text(m, "servlet-name").unwrap_or_default();
        let pats: Vec<String> = children(m, "url-pattern").filter_map(|u| u.text()).map(|t| t.trim().to_string()).collect();
        map.entry(name.clone()).or_insert_with(|| Servlet { name, class: String::new(), patterns: vec![] }).patterns.extend(pats);
    }
    app.servlets = map.into_values().collect();
}

/// Prefijo de un patrón de servlet («/services/*» → «/services»).
fn prefix(pattern: &str) -> String {
    pattern.trim_end_matches("/*").trim_end_matches('*').trim_end_matches('/').to_string()
}

/// Versión en el nombre de un jar («axis2-kernel-1.8.2.jar» → «1.8.2»).
fn jar_version(libs: &[String], stem: &str) -> Option<String> {
    libs.iter().find_map(|l| {
        let n = l.rsplit('/').next()?;
        let v = n.strip_prefix(stem)?.strip_prefix('-')?.strip_suffix(".jar")?;
        v.chars().next().filter(|c| c.is_ascii_digit()).map(|_| v.to_string())
    })
}

/// Servicios de Axis2 en services.xml (`<service>` o `<serviceGroup>`).
fn axis2_services_xml(bytes: &[u8], source: &str, base_path: &str, out: &mut Vec<Service>) {
    let Some(text) = parse_xml(bytes) else { return };
    let Ok(doc) = roxmltree::Document::parse(&text) else { return };
    let root = doc.root_element();
    let list: Vec<roxmltree::Node> = if root.tag_name().name() == "service" { vec![root] } else { children(root, "service").collect() };
    for s in list {
        let name = attr(&s, "name").map(String::from).unwrap_or_else(|| source.trim_end_matches(".aar").rsplit('/').next().unwrap_or(source).to_string());
        let operations = children(s, "operation").filter_map(|o| attr(&o, "name")).map(String::from).collect();
        let class = children(s, "parameter").find(|p| attr(p, "name") == Some("ServiceClass")).and_then(|p| p.text()).map(|t| t.trim().to_string());
        out.push(Service { url_path: format!("{base_path}/{name}"), name, operations, class, source: source.into() });
    }
}

/// Frameworks y servicios web de la aplicación.
fn detect(src: &mut dyn Source, app: &mut App) {
    let libs: Vec<String> = src.list("WEB-INF/lib/").into_iter().filter(|l| l.ends_with(".jar")).collect();
    app.libs = libs.len();
    let has_class = |c: &str| app.servlets.iter().any(|s| s.class == c);
    // Ruta de los servicios: la del primer servlet de la lista (el de servicios, no el de
    // administración) y, de sus patrones, el de carpeta («/services/*») antes que «*.jws».
    let mapping = |app: &App, classes: &[&str], default: &str| {
        classes
            .iter()
            .find_map(|c| app.servlets.iter().find(|s| s.class == *c))
            .and_then(|s| s.patterns.iter().find(|p| p.contains("services") && p.ends_with("/*")).or_else(|| s.patterns.iter().find(|p| p.starts_with('/') && p.ends_with("/*"))))
            .map(|p| prefix(p))
            .unwrap_or_else(|| default.to_string())
    };
    let lib = |stem: &str| libs.iter().any(|l| l.rsplit('/').next().is_some_and(|n| n.starts_with(stem)));
    // Axis2
    let axis2_classes = ["org.apache.axis2.transport.http.AxisServlet", "org.apache.axis2.webapp.AxisAdminServlet"];
    if axis2_classes.iter().any(|c| has_class(c)) || lib("axis2-kernel") || src.read("WEB-INF/conf/axis2.xml").is_some() {
        let v = jar_version(&libs, "axis2-kernel");
        app.frameworks.push(match &v {
            Some(v) => format!("Axis2 {v}"),
            None => "Axis2".into(),
        });
        let base_path = mapping(app, &axis2_classes, "/services");
        let mut services = Vec::new();
        let files = src.list("WEB-INF/services/");
        for f in &files {
            let short = f.trim_start_matches("WEB-INF/services/").to_string();
            if f.ends_with(".aar") {
                if let Some(bytes) = src.read(f) {
                    if let Ok(mut z) = zip::ZipArchive::new(Cursor::new(bytes)) {
                        let mut x = Vec::new();
                        if let Ok(mut e) = z.by_name("META-INF/services.xml") {
                            let _ = e.read_to_end(&mut x);
                        }
                        if x.is_empty() {
                            app.notes.push((true, tf!("{s}: sin META-INF/services.xml", s = short)));
                        } else {
                            axis2_services_xml(&x, &short, &base_path, &mut services);
                        }
                    }
                }
            } else if f.ends_with("/META-INF/services.xml") {
                if let Some(bytes) = src.read(f) {
                    let dir = short.trim_end_matches("/META-INF/services.xml");
                    axis2_services_xml(&bytes, &format!("{dir}/"), &base_path, &mut services);
                }
            }
        }
        // services.list: los .aar que deben cargarse; avisar de los que faltan.
        if let Some(list) = src.read("WEB-INF/services/services.list") {
            for l in String::from_utf8_lossy(&list).lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
                if !files.iter().any(|f| f.ends_with(&format!("/{l}"))) {
                    app.notes.push((true, tf!("services.list nombra {l}, que no está", l = l)));
                }
            }
        }
        if services.is_empty() {
            app.notes.push((true, t!("Axis2 sin servicios en WEB-INF/services").into()));
        }
        app.services.extend(services);
    }
    // Axis 1
    let axis1 = "org.apache.axis.transport.http.AxisServlet";
    if has_class(axis1) || lib("axis-1") || lib("axis.jar") {
        app.frameworks.push("Axis 1".into());
        let base_path = mapping(app, &[axis1], "/services");
        if let Some(text) = src.read("WEB-INF/server-config.wsdd").and_then(|b| parse_xml(&b)) {
            if let Ok(doc) = roxmltree::Document::parse(&text) {
                for s in doc.descendants().filter(|n| n.is_element() && n.tag_name().name() == "service") {
                    let Some(name) = attr(&s, "name") else { continue };
                    if ["AdminService", "Version"].contains(&name) {
                        continue;
                    }
                    let operations = children(s, "parameter").find(|p| attr(p, "name") == Some("allowedMethods")).and_then(|p| attr(&p, "value")).map(|v| v.split([' ', ',']).filter(|x| !x.is_empty() && *x != "*").map(String::from).collect()).unwrap_or_default();
                    let class = children(s, "parameter").find(|p| attr(p, "name") == Some("className")).and_then(|p| attr(&p, "value")).map(String::from);
                    app.services.push(Service { url_path: format!("{base_path}/{name}"), name: name.into(), operations, class, source: "server-config.wsdd".into() });
                }
            }
        }
    }
    // CXF
    if has_class("org.apache.cxf.transport.servlet.CXFServlet") || lib("cxf-core") || lib("cxf-rt-frontend-jaxws") {
        app.frameworks.push(match jar_version(&libs, "cxf-core") {
            Some(v) => format!("CXF {v}"),
            None => "CXF".into(),
        });
    }
    // JAX-WS RI (sun-jaxws.xml)
    if let Some(text) = src.read("WEB-INF/sun-jaxws.xml").and_then(|b| parse_xml(&b)) {
        app.frameworks.push("JAX-WS RI".into());
        if let Ok(doc) = roxmltree::Document::parse(&text) {
            for e in doc.descendants().filter(|n| n.is_element() && n.tag_name().name() == "endpoint") {
                let name = attr(&e, "name").unwrap_or("?").to_string();
                let url = attr(&e, "url-pattern").unwrap_or("").to_string();
                app.services.push(Service { name, operations: vec![], class: attr(&e, "implementation").map(String::from), source: "sun-jaxws.xml".into(), url_path: url });
            }
        }
    }
    for (class, name) in [
        ("org.springframework.web.servlet.DispatcherServlet", "Spring MVC"),
        ("org.glassfish.jersey.servlet.ServletContainer", "Jersey"),
        ("com.sun.jersey.spi.container.servlet.ServletContainer", "Jersey 1"),
        ("org.apache.struts.action.ActionServlet", "Struts 1"),
        ("javax.faces.webapp.FacesServlet", "JSF"),
        ("jakarta.faces.webapp.FacesServlet", "JSF"),
        ("org.jboss.resteasy.plugins.server.servlet.HttpServletDispatcher", "RESTEasy"),
    ] {
        if has_class(class) && !app.frameworks.iter().any(|f| f == name) {
            app.frameworks.push(name.into());
        }
    }
    if lib("spring-boot") && !app.frameworks.iter().any(|f| f.starts_with("Spring Boot")) {
        app.frameworks.push(match jar_version(&libs, "spring-boot") {
            Some(v) => format!("Spring Boot {v}"),
            None => "Spring Boot".into(),
        });
    }
}

fn inspect_dir(dir: &Path, app: &mut App) {
    let mut src = DirSource(dir.to_path_buf());
    read_web_xml(&mut src, app);
    detect(&mut src, app);
}

fn inspect_war(war: &Path, app: &mut App) {
    match std::fs::File::open(war).map_err(|e| e.to_string()).and_then(|f| zip::ZipArchive::new(f).map_err(|e| e.to_string())) {
        Ok(z) => {
            let mut src = ZipSource(z);
            read_web_xml(&mut src, app);
            detect(&mut src, app);
        }
        Err(e) => app.notes.push((true, tf!("no se pudo leer el WAR: {e}", e = e))),
    }
}

/// Lee la configuración y las aplicaciones de una instalación.
pub fn report(f: &Found) -> Report {
    let mut r = Report { base: f.base.clone(), home: f.home.clone(), pid: f.pid, version: version(&f.home).or_else(|| version(&f.base)), ..Default::default() };
    let server = f.base.join("conf/server.xml");
    let text = match std::fs::read_to_string(&server) {
        Ok(t) => t,
        Err(e) => {
            r.warnings.push(tf!("no se pudo leer {f}: {e}", f = server.display(), e = e));
            return r;
        }
    };
    let doc = match roxmltree::Document::parse_with_options(&text, roxmltree::ParsingOptions { allow_dtd: true, ..Default::default() }) {
        Ok(d) => d,
        Err(e) => {
            r.warnings.push(tf!("server.xml no es XML válido: {e}", e = e));
            return r;
        }
    };
    let root = doc.root_element();
    r.shutdown_port = attr(&root, "port").and_then(|p| p.parse().ok());
    let mut ctx_in_server: Vec<(String, roxmltree::Node)> = Vec::new();
    for service in children(root, "Service") {
        for c in children(service, "Connector") {
            let port = attr(&c, "port").and_then(|p| expand(p, &f.base, &f.home).parse().ok()).unwrap_or(0);
            let protocol = attr(&c, "protocol").unwrap_or("HTTP/1.1").to_string();
            let tls = is_true(attr(&c, "SSLEnabled"), false) || attr(&c, "scheme") == Some("https");
            let keystore = attr(&c, "keystoreFile")
                .map(String::from)
                .or_else(|| c.descendants().find(|n| n.is_element() && n.tag_name().name() == "Certificate").and_then(|n| attr(&n, "certificateKeystoreFile").or_else(|| attr(&n, "certificateFile"))).map(String::from));
            r.connectors.push(Connector { port, protocol, tls, address: attr(&c, "address").map(String::from), redirect: attr(&c, "redirectPort").and_then(|p| p.parse().ok()), keystore });
        }
        for engine in children(service, "Engine") {
            let ename = attr(&engine, "name").unwrap_or("Catalina").to_string();
            for h in children(engine, "Host") {
                let name = attr(&h, "name").unwrap_or("localhost").to_string();
                let app_base = resolve(attr(&h, "appBase").unwrap_or("webapps"), &f.base, &f.base, &f.home);
                r.hosts.push(Host { name: name.clone(), app_base, auto_deploy: is_true(attr(&h, "autoDeploy"), true), unpack_wars: is_true(attr(&h, "unpackWARs"), true), engine: ename.clone() });
                for c in children(h, "Context") {
                    ctx_in_server.push((name.clone(), c));
                }
            }
        }
    }
    if r.connectors.is_empty() {
        r.warnings.push(t!("server.xml no tiene ningún <Connector>").into());
    }
    if r.connectors.iter().any(|c| c.is_ajp()) {
        r.warnings.push(t!("Hay un conector AJP: si no lo usa un Apache/IIS delante, mejor desactivarlo (CVE-2020-1938 «Ghostcat»).").into());
    }
    // Aplicaciones de cada host.
    for h in r.hosts.clone() {
        let mut apps: BTreeMap<String, App> = BTreeMap::new();
        if let Ok(rd) = std::fs::read_dir(&h.app_base) {
            let mut entries: Vec<_> = rd.flatten().map(|e| e.path()).collect();
            entries.sort();
            for p in entries {
                let Some(file) = p.file_name().map(|n| n.to_string_lossy().into_owned()) else { continue };
                if p.is_dir() {
                    let (path, ver) = context_path(&file);
                    let a = apps.entry(file.clone()).or_insert_with(|| App::new(&h.name, path, ver, AppKind::Dir));
                    a.dir = Some(p.clone());
                } else if let Some(stem) = file.strip_suffix(".war") {
                    let (path, ver) = context_path(stem);
                    let a = apps.entry(stem.to_string()).or_insert_with(|| App::new(&h.name, path, ver, AppKind::War));
                    a.kind = AppKind::War;
                    a.war = Some(p.clone());
                }
            }
        } else {
            r.warnings.push(tf!("no se pudo leer appBase {d} del host {h}", d = h.app_base.display(), h = h.name));
        }
        // Descriptores conf/<engine>/<host>/*.xml
        let desc_dir = f.base.join("conf").join(&h.engine).join(&h.name);
        if let Ok(rd) = std::fs::read_dir(&desc_dir) {
            for e in rd.flatten() {
                let p = e.path();
                let Some(stem) = p.file_stem().map(|n| n.to_string_lossy().into_owned()) else { continue };
                if p.extension().is_none_or(|x| x != "xml") {
                    continue;
                }
                let (path, ver) = context_path(&stem);
                let doc_base = std::fs::read_to_string(&p).ok().and_then(|t| {
                    let d = roxmltree::Document::parse(&t).ok()?;
                    attr(&d.root_element(), "docBase").map(String::from)
                });
                let a = apps.entry(stem.clone()).or_insert_with(|| App::new(&h.name, path, ver, AppKind::Descriptor));
                a.kind = AppKind::Descriptor;
                if let Some(db) = doc_base {
                    let target = resolve(&db, &h.app_base, &f.base, &f.home);
                    if target.is_dir() {
                        a.dir = Some(target.clone());
                    } else if target.is_file() {
                        a.war = Some(target.clone());
                    } else {
                        a.notes.push((true, tf!("el descriptor apunta a {d}, que no existe", d = target.display())));
                    }
                    a.doc_base = Some(db);
                }
                a.notes.push((false, tf!("Descriptor: {f}", f = p.display())));
            }
        }
        // <Context> en server.xml
        for (host, c) in ctx_in_server.iter().filter(|(hn, _)| *hn == h.name) {
            let path = attr(c, "path").unwrap_or("").to_string();
            let path = if path.is_empty() { "/".into() } else { path };
            let mut a = App::new(host, path.clone(), None, AppKind::ServerXml);
            if let Some(db) = attr(c, "docBase") {
                let target = resolve(db, &h.app_base, &f.base, &f.home);
                if target.is_dir() {
                    a.dir = Some(target);
                } else if target.is_file() {
                    a.war = Some(target);
                }
                a.doc_base = Some(db.into());
            }
            a.notes.push((false, t!("Definido en server.xml (no recomendado: hay que reiniciar Tomcat para cambiarlo)").into()));
            apps.insert(format!("server.xml{path}"), a);
        }
        for (_, mut a) in apps {
            // Contenido: mejor la carpeta desplegada (es lo que corre); si no, el WAR.
            if let Some(d) = a.dir.clone() {
                inspect_dir(&d, &mut a);
                let mut budget = 20_000;
                a.size = dir_size(&d, &mut budget);
                a.modified = mtime(&d);
            } else if let Some(w) = a.war.clone() {
                inspect_war(&w, &mut a);
            }
            if let Some(w) = &a.war {
                a.size = std::fs::metadata(w).map(|m| m.len()).unwrap_or(a.size);
                a.modified = mtime(w).or(a.modified);
                if a.kind == AppKind::War && a.dir.is_none() && h.unpack_wars {
                    a.notes.push((true, t!("WAR sin desplegar (Tomcat parado o falló el despliegue: mira logs/catalina.out)").into()));
                }
                if let (Some(d), Some(wm)) = (&a.dir, mtime(w)) {
                    if mtime(d).is_some_and(|dm| wm > dm + 60) {
                        a.notes.push((true, t!("El WAR es más nuevo que su carpeta desplegada: puede que no se haya redesplegado").into()));
                    }
                }
            }
            r.apps.push(a);
        }
    }
    r.apps.sort_by(|a, b| (&a.host, &a.path).cmp(&(&b.host, &b.path)));
    // Usuarios (sin contraseñas).
    if let Ok(t) = std::fs::read_to_string(f.base.join("conf/tomcat-users.xml")) {
        if let Ok(d) = roxmltree::Document::parse(&t) {
            for u in d.descendants().filter(|n| n.is_element() && n.tag_name().name() == "user") {
                r.users.push((attr(&u, "username").or_else(|| attr(&u, "name")).unwrap_or("?").to_string(), attr(&u, "roles").unwrap_or("").to_string()));
            }
        }
    }
    if r.users.iter().any(|(_, roles)| roles.contains("manager-gui") || roles.contains("manager-script")) {
        r.warnings.push(t!("tomcat-users.xml tiene usuarios con acceso al Manager: revisa que sus contraseñas no sean las de ejemplo.").into());
    }
    r
}

/// URL base de un conector para el host («http://localhost:8080»).
pub fn base_url(c: &Connector, host: &str) -> String {
    let h = c.address.as_deref().filter(|a| !["0.0.0.0", "::", "*"].contains(a)).unwrap_or(if host == "localhost" { "localhost" } else { host });
    format!("{}://{h}:{}", c.scheme(), c.port)
}

/// Informe en Markdown (para copiar a un ticket o guardar).
pub fn markdown(r: &Report, listening: &dyn Fn(u16) -> bool) -> String {
    let mut s = String::new();
    s += &format!("# Tomcat {}\n\n", r.version.as_deref().unwrap_or(t!("(versión desconocida)")));
    s += &format!("- CATALINA_BASE: `{}`\n", r.base.display());
    if r.home != r.base {
        s += &format!("- CATALINA_HOME: `{}`\n", r.home.display());
    }
    s += &format!("- {}: {}\n", t!("Estado"), r.pid.map(|p| tf!("en marcha (PID {p})", p = p)).unwrap_or_else(|| t!("sin proceso en marcha encontrado").into()));
    if let Some(p) = r.shutdown_port {
        s += &format!("- {}\n", tf!("Puerto de apagado: {p}", p = p));
    }
    s += &format!("\n## {}\n\n| {} | {} | TLS | {} | {} |\n|---|---|---|---|---|\n", t!("Conectores"), t!("Puerto"), t!("Protocolo"), t!("Escuchando"), t!("Detalle"));
    for c in &r.connectors {
        let mut d = Vec::new();
        if let Some(a) = &c.address {
            d.push(format!("address={a}"));
        }
        if let Some(rp) = c.redirect {
            d.push(format!("redirectPort={rp}"));
        }
        if let Some(k) = &c.keystore {
            d.push(format!("keystore={k}"));
        }
        s += &format!("| {} | {} | {} | {} | {} |\n", c.port, c.protocol, if c.tls { t!("sí") } else { t!("no") }, if listening(c.port) { t!("sí") } else { t!("no") }, d.join(", "));
    }
    s += "\n## Hosts\n\n";
    for h in &r.hosts {
        s += &format!("- {} → appBase `{}` (autoDeploy={}, unpackWARs={})\n", h.name, h.app_base.display(), h.auto_deploy, h.unpack_wars);
    }
    let http = r.connectors.iter().find(|c| !c.is_ajp() && !c.tls).or_else(|| r.connectors.iter().find(|c| !c.is_ajp()));
    s += &format!("\n## {} ({})\n", t!("Aplicaciones"), r.apps.len());
    for a in &r.apps {
        s += &format!("\n### {}{}\n\n", a.path, a.version.as_ref().map(|v| tf!(" (versión {v})", v = v)).unwrap_or_default());
        s += &format!("- {}: {}\n", t!("Origen"), kind_name(a.kind));
        if let Some(w) = &a.war {
            s += &format!("- WAR: `{}`\n", w.display());
        }
        if let Some(d) = &a.dir {
            s += &format!("- {}: `{}`\n", t!("Carpeta"), d.display());
        }
        if let Some(n) = &a.display_name {
            s += &format!("- {}: {n}\n", t!("Nombre"));
        }
        s += &format!("- {}: {} · {}\n", t!("Tamaño"), human(a.size), tf!("{n} bibliotecas", n = a.libs));
        if let Some(m) = a.modified {
            s += &format!("- {}: {}\n", t!("Modificado"), date(m));
        }
        if !a.frameworks.is_empty() {
            s += &format!("- {}: {}\n", t!("Tecnologías"), a.frameworks.join(", "));
        }
        if let Some(c) = http {
            s += &format!("- URL: {}{}\n", base_url(c, &a.host), if a.path == "/" { "/" } else { &a.path });
        }
        if !a.servlets.is_empty() {
            s += "- Servlets:\n";
            for sv in &a.servlets {
                s += &format!("  - {} ({}) → {}\n", sv.name, sv.class, sv.patterns.join(", "));
            }
        }
        if !a.services.is_empty() {
            s += &format!("- {}:\n", t!("Servicios web"));
            for sv in &a.services {
                let url = http.map(|c| format!(" · {}{}{}?wsdl", base_url(c, &a.host), if a.path == "/" { "" } else { &a.path }, sv.url_path)).unwrap_or_default();
                let ops = if sv.operations.is_empty() { String::new() } else { format!(" — {}: {}", t!("operaciones"), sv.operations.join(", ")) };
                s += &format!("  - **{}** ({}){ops}{url}\n", sv.name, sv.source);
            }
        }
        for (warn, n) in &a.notes {
            s += &format!("- {}{n}\n", if *warn { "⚠ " } else { "" });
        }
    }
    if !r.users.is_empty() {
        s += &format!("\n## {}\n\n", t!("Usuarios de tomcat-users.xml"));
        for (u, roles) in &r.users {
            s += &format!("- {u}: {roles}\n");
        }
    }
    if !r.warnings.is_empty() {
        s += &format!("\n## {}\n\n", t!("Avisos"));
        for w in &r.warnings {
            s += &format!("- {w}\n");
        }
    }
    s
}

pub fn kind_name(k: AppKind) -> &'static str {
    match k {
        AppKind::War => "WAR",
        AppKind::Dir => t!("carpeta"),
        AppKind::Descriptor => t!("descriptor de contexto"),
        AppKind::ServerXml => "server.xml",
    }
}

pub fn human(b: u64) -> String {
    let b = b as f64;
    if b >= 1e9 {
        format!("{:.1} GB", b / 1e9)
    } else if b >= 1e6 {
        format!("{:.1} MB", b / 1e6)
    } else {
        format!("{:.0} KB", b / 1e3)
    }
}

/// «2026-11-29».
pub fn date(ts: i64) -> String {
    let z = ts.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    format!("{:04}-{m:02}-{d:02}", yoe + era * 400 + i64::from(m <= 2))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::io::Write;

    fn zip_bytes(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (n, d) in files {
            w.start_file(*n, zip::write::SimpleFileOptions::default()).unwrap();
            w.write_all(d).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    const WEB_AXIS2: &str = r#"<?xml version="1.0"?>
<web-app xmlns="http://xmlns.jcp.org/xml/ns/javaee" version="3.1">
  <display-name>Calculadora</display-name>
  <servlet><servlet-name>AxisServlet</servlet-name><servlet-class>org.apache.axis2.transport.http.AxisServlet</servlet-class></servlet>
  <servlet-mapping><servlet-name>AxisServlet</servlet-name><url-pattern>/ws/*</url-pattern></servlet-mapping>
</web-app>"#;

    const SERVICES_XML: &str = r#"<serviceGroup>
  <service name="Calc"><parameter name="ServiceClass">ej.Calc</parameter>
    <operation name="sumar"/><operation name="restar"/></service>
  <service name="Eco"><operation name="eco"/></service>
</serviceGroup>"#;

    /// Un Tomcat de mentira con un WAR de Axis2 (servicios en un .aar dentro del WAR),
    /// una carpeta ROOT, un descriptor y un contexto en server.xml.
    pub fn fake_tomcat(dir: &Path) {
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir.join("conf/Catalina/localhost")).unwrap();
        std::fs::create_dir_all(dir.join("webapps/ROOT/WEB-INF")).unwrap();
        std::fs::create_dir_all(dir.join("lib")).unwrap();
        std::fs::write(dir.join("RELEASE-NOTES"), "                     Apache Tomcat Version 9.0.85\n").unwrap();
        std::fs::write(dir.join("lib/catalina.jar"), b"").unwrap();
        std::fs::write(
            dir.join("conf/server.xml"),
            r#"<Server port="8005" shutdown="SHUTDOWN">
  <Service name="Catalina">
    <Connector port="8080" protocol="HTTP/1.1" redirectPort="8443"/>
    <Connector port="8443" protocol="org.apache.coyote.http11.Http11NioProtocol" SSLEnabled="true" scheme="https">
      <SSLHostConfig><Certificate certificateKeystoreFile="conf/keystore.p12"/></SSLHostConfig>
    </Connector>
    <Connector port="8009" protocol="AJP/1.3"/>
    <Engine name="Catalina" defaultHost="localhost">
      <Host name="localhost" appBase="webapps" unpackWARs="true" autoDeploy="true">
        <Context path="/viejo" docBase="/no/existe"/>
      </Host>
    </Engine>
  </Service>
</Server>"#,
        )
        .unwrap();
        std::fs::write(dir.join("webapps/ROOT/WEB-INF/web.xml"), "<web-app><display-name>Inicio</display-name></web-app>").unwrap();
        let aar = zip_bytes(&[("META-INF/services.xml", SERVICES_XML.as_bytes())]);
        let war = zip_bytes(&[
            ("WEB-INF/web.xml", WEB_AXIS2.as_bytes()),
            ("WEB-INF/lib/axis2-kernel-1.8.2.jar", b"x"),
            ("WEB-INF/services/calc.aar", &aar),
            ("WEB-INF/services/services.list", b"calc.aar\nfalta.aar\n"),
        ]);
        std::fs::write(dir.join("webapps/calc#v1.war"), war).unwrap();
        std::fs::write(dir.join("conf/Catalina/localhost/externa.xml"), r#"<Context docBase="/tampoco/existe"/>"#).unwrap();
        std::fs::write(dir.join("conf/tomcat-users.xml"), r#"<tomcat-users><user username="admin" password="s3cr3to" roles="manager-gui"/></tomcat-users>"#).unwrap();
    }

    /// Deja un Tomcat de ejemplo para capturas: `FARO_TOMCAT_EJEMPLO=dir cargo test --release tomcat_de_ejemplo -- --ignored`.
    #[test]
    #[ignore]
    fn tomcat_de_ejemplo() {
        if let Ok(d) = std::env::var("FARO_TOMCAT_EJEMPLO") {
            fake_tomcat(Path::new(&d));
        }
    }

    /// Informe de un Tomcat real: `FARO_TOMCAT_INFORME=dir cargo test --release informe_real -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn informe_real() {
        if let Ok(d) = std::env::var("FARO_TOMCAT_INFORME") {
            let f = Found { base: d.clone().into(), home: d.into(), origin: Origin::Folder, pid: None };
            println!("{}", markdown(&report(&f), &|_| false));
        }
    }

    #[test]
    fn rutas_de_contexto() {
        assert_eq!(context_path("ROOT"), ("/".into(), None));
        assert_eq!(context_path("api#v1"), ("/api/v1".into(), None));
        assert_eq!(context_path("app##003"), ("/app".into(), Some("003".into())));
        assert_eq!(sys_prop("java -Dcatalina.base=/opt/t -Dx=1 org.apache.catalina.startup.Bootstrap start", "catalina.base").as_deref(), Some("/opt/t"));
        assert_eq!(sys_prop(r#"java "-Dcatalina.home=C:\Program Files\T" x"#, "catalina.home").as_deref(), Some(r"C:\Program Files\T"));
        assert_eq!(sys_prop(r#"java -Dcatalina.home="C:\Program Files\T" x"#, "catalina.home").as_deref(), Some(r"C:\Program Files\T"));
        assert_eq!(date(0), "1970-01-01");
    }

    #[test]
    fn informe_de_un_tomcat() {
        let dir = std::env::temp_dir().join(format!("faro-tomcat-{}", std::process::id()));
        fake_tomcat(&dir);
        let found = find(&[(77, format!("java -Dcatalina.base={} org.apache.catalina.startup.Bootstrap start", dir.display()))], &[]);
        let f = found.iter().find(|f| f.base == dir).expect("no lo encontró");
        assert_eq!(f.pid, Some(77));
        let r = report(f);
        assert_eq!(r.version.as_deref(), Some("9.0.85"));
        assert_eq!(r.shutdown_port, Some(8005));
        assert_eq!(r.connectors.iter().map(|c| (c.port, c.tls)).collect::<Vec<_>>(), vec![(8080, false), (8443, true), (8009, false)]);
        assert_eq!(r.connectors[1].keystore.as_deref(), Some("conf/keystore.p12"));
        assert!(r.warnings.iter().any(|w| w.contains("AJP")));
        assert!(r.warnings.iter().any(|w| w.contains("Manager")));
        let paths: Vec<&str> = r.apps.iter().map(|a| a.path.as_str()).collect();
        assert_eq!(paths, vec!["/", "/calc/v1", "/externa", "/viejo"]);
        let calc = r.apps.iter().find(|a| a.path == "/calc/v1").unwrap();
        assert_eq!(calc.kind, AppKind::War);
        assert_eq!(calc.display_name.as_deref(), Some("Calculadora"));
        assert_eq!(calc.frameworks, vec!["Axis2 1.8.2"]);
        assert_eq!(calc.services.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), vec!["Calc", "Eco"]);
        assert_eq!(calc.services[0].operations, vec!["sumar", "restar"]);
        assert_eq!(calc.services[0].class.as_deref(), Some("ej.Calc"));
        assert_eq!(calc.services[0].url_path, "/ws/Calc");
        assert!(calc.notes.iter().any(|n| n.1.contains("falta.aar")));
        assert!(calc.notes.iter().any(|n| n.0 && n.1.contains("sin desplegar")));
        assert!(r.apps.iter().find(|a| a.path == "/externa").unwrap().notes.iter().any(|n| n.1.contains("no existe")));
        assert_eq!(r.users, vec![("admin".to_string(), "manager-gui".to_string())]);
        let md = markdown(&r, &|p| p == 8080);
        assert!(md.contains("http://localhost:8080/calc/v1/ws/Calc?wsdl"), "{md}");
        assert!(!md.contains("s3cr3to"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
