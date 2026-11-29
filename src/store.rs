//! Configuración de faro: idioma, tema, avisos de versión y destinos probados.

use serde::{Deserialize, Serialize};
use std::io;
use std::path::{Path, PathBuf};

/// Carpeta de configuración: `~/Library/Application Support/faro` (macOS),
/// `%APPDATA%\faro` (Windows) o `~/.config/faro`.
pub fn config_dir() -> Option<PathBuf> {
    let env = |k| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    let base = if cfg!(target_os = "macos") {
        env("HOME").map(|h| h.join("Library/Application Support"))
    } else if cfg!(windows) {
        env("APPDATA")
    } else {
        env("XDG_CONFIG_HOME").or_else(|| env("HOME").map(|h| h.join(".config")))
    };
    Some(base?.join("faro"))
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Session {
    #[serde(rename = "idioma", default, skip_serializing_if = "Option::is_none")]
    pub lang: Option<String>,
    #[serde(rename = "tema", default, skip_serializing_if = "Option::is_none")]
    pub theme: Option<String>,
    /// Avisar de versiones nuevas (mira GitHub al abrir y cada 6 horas); `None` = sí.
    #[serde(rename = "buscar_actualizaciones", default, skip_serializing_if = "Option::is_none")]
    pub check_updates: Option<bool>,
    /// Actualizar la lista de puertos sola cada pocos segundos; `None` = sí.
    #[serde(rename = "refrescar", default, skip_serializing_if = "Option::is_none")]
    pub auto_refresh: Option<bool>,
    /// Pedir confirmación antes de terminar un proceso; `None` = sí.
    #[serde(rename = "confirmar_terminar", default, skip_serializing_if = "Option::is_none")]
    pub confirm_kill: Option<bool>,
    /// Destinos probados hace poco (el primero, el último).
    #[serde(rename = "destinos", default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<String>,
    /// Carpetas de Tomcat añadidas a mano (las que no se encuentran solas).
    #[serde(rename = "tomcats", default, skip_serializing_if = "Vec::is_empty")]
    pub tomcats: Vec<PathBuf>,
}

impl Session {
    pub fn add_target(&mut self, t: &str) {
        self.targets.retain(|r| r != t);
        self.targets.insert(0, t.to_string());
        self.targets.truncate(12);
    }
}

fn bad(e: impl ToString) -> io::Error {
    io::Error::other(e.to_string())
}

fn session_path() -> Option<PathBuf> {
    Some(config_dir()?.join("sesion.toml"))
}

pub fn load_session() -> Session {
    session_path().and_then(|p| std::fs::read_to_string(p).ok()).and_then(|s| toml::from_str(&s).ok()).unwrap_or_default()
}

pub fn save_session(s: &Session) -> io::Result<()> {
    let p = session_path().ok_or_else(|| bad("sin carpeta de configuración"))?;
    write_atomic(&p, toml::to_string_pretty(s).map_err(bad)?.as_bytes())
}

/// Escribe en un temporal junto al destino y lo renombra: nunca queda un archivo a medias.
pub fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let tmp = path.with_file_name(format!(".{name}.tmp-{}", std::process::id()));
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destinos_recientes() {
        let mut s = Session::default();
        s.add_target("a:1");
        s.add_target("b:2");
        s.add_target("a:1");
        assert_eq!(s.targets, vec!["a:1", "b:2"]);
        let t = toml::to_string_pretty(&s).unwrap();
        assert_eq!(toml::from_str::<Session>(&t).unwrap(), s);
    }
}
