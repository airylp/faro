//! Datos de los procesos (nombre, ejecutable, comando, usuario, memoria…) y
//! terminarlos.

use std::collections::HashMap;
use std::path::PathBuf;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind, Users};

#[derive(Clone, Debug, Default)]
pub struct Proc {
    pub pid: u32,
    pub name: String,
    pub exe: Option<PathBuf>,
    pub cmd: String,
    pub cwd: Option<PathBuf>,
    pub user: String,
    pub memory: u64,
    pub cpu: f32,
    /// Segundos desde 1970.
    pub start: u64,
    pub parent: Option<u32>,
}

pub struct Procs {
    /// `None` si el sistema no deja leer los procesos.
    sys: Option<System>,
    users: Option<Users>,
    pub by_pid: HashMap<u32, Proc>,
}

impl Default for Procs {
    fn default() -> Self {
        Procs { sys: System::new().ok(), users: Users::new_with_refreshed_list().ok(), by_pid: HashMap::new() }
    }
}

impl Procs {
    pub fn refresh(&mut self) {
        let kind = ProcessRefreshKind::nothing()
            .with_memory()
            .with_cpu()
            .with_exe(UpdateKind::OnlyIfNotSet)
            .with_cmd(UpdateKind::OnlyIfNotSet)
            .with_cwd(UpdateKind::OnlyIfNotSet)
            .with_user(UpdateKind::OnlyIfNotSet);
        let Some(sys) = &mut self.sys else { return };
        sys.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
        let users = &self.users;
        self.by_pid = sys
            .processes()
            .iter()
            // En Linux también salen los hilos: solo los procesos.
            .filter(|(_, p)| p.thread_kind().is_none())
            .map(|(pid, p)| {
                let user = p.user_id().and_then(|u| users.as_ref()?.get_user_by_id(u)).map(|u| u.name().to_string()).unwrap_or_default();
                let cmd = p.cmd().iter().map(|a| quote(&a.to_string_lossy())).collect::<Vec<_>>().join(" ");
                let proc = Proc {
                    pid: pid.as_u32(),
                    // El del ejecutable: el nombre del proceso puede ser el de un hilo («MainThread»).
                    name: p.exe().and_then(|e| e.file_name()).map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| p.name().to_string_lossy().into_owned()),
                    exe: p.exe().map(PathBuf::from),
                    cmd,
                    cwd: p.cwd().map(PathBuf::from),
                    user,
                    memory: p.memory(),
                    cpu: p.cpu_usage(),
                    start: p.start_time(),
                    parent: p.parent().map(|p| p.as_u32()),
                };
                (pid.as_u32(), proc)
            })
            .collect();
    }

    /// Pide al proceso que termine (SIGTERM; en Windows no hay aviso: se cierra).
    /// Con `force`, lo cierra sin más (SIGKILL / TerminateProcess).
    pub fn kill(&self, pid: u32, force: bool) -> Result<(), String> {
        let p = self.sys.as_ref().and_then(|s| s.process(Pid::from_u32(pid))).ok_or_else(|| t!("el proceso ya no existe").to_string())?;
        let ok = if force { p.kill() } else { p.kill_with(sysinfo::Signal::Term).unwrap_or_else(|| p.kill()) };
        if ok { Ok(()) } else { Err(t!("el sistema no lo permitió (¿es de otro usuario o del sistema?)").into()) }
    }
}

/// Argumento con espacios entre comillas (para copiar el comando y que funcione).
fn quote(a: &str) -> String {
    if a.is_empty() || a.contains([' ', '\t', '"', '\'']) { format!("\"{}\"", a.replace('"', "\\\"")) } else { a.to_string() }
}

/// «1,2 GB», «340 MB».
pub fn size(b: u64) -> String {
    let b = b as f64;
    if b >= 1e9 {
        format!("{:.1} GB", b / 1e9)
    } else if b >= 1e6 {
        format!("{:.0} MB", b / 1e6)
    } else {
        format!("{:.0} KB", b / 1e3)
    }
}

/// «hace 3 min», «hace 2 h», «hace 5 días».
pub fn since(start: u64) -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let s = now.saturating_sub(start);
    if start == 0 {
        String::new()
    } else if s < 120 {
        tf!("hace {n} s", n = s)
    } else if s < 7200 {
        tf!("hace {n} min", n = s / 60)
    } else if s < 172_800 {
        tf!("hace {n} h", n = s / 3600)
    } else {
        tf!("hace {n} días", n = s / 86_400)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn se_ve_a_si_mismo() {
        let mut p = Procs::default();
        p.refresh();
        let me = p.by_pid.get(&std::process::id()).expect("no aparece el propio proceso");
        assert!(!me.name.is_empty());
        assert!(me.memory > 0);
        assert_eq!(quote("a b"), "\"a b\"");
        assert_eq!(size(1_500_000_000), "1.5 GB");
    }

    #[test]
    fn terminar_un_hijo() {
        let mut child = if cfg!(windows) {
            std::process::Command::new("ping").args(["-n", "30", "127.0.0.1"]).spawn().unwrap()
        } else {
            std::process::Command::new("sleep").arg("30").spawn().unwrap()
        };
        let mut p = Procs::default();
        p.refresh();
        p.kill(child.id(), false).unwrap();
        let st = child.wait().unwrap();
        assert!(!st.success());
    }
}
