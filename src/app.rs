//! Interfaz: tres vistas —«Puertos» (lo que escucha en este equipo), «Conexiones»
//! (las abiertas) y «Probar» (¿llego a host:puerto?)— con el detalle del proceso
//! elegido a la derecha y la opción de terminarlo.

use crate::estilo::{Paleta, Tipo};
use crate::icons::{Icon, IconButton, Tone};
use crate::probe::{Level, Probe, TlsMode};
use crate::procs::{self, Proc, Procs};
use crate::sockets::{self, Proto, Scope, Sock, State};
use crate::store::{self, Session};
use eframe::egui::*;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const ROW_H: f32 = 30.0;
/// Cada cuánto se vuelve a leer la lista con «En vivo».
const EVERY: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    Ports,
    Conns,
    Probe,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sort {
    Port,
    Process,
}

/// Un puerto que escucha (IPv4 e IPv6 juntos).
#[derive(Clone, Debug)]
struct PortRow {
    proto: Proto,
    port: u16,
    addrs: Vec<IpAddr>,
    pid: Option<u32>,
    scope: Scope,
}

type Snapshot = (Result<Vec<Sock>, String>, HashMap<u32, Proc>);

enum Dialog {
    Kill { pid: u32, name: String, force: bool },
    Settings,
}

pub struct App {
    session: Session,
    session_dirty: bool,
    last_session_save: Instant,
    view: View,
    procs: Arc<Mutex<Procs>>,
    socks: Vec<Sock>,
    by_pid: HashMap<u32, Proc>,
    error: Option<String>,
    loading: Option<Receiver<Snapshot>>,
    loaded_at: Option<Instant>,
    filter: String,
    focus_filter: bool,
    sort: Sort,
    /// Fila elegida: (protocolo, puerto, pid) en «Puertos», o el pid en «Conexiones».
    picked: Option<(Proto, u16, Option<u32>)>,
    picked_pid: Option<u32>,
    target: String,
    tls: TlsMode,
    probe: Option<Arc<Probe>>,
    focus_target: bool,
    dialog: Option<Dialog>,
    screenshot: Option<String>,
    frames: u32,
    show_about: bool,
    show_keys: bool,
    logo: Option<TextureHandle>,
    updater: Option<crate::update::Updater>,
    show_updater: bool,
    vigia: crate::estilo::Vigia,
    avisos: crate::estilo::Avisos,
}

impl App {
    pub fn new(cc: &eframe::CreationContext) -> App {
        let screenshot = std::env::var("FARO_SCREENSHOT").ok();
        let session = if screenshot.is_some() { Session::default() } else { store::load_session() };
        if let Some(l) = session.lang.as_deref().and_then(crate::i18n::Lang::from_code).or_else(crate::i18n::system) {
            crate::i18n::set(l);
        }
        if let Some(l) = std::env::var("FARO_IDIOMA").ok().as_deref().and_then(crate::i18n::Lang::from_code) {
            crate::i18n::set(l);
        }
        crate::estilo::aplicar_tema(&cc.egui_ctx, crate::estilo::Tema::de_clave(session.theme.as_deref().unwrap_or("")));
        crate::estilo::aplicar(&cc.egui_ctx);
        if let Ok(t) = std::env::var("FARO_TEMA") {
            crate::estilo::aplicar_tema(&cc.egui_ctx, crate::estilo::Tema::de_clave(&t));
        }
        let target = session.targets.first().cloned().unwrap_or_default();
        let mut app = App {
            session,
            session_dirty: false,
            last_session_save: Instant::now(),
            view: View::Ports,
            procs: Default::default(),
            socks: Vec::new(),
            by_pid: HashMap::new(),
            error: None,
            loading: None,
            loaded_at: None,
            filter: String::new(),
            focus_filter: false,
            sort: Sort::Port,
            picked: None,
            picked_pid: None,
            target,
            tls: TlsMode::Auto,
            probe: None,
            focus_target: false,
            dialog: None,
            screenshot,
            frames: 0,
            show_about: false,
            show_keys: false,
            logo: None,
            updater: None,
            show_updater: false,
            vigia: Default::default(),
            avisos: Default::default(),
        };
        app.refresh(&cc.egui_ctx);
        app
    }

    // ------------------------------------------------------------ datos

    /// Vuelve a leer puertos y procesos en un hilo.
    fn refresh(&mut self, ctx: &Context) {
        if self.loading.is_some() {
            return;
        }
        let (tx, rx) = channel();
        let procs = self.procs.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let socks = sockets::list();
            let mut p = procs.lock().unwrap();
            p.refresh();
            let _ = tx.send((socks, p.by_pid.clone()));
            ctx.request_repaint();
        });
        self.loading = Some(rx);
    }

    fn poll(&mut self, ctx: &Context) {
        if let Some(rx) = &self.loading
            && let Ok((socks, by_pid)) = rx.try_recv() {
                match socks {
                    Ok(s) => {
                        self.socks = s;
                        self.error = None;
                    }
                    Err(e) => self.error = Some(e),
                }
                self.by_pid = by_pid;
                self.loading = None;
                self.loaded_at = Some(Instant::now());
            }
        let live = self.session.auto_refresh.unwrap_or(true) && self.view != View::Probe;
        if live && self.loading.is_none() && self.loaded_at.is_some_and(|t| t.elapsed() >= EVERY) && self.screenshot.is_none() {
            self.refresh(ctx);
        }
        if live {
            ctx.request_repaint_after(EVERY);
        }
        if self.probe.as_ref().is_some_and(|p| !p.is_done()) {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }

    fn proc_name(&self, pid: Option<u32>) -> String {
        match pid.and_then(|p| self.by_pid.get(&p)) {
            Some(p) => p.name.clone(),
            None if pid.is_some() => t!("(terminado)").into(),
            None => "—".into(),
        }
    }

    fn port_rows(&self) -> Vec<PortRow> {
        let mut map: std::collections::BTreeMap<(u16, Proto, Option<u32>), PortRow> = Default::default();
        for s in self.socks.iter().filter(|s| s.state == State::Listen) {
            let r = map.entry((s.port, s.proto, s.pid)).or_insert(PortRow { proto: s.proto, port: s.port, addrs: Vec::new(), pid: s.pid, scope: Scope::Local });
            if !r.addrs.contains(&s.local) {
                r.addrs.push(s.local);
            }
        }
        let mut rows: Vec<PortRow> = map
            .into_values()
            .map(|mut r| {
                let scopes: Vec<Scope> = r.addrs.iter().map(|a| Sock { proto: r.proto, local: *a, port: 0, remote: None, state: State::Listen, pid: None }.scope()).collect();
                r.scope = if scopes.contains(&Scope::All) {
                    Scope::All
                } else if scopes.iter().all(|s| *s == Scope::Local) {
                    Scope::Local
                } else {
                    Scope::One
                };
                r
            })
            .collect();
        let f = self.filter.trim().to_lowercase();
        if !f.is_empty() {
            rows.retain(|r| self.matches_port(r, &f));
        }
        match self.sort {
            Sort::Port => rows.sort_by_key(|r| (r.port, r.proto)),
            Sort::Process => rows.sort_by_key(|r| (self.proc_name(r.pid).to_lowercase(), r.port)),
        }
        rows
    }

    fn matches_port(&self, r: &PortRow, f: &str) -> bool {
        if let Ok(n) = f.parse::<u16>() {
            return r.port == n;
        }
        let name = self.proc_name(r.pid).to_lowercase();
        let user = r.pid.and_then(|p| self.by_pid.get(&p)).map(|p| p.user.to_lowercase()).unwrap_or_default();
        name.contains(f) || user.contains(f) || r.port.to_string().contains(f) || r.addrs.iter().any(|a| a.to_string().contains(f)) || sockets::well_known(r.port).is_some_and(|w| w.to_lowercase().contains(f)) || r.pid.is_some_and(|p| p.to_string() == f)
    }

    fn conn_rows(&self) -> Vec<&Sock> {
        let f = self.filter.trim().to_lowercase();
        let mut v: Vec<&Sock> = self
            .socks
            .iter()
            .filter(|s| s.state != State::Listen && s.remote.is_some())
            .filter(|s| {
                if f.is_empty() {
                    return true;
                }
                let (rip, rport) = s.remote.unwrap();
                if let Ok(n) = f.parse::<u16>() {
                    return s.port == n || rport == n;
                }
                self.proc_name(s.pid).to_lowercase().contains(&f) || rip.to_string().contains(&f) || sockets::well_known(rport).is_some_and(|w| w.to_lowercase().contains(&f))
            })
            .collect();
        match self.sort {
            Sort::Port => v.sort_by_key(|s| (s.remote.map(|r| r.1), s.remote.map(|r| r.0), s.port)),
            Sort::Process => v.sort_by_key(|s| (self.proc_name(s.pid).to_lowercase(), s.remote.map(|r| r.1))),
        }
        v
    }

    fn start_probe(&mut self, ctx: &Context) {
        let t = self.target.trim().to_string();
        if t.is_empty() {
            self.avisos.error(t!("Escribe un host o una URL"));
            return;
        }
        self.probe = Some(Probe::start(&t, self.tls, Some(ctx.clone())));
        self.session.add_target(&t);
        self.session_dirty = true;
    }

    fn probe_port(&mut self, port: u16, ctx: &Context) {
        self.target = format!("127.0.0.1:{port}");
        self.view = View::Probe;
        self.start_probe(ctx);
    }

    fn kill(&mut self, pid: u32, force: bool, ctx: &Context) {
        let r = self.procs.lock().unwrap().kill(pid, force);
        match r {
            Ok(()) => {
                self.avisos.exito(tf!("Proceso {pid} terminado", pid = pid));
                self.picked = None;
                self.picked_pid = None;
            }
            Err(e) => self.avisos.error(tf!("No se pudo terminar el proceso {pid}: {e}", pid = pid, e = e)),
        }
        // Dar un momento al sistema para cerrar los puertos.
        self.loaded_at = Some(Instant::now() - EVERY + Duration::from_millis(400));
        self.refresh(ctx);
    }

    fn ask_kill(&mut self, pid: u32, force: bool, ctx: &Context) {
        if self.session.confirm_kill.unwrap_or(true) {
            self.dialog = Some(Dialog::Kill { pid, name: self.proc_name(Some(pid)), force });
        } else {
            self.kill(pid, force, ctx);
        }
    }

    fn open_updater(&mut self, ctx: &Context) {
        let running = self.updater.as_ref().is_some_and(|u| u.stage() == crate::update::Stage::Running);
        if !running {
            self.updater = Some(crate::update::Updater::check(ctx.clone()));
        }
        self.show_updater = true;
    }

    fn updater_window(&mut self, ctx: &Context) {
        let Some(u) = &self.updater else { return };
        if !self.show_updater {
            return;
        }
        let mut open = true;
        match crate::estilo::ventana_actualizar(ctx, u, &mut open, None) {
            crate::estilo::AccionActualizar::Ejecutar => u.run(ctx.clone()),
            crate::estilo::AccionActualizar::Reiniciar(p) => match crate::update::relaunch_after_exit(&p) {
                Ok(()) => ctx.send_viewport_cmd(ViewportCommand::Close),
                Err(e) => self.avisos.error(tf!("No se pudo abrir la versión nueva: {e}", e = e)),
            },
            crate::estilo::AccionActualizar::Nada => {}
        }
        if !open {
            self.show_updater = false;
        }
    }

    // ------------------------------------------------------------ barras

    fn toolbar(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        let n_ports = self.port_rows_count();
        let n_conns = self.socks.iter().filter(|s| s.state != State::Listen && s.remote.is_some()).count();
        ui.horizontal(|ui| {
            for (v, icon, label, tip) in [
                (View::Ports, Icon::Target, tf!("Puertos {n}", n = n_ports), t!("Lo que escucha en este equipo y qué proceso lo abrió (Ctrl+1)")),
                (View::Conns, Icon::Globe, tf!("Conexiones {n}", n = n_conns), t!("Conexiones abiertas de este equipo con otros (Ctrl+2)")),
                (View::Probe, Icon::Send, t!("Probar conexión").to_string(), t!("¿Llego a un servidor? DNS, TCP, TLS y HTTP paso a paso (Ctrl+3)")),
            ] {
                if ui.add(IconButton::new(icon, Tone::Tool).label(label).selected(self.view == v)).on_hover_text(tip).clicked() {
                    self.view = v;
                }
            }
            ui.separator();
            if self.view != View::Probe {
                let busy = self.loading.is_some();
                if ui.add_enabled(!busy, IconButton::new(Icon::Reload, Tone::Neutral).label(t!("Actualizar"))).on_hover_text(t!("Volver a leer puertos y procesos (F5)")).clicked() {
                    self.refresh(&ctx);
                }
                let mut live = self.session.auto_refresh.unwrap_or(true);
                if ui.add(IconButton::new(if live { Icon::Live } else { Icon::Pause }, Tone::Live).label(t!("En vivo")).selected(live)).on_hover_text(t!("Actualizar la lista sola cada 3 segundos")).clicked() {
                    live = !live;
                    self.session.auto_refresh = (!live).then_some(false);
                    self.session_dirty = true;
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.add(IconButton::new(Icon::Gear, Tone::Neutral).selected(matches!(self.dialog, Some(Dialog::Settings)))).on_hover_text(t!("Ajustes")).clicked() {
                    self.dialog = if matches!(self.dialog, Some(Dialog::Settings)) { None } else { Some(Dialog::Settings) };
                }
                if crate::update::SUPPORTED {
                    let nueva = self.vigia.nueva(self.updater.as_ref());
                    if crate::estilo::boton_actualizar(ui, self.show_updater, nueva.as_deref()) {
                        if nueva.is_some() && self.updater.is_some() {
                            self.show_updater = true;
                        } else if nueva.is_some() {
                            self.updater = self.vigia.comprobacion.take();
                            self.show_updater = true;
                        } else {
                            self.open_updater(&ctx);
                        }
                    }
                }
                if self.view != View::Probe {
                    let r = ui.add(TextEdit::singleline(&mut self.filter).hint_text(t!("Filtrar: puerto, proceso, dirección…")).desired_width(220.0));
                    if self.focus_filter {
                        r.request_focus();
                        self.focus_filter = false;
                    }
                    let (rect, _) = ui.allocate_exact_size(vec2(16.0, 16.0), Sense::hover());
                    crate::icons::paint(ui.painter(), rect, Icon::Search);
                }
            });
        });
    }

    fn port_rows_count(&self) -> usize {
        let mut seen = std::collections::HashSet::new();
        self.socks.iter().filter(|s| s.state == State::Listen && seen.insert((s.port, s.proto, s.pid))).count()
    }

    fn status_bar(&mut self, ui: &mut Ui) {
        let unknown = {
            let mut seen = std::collections::HashSet::new();
            self.socks.iter().filter(|s| s.state == State::Listen && s.pid.is_none() && seen.insert((s.port, s.proto))).count()
        };
        let when = self.loaded_at.map(|t| t.elapsed().as_secs());
        let loading = self.loading.is_some();
        let error = self.error.clone();
        crate::estilo::barra_estado(ui, &mut self.show_keys, &mut self.show_about, |ui| {
            if let Some(e) = error {
                ui.small(RichText::new(e).color(crate::estilo::color_tipo(ui, Tipo::Error)));
                return;
            }
            if loading && when.is_none() {
                ui.spinner();
                ui.small(t!("Leyendo puertos y procesos…"));
                return;
            }
            if let Some(s) = when {
                ui.small(if s < 2 { t!("Actualizado ahora").to_string() } else { tf!("Actualizado hace {s} s", s = s) });
            }
            if unknown > 0 {
                ui.separator();
                ui.small(RichText::new(tf!("{n} puertos de otros usuarios o del sistema", n = unknown)).color(Paleta::de(ui).apagado))
                    .on_hover_text(t!("Sin permisos de administrador no se sabe qué proceso los abrió. Abre faro como administrador para verlos."));
            }
        });
    }

    // ------------------------------------------------------------ tablas

    /// Cabecera de columnas: (título, ancho; 0 = el resto). Clic en «Puerto»/«Proceso» ordena.
    fn header(&mut self, ui: &mut Ui, cols: &[(&str, f32, Option<Sort>)]) {
        let w = ui.available_width();
        let (rect, _) = ui.allocate_exact_size(vec2(w, 24.0), Sense::hover());
        let p = Paleta::de(ui);
        ui.painter().line_segment([rect.left_bottom(), rect.right_bottom()], Stroke::new(1.0, p.borde));
        let mut x = rect.left() + 10.0;
        for (title, cw, sort) in cols {
            let cw = if *cw == 0.0 { (rect.right() - x).max(40.0) } else { *cw };
            let r = Rect::from_min_size(pos2(x, rect.top()), vec2(cw, rect.height()));
            let on = sort.is_some_and(|s| s == self.sort);
            let text = if on { format!("{} ⏷", title.to_uppercase()) } else { title.to_uppercase() };
            let color = if on { p.texto } else { p.apagado };
            ui.painter().text(pos2(r.left(), r.center().y), Align2::LEFT_CENTER, text, FontId::proportional(10.5), color);
            if let Some(s) = sort {
                let resp = ui.interact(r, ui.scope_id().with(("cab", title)), Sense::click()).on_hover_text(t!("Ordenar por esta columna"));
                if resp.clicked() {
                    self.sort = *s;
                }
            }
            x += cw;
        }
    }

    fn ports_view(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        let rows = self.port_rows();
        // «¿Está libre el puerto 8080?»: un número sin coincidencias.
        if let Ok(n) = self.filter.trim().parse::<u16>()
            && rows.is_empty() && self.loaded_at.is_some() {
                ui.add_space(8.0);
                crate::estilo::alerta(ui, Tipo::Exito, &tf!("El puerto {n} está libre: nada escucha en él en este equipo.", n = n));
                ui.add_space(4.0);
                if ui.add(IconButton::new(Icon::Send, Tone::Tool).label(tf!("Probar 127.0.0.1:{n}", n = n))).clicked() {
                    self.probe_port(n, &ctx);
                }
                return;
            }
        let cols: &[(&str, f32, Option<Sort>)] =
            &[(t!("Puerto"), 96.0, Some(Sort::Port)), (t!("Acceso"), 170.0, None), (t!("Proceso"), 220.0, Some(Sort::Process)), (t!("PID"), 70.0, None), (t!("Usuario"), 110.0, None), (t!("Servicio habitual"), 0.0, None)];
        self.header(ui, cols);
        if rows.is_empty() {
            ui.add_space(12.0);
            ui.weak(if self.loaded_at.is_none() { t!("Leyendo…") } else { t!("Nada coincide con el filtro.") });
            return;
        }
        let p = Paleta::de(ui);
        let mut clicked = None;
        let mut double = None;
        let mut menu_action: Option<(u16, Option<u32>, u8)> = None;
        ScrollArea::vertical().id_salt("puertos").auto_shrink([false, false]).show_rows(ui, ROW_H, rows.len(), |ui, range| {
            for r in &rows[range] {
                let w = ui.available_width();
                let (rect, resp) = ui.allocate_exact_size(vec2(w, ROW_H), Sense::click());
                let key = (r.proto, r.port, r.pid);
                let picked = self.picked == Some(key);
                row_bg(ui, rect, picked, resp.hovered());
                let painter = ui.painter_at(rect);
                let y = rect.center().y;
                let mut x = rect.left() + 10.0;
                painter.text(pos2(x, y), Align2::LEFT_CENTER, r.port.to_string(), FontId::monospace(14.0), p.texto);
                painter.text(pos2(x + 54.0, y), Align2::LEFT_CENTER, r.proto.name(), FontId::proportional(10.0), p.apagado);
                x += cols[0].1;
                let (label, color) = scope_label(ui, r);
                pill(&painter.with_clip_rect(Rect::from_min_max(pos2(x, rect.top()), pos2(x + cols[1].1 - 10.0, rect.bottom())).intersect(rect)), pos2(x, y), &label, color);
                x += cols[1].1;
                let name = self.proc_name(r.pid);
                let clip = painter.with_clip_rect(Rect::from_min_max(pos2(x, rect.top()), pos2(x + cols[2].1 - 8.0, rect.bottom())).intersect(rect));
                clip.text(pos2(x, y), Align2::LEFT_CENTER, &name, FontId::proportional(13.0), if r.pid.is_some() { p.texto } else { p.apagado });
                x += cols[2].1;
                painter.text(pos2(x, y), Align2::LEFT_CENTER, r.pid.map(|p| p.to_string()).unwrap_or_default(), FontId::monospace(12.0), p.apagado);
                x += cols[3].1;
                let user = r.pid.and_then(|p| self.by_pid.get(&p)).map(|p| p.user.clone()).unwrap_or_default();
                painter.with_clip_rect(Rect::from_min_max(pos2(x, rect.top()), pos2(x + cols[4].1 - 8.0, rect.bottom())).intersect(rect)).text(pos2(x, y), Align2::LEFT_CENTER, user, FontId::proportional(12.0), p.apagado);
                x += cols[4].1;
                if let Some(wk) = sockets::well_known(r.port) {
                    painter.text(pos2(x, y), Align2::LEFT_CENTER, wk, FontId::proportional(12.0), p.apagado);
                }
                if resp.clicked() {
                    clicked = Some(key);
                }
                if resp.double_clicked() {
                    double = Some(r.port);
                }
                resp.context_menu(|ui| {
                    if ui.button(tf!("Probar 127.0.0.1:{p}", p = r.port)).clicked() {
                        menu_action = Some((r.port, r.pid, 0));
                        ui.close();
                    }
                    if ui.button(t!("Copiar puerto")).clicked() {
                        menu_action = Some((r.port, r.pid, 1));
                        ui.close();
                    }
                    if let Some(pid) = r.pid {
                        ui.separator();
                        if ui.button(t!("Terminar el proceso…")).clicked() {
                            menu_action = Some((r.port, Some(pid), 2));
                            ui.close();
                        }
                    }
                });
            }
        });
        if let Some(k) = clicked {
            self.picked = Some(k);
            self.picked_pid = k.2;
        }
        if let Some(port) = double {
            self.probe_port(port, &ctx);
        }
        match menu_action {
            Some((port, _, 0)) => self.probe_port(port, &ctx),
            Some((port, _, 1)) => {
                ctx.copy_text(port.to_string());
                self.avisos.info(t!("Puerto copiado"));
            }
            Some((_, Some(pid), 2)) => self.ask_kill(pid, false, &ctx),
            _ => {}
        }
    }

    fn conns_view(&mut self, ui: &mut Ui) {
        let rows: Vec<Sock> = self.conn_rows().into_iter().cloned().collect();
        let cols: &[(&str, f32, Option<Sort>)] = &[(t!("Remoto"), 260.0, Some(Sort::Port)), (t!("Servicio"), 140.0, None), (t!("Proceso"), 200.0, Some(Sort::Process)), (t!("Local"), 90.0, None), (t!("Estado"), 0.0, None)];
        self.header(ui, cols);
        if rows.is_empty() {
            ui.add_space(12.0);
            ui.weak(if self.loaded_at.is_none() { t!("Leyendo…") } else { t!("Ninguna conexión coincide.") });
            return;
        }
        let p = Paleta::de(ui);
        let mut clicked = None;
        ScrollArea::vertical().id_salt("conexiones").auto_shrink([false, false]).show_rows(ui, ROW_H, rows.len(), |ui, range| {
            for s in &rows[range] {
                let (rip, rport) = s.remote.unwrap();
                let w = ui.available_width();
                let (rect, resp) = ui.allocate_exact_size(vec2(w, ROW_H), Sense::click());
                let picked = self.picked_pid.is_some() && self.picked_pid == s.pid && self.picked.is_none();
                row_bg(ui, rect, picked, resp.hovered());
                let painter = ui.painter_at(rect);
                let y = rect.center().y;
                let mut x = rect.left() + 10.0;
                painter.text(pos2(x, y), Align2::LEFT_CENTER, sockets::addr(rip, rport), FontId::monospace(12.5), p.texto);
                x += cols[0].1;
                let local = rip.is_loopback();
                let svc = sockets::well_known(rport).map(String::from).unwrap_or_default();
                let svc = if local { format!("{svc} {}", t!("(este equipo)")).trim().to_string() } else { svc };
                painter.text(pos2(x, y), Align2::LEFT_CENTER, svc, FontId::proportional(12.0), p.apagado);
                x += cols[1].1;
                painter
                    .with_clip_rect(Rect::from_min_max(pos2(x, rect.top()), pos2(x + cols[2].1 - 8.0, rect.bottom())).intersect(rect))
                    .text(pos2(x, y), Align2::LEFT_CENTER, self.proc_name(s.pid), FontId::proportional(13.0), if s.pid.is_some() { p.texto } else { p.apagado });
                x += cols[2].1;
                painter.text(pos2(x, y), Align2::LEFT_CENTER, s.port.to_string(), FontId::monospace(12.0), p.apagado);
                x += cols[3].1;
                let color = match s.state {
                    State::Established => crate::estilo::color_tipo(ui, Tipo::Exito),
                    State::CloseWait => crate::estilo::color_tipo(ui, Tipo::Aviso),
                    _ => p.apagado,
                };
                painter.text(pos2(x, y), Align2::LEFT_CENTER, format!("{} · {}", s.proto.name(), s.state.name()), FontId::proportional(12.0), color);
                if resp.clicked() {
                    clicked = Some(s.pid);
                }
                if s.state == State::CloseWait {
                    resp.on_hover_text(t!("CLOSE_WAIT: el otro lado cerró y este proceso aún no. Si se acumulan, la aplicación no está cerrando sus conexiones."));
                }
            }
        });
        if let Some(pid) = clicked {
            self.picked = None;
            self.picked_pid = pid;
        }
    }

    // ------------------------------------------------------------ detalle

    fn detail(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        let Some(pid) = self.picked_pid else {
            ui.add_space(16.0);
            if let Some((_, port, None)) = self.picked {
                crate::estilo::alerta(ui, Tipo::Info, &tf!("No se sabe qué proceso escucha en el puerto {p}: es de otro usuario o del sistema. Abre faro como administrador para verlo.", p = port));
            } else {
                ui.weak(t!("Elige un puerto o una conexión para ver su proceso."));
            }
            return;
        };
        let Some(pr) = self.by_pid.get(&pid).cloned() else {
            ui.add_space(16.0);
            ui.weak(tf!("El proceso {pid} ya no existe.", pid = pid));
            return;
        };
        let p = Paleta::de(ui);
        ScrollArea::vertical().id_salt("detalle").auto_shrink([false, false]).show(ui, |ui| {
            ui.add_space(10.0);
            ui.label(RichText::new(&pr.name).size(18.0).strong().color(p.texto));
            ui.label(RichText::new(tf!("PID {pid}", pid = pid)).color(p.apagado));
            ui.add_space(8.0);
            let listen: Vec<(Proto, u16)> = {
                let mut v: Vec<(Proto, u16)> = self.socks.iter().filter(|s| s.pid == Some(pid) && s.state == State::Listen).map(|s| (s.proto, s.port)).collect();
                v.sort();
                v.dedup();
                v
            };
            let conns = self.socks.iter().filter(|s| s.pid == Some(pid) && s.state != State::Listen && s.remote.is_some()).count();
            crate::estilo::tarjeta(ui, t!("Proceso"), |ui| {
                Grid::new("det_proc").num_columns(2).spacing([14.0, 6.0]).show(ui, |ui| {
                    dato(ui, t!("Usuario"), &pr.user);
                    dato(ui, t!("Memoria"), &procs::size(pr.memory));
                    dato(ui, t!("CPU"), &format!("{:.1} %", pr.cpu));
                    dato(ui, t!("Iniciado"), &procs::since(pr.start));
                    if let Some(pp) = pr.parent.and_then(|pp| self.by_pid.get(&pp)) {
                        dato(ui, t!("Lo abrió"), &format!("{} ({})", pp.name, pp.pid));
                    }
                    dato(ui, t!("Conexiones"), &conns.to_string());
                });
            });
            ui.add_space(8.0);
            if !listen.is_empty() {
                crate::estilo::tarjeta(ui, t!("Escucha en"), |ui| {
                    ui.horizontal_wrapped(|ui| {
                        let mut probe = None;
                        for (proto, port) in &listen {
                            let label = format!("{} {port}", proto.name());
                            if ui.add(IconButton::text_only(label, Tone::Tool).small()).on_hover_text(tf!("Probar 127.0.0.1:{p}", p = port)).clicked() {
                                probe = Some(*port);
                            }
                        }
                        if let Some(port) = probe {
                            self.probe_port(port, &ctx);
                        }
                    });
                });
                ui.add_space(8.0);
            }
            if let Some(exe) = &pr.exe {
                crate::estilo::tarjeta(ui, t!("Programa"), |ui| {
                    ui.add(Label::new(RichText::new(exe.display().to_string()).monospace().size(11.5)).wrap().selectable(true));
                    if let Some(dir) = exe.parent()
                        && ui.small_button(t!("Abrir su carpeta")).clicked() {
                            crate::estilo::abrir(&dir.display().to_string());
                        }
                });
                ui.add_space(8.0);
            }
            if !pr.cmd.is_empty() {
                crate::estilo::tarjeta(ui, t!("Comando"), |ui| {
                    ui.add(Label::new(RichText::new(&pr.cmd).monospace().size(11.5)).wrap().selectable(true));
                    if let Some(cwd) = &pr.cwd {
                        ui.label(RichText::new(tf!("En {d}", d = cwd.display())).small().color(p.apagado));
                    }
                    if ui.small_button(t!("Copiar el comando")).clicked() {
                        ctx.copy_text(pr.cmd.clone());
                        self.avisos.info(t!("Comando copiado"));
                    }
                });
                ui.add_space(8.0);
            }
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if ui.add(crate::estilo::boton_peligro(ui, t!("Terminar"))).on_hover_text(t!("Le pide al proceso que se cierre (SIGTERM): puede guardar y liberar sus puertos")).clicked() {
                    self.ask_kill(pid, false, &ctx);
                }
                if ui.button(t!("Forzar cierre")).on_hover_text(t!("Lo cierra sin más (SIGKILL): úsalo si «Terminar» no funciona")).clicked() {
                    self.ask_kill(pid, true, &ctx);
                }
            });
        });
    }

    // ------------------------------------------------------------ probar

    fn probe_view(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        let p = Paleta::de(ui);
        let w = (ui.available_width() - 32.0).min(860.0);
        let r = ui.available_rect_before_wrap();
        let col = Rect::from_min_size(pos2(r.center().x - w / 2.0, r.top()), vec2(w, r.height()));
        ui.scope_builder(UiBuilder::new().max_rect(col).layout(Layout::top_down(Align::Min)), |ui| {
            ui.add_space(18.0);
            ui.label(RichText::new(t!("¿Llego a ese servidor?")).size(18.0).strong().color(p.texto));
            ui.label(RichText::new(t!("Escribe host:puerto, una URL o una cadena JDBC. Se prueba el nombre (DNS), la conexión (TCP), el certificado (TLS) y, si es web, la respuesta HTTP.")).color(p.apagado));
            ui.add_space(10.0);
            let mut go = false;
            ui.horizontal(|ui| {
                let r = ui.add(TextEdit::singleline(&mut self.target).hint_text("servidor.empresa.com:8443").desired_width(w - 330.0).font(TextStyle::Monospace));
                if self.focus_target {
                    r.request_focus();
                    self.focus_target = false;
                }
                if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                    go = true;
                }
                let recientes = self.session.targets.clone();
                ui.add_enabled_ui(!recientes.is_empty(), |ui| {
                    ui.menu_button(t!("Recientes"), |ui| {
                        for t in recientes {
                            if ui.button(&t).clicked() {
                                self.target = t;
                                ui.close();
                            }
                        }
                    });
                });
                ComboBox::from_id_salt("tls")
                    .width(90.0)
                    .selected_text(match self.tls {
                        TlsMode::Auto => t!("TLS: auto"),
                        TlsMode::Yes => t!("TLS: sí"),
                        TlsMode::No => t!("TLS: no"),
                    })
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.tls, TlsMode::Auto, t!("TLS: auto")).on_hover_text(t!("Según el esquema (https://…) o el puerto (443, 8443, 636…)"));
                        ui.selectable_value(&mut self.tls, TlsMode::Yes, t!("TLS: sí"));
                        ui.selectable_value(&mut self.tls, TlsMode::No, t!("TLS: no"));
                    });
                let running = self.probe.as_ref().is_some_and(|p| !p.is_done());
                if ui.add_enabled(!running, crate::estilo::boton_primario(t!("Probar"))).clicked() {
                    go = true;
                }
            });
            if go {
                self.start_probe(&ctx);
            }
            ui.add_space(12.0);
            let Some(pr) = self.probe.clone() else {
                ui.weak(t!("Ejemplos: localhost:8080 · https://intranet/api · jdbc:postgresql://bd:5432/app · smtp.empresa.com:587"));
                return;
            };
            let steps = pr.steps.lock().unwrap().clone();
            let done = pr.is_done();
            ScrollArea::vertical().id_salt("pasos").auto_shrink([false, false]).show(ui, |ui| {
                if done {
                    let (tipo, msg) = match pr.verdict() {
                        Level::Err => (Tipo::Error, t!("Hay un problema: mira el primer paso en rojo.")),
                        Level::Warn => (Tipo::Aviso, t!("Conecta, pero hay avisos.")),
                        _ => (Tipo::Exito, t!("Todo bien: el servidor es alcanzable.")),
                    };
                    crate::estilo::alerta(ui, tipo, msg);
                    ui.add_space(8.0);
                }
                for s in &steps {
                    step_row(ui, s);
                }
                if !done {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.weak(t!("Probando…"));
                    });
                }
                let cert = pr.cert.lock().unwrap().clone();
                if !cert.is_empty() {
                    ui.add_space(8.0);
                    crate::estilo::tarjeta(ui, t!("Certificado del servidor"), |ui| {
                        Grid::new("cert").num_columns(2).spacing([14.0, 6.0]).show(ui, |ui| {
                            for (k, v) in &cert {
                                dato(ui, k, v);
                            }
                        });
                    });
                }
                if done {
                    ui.add_space(10.0);
                    if ui.add(IconButton::new(Icon::Copy, Tone::Neutral).label(t!("Copiar el informe"))).on_hover_text(t!("Para pegarlo en un ticket o un chat")).clicked() {
                        ctx.copy_text(pr.report());
                        self.avisos.info(t!("Informe copiado"));
                    }
                }
            });
        });
    }

    // ------------------------------------------------------------ ventanas

    fn dialogs(&mut self, ctx: &Context) {
        let Some(d) = self.dialog.take() else { return };
        let keep;
        match d {
            Dialog::Kill { pid, ref name, force } => {
                let mut open = true;
                let mut ok = false;
                Modal::new(Id::NULL.with("matar")).show(ctx, |ui| {
                    ui.set_width(400.0);
                    ui.heading(if force { t!("¿Forzar el cierre?") } else { t!("¿Terminar el proceso?") });
                    ui.add_space(6.0);
                    ui.label(tf!("{n} (PID {pid}) se cerrará y dejará libres sus puertos. Si tenía trabajo sin guardar, se perderá.", n = name, pid = pid));
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui.add(crate::estilo::boton_peligro(ui, if force { t!("Forzar cierre") } else { t!("Terminar") })).clicked() {
                            ok = true;
                        }
                        if ui.button(t!("Cancelar")).clicked() {
                            open = false;
                        }
                    });
                });
                if ok {
                    self.kill(pid, force, ctx);
                    open = false;
                }
                keep = open;
            }
            Dialog::Settings => {
                let mut open = true;
                let label = crate::update::version_label();
                let version = crate::estilo::Version { etiqueta: &label, actualizable: crate::update::SUPPORTED };
                let mut theme = crate::estilo::Tema::de_clave(self.session.theme.as_deref().unwrap_or(""));
                let accion = crate::estilo::ventana_ajustes(ctx, &mut open, &version, |ui| {
                    use crate::estilo::{fila, rejilla, seccion};
                    seccion(ui, t!("General"));
                    rejilla(ui, "ajustes_general", |ui| {
                        if let Some(l) = crate::estilo::fila_idioma(ui) {
                            crate::i18n::set(l);
                            self.session.lang = Some(l.code().into());
                            self.session_dirty = true;
                        }
                        if crate::estilo::fila_tema(ui, &mut theme) {
                            self.session.theme = theme.clave().map(Into::into);
                            self.session_dirty = true;
                        }
                        if crate::update::SUPPORTED {
                            fila(ui, t!("Actualizaciones"), None, |ui| {
                                let mut on = self.session.check_updates.unwrap_or(true);
                                if ui.checkbox(&mut on, t!("Avisar de versiones nuevas (punto verde en ⬇; mira GitHub al abrir y cada 6 horas)")).changed() {
                                    self.session.check_updates = (!on).then_some(false);
                                    self.session_dirty = true;
                                }
                            });
                        }
                    });
                    seccion(ui, t!("Puertos"));
                    rejilla(ui, "ajustes_puertos", |ui| {
                        fila(ui, t!("En vivo"), None, |ui| {
                            let mut on = self.session.auto_refresh.unwrap_or(true);
                            if ui.checkbox(&mut on, t!("Actualizar la lista sola cada 3 segundos")).changed() {
                                self.session.auto_refresh = (!on).then_some(false);
                                self.session_dirty = true;
                            }
                        });
                        fila(ui, t!("Terminar"), None, |ui| {
                            let mut on = self.session.confirm_kill.unwrap_or(true);
                            if ui.checkbox(&mut on, t!("Preguntar antes de terminar un proceso")).changed() {
                                self.session.confirm_kill = (!on).then_some(false);
                                self.session_dirty = true;
                            }
                        });
                    });
                });
                if accion == crate::estilo::Accion::BuscarActualizaciones {
                    self.open_updater(ctx);
                }
                if accion == crate::estilo::Accion::Restablecer {
                    let targets = std::mem::take(&mut self.session.targets);
                    self.session = Session { targets, ..Default::default() };
                    crate::estilo::aplicar_tema(ctx, crate::estilo::Tema::Sistema);
                    crate::i18n::set(crate::i18n::system().unwrap_or(crate::i18n::Lang::Es));
                    self.session_dirty = true;
                }
                keep = open;
            }
        }
        if keep {
            self.dialog = Some(d);
        }
    }

    fn about_window(&mut self, ctx: &Context) {
        if !self.show_about {
            return;
        }
        let logo = crate::estilo::logo(ctx, &mut self.logo);
        let config = store::config_dir().map(|d| d.display().to_string()).unwrap_or_default();
        let label = crate::update::version_label();
        let version = crate::estilo::Version { etiqueta: &label, actualizable: crate::update::SUPPORTED };
        let procesos = self.by_pid.len().to_string();
        if crate::estilo::acerca(ctx, &mut self.show_about, &logo, &version, |ui| {
            crate::estilo::fila_carpeta(ui, t!("Configuración"), &config);
            crate::estilo::fila_dato(ui, t!("Procesos"), &procesos);
        }) == crate::estilo::Accion::BuscarActualizaciones
        {
            self.open_updater(ctx);
        }
    }

    fn keys(&mut self, ctx: &Context) {
        let text_focus = ctx.memory(|m| m.focused().is_some());
        let (f, r, f5, k1, k2, k3, l, del) = ctx.input_mut(|i| {
            (
                i.consume_key(Modifiers::COMMAND, Key::F),
                i.consume_key(Modifiers::COMMAND, Key::R),
                i.consume_key(Modifiers::NONE, Key::F5),
                i.consume_key(Modifiers::COMMAND, Key::Num1),
                i.consume_key(Modifiers::COMMAND, Key::Num2),
                i.consume_key(Modifiers::COMMAND, Key::Num3),
                i.consume_key(Modifiers::COMMAND, Key::L),
                !text_focus && i.consume_key(Modifiers::NONE, Key::Delete),
            )
        });
        if k1 {
            self.view = View::Ports;
        }
        if k2 {
            self.view = View::Conns;
        }
        if k3 || l {
            self.view = View::Probe;
            self.focus_target = true;
        }
        if f && self.view != View::Probe {
            self.focus_filter = true;
        }
        if r || f5 {
            self.refresh(ctx);
        }
        if del && self.dialog.is_none() && self.view != View::Probe
            && let Some(pid) = self.picked_pid {
                self.ask_kill(pid, false, ctx);
            }
        if ctx.input(|i| i.key_pressed(Key::Escape)) {
            if self.dialog.is_some() {
                self.dialog = None;
            } else if self.show_keys {
                self.show_keys = false;
            } else if self.show_updater && !self.updater.as_ref().is_some_and(|u| u.stage() == crate::update::Stage::Running) {
                self.show_updater = false;
            } else if !self.filter.is_empty() && self.view != View::Probe {
                self.filter.clear();
            }
        }
    }

    fn screenshot_step(&mut self, ctx: &Context) {
        let Some(path) = self.screenshot.clone() else { return };
        self.frames += 1;
        if self.frames == 3 {
            self.show_about = std::env::var_os("FARO_ACERCA").is_some();
            self.show_keys = std::env::var_os("FARO_ATAJOS").is_some();
            if let Ok(m) = std::env::var("FARO_AVISO") {
                self.avisos.auto(m);
            }
            if std::env::var_os("FARO_AJUSTES").is_some() {
                self.dialog = Some(Dialog::Settings);
            }
            match std::env::var("FARO_VISTA").as_deref() {
                Ok("conexiones") => self.view = View::Conns,
                Ok("probar") => self.view = View::Probe,
                _ => {}
            }
            if let Ok(f) = std::env::var("FARO_FILTRO") {
                self.filter = f;
            }
            if let Ok(t) = std::env::var("FARO_PROBAR") {
                self.target = t;
                self.view = View::Probe;
                self.start_probe(ctx);
            }
        }
        // FARO_ELEGIR=puerto: elige esa fila cuando la lista ya está.
        if let Some(port) = std::env::var("FARO_ELEGIR").ok().and_then(|p| p.parse::<u16>().ok())
            && self.picked.is_none()
                && let Some(r) = self.port_rows().into_iter().find(|r| r.port == port) {
                    self.picked = Some((r.proto, r.port, r.pid));
                    self.picked_pid = r.pid;
                }
        if std::env::var_os("FARO_TERMINAR").is_some() && self.frames == 30
            && let Some(pid) = self.picked_pid {
                self.dialog = Some(Dialog::Kill { pid, name: self.proc_name(Some(pid)), force: false });
            }
        let busy = self.loading.is_some() || self.probe.as_ref().is_some_and(|p| !p.is_done());
        if self.frames < 40 || busy {
            ctx.request_repaint();
            return;
        }
        if self.frames < 1000 {
            self.frames = 1000;
            ctx.send_viewport_cmd(ViewportCommand::Screenshot(ScreenshotCallback::new(move |img| {
                let mut out = Vec::with_capacity(8 + img.pixels.len() * 4);
                out.extend_from_slice(&(img.size[0] as u32).to_le_bytes());
                out.extend_from_slice(&(img.size[1] as u32).to_le_bytes());
                out.extend_from_slice(img.as_raw());
                std::fs::write(&path, out).unwrap();
                std::process::exit(0);
            })));
        }
    }
}

// ------------------------------------------------------------ piezas

fn row_bg(ui: &Ui, rect: Rect, picked: bool, hovered: bool) {
    let v = ui.visuals();
    if picked {
        ui.painter().rect_filled(rect, 6.0, v.selection.bg_fill.gamma_multiply(if v.dark_mode { 0.7 } else { 0.55 }));
        ui.painter().rect_filled(Rect::from_min_max(rect.min, pos2(rect.min.x + 3.0, rect.max.y)), CornerRadius { nw: 6, sw: 6, ne: 0, se: 0 }, crate::estilo::acento());
    } else if hovered {
        ui.painter().rect_filled(rect, 6.0, v.widgets.hovered.weak_bg_fill);
    }
}

/// Quién puede conectarse: «Toda la red» (cualquiera que llegue al equipo), «Solo este
/// equipo» (127.0.0.1) o la dirección concreta.
fn scope_label(ui: &Ui, r: &PortRow) -> (String, Color32) {
    match r.scope {
        Scope::All => (t!("Toda la red").into(), crate::estilo::color_tipo(ui, Tipo::Aviso)),
        Scope::Local => (t!("Solo este equipo").into(), crate::estilo::color_tipo(ui, Tipo::Exito)),
        Scope::One => (r.addrs.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", "), crate::estilo::color_tipo(ui, Tipo::Info)),
    }
}

fn pill(painter: &Painter, left_center: Pos2, text: &str, color: Color32) {
    let g = painter.layout_no_wrap(text.to_string(), FontId::proportional(11.0), color);
    let r = Rect::from_min_size(pos2(left_center.x, left_center.y - 9.0), vec2(g.size().x + 14.0, 18.0));
    painter.rect_filled(r, 9.0, color.gamma_multiply(0.16));
    painter.galley(pos2(r.left() + 7.0, r.center().y - g.size().y / 2.0), g, color);
}

fn dato(ui: &mut Ui, k: &str, v: &str) {
    ui.label(RichText::new(k).color(Paleta::de(ui).apagado));
    ui.add(Label::new(v).wrap().selectable(true));
    ui.end_row();
}

fn step_row(ui: &mut Ui, s: &crate::probe::Step) {
    let p = Paleta::de(ui);
    let (icon, color) = match s.level {
        Level::Ok => (Icon::Check, crate::estilo::color_tipo(ui, Tipo::Exito)),
        Level::Warn => (Icon::Warning, crate::estilo::color_tipo(ui, Tipo::Aviso)),
        Level::Err => (Icon::Error, crate::estilo::color_tipo(ui, Tipo::Error)),
        Level::Info => (Icon::Info, p.apagado),
    };
    ui.horizontal_top(|ui| {
        let (rect, _) = ui.allocate_exact_size(vec2(18.0, 18.0), Sense::hover());
        crate::icons::paint(ui.painter(), rect, icon);
        ui.vertical(|ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(&s.title).strong().color(if s.level == Level::Info { p.apagado } else { p.texto }));
                if let Some(ms) = s.ms {
                    ui.label(RichText::new(format!("{ms} ms")).small().color(color));
                }
            });
            if !s.detail.is_empty() {
                ui.add(Label::new(RichText::new(&s.detail).color(p.apagado)).wrap().selectable(true));
            }
        });
    });
    ui.add_space(6.0);
}

impl eframe::App for App {
    fn persist_egui_memory(&self) -> bool {
        false
    }

    /// En macOS, Ctrl hace de Cmd (atajos y copiar/cortar/pegar).
    fn raw_input_hook(&mut self, ctx: &Context, raw: &mut RawInput) {
        crate::estilo::ctrl_mac(ctx, raw);
    }

    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.poll(&ctx);
        self.keys(&ctx);
        let (settings_key, keys_key) = crate::estilo::atajos_comunes(&ctx);
        if settings_key {
            self.dialog = if matches!(self.dialog, Some(Dialog::Settings)) { None } else { Some(Dialog::Settings) };
        }
        if keys_key {
            self.show_keys = !self.show_keys;
        }
        self.vigia.tick(&ctx, self.session.check_updates.unwrap_or(true) && self.screenshot.is_none());
        Panel::top("toolbar").show(ui, |ui| {
            ui.add_space(2.0);
            self.toolbar(ui);
            ui.add_space(2.0);
        });
        self.status_bar(ui);
        match self.view {
            View::Probe => {
                CentralPanel::default().frame(crate::estilo::marco_central(ui.style())).show(ui, |ui| self.probe_view(ui));
            }
            v => {
                Panel::right("detalle").resizable(true).default_size(330.0).min_size(260.0).show(ui, |ui| self.detail(ui));
                CentralPanel::default().frame(crate::estilo::marco_central(ui.style())).show(ui, |ui| if v == View::Ports { self.ports_view(ui) } else { self.conns_view(ui) });
            }
        }
        self.dialogs(&ctx);
        self.about_window(&ctx);
        self.updater_window(&ctx);
        crate::estilo::ventana_atajos(
            &ctx,
            &mut self.show_keys,
            &[(
                t!("Puertos y conexiones"),
                vec![
                    (crate::estilo::tecla("Ctrl+1"), t!("Puertos")),
                    (crate::estilo::tecla("Ctrl+2"), t!("Conexiones")),
                    (crate::estilo::tecla("Ctrl+3"), t!("Probar conexión")),
                    (crate::estilo::tecla("Ctrl+L"), t!("Escribir el destino a probar")),
                    (crate::estilo::tecla("Ctrl+F"), t!("Filtrar")),
                    ("F5".to_string(), t!("Actualizar")),
                    (t!("Supr").to_string(), t!("Terminar el proceso elegido")),
                    (t!("Doble clic").to_string(), t!("Probar el puerto")),
                ],
            )],
        );
        self.avisos.mostrar(&ctx);
        if self.session_dirty && self.screenshot.is_none() && (self.last_session_save.elapsed() > Duration::from_secs(2) || ctx.input(|i| i.viewport().close_requested())) {
            let _ = store::save_session(&self.session);
            self.session_dirty = false;
            self.last_session_save = Instant::now();
        }
        self.screenshot_step(&ctx);
    }
}
