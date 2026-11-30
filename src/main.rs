// En Windows, sin ventana de consola junto a la app.
#![cfg_attr(windows, windows_subsystem = "windows")]
// Primero: sus macros t!/tf! se usan en todos los demás módulos.
#[macro_use]
mod i18n;
mod app;
mod descarga;
mod estilo;
mod icon;
mod icons;
mod probe;
mod procs;
mod sockets;
mod store;
mod tomcat;
mod update;

/// Identidad de faro para los módulos comunes (logotipo, «Acerca de»…).
pub const APP: icon::Marca = icon::Marca {
    nombre: "faro",
    descripcion: || t!("Puertos, procesos y pruebas de conexión"),
    letra: icon::LETRA_F,
    color: icon::CIAN,
    hecho_con: "Rust · egui / eframe · rustls · sysinfo",
};

fn main() -> eframe::Result {
    let args: Vec<std::path::PathBuf> = std::env::args_os().skip(1).map(Into::into).collect();
    // Empaquetado: `faro --iconset carpeta` (macOS) y `faro --ico archivo.ico` (Windows).
    match args.first().and_then(|a| a.to_str()) {
        Some("--iconset") => {
            let dir = args.get(1).cloned().unwrap_or_else(|| "faro.iconset".into());
            icon::write_iconset(&dir).expect("no se pudo escribir el iconset");
            return Ok(());
        }
        Some("--ico") => {
            let path = args.get(1).cloned().unwrap_or_else(|| "faro.ico".into());
            std::fs::write(&path, icon::ico()).expect("no se pudo escribir el .ico");
            return Ok(());
        }
        _ => {}
    }
    // En modo captura (pruebas) la ventana no se activa: no roba el teclado.
    let testing = std::env::var_os("FARO_SCREENSHOT").is_some();
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_active(!testing)
            .with_title("faro")
            .with_app_id("faro")
            .with_inner_size([1180.0, std::env::var("FARO_ALTO").ok().and_then(|h| h.parse().ok()).unwrap_or(740.0)])
            .with_min_inner_size([820.0, 460.0])
            .with_icon(std::sync::Arc::new(icon::app_icon())),
        persist_window: !testing,
        ..Default::default()
    };
    estilo::arrancar("faro", options, Box::new(|cc| Ok(Box::new(app::App::new(cc)))))
}
