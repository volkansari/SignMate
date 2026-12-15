#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod agent;
mod ble;
mod catalog;
mod cms;
mod config;
mod icon;
mod proto;
mod server;
mod tls;
mod token;
#[cfg(test)]
mod token_e2e;
mod ui;

fn main() {
    match std::env::args().nth(1).as_deref() {
        // Ajanın başlattığı tek seferlik iş (onay/PIN penceresi, sertifika listesi)
        Some("job") => ui::prompt::main(),
        Some("settings") => ui::settings::main(),
        Some("--version") => println!("{} {}", config::APP, env!("CARGO_PKG_VERSION")),
        _ => match config::lock("agent") {
            Some(guard) => agent::main(guard),
            // Zaten çalışıyor: kullanıcı simgeye tekrar tıkladıysa ayarları göster.
            None => ui::settings::main(),
        },
    }
}
