//! Çevredeki Bluetooth LE okuyucu/token'ların bulunması.
//!
//! Bluetooth üzerinden akıllı kart için ortak bir standart yoktur; imza, üreticinin
//! sürücüsü cihazı PC/SC okuyucusu olarak tanıttığında PKCS#11 yolundan yapılır.

use crate::catalog::CATALOG;
use btleplug::{
    api::{Central, Manager as _, Peripheral as _, ScanFilter},
    platform::Manager,
};
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct Found {
    pub name: String,
    pub address: String,
    pub rssi: Option<i16>,
    pub connected: bool,
    /// Bilinen bir imza cihazıysa adı.
    pub known: Option<String>,
}

pub fn recognise(name: &str) -> Option<String> {
    let n = name.to_lowercase();
    CATALOG.bluetooth.iter().find(|b| n.starts_with(&b.pattern)).map(|b| b.name.clone())
}

/// Çağıran iş parçacığını tarama süresince bekletir.
pub fn scan(secs: u64) -> Result<Vec<Found>, String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(scan_async(secs)).map_err(|e| e.to_string())
}

async fn scan_async(secs: u64) -> Result<Vec<Found>, Box<dyn std::error::Error>> {
    let adapters = Manager::new().await?.adapters().await?;
    if adapters.is_empty() {
        return Err("Bluetooth bağdaştırıcısı bulunamadı.".into());
    }
    let mut out: Vec<Found> = vec![];
    for a in adapters {
        a.start_scan(ScanFilter::default()).await?;
        tokio::time::sleep(Duration::from_secs(secs)).await;
        for p in a.peripherals().await? {
            let Some(info) = p.properties().await? else { continue };
            let Some(name) = info.local_name.or(info.advertisement_name) else { continue };
            out.push(Found {
                known: recognise(&name),
                name,
                address: p.id().to_string(),
                rssi: info.rssi,
                connected: p.is_connected().await.unwrap_or(false),
            });
        }
        let _ = a.stop_scan().await;
    }
    out.sort_by_key(|f| (f.known.is_none(), std::cmp::Reverse(f.rssi)));
    Ok(out)
}

#[cfg(test)]
mod tests {
    #[test]
    fn recognises_by_prefix() {
        assert!(super::recognise("ACR1255U-J1-000123").is_some());
        assert!(super::recognise("Macro Keyboard").is_none());
    }
}
