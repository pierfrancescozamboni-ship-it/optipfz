// OptiPFZ - involucro Tauri con controllo licenza (protezione leggera)
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use serde::Serialize;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::Manager;

type HmacSha256 = Hmac<Sha256>;

// Il segreto NON e' nel codice sorgente: viene iniettato alla compilazione
// dalla variabile d'ambiente OPTIPFZ_LICENSE_SECRET (impostata come "secret" su GitHub).
// In mancanza, si usa un valore finto buono solo per le prove in locale.
fn secret() -> Vec<u8> {
    let s = option_env!("OPTIPFZ_LICENSE_SECRET").unwrap_or("00SEGRETO-DI-PROVA-NON-USARE-IN-PRODUZIONE00");
    hex::decode(s.trim()).unwrap_or_else(|_| s.as_bytes().to_vec())
}

const DAYS_1970_TO_2020: i64 = 18262; // giorni dal 1970-01-01 al 2020-01-01

fn today_days_since_2020() -> i64 {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    secs / 86400 - DAYS_1970_TO_2020
}

// data leggibile YYYY-MM-DD da giorni dal 2020-01-01
fn date_from_days_2020(dd: i64) -> String {
    let z = dd + DAYS_1970_TO_2020 + 719468; // shift a era proleptica
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe/1460 + doe/36524 - doe/146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365*yoe + yoe/4 - yoe/100);
    let mp = (5*doy + 2)/153;
    let d = doy - (153*mp+2)/5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}-{:02}", y, m, d)
}

// codice macchina: 8 caratteri esadecimali, stabili sul PC
fn machine_code_raw() -> String {
    let id = hardware_id();
    let mut h = Sha256::new();
    h.update(b"OptiPFZ-v1|");
    h.update(id.as_bytes());
    let out = h.finalize();
    hex::encode(&out[..4]) // 8 hex minuscoli
}

#[cfg(windows)]
fn hardware_id() -> String {
    use winreg::enums::*;
    use winreg::RegKey;
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    if let Ok(k) = hklm.open_subkey("SOFTWARE\\Microsoft\\Cryptography") {
        if let Ok(v) = k.get_value::<String, _>("MachineGuid") {
            return v;
        }
    }
    persisted_id()
}

#[cfg(not(windows))]
fn hardware_id() -> String {
    persisted_id()
}

// ripiego: id casuale salvato una volta accanto alla licenza
fn persisted_id() -> String {
    let p = id_file();
    if let Ok(s) = fs::read_to_string(&p) {
        if !s.trim().is_empty() { return s.trim().to_string(); }
    }
    let r = format!("{:x}", SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0));
    let _ = fs::create_dir_all(p.parent().unwrap());
    let _ = fs::write(&p, &r);
    r
}

fn cfg_dir() -> PathBuf {
    // directory di configurazione dell'app (impostata in run() tramite stato)
    DIR.lock().unwrap().clone().unwrap_or_else(|| std::env::temp_dir().join("optipfz"))
}
fn id_file() -> PathBuf { cfg_dir().join("hwid.txt") }
fn lic_file() -> PathBuf { cfg_dir().join("license.json") }

use std::sync::Mutex;
static DIR: Mutex<Option<PathBuf>> = Mutex::new(None);

// base32 RFC4648 senza padding, come data_encoding::BASE32_NOPAD
fn b32_decode(s: &str) -> Option<Vec<u8>> {
    data_encoding::BASE32_NOPAD.decode(s.as_bytes()).ok()
}

// verifica il codice per questa macchina; restituisce i giorni di scadenza (dal 2020)
fn verify(code: &str, machine: &str) -> Option<i64> {
    let clean: String = code.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_uppercase()).collect();
    let blob = b32_decode(&clean)?;
    if blob.len() != 10 { return None; }
    let expiry = ((blob[0] as i64) << 8) | (blob[1] as i64);
    let sig = &blob[2..10];
    let msg = format!("{}|{}", machine.to_ascii_lowercase(), expiry);
    let mut mac = HmacSha256::new_from_slice(&secret()).ok()?;
    mac.update(msg.as_bytes());
    let full = mac.finalize().into_bytes();
    // confronto a tempo costante sui primi 8 byte
    let mut diff = 0u8;
    for i in 0..8 { diff |= full[i] ^ sig[i]; }
    if diff == 0 { Some(expiry) } else { None }
}

#[derive(Serialize)]
struct Status { valid: bool, state: String, expiry: String, days_left: i64 }

fn read_store() -> (Option<String>, i64) {
    if let Ok(s) = fs::read_to_string(lic_file()) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&s) {
            let code = v.get("code").and_then(|x| x.as_str()).map(|x| x.to_string());
            let last = v.get("last_seen").and_then(|x| x.as_i64()).unwrap_or(0);
            return (code, last);
        }
    }
    (None, 0)
}

fn write_store(code: &str, last_seen: i64) {
    let _ = fs::create_dir_all(cfg_dir());
    let v = serde_json::json!({ "code": code, "last_seen": last_seen });
    let _ = fs::write(lic_file(), serde_json::to_string(&v).unwrap_or_default());
}

#[tauri::command]
fn machine_code() -> String { machine_code_raw() }

#[tauri::command]
fn license_status() -> Status {
    let machine = machine_code_raw();
    let (code, last_seen) = read_store();
    let today = today_days_since_2020();
    let code = match code {
        Some(c) => c,
        None => return Status { valid: false, state: "nessuna".into(), expiry: String::new(), days_left: 0 },
    };
    match verify(&code, &machine) {
        None => Status { valid: false, state: "non_valida".into(), expiry: String::new(), days_left: 0 },
        Some(expiry) => {
            // protezione leggera contro orologio spostato indietro (tolleranza 30 giorni)
            if today < last_seen - 30 {
                return Status { valid: false, state: "data_indietro".into(), expiry: date_from_days_2020(expiry), days_left: expiry - today };
            }
            let new_last = if today > last_seen { today } else { last_seen };
            write_store(&code, new_last);
            let days_left = expiry - today;
            if days_left < 0 {
                Status { valid: false, state: "scaduta".into(), expiry: date_from_days_2020(expiry), days_left }
            } else {
                Status { valid: true, state: "ok".into(), expiry: date_from_days_2020(expiry), days_left }
            }
        }
    }
}

#[derive(Serialize)]
struct ActResult { ok: bool, msg: String }

#[tauri::command]
fn activate(code: String) -> ActResult {
    let machine = machine_code_raw();
    match verify(&code, &machine) {
        None => ActResult { ok: false, msg: "Codice non valido per questo PC.".into() },
        Some(expiry) => {
            let today = today_days_since_2020();
            if expiry - today < 0 {
                return ActResult { ok: false, msg: "Questo codice e' gia' scaduto.".into() };
            }
            let clean: String = code.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_uppercase()).collect();
            write_store(&clean, today);
            ActResult { ok: true, msg: format!("Licenza attiva fino al {}.", date_from_days_2020(expiry)) }
        }
    }
}

#[tauri::command]
async fn update_now(app: tauri::AppHandle) -> Result<String, String> {
    use tauri_plugin_updater::UpdaterExt;
    let updater = app.updater().map_err(|e| e.to_string())?;
    match updater.check().await.map_err(|e| e.to_string())? {
        Some(update) => {
            update.download_and_install(|_, _| {}, || {}).await.map_err(|e| e.to_string())?;
            Ok("updated".into())
        }
        None => Ok("none".into()),
    }
}

#[tauri::command]
fn do_restart(app: tauri::AppHandle) {
    app.restart();
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(|app| {
            if let Ok(dir) = app.path().app_config_dir() {
                *DIR.lock().unwrap() = Some(dir);
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![machine_code, license_status, activate, update_now, do_restart])
        .run(tauri::generate_context!())
        .expect("errore avvio OptiPFZ");
}
