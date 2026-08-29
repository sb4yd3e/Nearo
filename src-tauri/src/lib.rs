use nearo_bridge::{DeviceState, NearoState, Platform, RuntimeState, SelectedFile};

const UNAVAILABLE_MESSAGE: &str = "Nearo alpha: ระบบส่งไฟล์จริงยังไม่พร้อมใช้งานใน build นี้";

fn current_platform() -> Option<Platform> {
    match std::env::consts::OS {
        "macos" => Some(Platform::Macos),
        "windows" => Some(Platform::Windows),
        "ios" => Some(Platform::Ios),
        "android" => Some(Platform::Android),
        _ => None,
    }
}

fn runtime_state() -> NearoState {
    NearoState {
        runtime: RuntimeState {
            ready: false,
            status: Some("alpha".into()),
            error: Some(UNAVAILABLE_MESSAGE.into()),
            platform: current_platform(),
            version: Some(env!("CARGO_PKG_VERSION").into()),
        },
        device: DeviceState {
            id: String::new(),
            name: "Nearo".into(),
            discoverable: false,
            require_acceptance: true,
        },
        peers: Vec::new(),
        pairing: None,
        incoming_offers: Vec::new(),
        transfer: None,
    }
}

fn unavailable<T>() -> Result<T, String> {
    Err(UNAVAILABLE_MESSAGE.into())
}

#[tauri::command]
async fn nearo_initialize() -> Result<(), String> {
    Ok(())
}

#[tauri::command]
async fn nearo_get_state() -> Result<NearoState, String> {
    Ok(runtime_state())
}

#[tauri::command]
async fn nearo_pick_files() -> Result<Vec<SelectedFile>, String> {
    unavailable()
}

#[tauri::command]
async fn nearo_release_files(file_ids: Vec<String>) -> Result<(), String> {
    drop(file_ids);
    Ok(())
}

#[tauri::command]
async fn nearo_refresh_peers() -> Result<(), String> {
    unavailable()
}

#[tauri::command]
async fn nearo_refresh_pairing() -> Result<(), String> {
    unavailable()
}

#[tauri::command]
async fn nearo_pair(payload: Option<String>, code: Option<String>) -> Result<(), String> {
    drop((payload, code));
    unavailable()
}

#[tauri::command]
async fn nearo_send_files(peer_id: String, file_ids: Vec<String>) -> Result<(), String> {
    drop((peer_id, file_ids));
    unavailable()
}

#[tauri::command]
async fn nearo_update_settings(
    name: String,
    discoverable: bool,
    require_acceptance: bool,
) -> Result<(), String> {
    drop((name, discoverable, require_acceptance));
    unavailable()
}

#[tauri::command]
async fn nearo_accept_offer(offer_id: String) -> Result<(), String> {
    drop(offer_id);
    unavailable()
}

#[tauri::command]
async fn nearo_decline_offer(offer_id: String) -> Result<(), String> {
    drop(offer_id);
    unavailable()
}

#[tauri::command]
async fn nearo_cancel_transfer(transfer_id: String) -> Result<(), String> {
    drop(transfer_id);
    unavailable()
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            nearo_initialize,
            nearo_get_state,
            nearo_pick_files,
            nearo_release_files,
            nearo_refresh_peers,
            nearo_refresh_pairing,
            nearo_pair,
            nearo_send_files,
            nearo_update_settings,
            nearo_accept_offer,
            nearo_decline_offer,
            nearo_cancel_transfer,
        ])
        .run(tauri::generate_context!())
        .expect("failed to run Nearo");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alpha_runtime_fails_closed() {
        let state = runtime_state();

        assert!(!state.runtime.ready);
        assert!(state.runtime.error.is_some());
        assert!(state.peers.is_empty());
        assert!(state.pairing.is_none());
        assert!(state.transfer.is_none());
    }
}
