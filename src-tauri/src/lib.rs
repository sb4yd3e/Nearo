//! Nearo application shell.
//!
//! Every command forwards to a [`NearoBridge`]. On desktop that is the real
//! `nearo-runtime`; on mobile, and whenever the runtime fails to start, the
//! shell falls back to a state that reports why transfers are unavailable.

use std::sync::Arc;

use nearo_bridge::{
    BridgeError, DeviceState, NearoBridge, NearoState, OfferIdRequest, PairRequest, PeerIdRequest,
    Platform, ReleaseFilesRequest, RuntimeState, SelectedFile, SendFilesRequest, TransferIdRequest,
    UpdateSettingsRequest,
};
use tauri::Manager;

#[cfg(desktop)]
mod desktop;

/// Only constructed on mobile targets, but the fail-closed test covers it everywhere.
#[allow(dead_code)]
const MOBILE_UNAVAILABLE: &str =
    "Nearo alpha: ระบบส่งไฟล์จริงยังรองรับเฉพาะ macOS และ Windows ใน build นี้";

/// The bridge the commands use, plus the reason it is missing when it is.
struct AppBridge {
    bridge: Option<Arc<dyn NearoBridge>>,
    unavailable: String,
    /// Keeps the diagnostic log writer alive; dropping it stops logging.
    #[cfg(desktop)]
    _log: desktop::LogGuard,
}

impl AppBridge {
    fn unavailable(message: impl Into<String>) -> Self {
        Self {
            bridge: None,
            unavailable: message.into(),
            #[cfg(desktop)]
            _log: None,
        }
    }

    fn get(&self) -> Result<&dyn NearoBridge, String> {
        self.bridge
            .as_deref()
            .ok_or_else(|| self.unavailable.clone())
    }

    fn fallback_state(&self) -> NearoState {
        NearoState {
            runtime: RuntimeState {
                ready: false,
                status: Some("unavailable".into()),
                error: Some(self.unavailable.clone()),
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
}

fn current_platform() -> Option<Platform> {
    match std::env::consts::OS {
        "macos" => Some(Platform::Macos),
        "windows" => Some(Platform::Windows),
        "ios" => Some(Platform::Ios),
        "android" => Some(Platform::Android),
        _ => None,
    }
}

/// Bridge errors are already written for a person; never add context with a path.
fn message(error: BridgeError) -> String {
    error.to_string()
}

type App<'a> = tauri::State<'a, AppBridge>;

#[tauri::command]
async fn nearo_initialize(app: App<'_>) -> Result<(), String> {
    match app.get() {
        Ok(bridge) => bridge.initialize().await.map_err(message),
        // A missing runtime is reported through the state, not as a hard failure,
        // so the UI can render its banner instead of a toast on launch.
        Err(_) => Ok(()),
    }
}

#[tauri::command]
async fn nearo_get_state(app: App<'_>) -> Result<NearoState, String> {
    match app.get() {
        Ok(bridge) => bridge.state().await.map_err(message),
        Err(_) => Ok(app.fallback_state()),
    }
}

#[tauri::command]
async fn nearo_pick_files(app: App<'_>) -> Result<Vec<SelectedFile>, String> {
    app.get()?.pick_files().await.map_err(message)
}

#[tauri::command]
async fn nearo_pick_folder(app: App<'_>) -> Result<Vec<SelectedFile>, String> {
    app.get()?.pick_folder().await.map_err(message)
}

#[tauri::command]
async fn nearo_release_files(app: App<'_>, file_ids: Vec<String>) -> Result<(), String> {
    app.get()?
        .release_files(ReleaseFilesRequest { file_ids })
        .await
        .map_err(message)
}

#[tauri::command]
async fn nearo_refresh_peers(app: App<'_>) -> Result<(), String> {
    app.get()?.refresh_peers().await.map_err(message)
}

#[tauri::command]
async fn nearo_refresh_pairing(app: App<'_>) -> Result<(), String> {
    app.get()?.refresh_pairing().await.map_err(message)
}

#[tauri::command]
async fn nearo_pair(
    app: App<'_>,
    payload: Option<String>,
    code: Option<String>,
) -> Result<(), String> {
    let request = match (payload, code) {
        (Some(payload), _) => PairRequest::Payload { payload },
        (None, Some(code)) => PairRequest::Code { code },
        (None, None) => return Err("ไม่มีข้อมูลการจับคู่".to_owned()),
    };
    app.get()?.pair(request).await.map_err(message)
}

#[tauri::command]
async fn nearo_send_files(
    app: App<'_>,
    peer_id: String,
    file_ids: Vec<String>,
) -> Result<(), String> {
    app.get()?
        .send_files(SendFilesRequest { peer_id, file_ids })
        .await
        .map_err(message)
}

#[tauri::command]
async fn nearo_update_settings(
    app: App<'_>,
    name: String,
    discoverable: bool,
    require_acceptance: bool,
) -> Result<(), String> {
    app.get()?
        .update_settings(UpdateSettingsRequest {
            name,
            discoverable,
            require_acceptance,
        })
        .await
        .map_err(message)
}

#[tauri::command]
async fn nearo_accept_offer(app: App<'_>, offer_id: String) -> Result<(), String> {
    app.get()?
        .accept_offer(OfferIdRequest { offer_id })
        .await
        .map_err(message)
}

#[tauri::command]
async fn nearo_decline_offer(app: App<'_>, offer_id: String) -> Result<(), String> {
    app.get()?
        .decline_offer(OfferIdRequest { offer_id })
        .await
        .map_err(message)
}

#[tauri::command]
async fn nearo_forget_peer(app: App<'_>, peer_id: String) -> Result<(), String> {
    app.get()?
        .forget_peer(PeerIdRequest { peer_id })
        .await
        .map_err(message)
}

#[tauri::command]
async fn nearo_cancel_transfer(app: App<'_>, transfer_id: String) -> Result<(), String> {
    app.get()?
        .cancel_transfer(TransferIdRequest { transfer_id })
        .await
        .map_err(message)
}

#[cfg(desktop)]
fn build_bridge(app: &tauri::AppHandle) -> AppBridge {
    match desktop::start(app) {
        Ok((bridge, log)) => AppBridge {
            bridge: Some(bridge),
            unavailable: String::new(),
            _log: log,
        },
        Err(error) => AppBridge::unavailable(error),
    }
}

#[cfg(not(desktop))]
fn build_bridge(_app: &tauri::AppHandle) -> AppBridge {
    AppBridge::unavailable(MOBILE_UNAVAILABLE)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = tauri::Builder::default();
    #[cfg(desktop)]
    let builder = builder.plugin(tauri_plugin_dialog::init());

    builder
        .setup(|app| {
            let bridge = build_bridge(app.handle());
            app.manage(bridge);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            nearo_initialize,
            nearo_get_state,
            nearo_pick_files,
            nearo_pick_folder,
            nearo_release_files,
            nearo_refresh_peers,
            nearo_refresh_pairing,
            nearo_pair,
            nearo_send_files,
            nearo_update_settings,
            nearo_accept_offer,
            nearo_decline_offer,
            nearo_cancel_transfer,
            nearo_forget_peer,
        ])
        .run(tauri::generate_context!())
        .expect("failed to run Nearo");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_runtime_fails_closed_with_a_reason() {
        let app = AppBridge::unavailable(MOBILE_UNAVAILABLE);
        let state = app.fallback_state();

        assert!(!state.runtime.ready);
        assert_eq!(state.runtime.error.as_deref(), Some(MOBILE_UNAVAILABLE));
        assert!(state.peers.is_empty());
        assert!(state.pairing.is_none());
        assert!(state.transfer.is_none());
        assert!(app.get().is_err());
    }
}
