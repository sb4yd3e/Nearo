//! Desktop wiring: start the real runtime and expose it through the bridge trait.

use std::{path::PathBuf, sync::Arc};

use async_trait::async_trait;
use nearo_bridge::{BridgeError, NearoBridge, Platform};
use nearo_runtime::{FilePicker, NearoRuntime, RuntimeConfig};
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_dialog::DialogExt;

/// Overrides so two instances can run side by side during LAN testing.
const DATA_DIR_ENV: &str = "NEARO_DATA_DIR";
const DOWNLOAD_DIR_ENV: &str = "NEARO_DOWNLOAD_DIR";

struct NativeFilePicker {
    app: AppHandle,
}

#[async_trait]
impl FilePicker for NativeFilePicker {
    async fn pick_files(&self) -> Result<Vec<PathBuf>, BridgeError> {
        let (responder, response) = tokio::sync::oneshot::channel();
        // The picker is callback based; blocking here would stall the command.
        self.app.dialog().file().pick_files(move |selection| {
            let _ = responder.send(selection);
        });
        let selection = response.await.map_err(|_| BridgeError::OperationFailed)?;
        Ok(selection
            .unwrap_or_default()
            .into_iter()
            .filter_map(|path| path.into_path().ok())
            .collect())
    }
}

fn current_platform() -> Option<Platform> {
    match std::env::consts::OS {
        "macos" => Some(Platform::Macos),
        "windows" => Some(Platform::Windows),
        _ => None,
    }
}

fn directory_from_env(key: &str) -> Option<PathBuf> {
    std::env::var_os(key)
        .map(PathBuf::from)
        .filter(|path| !path.as_os_str().is_empty())
}

/// Starts the runtime and streams its state to the webview.
pub fn start(app: &AppHandle) -> Result<Arc<dyn NearoBridge>, String> {
    let data_directory = directory_from_env(DATA_DIR_ENV)
        .or_else(|| app.path().app_data_dir().ok())
        .ok_or_else(|| "หาโฟลเดอร์ข้อมูลของแอปไม่พบ".to_owned())?;
    let download_directory = directory_from_env(DOWNLOAD_DIR_ENV)
        .or_else(|| {
            app.path()
                .download_dir()
                .ok()
                .map(|path| path.join("Nearo"))
        })
        .unwrap_or_else(|| data_directory.join("Received"));
    std::fs::create_dir_all(&download_directory)
        .map_err(|_| "สร้างโฟลเดอร์ปลายทางไม่สำเร็จ".to_owned())?;

    let picker = Arc::new(NativeFilePicker { app: app.clone() });
    let config = RuntimeConfig {
        data_directory,
        download_directory,
        platform: current_platform(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        default_device_name: default_device_name(),
    };

    let runtime = tauri::async_runtime::block_on(NearoRuntime::start(config, picker))
        .map_err(|error| format!("เริ่มระบบรับส่งไฟล์ไม่สำเร็จ: {error}"))?;

    let mut updates = runtime.subscribe();
    let emitter = app.clone();
    tauri::async_runtime::spawn(async move {
        loop {
            match updates.recv().await {
                Ok(state) => {
                    let _ = emitter.emit("nearo://state", state);
                }
                // A slow webview may miss snapshots; the next one is complete.
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });

    Ok(runtime)
}

fn default_device_name() -> String {
    hostname()
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| "Nearo".to_owned())
}

fn hostname() -> Option<String> {
    // Avoids a dependency for one string; every desktop target sets one of these.
    ["HOSTNAME", "COMPUTERNAME", "NAME"]
        .into_iter()
        .find_map(|key| std::env::var(key).ok())
        .map(|name| name.trim_end_matches(".local").to_owned())
}
