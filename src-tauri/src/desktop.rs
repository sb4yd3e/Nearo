//! Desktop wiring: start the real runtime and expose it through the bridge trait.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use async_trait::async_trait;
use nearo_bridge::{BridgeError, NearoBridge, Platform};
use nearo_runtime::{FilePicker, NearoRuntime, RuntimeConfig};
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_dialog::DialogExt;
use tracing::info;
use tracing_subscriber::{EnvFilter, fmt::time::UtcTime};

/// Overrides so two instances can run side by side during LAN testing.
const DATA_DIR_ENV: &str = "NEARO_DATA_DIR";
const DOWNLOAD_DIR_ENV: &str = "NEARO_DOWNLOAD_DIR";
/// Raise with `NEARO_LOG=debug` when reproducing a problem.
const LOG_FILTER_ENV: &str = "NEARO_LOG";
const LOG_DIRECTORY: &str = "logs";
/// Kept small: these exist to explain a failure, not to profile the app.
const LOG_FILES_KEPT: usize = 5;

/// Starts the rotating diagnostic log and returns its worker guard.
///
/// Dropping the guard stops the writer, so the caller must hold it for the life of
/// the process. See `docs/DIAGNOSTICS.md` for what may and may not be logged: no
/// file names, addresses, keys, or pairing payloads ever reach this file.
fn start_logging(data_directory: &Path) -> Option<tracing_appender::non_blocking::WorkerGuard> {
    let directory = data_directory.join(LOG_DIRECTORY);
    std::fs::create_dir_all(&directory).ok()?;
    let appender = tracing_appender::rolling::Builder::new()
        .rotation(tracing_appender::rolling::Rotation::DAILY)
        .filename_prefix("nearo")
        .filename_suffix("log")
        .max_log_files(LOG_FILES_KEPT)
        .build(&directory)
        .ok()?;
    let (writer, guard) = tracing_appender::non_blocking(appender);

    let filter = EnvFilter::try_from_env(LOG_FILTER_ENV).unwrap_or_else(|_| {
        EnvFilter::new("nearo_runtime=info,nearo_transport=warn,nearo_app_lib=info")
    });
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_timer(UtcTime::rfc_3339())
        .with_ansi(false)
        .with_target(true)
        .with_writer(writer)
        .try_init()
        .ok()?;
    Some(guard)
}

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

    async fn pick_folders(&self) -> Result<Vec<PathBuf>, BridgeError> {
        let (responder, response) = tokio::sync::oneshot::channel();
        self.app.dialog().file().pick_folders(move |selection| {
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
pub fn start(app: &AppHandle) -> Result<(Arc<dyn NearoBridge>, LogGuard), String> {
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

    let log_guard = start_logging(&data_directory);
    info!(version = env!("CARGO_PKG_VERSION"), "Nearo starting");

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

    Ok((runtime, log_guard))
}

/// Held by the shell for the life of the process so the log writer keeps running.
pub type LogGuard = Option<tracing_appender::non_blocking::WorkerGuard>;

/// The name this machine already calls itself, so peers see something recognisable.
fn default_device_name() -> String {
    machine_name()
        .map(|name| name.trim().chars().take(64).collect::<String>())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "Nearo".to_owned())
}

/// macOS keeps the friendly name people actually set in System Settings out of the
/// environment; a GUI launch has no HOSTNAME at all, so ask the system for it.
#[cfg(target_os = "macos")]
fn machine_name() -> Option<String> {
    let output = std::process::Command::new("/usr/sbin/scutil")
        .args(["--get", "ComputerName"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

#[cfg(windows)]
fn machine_name() -> Option<String> {
    std::env::var("COMPUTERNAME").ok()
}

#[cfg(not(any(target_os = "macos", windows)))]
fn machine_name() -> Option<String> {
    std::env::var("HOSTNAME")
        .ok()
        .map(|name| name.trim_end_matches(".local").to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_device_name_is_usable_as_a_setting() {
        let name = default_device_name();

        assert!(!name.is_empty());
        assert_eq!(name, name.trim());
        assert!(name.chars().count() <= 64);
    }

    /// Regression: every macOS device advertised itself as "Nearo" because a GUI
    /// launch has no HOSTNAME and the code only read environment variables.
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_uses_the_name_set_in_system_settings() {
        let expected = std::process::Command::new("/usr/sbin/scutil")
            .args(["--get", "ComputerName"])
            .output()
            .expect("scutil runs on macOS");
        let expected = String::from_utf8(expected.stdout).expect("utf-8 name");
        let expected: String = expected.trim().chars().take(64).collect();

        assert_eq!(default_device_name(), expected);
        assert_ne!(
            default_device_name(),
            "Nearo",
            "the fallback must not be reached"
        );
    }
}
