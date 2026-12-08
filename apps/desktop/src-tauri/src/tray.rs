use serde::Deserialize;
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{App, AppHandle, Emitter, Manager, Runtime};

pub const TRAY_ID: &str = "keyveil-tray";
pub const EVENT_TOGGLE_KILL_SWITCH: &str = "keyveil://toggle-kill-switch";

const MENU_ID_STATUS: &str = "tray_status";
const MENU_ID_APPROVALS: &str = "tray_approvals";
const MENU_ID_OPEN: &str = "tray_open_console";
const MENU_ID_KILL_SWITCH: &str = "tray_toggle_kill_switch";
const MENU_ID_QUIT: &str = "tray_quit";

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateTrayStatusInput {
    pub connected: bool,
    pub server_name: Option<String>,
    pub kill_switch: bool,
    pub pending_approvals: u32,
}

pub struct TrayState<R: Runtime = tauri::Wry> {
    pub tray_id: String,
    pub status_item: MenuItem<R>,
    pub approvals_item: MenuItem<R>,
    pub kill_switch_item: MenuItem<R>,
}

pub fn format_status_label(input: &UpdateTrayStatusInput) -> String {
    let server = input
        .server_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if !input.connected {
        return "Status: Disconnected".to_string();
    }
    if input.kill_switch {
        return match server {
            Some(name) => format!("Status: KILL SWITCH ACTIVE ({name})"),
            None => "Status: KILL SWITCH ACTIVE".to_string(),
        };
    }
    match server {
        Some(name) => format!("Status: Connected — {name}"),
        None => "Status: Connected".to_string(),
    }
}

pub fn format_approvals_label(input: &UpdateTrayStatusInput) -> String {
    if !input.connected {
        return "Pending Approvals: —".to_string();
    }
    match input.pending_approvals {
        0 => "Pending Approvals: 0".to_string(),
        1 => "Pending Approvals: 1 awaiting review".to_string(),
        n => format!("Pending Approvals: {n} awaiting review"),
    }
}

pub fn format_kill_switch_label(input: &UpdateTrayStatusInput) -> String {
    if input.kill_switch {
        "Disable Emergency Kill Switch...".to_string()
    } else {
        "Activate Emergency Kill Switch...".to_string()
    }
}

pub fn format_tooltip(input: &UpdateTrayStatusInput) -> String {
    let server = input
        .server_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if !input.connected {
        return "Keyveil — Disconnected".to_string();
    }
    if input.kill_switch {
        return match server {
            Some(name) => format!("Keyveil ({name}) — KILL SWITCH ACTIVE"),
            None => "Keyveil — KILL SWITCH ACTIVE".to_string(),
        };
    }
    if input.pending_approvals > 0 {
        let suffix = if input.pending_approvals == 1 { "" } else { "s" };
        return match server {
            Some(name) => format!(
                "Keyveil ({name}) — {} pending approval{suffix}",
                input.pending_approvals
            ),
            None => format!(
                "Keyveil — {} pending approval{suffix}",
                input.pending_approvals
            ),
        };
    }
    match server {
        Some(name) => format!("Keyveil ({name}) — Connected"),
        None => "Keyveil — Connected".to_string(),
    }
}

fn focus_main_window<R: Runtime>(app: &AppHandle<R>) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

pub fn setup_tray<R: Runtime>(app: &App<R>) -> Result<TrayState<R>, Box<dyn std::error::Error>> {
    let status_item = MenuItem::with_id(
        app,
        MENU_ID_STATUS,
        "Status: Disconnected",
        false,
        None::<&str>,
    )?;
    let approvals_item = MenuItem::with_id(
        app,
        MENU_ID_APPROVALS,
        "Pending Approvals: —",
        false,
        None::<&str>,
    )?;
    let sep_top = PredefinedMenuItem::separator(app)?;
    let open_item = MenuItem::with_id(
        app,
        MENU_ID_OPEN,
        "Open Keyveil Console",
        true,
        None::<&str>,
    )?;
    let kill_switch_item = MenuItem::with_id(
        app,
        MENU_ID_KILL_SWITCH,
        "Activate Emergency Kill Switch...",
        false,
        None::<&str>,
    )?;
    let sep_bottom = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, MENU_ID_QUIT, "Quit Keyveil", true, None::<&str>)?;

    let menu = Menu::with_items(
        app,
        &[
            &status_item,
            &approvals_item,
            &sep_top,
            &open_item,
            &kill_switch_item,
            &sep_bottom,
            &quit_item,
        ],
    )?;

    let tray_icon = Image::from_bytes(include_bytes!("../icons/tray-icon.png"))?;

    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .tooltip("Keyveil — Disconnected")
        .menu(&menu)
        .show_menu_on_left_click(true)
        .on_menu_event(|app_handle, event| match event.id.as_ref() {
            MENU_ID_OPEN => {
                focus_main_window(app_handle);
            }
            MENU_ID_KILL_SWITCH => {
                focus_main_window(app_handle);
                let _ = app_handle.emit(EVENT_TOGGLE_KILL_SWITCH, ());
            }
            MENU_ID_QUIT => {
                app_handle.exit(0);
            }
            _ => {}
        });

    #[cfg(target_os = "macos")]
    {
        builder = builder.icon_templated(tray_icon);
    }
    #[cfg(not(target_os = "macos"))]
    {
        builder = builder.icon(tray_icon);
    }

    builder.build(app)?;

    Ok(TrayState {
        tray_id: TRAY_ID.to_string(),
        status_item,
        approvals_item,
        kill_switch_item,
    })
}

pub fn apply_tray_status<R: Runtime>(
    app: &AppHandle<R>,
    tray_state: &TrayState<R>,
    input: &UpdateTrayStatusInput,
) -> Result<(), String> {
    let status_text = format_status_label(input);
    let approvals_text = format_approvals_label(input);
    let kill_switch_text = format_kill_switch_label(input);
    let tooltip_text = format_tooltip(input);

    tray_state
        .status_item
        .set_text(&status_text)
        .map_err(|err| format!("Failed to update tray status item: {err}"))?;
    tray_state
        .approvals_item
        .set_text(&approvals_text)
        .map_err(|err| format!("Failed to update tray approvals item: {err}"))?;
    tray_state
        .kill_switch_item
        .set_text(&kill_switch_text)
        .map_err(|err| format!("Failed to update tray kill switch item: {err}"))?;
    tray_state
        .kill_switch_item
        .set_enabled(input.connected)
        .map_err(|err| format!("Failed to update tray kill switch enabled state: {err}"))?;

    if let Some(tray) = app.tray_by_id(&tray_state.tray_id) {
        tray.set_tooltip(Some(tooltip_text.as_str()))
            .map_err(|err| format!("Failed to update tray tooltip: {err}"))?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_label_formatting_covers_disconnected_connected_approvals_and_kill_switch() {
        let disconnected = UpdateTrayStatusInput {
            connected: false,
            server_name: Some("Prod".to_string()),
            kill_switch: false,
            pending_approvals: 3,
        };
        assert_eq!(format_status_label(&disconnected), "Status: Disconnected");
        assert_eq!(format_approvals_label(&disconnected), "Pending Approvals: —");
        assert_eq!(format_tooltip(&disconnected), "Keyveil — Disconnected");

        let connected = UpdateTrayStatusInput {
            connected: true,
            server_name: Some("Production".to_string()),
            kill_switch: false,
            pending_approvals: 2,
        };
        assert_eq!(
            format_status_label(&connected),
            "Status: Connected — Production"
        );
        assert_eq!(
            format_approvals_label(&connected),
            "Pending Approvals: 2 awaiting review"
        );
        assert_eq!(
            format_kill_switch_label(&connected),
            "Activate Emergency Kill Switch..."
        );
        assert_eq!(
            format_tooltip(&connected),
            "Keyveil (Production) — 2 pending approvals"
        );

        let killed = UpdateTrayStatusInput {
            connected: true,
            server_name: Some("Production".to_string()),
            kill_switch: true,
            pending_approvals: 1,
        };
        assert_eq!(
            format_status_label(&killed),
            "Status: KILL SWITCH ACTIVE (Production)"
        );
        assert_eq!(
            format_approvals_label(&killed),
            "Pending Approvals: 1 awaiting review"
        );
        assert_eq!(
            format_kill_switch_label(&killed),
            "Disable Emergency Kill Switch..."
        );
        assert_eq!(
            format_tooltip(&killed),
            "Keyveil (Production) — KILL SWITCH ACTIVE"
        );
    }
}
