pub mod http_bridge;
pub mod keychain;
pub mod profiles;
pub mod tray;

use std::sync::Arc;

use serde::Serialize;
use tauri::{AppHandle, Manager, State};

use crate::http_bridge::{
    HttpBridge, KeyveilRequestInput, KeyveilRequestResponse, TestConnectionInput,
    TestConnectionResponse,
};
use crate::keychain::{OsKeychainStore, TokenStore};
use crate::profiles::{
    DesktopServerProfile, ListProfilesResponse, ProfileStore, SaveProfileInput,
};
use crate::tray::{apply_tray_status, setup_tray, TrayState, UpdateTrayStatusInput};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OkResponse {
    pub ok: bool,
}

pub struct AppState {
    pub profiles: ProfileStore,
    pub token_store: Arc<dyn TokenStore>,
    pub http_bridge: HttpBridge,
}

#[tauri::command]
async fn list_profiles(state: State<'_, AppState>) -> Result<ListProfilesResponse, String> {
    state.profiles.list()
}

#[tauri::command]
async fn save_profile(
    input: SaveProfileInput,
    state: State<'_, AppState>,
) -> Result<DesktopServerProfile, String> {
    state
        .profiles
        .save_profile(input, state.token_store.as_ref())
}

#[tauri::command]
async fn delete_profile(id: String, state: State<'_, AppState>) -> Result<OkResponse, String> {
    state
        .profiles
        .delete_profile(&id, state.token_store.as_ref())?;
    Ok(OkResponse { ok: true })
}

#[tauri::command]
async fn set_active_profile(id: String, state: State<'_, AppState>) -> Result<OkResponse, String> {
    state.profiles.set_active_profile(&id)?;
    Ok(OkResponse { ok: true })
}

#[tauri::command]
async fn test_connection(
    input: TestConnectionInput,
    state: State<'_, AppState>,
) -> Result<TestConnectionResponse, String> {
    state
        .http_bridge
        .test_connection(input, state.token_store.as_ref())
        .await
}

#[tauri::command]
async fn keyveil_request(
    input: KeyveilRequestInput,
    state: State<'_, AppState>,
) -> Result<KeyveilRequestResponse, String> {
    state
        .http_bridge
        .keyveil_request(input, &state.profiles, state.token_store.as_ref())
        .await
}

#[tauri::command]
async fn update_tray_status(
    input: UpdateTrayStatusInput,
    app: AppHandle,
    tray_state: State<'_, TrayState>,
) -> Result<OkResponse, String> {
    apply_tray_status(&app, &tray_state, &input)?;
    Ok(OkResponse { ok: true })
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let app_data_dir = app.path().app_data_dir()?;
            let profiles = ProfileStore::load(&app_data_dir)
                .map_err(std::io::Error::other)?;
            let http_bridge = HttpBridge::new().map_err(std::io::Error::other)?;
            let token_store: Arc<dyn TokenStore> = Arc::new(OsKeychainStore::new());

            app.manage(AppState {
                profiles,
                token_store,
                http_bridge,
            });

            let tray_state = setup_tray(app)?;
            app.manage(tray_state);

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            list_profiles,
            save_profile,
            delete_profile,
            set_active_profile,
            test_connection,
            keyveil_request,
            update_tray_status,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Keyveil Desktop");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipc_wire_contract_uses_exact_camel_case_keys() {
        let listed = ListProfilesResponse {
            profiles: vec![DesktopServerProfile {
                id: "p1".to_string(),
                name: "Local".to_string(),
                server_url: "http://localhost:4040".to_string(),
                last_connected_at: Some("2026-01-01T00:00:00Z".to_string()),
            }],
            active_profile_id: Some("p1".to_string()),
        };
        let v = serde_json::to_value(&listed).unwrap();
        assert_eq!(v["activeProfileId"], "p1");
        assert_eq!(v["profiles"][0]["serverUrl"], "http://localhost:4040");
        assert_eq!(v["profiles"][0]["lastConnectedAt"], "2026-01-01T00:00:00Z");
        assert!(v["profiles"][0].get("token").is_none());

        let save_in: SaveProfileInput = serde_json::from_value(serde_json::json!({
            "id": null,
            "name": "Prod",
            "serverUrl": "https://vault.example.com",
            "token": "kvo_1234567890"
        }))
        .unwrap();
        assert_eq!(save_in.server_url, "https://vault.example.com");

        let test_in: TestConnectionInput = serde_json::from_value(serde_json::json!({
            "serverUrl": "https://vault.example.com",
            "token": null,
            "profileId": "p1"
        }))
        .unwrap();
        assert_eq!(test_in.profile_id.as_deref(), Some("p1"));

        let req_in: KeyveilRequestInput = serde_json::from_value(serde_json::json!({
            "profileId": "p1",
            "method": "POST",
            "path": "/api/v1/secrets",
            "body": "{}",
            "contentType": "application/json"
        }))
        .unwrap();
        assert_eq!(req_in.content_type.as_deref(), Some("application/json"));

        let req_out = serde_json::to_value(KeyveilRequestResponse {
            status: 200,
            ok: true,
            content_type: "application/json".to_string(),
            body_text: "{}".to_string(),
        })
        .unwrap();
        assert_eq!(req_out["contentType"], "application/json");
        assert_eq!(req_out["bodyText"], "{}");

        let tray_in: UpdateTrayStatusInput = serde_json::from_value(serde_json::json!({
            "connected": true,
            "serverName": "Prod",
            "killSwitch": false,
            "pendingApprovals": 2
        }))
        .unwrap();
        assert_eq!(tray_in.server_name.as_deref(), Some("Prod"));
        assert_eq!(tray_in.pending_approvals, 2);
    }
}

