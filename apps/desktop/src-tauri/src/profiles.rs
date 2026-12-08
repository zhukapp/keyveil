use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

use crate::keychain::TokenStore;

const PROFILES_FILE_NAME: &str = "profiles.json";
const PROFILES_SCHEMA_VERSION: u32 = 1;
const MIN_OPERATOR_TOKEN_LEN: usize = 12;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DesktopServerProfile {
    pub id: String,
    pub name: String,
    pub server_url: String,
    pub last_connected_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ListProfilesResponse {
    pub profiles: Vec<DesktopServerProfile>,
    pub active_profile_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveProfileInput {
    pub id: Option<String>,
    pub name: String,
    pub server_url: String,
    pub token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProfilesFile {
    #[serde(default = "default_schema_version")]
    version: u32,
    #[serde(default)]
    active_profile_id: Option<String>,
    #[serde(default)]
    profiles: Vec<DesktopServerProfile>,
}

fn default_schema_version() -> u32 {
    PROFILES_SCHEMA_VERSION
}

impl Default for ProfilesFile {
    fn default() -> Self {
        Self {
            version: PROFILES_SCHEMA_VERSION,
            active_profile_id: None,
            profiles: Vec::new(),
        }
    }
}

/// Validates and normalizes a Keyveil server base URL.
///
/// Rules:
/// - Scheme must be `http` or `https`.
/// - Must include a valid host.
/// - Must not contain embedded userinfo (`user:pass@host` or `@host`).
/// - Must not include query parameters or fragments.
/// - Strips trailing slashes.
pub fn normalize_and_validate_server_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Server URL is required.".to_string());
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("Server URL must not contain whitespace or control characters.".to_string());
    }

    let parsed = Url::parse(trimmed)
        .map_err(|_| "Invalid Server URL. Use a full http:// or https:// address.".to_string())?;

    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return Err("Server URL must use http:// or https://.".to_string());
    }

    if parsed.host_str().map(str::is_empty).unwrap_or(true) {
        return Err("Server URL must include a valid hostname.".to_string());
    }

    // Reject embedded credentials (including degenerate `http://@host` forms).
    let after_scheme = &trimmed[(scheme.len() + "://".len())..];
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    if !parsed.username().is_empty() || parsed.password().is_some() || authority.contains('@') {
        return Err(
            "Server URL must not include embedded credentials (user:pass@host).".to_string(),
        );
    }

    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("Server URL must not include query parameters or fragments.".to_string());
    }

    let normalized = parsed.as_str().trim_end_matches('/').to_string();
    Ok(normalized)
}

/// Validates a Keyveil operator token.
///
/// Rules:
/// - Hard-rejects agent proxy tokens (`kvp_` and `kvp_honey_`) with a clear error.
/// - Requires `kvo_` prefix and length >= 12 characters.
/// - Rejects embedded whitespace/control characters to prevent header injection.
pub fn validate_operator_token(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Operator token is required.".to_string());
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("Operator token must not contain whitespace or control characters.".to_string());
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("kvp_honey_") {
        return Err(
            "Honeypot agent tokens (kvp_honey_...) cannot be used in Keyveil Desktop. Use an Operator token starting with kvo_."
                .to_string(),
        );
    }
    if lower.starts_with("kvp_") {
        return Err(
            "Agent proxy tokens (kvp_...) cannot be used in Keyveil Desktop. Use an Operator token starting with kvo_."
                .to_string(),
        );
    }

    if !trimmed.starts_with("kvo_") {
        return Err("Invalid operator token: token must start with 'kvo_'.".to_string());
    }
    if trimmed.len() < MIN_OPERATOR_TOKEN_LEN {
        return Err(format!(
            "Invalid operator token: token must be at least {MIN_OPERATOR_TOKEN_LEN} characters long."
        ));
    }

    Ok(trimmed.to_string())
}

fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir)
        .map_err(|err| format!("Failed to create app data directory '{}': {err}", dir.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|err| {
            format!(
                "Failed to set 0700 permissions on '{}': {err}",
                dir.display()
            )
        })?;
    }

    Ok(())
}

fn write_private_file_atomic(path: &Path, contents: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "Profiles file path has no parent directory.".to_string())?;
    ensure_private_dir(parent)?;

    let tmp_name = format!("{}.tmp.{}", PROFILES_FILE_NAME, Uuid::new_v4());
    let tmp_path = parent.join(tmp_name);

    let mut open_opts = OpenOptions::new();
    open_opts.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }

    let mut file = open_opts.open(&tmp_path).map_err(|err| {
        format!(
            "Failed to open temporary profiles file '{}': {err}",
            tmp_path.display()
        )
    })?;

    if let Err(err) = file.write_all(contents).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed to write profiles metadata: {err}"));
    }
    drop(file);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "Failed to set 0600 permissions on profiles file: {err}"
            ));
        }
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "Failed to atomically replace '{}': {err}",
            path.display()
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }

    Ok(())
}

/// Manages non-secret server profile metadata persisted in `app_data_dir/profiles.json`.
/// Tokens are NEVER stored in this struct or written to disk.
pub struct ProfileStore {
    file_path: PathBuf,
    state: Mutex<ProfilesFile>,
}

impl ProfileStore {
    pub fn load(app_data_dir: &Path) -> Result<Self, String> {
        ensure_private_dir(app_data_dir)?;
        let file_path = app_data_dir.join(PROFILES_FILE_NAME);

        let mut loaded = if file_path.exists() {
            let raw = fs::read_to_string(&file_path).map_err(|err| {
                format!(
                    "Failed to read profiles metadata '{}': {err}",
                    file_path.display()
                )
            })?;
            serde_json::from_str::<ProfilesFile>(&raw).map_err(|err| {
                format!(
                    "Failed to parse profiles metadata '{}': {err}",
                    file_path.display()
                )
            })?
        } else {
            ProfilesFile::default()
        };

        // Ensure active_profile_id points to a real profile if set.
        if let Some(ref active_id) = loaded.active_profile_id {
            if !loaded.profiles.iter().any(|p| p.id == *active_id) {
                loaded.active_profile_id = loaded.profiles.first().map(|p| p.id.clone());
            }
        }

        Ok(Self {
            file_path,
            state: Mutex::new(loaded),
        })
    }

    fn persist_locked(&self, data: &ProfilesFile) -> Result<(), String> {
        let json = serde_json::to_string_pretty(data)
            .map_err(|err| format!("Failed to serialize profiles metadata: {err}"))?;
        write_private_file_atomic(&self.file_path, json.as_bytes())
    }

    pub fn list(&self) -> Result<ListProfilesResponse, String> {
        let guard = self
            .state
            .lock()
            .map_err(|_| "Profile store lock poisoned.".to_string())?;
        Ok(ListProfilesResponse {
            profiles: guard.profiles.clone(),
            active_profile_id: guard.active_profile_id.clone(),
        })
    }

    pub fn resolve_profile(&self, profile_id: Option<&str>) -> Result<DesktopServerProfile, String> {
        let guard = self
            .state
            .lock()
            .map_err(|_| "Profile store lock poisoned.".to_string())?;

        let target_id = profile_id
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .or(guard.active_profile_id.as_deref())
            .ok_or_else(|| "No active Keyveil server profile configured.".to_string())?;

        guard
            .profiles
            .iter()
            .find(|p| p.id == target_id)
            .cloned()
            .ok_or_else(|| format!("Server profile '{target_id}' not found."))
    }

    pub fn save_profile(
        &self,
        input: SaveProfileInput,
        token_store: &dyn TokenStore,
    ) -> Result<DesktopServerProfile, String> {
        let name = input.name.trim().to_string();
        if name.is_empty() {
            return Err("Profile name is required.".to_string());
        }
        if name.len() > 120 {
            return Err("Profile name must be 120 characters or fewer.".to_string());
        }

        let server_url = normalize_and_validate_server_url(&input.server_url)?;
        let maybe_token = input
            .token
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty());

        let existing_id = input
            .id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .map(ToOwned::to_owned);

        let mut guard = self
            .state
            .lock()
            .map_err(|_| "Profile store lock poisoned.".to_string())?;

        match existing_id {
            None => {
                let raw_token = maybe_token.ok_or_else(|| {
                    "An operator token (kvo_...) is required when adding a new server profile."
                        .to_string()
                })?;
                let validated_token = validate_operator_token(raw_token)?;
                let id = Uuid::new_v4().to_string();

                // Save to OS Keychain BEFORE writing non-secret metadata.
                token_store.set_token(&id, &validated_token)?;

                let profile = DesktopServerProfile {
                    id: id.clone(),
                    name,
                    server_url,
                    last_connected_at: None,
                };

                let mut next = guard.clone();
                next.profiles.push(profile.clone());
                next.active_profile_id = Some(id.clone());

                if let Err(err) = self.persist_locked(&next) {
                    // Roll back Keychain item if metadata persistence fails.
                    let _ = token_store.delete_token(&id);
                    return Err(err);
                }

                *guard = next;
                Ok(profile)
            }
            Some(id) => {
                let idx = guard
                    .profiles
                    .iter()
                    .position(|p| p.id == id)
                    .ok_or_else(|| format!("Server profile '{id}' not found."))?;

                let validated_new_token = match maybe_token {
                    Some(raw_token) => Some(validate_operator_token(raw_token)?),
                    None => None,
                };

                if let Some(ref new_token) = validated_new_token {
                    token_store.set_token(&id, new_token)?;
                }

                let mut next = guard.clone();
                let url_changed = next.profiles[idx].server_url != server_url;
                next.profiles[idx].name = name;
                next.profiles[idx].server_url = server_url;
                if url_changed {
                    next.profiles[idx].last_connected_at = None;
                }
                next.active_profile_id = Some(id.clone());

                self.persist_locked(&next)?;
                let updated = next.profiles[idx].clone();
                *guard = next;
                Ok(updated)
            }
        }
    }

    pub fn delete_profile(&self, id: &str, token_store: &dyn TokenStore) -> Result<(), String> {
        let trimmed_id = id.trim();
        if trimmed_id.is_empty() {
            return Err("Profile ID is required.".to_string());
        }

        let mut guard = self
            .state
            .lock()
            .map_err(|_| "Profile store lock poisoned.".to_string())?;

        // Remove Keychain credential (ignoring NotFound).
        token_store.delete_token(trimmed_id)?;

        let mut next = guard.clone();
        next.profiles.retain(|p| p.id != trimmed_id);

        if next.active_profile_id.as_deref() == Some(trimmed_id) {
            next.active_profile_id = next.profiles.first().map(|p| p.id.clone());
        }

        self.persist_locked(&next)?;
        *guard = next;
        Ok(())
    }

    pub fn set_active_profile(&self, id: &str) -> Result<(), String> {
        let trimmed_id = id.trim();
        if trimmed_id.is_empty() {
            return Err("Profile ID is required.".to_string());
        }

        let mut guard = self
            .state
            .lock()
            .map_err(|_| "Profile store lock poisoned.".to_string())?;

        if !guard.profiles.iter().any(|p| p.id == trimmed_id) {
            return Err(format!("Server profile '{trimmed_id}' not found."));
        }

        let mut next = guard.clone();
        next.active_profile_id = Some(trimmed_id.to_string());
        self.persist_locked(&next)?;
        *guard = next;
        Ok(())
    }

    pub fn touch_last_connected(&self, id: &str) -> Result<(), String> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| "Profile store lock poisoned.".to_string())?;

        let Some(idx) = guard.profiles.iter().position(|p| p.id == id) else {
            return Ok(());
        };

        let mut next = guard.clone();
        next.profiles[idx].last_connected_at = Some(Utc::now().to_rfc3339());
        self.persist_locked(&next)?;
        *guard = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keychain::InMemoryTokenStore;

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("keyveil-desktop-test-{}", Uuid::new_v4()));
            Self { path }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn url_validation_normalizes_and_rejects_unsafe_inputs() {
        assert_eq!(
            normalize_and_validate_server_url("  http://localhost:4040///  ").unwrap(),
            "http://localhost:4040"
        );
        assert_eq!(
            normalize_and_validate_server_url("https://vault.example.com/keyveil/").unwrap(),
            "https://vault.example.com/keyveil"
        );

        assert!(normalize_and_validate_server_url("").is_err());
        assert!(normalize_and_validate_server_url("ftp://vault.example.com").is_err());
        assert!(normalize_and_validate_server_url("javascript:alert(1)").is_err());
        assert!(normalize_and_validate_server_url("http://user:pass@localhost:4040").is_err());
        assert!(normalize_and_validate_server_url("https://admin@vault.example.com").is_err());
        assert!(normalize_and_validate_server_url("https://@vault.example.com").is_err());
        assert!(normalize_and_validate_server_url("https://vault.example.com?a=1").is_err());
        assert!(normalize_and_validate_server_url("https://vault.example.com#frag").is_err());
    }

    #[test]
    fn token_validation_enforces_kvo_and_hard_rejects_agent_tokens() {
        assert_eq!(
            validate_operator_token("  kvo_1234567890abcdef  ").unwrap(),
            "kvo_1234567890abcdef"
        );

        let kvp_err = validate_operator_token("kvp_1234567890abcdef").unwrap_err();
        assert!(kvp_err.contains("kvp_"));

        let honey_err = validate_operator_token("kvp_honey_1234567890").unwrap_err();
        assert!(honey_err.contains("kvp_honey_"));

        assert!(validate_operator_token("kvo_short").is_err());
        assert!(validate_operator_token("secret_1234567890").is_err());
        assert!(validate_operator_token("kvo_1234\r\n5678").is_err());
        assert!(validate_operator_token("").is_err());
    }

    #[test]
    fn save_edit_delete_profile_never_writes_tokens_to_disk_and_sets_unix_perms() {
        let tmp = TempDirGuard::new();
        let store = ProfileStore::load(&tmp.path).expect("load should succeed");
        let tokens = InMemoryTokenStore::new();

        // Create fails without token
        assert!(store
            .save_profile(
                SaveProfileInput {
                    id: None,
                    name: "Local Dev".to_string(),
                    server_url: "http://localhost:4040/".to_string(),
                    token: None,
                },
                &tokens,
            )
            .is_err());

        // Create succeeds with valid kvo_ token
        let token_1 = "kvo_live_supersecret_token_alpha";
        let created = store
            .save_profile(
                SaveProfileInput {
                    id: None,
                    name: "Local Dev".to_string(),
                    server_url: "http://localhost:4040///".to_string(),
                    token: Some(token_1.to_string()),
                },
                &tokens,
            )
            .expect("create should succeed");

        assert_eq!(created.server_url, "http://localhost:4040");
        assert_eq!(created.last_connected_at, None);
        assert_eq!(tokens.get_token(&created.id).unwrap(), token_1);

        // Verify profiles.json never contains the token and has strict perms
        let profiles_json_path = tmp.path.join(PROFILES_FILE_NAME);
        let raw_json = fs::read_to_string(&profiles_json_path).expect("profiles.json must exist");
        assert!(!raw_json.contains(token_1));
        assert!(!raw_json.contains("kvo_"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&tmp.path).unwrap().permissions().mode() & 0o777;
            let file_mode = fs::metadata(&profiles_json_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }

        // Touch lastConnectedAt
        store
            .touch_last_connected(&created.id)
            .expect("touch should succeed");
        let listed = store.list().unwrap();
        assert_eq!(listed.active_profile_id.as_deref(), Some(created.id.as_str()));
        assert!(listed.profiles[0].last_connected_at.is_some());

        // Edit without token keeps existing Keychain token and preserves lastConnectedAt if URL unchanged
        let edited = store
            .save_profile(
                SaveProfileInput {
                    id: Some(created.id.clone()),
                    name: "Local Dev Primary".to_string(),
                    server_url: "http://localhost:4040".to_string(),
                    token: Some("   ".to_string()),
                },
                &tokens,
            )
            .expect("edit without token should succeed");
        assert_eq!(edited.name, "Local Dev Primary");
        assert!(edited.last_connected_at.is_some());
        assert_eq!(tokens.get_token(&created.id).unwrap(), token_1);

        // Edit with new token rotates Keychain token
        let token_2 = "kvo_live_rotated_token_beta";
        store
            .save_profile(
                SaveProfileInput {
                    id: Some(created.id.clone()),
                    name: "Local Dev Primary".to_string(),
                    server_url: "http://127.0.0.1:4040".to_string(),
                    token: Some(token_2.to_string()),
                },
                &tokens,
            )
            .expect("edit with new token should succeed");
        assert_eq!(tokens.get_token(&created.id).unwrap(), token_2);

        // Add second profile, switch active, then delete active profile
        let second = store
            .save_profile(
                SaveProfileInput {
                    id: None,
                    name: "Production".to_string(),
                    server_url: "https://vault.example.com".to_string(),
                    token: Some("kvo_prod_token_999999".to_string()),
                },
                &tokens,
            )
            .expect("second create should succeed");
        assert_eq!(
            store.list().unwrap().active_profile_id.as_deref(),
            Some(second.id.as_str())
        );

        store
            .set_active_profile(&created.id)
            .expect("set_active_profile should succeed");
        assert!(store.set_active_profile("nonexistent-id").is_err());

        // Reload from disk to verify persistence
        let reloaded = ProfileStore::load(&tmp.path).expect("reload should succeed");
        assert_eq!(reloaded.list().unwrap().profiles.len(), 2);
        assert_eq!(
            reloaded.list().unwrap().active_profile_id.as_deref(),
            Some(created.id.as_str())
        );

        // Delete active profile -> active falls back to remaining profile, Keychain entry cleared
        reloaded
            .delete_profile(&created.id, &tokens)
            .expect("delete should succeed");
        assert!(tokens.get_token(&created.id).is_err());
        let after_delete = reloaded.list().unwrap();
        assert_eq!(after_delete.profiles.len(), 1);
        assert_eq!(
            after_delete.active_profile_id.as_deref(),
            Some(second.id.as_str())
        );
    }
}
