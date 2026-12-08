use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

pub const KEYCHAIN_SERVICE: &str = "com.zhuk.keyveil.desktop";

/// Abstraction over OS secret storage so profiles and HTTP bridge logic can be
/// unit-tested cleanly without touching the host OS Keychain.
pub trait TokenStore: Send + Sync {
    fn get_token(&self, profile_id: &str) -> Result<String, String>;
    fn set_token(&self, profile_id: &str, token: &str) -> Result<(), String>;
    fn delete_token(&self, profile_id: &str) -> Result<(), String>;
}

/// Production token store backed by the native OS Keychain
/// (macOS Keychain, Windows Credential Manager, or Linux Secret Service).
pub struct OsKeychainStore {
    service: String,
}

impl OsKeychainStore {
    pub fn new() -> Self {
        Self {
            service: KEYCHAIN_SERVICE.to_string(),
        }
    }

    pub fn with_service(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    fn entry(&self, profile_id: &str) -> Result<keyring::Entry, String> {
        let trimmed = profile_id.trim();
        if trimmed.is_empty() {
            return Err("Profile ID must not be empty when accessing OS Keychain.".to_string());
        }
        keyring::Entry::new(&self.service, trimmed)
            .map_err(|err| format!("Failed to initialize OS Keychain entry: {err}"))
    }
}

impl Default for OsKeychainStore {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for OsKeychainStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OsKeychainStore")
            .field("service", &self.service)
            .finish()
    }
}

impl TokenStore for OsKeychainStore {
    fn get_token(&self, profile_id: &str) -> Result<String, String> {
        let entry = self.entry(profile_id)?;
        match entry.get_password() {
            Ok(token) if !token.is_empty() => Ok(token),
            Ok(_) | Err(keyring::Error::NoEntry) => Err(
                "Operator token not found in OS Keychain for this profile. Edit the server profile to re-enter your kvo_ token."
                    .to_string(),
            ),
            Err(err) => Err(format!("Failed to read operator token from OS Keychain: {err}")),
        }
    }

    fn set_token(&self, profile_id: &str, token: &str) -> Result<(), String> {
        let entry = self.entry(profile_id)?;
        entry
            .set_password(token)
            .map_err(|err| format!("Failed to save operator token to OS Keychain: {err}"))
    }

    fn delete_token(&self, profile_id: &str) -> Result<(), String> {
        let entry = self.entry(profile_id)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(format!(
                "Failed to remove operator token from OS Keychain: {err}"
            )),
        }
    }
}

/// In-memory TokenStore implementation for deterministic unit tests.
#[derive(Default)]
pub struct InMemoryTokenStore {
    tokens: Mutex<HashMap<String, String>>,
}

impl InMemoryTokenStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl fmt::Debug for InMemoryTokenStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.tokens.lock().map(|m| m.len()).unwrap_or(0);
        f.debug_struct("InMemoryTokenStore")
            .field("stored_entries", &count)
            .finish()
    }
}

impl TokenStore for InMemoryTokenStore {
    fn get_token(&self, profile_id: &str) -> Result<String, String> {
        let guard = self
            .tokens
            .lock()
            .map_err(|_| "In-memory token store lock poisoned.".to_string())?;
        guard.get(profile_id).cloned().ok_or_else(|| {
            "Operator token not found in OS Keychain for this profile. Edit the server profile to re-enter your kvo_ token."
                .to_string()
        })
    }

    fn set_token(&self, profile_id: &str, token: &str) -> Result<(), String> {
        if profile_id.trim().is_empty() {
            return Err("Profile ID must not be empty.".to_string());
        }
        let mut guard = self
            .tokens
            .lock()
            .map_err(|_| "In-memory token store lock poisoned.".to_string())?;
        guard.insert(profile_id.to_string(), token.to_string());
        Ok(())
    }

    fn delete_token(&self, profile_id: &str) -> Result<(), String> {
        let mut guard = self
            .tokens
            .lock()
            .map_err(|_| "In-memory token store lock poisoned.".to_string())?;
        guard.remove(profile_id);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_memory_store_roundtrip_and_idempotent_delete() {
        let store = InMemoryTokenStore::new();
        assert!(store.get_token("prof-1").is_err());

        store
            .set_token("prof-1", "kvo_test_secret_token_12345")
            .expect("set_token should succeed");
        assert_eq!(
            store.get_token("prof-1").expect("get_token should succeed"),
            "kvo_test_secret_token_12345"
        );

        // Debug representation must never leak raw token values
        let debug_str = format!("{store:?}");
        assert!(!debug_str.contains("kvo_test_secret_token_12345"));

        store
            .delete_token("prof-1")
            .expect("first delete should succeed");
        assert!(store.get_token("prof-1").is_err());

        // Deleting a missing item must succeed cleanly
        store
            .delete_token("prof-1")
            .expect("second delete should ignore NotFound");
    }
}
