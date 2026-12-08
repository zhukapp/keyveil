use std::time::Duration;

use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use reqwest::{redirect, Client, Method};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::keychain::TokenStore;
use crate::profiles::{
    normalize_and_validate_server_url, validate_operator_token, ProfileStore,
};

const USER_AGENT: &str = concat!("KeyveilDesktop/", env!("CARGO_PKG_VERSION"));
const TEST_CONNECTION_TIMEOUT_SECS: u64 = 15;
const API_REQUEST_TIMEOUT_SECS: u64 = 30;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TestConnectionInput {
    pub server_url: String,
    pub token: Option<String>,
    pub profile_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TestConnectionResponse {
    pub ok: bool,
    pub status: u16,
    pub body_text: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyveilRequestInput {
    pub profile_id: Option<String>,
    pub method: String,
    pub path: String,
    pub body: Option<String>,
    pub content_type: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct KeyveilRequestResponse {
    pub status: u16,
    pub ok: bool,
    pub content_type: String,
    pub body_text: String,
}

/// Safely joins a normalized Keyveil server base URL with a relative request path.
/// Prevents host overrides (`//evil.com`, `/\evil.com`) and control character injection.
pub fn join_server_path(normalized_server_url: &str, path: &str) -> Result<Url, String> {
    if !path.starts_with('/') {
        return Err("Request path must start with '/'.".to_string());
    }
    if path.starts_with("//") {
        return Err("Request path must not start with '//'.".to_string());
    }
    if path.contains('\\') || path.chars().any(|c| c.is_control()) {
        return Err("Request path contains invalid characters.".to_string());
    }

    let base_str = normalize_and_validate_server_url(normalized_server_url)?;
    let base = Url::parse(&base_str)
        .map_err(|_| "Invalid base server URL configured on profile.".to_string())?;

    let combined = format!("{base_str}{path}");
    let joined = Url::parse(&combined)
        .map_err(|_| format!("Invalid request path '{path}'."))?;

    // Guarantee target origin cannot diverge from the validated profile server URL.
    if joined.scheme() != base.scheme()
        || joined.host_str() != base.host_str()
        || joined.port_or_known_default() != base.port_or_known_default()
        || !joined.username().is_empty()
        || joined.password().is_some()
    {
        return Err("Request path attempted to override the target server origin.".to_string());
    }

    Ok(joined)
}

fn parse_allowed_method(raw: &str) -> Result<Method, String> {
    let upper = raw.trim().to_ascii_uppercase();
    match upper.as_str() {
        "GET" => Ok(Method::GET),
        "POST" => Ok(Method::POST),
        "PUT" => Ok(Method::PUT),
        "PATCH" => Ok(Method::PATCH),
        "DELETE" => Ok(Method::DELETE),
        "HEAD" => Ok(Method::HEAD),
        "OPTIONS" => Ok(Method::OPTIONS),
        _ => Err(format!("Unsupported HTTP method '{raw}'.")),
    }
}

fn format_transport_error(err: &reqwest::Error, server_url: &str) -> String {
    if err.is_timeout() {
        return format!("Connection to {server_url} timed out. Check that the Keyveil server is reachable.");
    }
    if err.is_connect() {
        return format!("Could not connect to {server_url}. Verify the server is running and the URL is correct.");
    }
    format!("Network request to {server_url} failed: {err}")
}

/// Zero-CORS native HTTP bridge that reads `kvo_...` operator tokens directly
/// from the OS Keychain and attaches `Authorization: Bearer` headers in Rust.
pub struct HttpBridge {
    test_client: Client,
    api_client: Client,
}

impl HttpBridge {
    pub fn new() -> Result<Self, String> {
        let test_client = Client::builder()
            .redirect(redirect::Policy::none())
            .timeout(Duration::from_secs(TEST_CONNECTION_TIMEOUT_SECS))
            .user_agent(USER_AGENT)
            .build()
            .map_err(|err| format!("Failed to initialize HTTP test client: {err}"))?;

        let api_client = Client::builder()
            .redirect(redirect::Policy::none())
            .timeout(Duration::from_secs(API_REQUEST_TIMEOUT_SECS))
            .user_agent(USER_AGENT)
            .build()
            .map_err(|err| format!("Failed to initialize HTTP bridge client: {err}"))?;

        Ok(Self {
            test_client,
            api_client,
        })
    }

    pub async fn test_connection(
        &self,
        input: TestConnectionInput,
        token_store: &dyn TokenStore,
    ) -> Result<TestConnectionResponse, String> {
        let normalized_url = normalize_and_validate_server_url(&input.server_url)?;

        let explicit_token = input
            .token
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty());

        let token = if let Some(raw_token) = explicit_token {
            validate_operator_token(raw_token)?
        } else if let Some(pid) = input
            .profile_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
        {
            let stored = token_store.get_token(pid)?;
            validate_operator_token(&stored)?
        } else {
            return Err(
                "Provide an operator token (kvo_...) or an existing profile to test connection."
                    .to_string(),
            );
        };

        let target_url = join_server_path(&normalized_url, "/api/v1/auth/status")?;

        let response = self
            .test_client
            .get(target_url)
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .header(ACCEPT, "application/json")
            .send()
            .await
            .map_err(|err| format_transport_error(&err, &normalized_url))?;

        let status = response.status().as_u16();
        let ok = response.status().is_success();
        let body_text = response
            .text()
            .await
            .map_err(|err| format!("Failed to read response body from {normalized_url}: {err}"))?;

        Ok(TestConnectionResponse {
            ok,
            status,
            body_text,
        })
    }

    pub async fn keyveil_request(
        &self,
        input: KeyveilRequestInput,
        profiles: &ProfileStore,
        token_store: &dyn TokenStore,
    ) -> Result<KeyveilRequestResponse, String> {
        let method = parse_allowed_method(&input.method)?;
        let profile = profiles.resolve_profile(input.profile_id.as_deref())?;
        let target_url = join_server_path(&profile.server_url, &input.path)?;

        let raw_token = token_store.get_token(&profile.id)?;
        let token = validate_operator_token(&raw_token)?;

        let mut req = self
            .api_client
            .request(method, target_url)
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .header(ACCEPT, "application/json, text/plain, */*");

        let explicit_ct = input
            .content_type
            .as_deref()
            .map(str::trim)
            .filter(|ct| !ct.is_empty());

        if let Some(ct) = explicit_ct {
            if ct.chars().any(|c| c.is_control()) {
                return Err("Invalid Content-Type header.".to_string());
            }
            req = req.header(CONTENT_TYPE, ct);
        } else if input.body.is_some() {
            req = req.header(CONTENT_TYPE, "application/json");
        }

        if let Some(body) = input.body {
            req = req.body(body);
        }

        let response = req
            .send()
            .await
            .map_err(|err| format_transport_error(&err, &profile.server_url))?;

        let status = response.status().as_u16();
        let ok = response.status().is_success();
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let body_text = response.text().await.map_err(|err| {
            format!(
                "Failed to read response body from {}: {err}",
                profile.server_url
            )
        })?;

        if ok {
            let _ = profiles.touch_last_connected(&profile.id);
        }

        Ok(KeyveilRequestResponse {
            status,
            ok,
            content_type,
            body_text,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    use crate::keychain::InMemoryTokenStore;
    use crate::profiles::SaveProfileInput;
    use uuid::Uuid;

    struct TempDirGuard {
        path: std::path::PathBuf,
    }

    impl TempDirGuard {
        fn new() -> Self {
            Self {
                path: std::env::temp_dir().join(format!("keyveil-http-test-{}", Uuid::new_v4())),
            }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn spawn_one_shot_server(
        response: &'static str,
    ) -> (String, thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept connection");
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let received = String::from_utf8_lossy(&buf[..n]).to_string();
            stream.write_all(response.as_bytes()).expect("write response");
            stream.flush().ok();
            received
        });
        (format!("http://127.0.0.1:{}", addr.port()), handle)
    }

    #[test]
    fn join_server_path_blocks_host_overrides_and_allows_valid_paths() {
        let u = join_server_path("http://localhost:4040", "/api/v1/secrets?env=prod").unwrap();
        assert_eq!(u.as_str(), "http://localhost:4040/api/v1/secrets?env=prod");

        let sub = join_server_path("https://vault.example.com/keyveil/", "/api/v1/health").unwrap();
        assert_eq!(sub.as_str(), "https://vault.example.com/keyveil/api/v1/health");

        assert!(join_server_path("http://localhost:4040", "//evil.com/leak").is_err());
        assert!(join_server_path("http://localhost:4040", "/\\evil.com/leak").is_err());
        assert!(join_server_path("http://localhost:4040", "api/v1/secrets").is_err());
        assert!(join_server_path("http://localhost:4040", "/api/v1\r\nX-Injected: 1").is_err());
        assert!(join_server_path("http://localhost:4040", "").is_err());
    }

    #[test]
    fn test_connection_attaches_bearer_token_and_rejects_kvp_tokens() {
        let bridge = HttpBridge::new().expect("bridge init");
        let tokens = InMemoryTokenStore::new();

        // Must reject kvp_ agent token before touching network
        let err = tauri::async_runtime::block_on(bridge.test_connection(
            TestConnectionInput {
                server_url: "http://127.0.0.1:1".to_string(),
                token: Some("kvp_agent_token_123456".to_string()),
                profile_id: None,
            },
            &tokens,
        ))
        .unwrap_err();
        assert!(err.contains("kvp_"));

        // Explicit kvo_ token test against loopback server
        let http_resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 27\r\nConnection: close\r\n\r\n{\"authenticated\":true,\"ok\":1}";
        let (server_url, handle) = spawn_one_shot_server(http_resp);

        let res = tauri::async_runtime::block_on(bridge.test_connection(
            TestConnectionInput {
                server_url,
                token: Some("kvo_operator_check_999".to_string()),
                profile_id: None,
            },
            &tokens,
        ))
        .expect("test_connection should succeed");

        let raw_req = handle.join().unwrap();
        assert!(raw_req.starts_with("GET /api/v1/auth/status HTTP/1.1"));
        assert!(raw_req
            .to_ascii_lowercase()
            .contains("authorization: bearer kvo_operator_check_999"));
        assert!(res.ok);
        assert_eq!(res.status, 200);
        assert!(res.body_text.contains("\"authenticated\":true"));

        // Keychain profileId fallback when explicit token is omitted
        tokens
            .set_token("profile-42", "kvo_stored_in_keychain_42")
            .unwrap();
        let (server_url_2, handle_2) = spawn_one_shot_server(http_resp);
        let res_2 = tauri::async_runtime::block_on(bridge.test_connection(
            TestConnectionInput {
                server_url: server_url_2,
                token: None,
                profile_id: Some("profile-42".to_string()),
            },
            &tokens,
        ))
        .expect("test_connection via profileId should succeed");

        let raw_req_2 = handle_2.join().unwrap();
        assert!(raw_req_2
            .to_ascii_lowercase()
            .contains("authorization: bearer kvo_stored_in_keychain_42"));
        assert!(res_2.ok);
        assert_eq!(res_2.status, 200);
    }

    #[test]
    fn keyveil_request_reads_keychain_updates_last_connected_and_never_follows_redirects() {
        let tmp = TempDirGuard::new();
        let profiles = ProfileStore::load(&tmp.path).unwrap();
        let tokens = InMemoryTokenStore::new();
        let bridge = HttpBridge::new().unwrap();

        // 1) Successful POST request updates lastConnectedAt and attaches Content-Type + Bearer
        let ok_resp = "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"created\":11}";
        let (server_url, handle) = spawn_one_shot_server(ok_resp);

        let profile = profiles
            .save_profile(
                SaveProfileInput {
                    id: None,
                    name: "Local".to_string(),
                    server_url,
                    token: Some("kvo_secret_bridge_token".to_string()),
                },
                &tokens,
            )
            .unwrap();
        assert!(profile.last_connected_at.is_none());

        let resp = tauri::async_runtime::block_on(bridge.keyveil_request(
            KeyveilRequestInput {
                profile_id: None,
                method: "post".to_string(),
                path: "/api/v1/secrets".to_string(),
                body: Some("{\"name\":\"OPENAI_API_KEY\"}".to_string()),
                content_type: None,
            },
            &profiles,
            &tokens,
        ))
        .expect("keyveil_request should succeed");

        let raw_req = handle.join().unwrap();
        let lower_req = raw_req.to_ascii_lowercase();
        assert!(raw_req.starts_with("POST /api/v1/secrets HTTP/1.1"));
        assert!(lower_req.contains("authorization: bearer kvo_secret_bridge_token"));
        assert!(lower_req.contains("content-type: application/json"));
        assert!(resp.ok);
        assert_eq!(resp.status, 201);
        assert_eq!(resp.content_type, "application/json");
        assert_eq!(resp.body_text, "{\"created\":11}");

        // Verify lastConnectedAt was updated on 2xx
        let updated = profiles.resolve_profile(Some(&profile.id)).unwrap();
        assert!(updated.last_connected_at.is_some());

        // 2) Redirect (302) must NOT be followed so Bearer token is never leaked
        let redirect_resp = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let (redir_url, redir_handle) = spawn_one_shot_server(redirect_resp);
        let redir_profile = profiles
            .save_profile(
                SaveProfileInput {
                    id: None,
                    name: "RedirectTest".to_string(),
                    server_url: redir_url,
                    token: Some("kvo_no_redirect_leak_123".to_string()),
                },
                &tokens,
            )
            .unwrap();

        let redir_res = tauri::async_runtime::block_on(bridge.keyveil_request(
            KeyveilRequestInput {
                profile_id: Some(redir_profile.id.clone()),
                method: "GET".to_string(),
                path: "/api/v1/overview".to_string(),
                body: None,
                content_type: None,
            },
            &profiles,
            &tokens,
        ))
        .expect("302 response should be returned without following redirect");

        let _ = redir_handle.join();
        assert_eq!(redir_res.status, 302);
        assert!(!redir_res.ok);

        // Non-2xx must NOT set lastConnectedAt
        let after_redir = profiles.resolve_profile(Some(&redir_profile.id)).unwrap();
        assert!(after_redir.last_connected_at.is_none());
    }
}
