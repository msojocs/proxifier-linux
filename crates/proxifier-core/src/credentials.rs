use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::ProxyAuthConfig;

#[derive(Debug, Error)]
pub enum CredentialError {
    #[error("credential store I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("credential store parse error: {0}")]
    TomlDe(#[from] toml::de::Error),
    #[error("credential store serialize error: {0}")]
    TomlSer(#[from] toml::ser::Error),
    #[error("credential reference '{0}' not found")]
    NotFound(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct FileStoreSchema {
    #[serde(default)]
    secrets: BTreeMap<String, StoredCredential>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredCredential {
    pub username: String,
    pub password: String,
}

/// Secure credential store for proxy authentication.
///
/// Resolution order for `ProxyAuthConfig::credential_ref`:
/// 1. Linux Secret Service (`secret-tool lookup service proxifier-linux ref <id>`) when desktop keyring is available.
/// 2. Protected `0600` local credential file (`/var/lib/proxifier/credentials.toml` or `~/.config/proxifier/credentials.toml`).
#[derive(Debug, Clone)]
pub struct CredentialStore {
    file_path: PathBuf,
    use_secret_service: bool,
}

impl CredentialStore {
    pub fn new(file_path: impl Into<PathBuf>, use_secret_service: bool) -> Self {
        Self {
            file_path: file_path.into(),
            use_secret_service,
        }
    }

    pub fn default_system_or_user() -> Self {
        let system_path = PathBuf::from("/var/lib/proxifier/credentials.toml");
        if system_path.exists() || std::env::var_os("HOME").is_none() {
            return Self::new(system_path, true);
        }
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
        Self::new(
            PathBuf::from(home).join(".config/proxifier/credentials.toml"),
            true,
        )
    }

    pub fn file_path(&self) -> &Path {
        &self.file_path
    }

    /// Stores a credential under `cred_ref` in the `0600`-protected file store.
    pub fn set(
        &self,
        cred_ref: &str,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Result<(), CredentialError> {
        let mut schema = self.load_file_schema()?;
        schema.secrets.insert(
            cred_ref.to_string(),
            StoredCredential {
                username: username.into(),
                password: password.into(),
            },
        );
        self.save_file_schema(&schema)
    }

    /// Retrieves a credential by `cred_ref`.
    pub fn get(&self, cred_ref: &str) -> Result<StoredCredential, CredentialError> {
        if self.use_secret_service
            && let Some(secret) = lookup_secret_service(cred_ref)
        {
            return Ok(secret);
        }

        let schema = self.load_file_schema()?;
        schema
            .secrets
            .get(cred_ref)
            .cloned()
            .ok_or_else(|| CredentialError::NotFound(cred_ref.to_string()))
    }

    /// Deletes a credential reference from the local file store.
    pub fn delete(&self, cred_ref: &str) -> Result<bool, CredentialError> {
        let mut schema = self.load_file_schema()?;
        let removed = schema.secrets.remove(cred_ref).is_some();
        if removed {
            self.save_file_schema(&schema)?;
        }
        Ok(removed)
    }

    /// Lists all stored credential reference IDs.
    pub fn list_refs(&self) -> Result<Vec<String>, CredentialError> {
        let schema = self.load_file_schema()?;
        Ok(schema.secrets.keys().cloned().collect())
    }

    /// Resolves a `ProxyAuthConfig`, substituting `credential_ref` if configured.
    pub fn resolve_auth(&self, auth: &ProxyAuthConfig) -> Result<ProxyAuthConfig, CredentialError> {
        let Some(ref cred_ref) = auth.credential_ref else {
            return Ok(auth.clone());
        };
        let stored = self.get(cred_ref)?;
        Ok(ProxyAuthConfig {
            username: if auth.username.is_empty() {
                stored.username
            } else {
                auth.username.clone()
            },
            password: stored.password,
            credential_ref: Some(cred_ref.clone()),
        })
    }

    fn load_file_schema(&self) -> Result<FileStoreSchema, CredentialError> {
        if !self.file_path.exists() {
            return Ok(FileStoreSchema::default());
        }
        let raw = std::fs::read_to_string(&self.file_path)?;
        Ok(toml::from_str(&raw)?)
    }

    fn save_file_schema(&self, schema: &FileStoreSchema) -> Result<(), CredentialError> {
        if let Some(parent) = self.file_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let body = toml::to_string_pretty(schema)?;
        std::fs::write(&self.file_path, body)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.file_path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }
}

fn lookup_secret_service(cred_ref: &str) -> Option<StoredCredential> {
    let output = std::process::Command::new("secret-tool")
        .args(["lookup", "service", "proxifier-linux", "ref", cred_ref])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let val = String::from_utf8(output.stdout).ok()?;
    let trimmed = val.trim_end_matches(['\r', '\n']);
    if let Some((user, pass)) = trimmed.split_once(':') {
        Some(StoredCredential {
            username: user.to_string(),
            password: pass.to_string(),
        })
    } else {
        Some(StoredCredential {
            username: String::new(),
            password: trimmed.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn stores_resolves_and_protects_credentials_with_0600() {
        let path = std::env::temp_dir().join(format!(
            "proxifier-creds-test-{}.toml",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);

        let store = CredentialStore::new(&path, false);
        store.set("corp-proxy", "alice", "s3cr3t!").unwrap();

        #[cfg(unix)]
        {
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        assert_eq!(store.list_refs().unwrap(), vec!["corp-proxy".to_string()]);

        let auth = ProxyAuthConfig {
            username: String::new(),
            password: String::new(),
            credential_ref: Some("corp-proxy".into()),
        };
        let resolved = store.resolve_auth(&auth).unwrap();
        assert_eq!(resolved.username, "alice");
        assert_eq!(resolved.password, "s3cr3t!");

        assert!(store.delete("corp-proxy").unwrap());
        assert!(store.get("corp-proxy").is_err());

        let _ = std::fs::remove_file(&path);
    }
}
