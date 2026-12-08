//! Persistent Ed25519 server key pinning store (`~/.config/wblk/known_servers`).

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::crypto::{encode_pubkey_base64, parse_pubkey_base64};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinDecision {
    Pinned {
        key: [u8; 32],
        persist_on_success: bool,
    },
    TrustOnFirstUse,
}

#[derive(Debug)]
pub enum PinError {
    Io(io::Error),
    UnknownServer {
        endpoint: String,
    },
    KeyMismatch {
        endpoint: String,
        expected: String,
        provided: String,
    },
}

impl fmt::Display for PinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "known_servers I/O error: {e}"),
            Self::UnknownServer { endpoint } => write!(
                f,
                "server '{endpoint}' is not in known_servers; pass --server-pubkey <base64> or --tofu to trust on first use"
            ),
            Self::KeyMismatch {
                endpoint,
                expected,
                provided,
            } => write!(
                f,
                "key mismatch for '{endpoint}': pinned '{expected}', provided '{provided}' (pass --replace-key to overwrite)"
            ),
        }
    }
}

impl std::error::Error for PinError {}

impl From<io::Error> for PinError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

#[derive(Debug, Clone)]
pub struct KnownServers {
    path: PathBuf,
    entries: BTreeMap<String, [u8; 32]>,
}

impl KnownServers {
    pub fn default_path() -> PathBuf {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/tmp"));
        home.join(".config").join("wblk").join("known_servers")
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load(path: &Path) -> io::Result<Self> {
        let mut entries = BTreeMap::new();
        if path.exists() {
            let text = fs::read_to_string(path)?;
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                let mut parts = trimmed.split_whitespace();
                if let (Some(endpoint), Some(b64)) = (parts.next(), parts.next()) {
                    if let Ok(pk) = parse_pubkey_base64(b64) {
                        entries.insert(endpoint.to_string(), pk);
                    }
                }
            }
        }
        Ok(Self {
            path: path.to_path_buf(),
            entries,
        })
    }

    pub fn lookup(&self, endpoint: &str) -> Option<[u8; 32]> {
        self.entries.get(endpoint).copied()
    }

    pub fn pin(&mut self, endpoint: &str, pubkey: &[u8; 32]) -> io::Result<()> {
        self.entries.insert(endpoint.to_string(), *pubkey);
        self.save()
    }

    pub fn save(&self) -> io::Result<()> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent)?;
            }
        }

        let mut content = String::from(
            "# Wireless Block Bridge (WBLK) pinned Ed25519 server identity keys\n",
        );
        for (endpoint, pk) in &self.entries {
            content.push_str(endpoint);
            content.push(' ');
            content.push_str(&encode_pubkey_base64(pk));
            content.push('\n');
        }

        let tmp_path = self.path.with_extension("tmp");
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp_path)?;
            file.write_all(content.as_bytes())?;
            file.sync_all()?;
        }
        fs::rename(&tmp_path, &self.path)?;
        let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600));
        Ok(())
    }

    pub fn resolve_expected_key(
        &self,
        endpoint: &str,
        cli_pubkey: Option<&[u8; 32]>,
        tofu: bool,
        replace_key: bool,
    ) -> Result<PinDecision, PinError> {
        let existing = self.lookup(endpoint);
        match (cli_pubkey, existing) {
            (Some(provided), Some(pinned)) => {
                if provided != &pinned && !replace_key {
                    return Err(PinError::KeyMismatch {
                        endpoint: endpoint.to_string(),
                        expected: encode_pubkey_base64(&pinned),
                        provided: encode_pubkey_base64(provided),
                    });
                }
                Ok(PinDecision::Pinned {
                    key: *provided,
                    persist_on_success: provided != &pinned,
                })
            }
            (Some(provided), None) => Ok(PinDecision::Pinned {
                key: *provided,
                persist_on_success: true,
            }),
            (None, Some(pinned)) => Ok(PinDecision::Pinned {
                key: pinned,
                persist_on_success: false,
            }),
            (None, None) => {
                if tofu {
                    Ok(PinDecision::TrustOnFirstUse)
                } else {
                    Err(PinError::UnknownServer {
                        endpoint: endpoint.to_string(),
                    })
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_known_path(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("wblk-known-{tag}-{nanos}"))
    }

    #[test]
    fn pin_reload_and_mismatch_guard() {
        let path = temp_known_path("pin");
        let _ = fs::remove_file(&path);

        let key_a = [0x11u8; 32];
        let key_b = [0x22u8; 32];
        let endpoint = "192.168.100.118:9876";

        let mut store = KnownServers::load(&path).unwrap();
        assert!(matches!(
            store.resolve_expected_key(endpoint, None, false, false),
            Err(PinError::UnknownServer { .. })
        ));
        assert_eq!(
            store.resolve_expected_key(endpoint, None, true, false).unwrap(),
            PinDecision::TrustOnFirstUse
        );

        let dec = store
            .resolve_expected_key(endpoint, Some(&key_a), false, false)
            .unwrap();
        assert_eq!(
            dec,
            PinDecision::Pinned {
                key: key_a,
                persist_on_success: true
            }
        );

        store.pin(endpoint, &key_a).unwrap();
        let reloaded = KnownServers::load(&path).unwrap();
        assert_eq!(reloaded.lookup(endpoint), Some(key_a));

        assert!(matches!(
            reloaded.resolve_expected_key(endpoint, Some(&key_b), false, false),
            Err(PinError::KeyMismatch { .. })
        ));
        assert_eq!(
            reloaded
                .resolve_expected_key(endpoint, Some(&key_b), false, true)
                .unwrap(),
            PinDecision::Pinned {
                key: key_b,
                persist_on_success: true
            }
        );

        let _ = fs::remove_file(&path);
    }
}
