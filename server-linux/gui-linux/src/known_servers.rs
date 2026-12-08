//! Persistent Ed25519 server key pinning store (`~/.config/wblk/known_servers`).

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct KnownServerEntry {
    pub endpoint: String,
    pub pubkey_b64: String,
}

pub fn encode_pubkey_base64(pk: &[u8; 32]) -> String {
    BASE64_STANDARD.encode(pk)
}

pub fn parse_pubkey_base64(raw: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    let bytes = BASE64_STANDARD
        .decode(trimmed)
        .map_err(|e| format!("invalid base64 key: {e}"))?;
    if bytes.len() != 32 {
        return Err(format!("expected 32-byte Ed25519 key, got {} bytes", bytes.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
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

    pub fn to_json_list(&self) -> Vec<KnownServerEntry> {
        self.entries
            .iter()
            .map(|(endpoint, pk)| KnownServerEntry {
                endpoint: endpoint.clone(),
                pubkey_b64: encode_pubkey_base64(pk),
            })
            .collect()
    }

    pub fn lookup(&self, endpoint: &str) -> Option<[u8; 32]> {
        self.entries.get(endpoint).copied()
    }

    pub fn pin(&mut self, endpoint: &str, pubkey: &[u8; 32]) -> io::Result<()> {
        self.entries.insert(endpoint.trim().to_string(), *pubkey);
        self.save()
    }

    pub fn remove(&mut self, endpoint: &str) -> io::Result<bool> {
        let removed = self.entries.remove(endpoint.trim()).is_some();
        if removed {
            self.save()?;
        }
        Ok(removed)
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

        let mut content =
            String::from("# Wireless Block Bridge (WBLK) pinned Ed25519 server identity keys\n");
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_path(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("wblk-gui-{tag}-{nanos}"))
    }

    #[test]
    fn known_servers_pin_reload_remove_and_mode() {
        let path = temp_path("known");
        let _ = fs::remove_file(&path);

        let key = [0x42u8; 32];
        let mut store = KnownServers::load(&path).unwrap();
        assert!(store.to_json_list().is_empty());

        store.pin("192.168.100.118:9876", &key).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let reloaded = KnownServers::load(&path).unwrap();
        assert_eq!(reloaded.lookup("192.168.100.118:9876"), Some(key));

        let mut mut_store = reloaded;
        assert!(mut_store.remove("192.168.100.118:9876").unwrap());
        assert!(mut_store.lookup("192.168.100.118:9876").is_none());

        let _ = fs::remove_file(&path);
    }
}
