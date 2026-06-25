// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2025 Aalivexy

use crate::hello::{USER_KEY_CHALLENGE, derive_key, sign_challenge};
use crate::proto::EncString;
use anyhow::{Result, anyhow};
use std::{
    env::current_exe,
    fs::{create_dir_all, read_dir, read_to_string, remove_file, write},
    path::PathBuf,
};
use windows::core::HSTRING;

#[derive(Clone)]
pub struct KeyManager {
    key_name: HSTRING,
    bw_key_directory: PathBuf,
}

impl Default for KeyManager {
    fn default() -> Self {
        Self::new(
            crate::hello::key_name(),
            current_exe()
                .expect("Failed to get current executable path")
                .parent()
                .expect("Failed to get parent directory")
                .to_path_buf()
                .join("keys"),
        )
    }
}

impl KeyManager {
    pub fn new(key_name: HSTRING, bw_key_directory: PathBuf) -> Self {
        Self {
            key_name,
            bw_key_directory,
        }
    }

    pub fn key_name(&self) -> &HSTRING {
        &self.key_name
    }

    /// Acquire the encryption key by prompting Windows Hello. The key only
    /// exists in memory and is re-derived on every import/export.
    async fn encryption_key(&self) -> Result<crate::crypto::Aes256CbcHmacKey> {
        let signature = sign_challenge(&self.key_name, USER_KEY_CHALLENGE).await?;
        Ok(derive_key(&signature))
    }

    pub fn list_keys(&self) -> Result<Vec<String>> {
        let mut keys = Vec::new();
        if self.bw_key_directory.exists() {
            for entry in read_dir(&self.bw_key_directory)? {
                let entry = entry?;
                if entry.file_type()?.is_file()
                    && let Some(name) = entry.file_name().to_str()
                {
                    keys.push(name.to_string());
                }
            }
        }
        Ok(keys)
    }

    pub async fn import_key(&self, user_id: &str, bw_key: &str) -> Result<()> {
        create_dir_all(&self.bw_key_directory)?;
        let key = self.encryption_key().await?;
        let enc = key.encrypt(bw_key.as_bytes())?;
        let file_path = self.bw_key_directory.join(user_id);
        write(file_path, serde_json::to_string(&enc)?)?;
        Ok(())
    }

    pub fn check_key_exists(&self, user_id: &str) -> Result<bool> {
        let file_path = self.bw_key_directory.join(user_id);
        Ok(file_path.exists())
    }

    pub async fn export_key(&self, user_id: &str) -> Result<String> {
        let file_path = self.bw_key_directory.join(user_id);
        let enc_str: EncString = serde_json::from_str(&read_to_string(&file_path)?)?;
        let key = self.encryption_key().await?;
        let iv_vec = enc_str.iv()?;
        let iv: &[u8; 16] = iv_vec
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("invalid IV length"))?;
        let mac_vec = enc_str.mac()?;
        let mac: &[u8; 32] = mac_vec
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("invalid MAC length"))?;
        let data = enc_str.data()?;
        let decrypted = key.decrypt(iv, mac, &data)?;
        String::from_utf8(decrypted).map_err(|e| anyhow!("invalid UTF-8: {e}"))
    }

    pub fn delete_key(&self, user_id: &str) -> Result<()> {
        let file_path = self.bw_key_directory.join(user_id);
        if file_path.exists() {
            remove_file(file_path)?;
        }
        Ok(())
    }
}
