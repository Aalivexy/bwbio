// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2025 Aalivexy

use crate::biometric::{USER_KEY_CHALLENGE, derive_key, sign_challenge};
use crate::crypto::Aes256CbcHmacKey;
use crate::protocol::EncString;
use anyhow::{Result, anyhow};
use std::{
    fs::{create_dir_all, read_dir, read_to_string, remove_file, write},
    path::PathBuf,
};
use windows::core::HSTRING;

#[derive(Clone)]
pub struct KeyManager {
    key_name: HSTRING,
    bw_key_directory: PathBuf,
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

    fn encryption_key(&self) -> Result<Aes256CbcHmacKey> {
        let signature = sign_challenge(&self.key_name, USER_KEY_CHALLENGE)?;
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

    pub fn save_key(&self, user_id: &str, bw_key: &str) -> Result<()> {
        create_dir_all(&self.bw_key_directory)?;
        let key = self.encryption_key()?;
        let enc = key.encrypt(bw_key.as_bytes())?;
        let file_path = self.bw_key_directory.join(user_id);
        write(file_path, serde_json::to_string(&enc)?)?;
        Ok(())
    }

    pub fn key_exists(&self, user_id: &str) -> Result<bool> {
        Ok(self.bw_key_directory.join(user_id).exists())
    }

    pub fn load_key(&self, user_id: &str) -> Result<String> {
        let file_path = self.bw_key_directory.join(user_id);
        let enc_str: EncString = serde_json::from_str(&read_to_string(&file_path)?)?;
        let key = self.encryption_key()?;
        let decrypted = key.decrypt(
            &enc_str.iv_array()?,
            &enc_str.mac_array()?,
            &enc_str.data()?,
        )?;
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
