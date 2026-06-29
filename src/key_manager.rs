// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2025 Aalivexy

use crate::biometric::{USER_KEY_CHALLENGE, sign_challenge};
use crate::crypto::Aes256CbcHmacKey;
use crate::protocol::EncString;
use anyhow::{Context, Result};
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

    fn prompt_for_encryption_key(&self) -> Result<Aes256CbcHmacKey> {
        let signature = sign_challenge(&self.key_name, USER_KEY_CHALLENGE)?;
        Ok(Aes256CbcHmacKey::from_seed(&signature))
    }

    pub fn list(&self) -> Result<Vec<String>> {
        if !self.bw_key_directory.exists() {
            return Ok(Vec::new());
        }
        Ok(read_dir(&self.bw_key_directory)?
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_type().ok().is_some_and(|t| t.is_file()))
            .filter_map(|entry| entry.file_name().to_str().map(String::from))
            .collect())
    }

    pub fn save(&self, user_id: &str, bw_key: &str) -> Result<()> {
        create_dir_all(&self.bw_key_directory)?;
        let key = self.prompt_for_encryption_key()?;
        let enc = key.encrypt(bw_key.as_bytes())?;
        let file_path = self.bw_key_directory.join(user_id);
        write(file_path, serde_json::to_string(&enc)?)?;
        Ok(())
    }

    pub fn exists(&self, user_id: &str) -> bool {
        self.bw_key_directory.join(user_id).exists()
    }

    pub fn load(&self, user_id: &str) -> Result<String> {
        let file_path = self.bw_key_directory.join(user_id);
        let enc_str: EncString = serde_json::from_str(&read_to_string(&file_path)?)?;
        let key = self.prompt_for_encryption_key()?;
        let decrypted = key.decrypt(&enc_str)?;
        String::from_utf8(decrypted).context("invalid UTF-8")
    }

    pub fn delete(&self, user_id: &str) -> Result<()> {
        let file_path = self.bw_key_directory.join(user_id);
        if file_path.exists() {
            remove_file(file_path)?;
        }
        Ok(())
    }
}
