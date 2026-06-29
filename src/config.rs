// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2025 Aalivexy

use std::path::PathBuf;
use windows::core::HSTRING;

pub struct Config {
    pub key_name: HSTRING,
    pub key_dir: PathBuf,
    pub vault_url: String,
}

impl Config {
    pub fn load() -> Self {
        let key_name = std::env::var("HELLO_KEY_NAME")
            .map(HSTRING::from)
            .unwrap_or_else(|_| HSTRING::from("bwbio"));

        let key_dir = std::env::var("BW_KEY_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                std::env::current_exe()
                    .expect("failed to get exe path")
                    .parent()
                    .expect("failed to get parent dir")
                    .to_path_buf()
                    .join("keys")
            });

        let vault_url = std::env::var("BW_VAULT_URL")
            .unwrap_or_else(|_| "https://vault.bitwarden.com".to_string());

        Self {
            key_name,
            key_dir,
            vault_url,
        }
    }
}
