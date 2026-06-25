// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2025 Aalivexy

use crate::hello::{delete_credential, key_name};
use crate::kmgr::KeyManager;
use crate::webview_import::{self, ImportOutcome};
use argh::FromArgs;
use dialoguer::Input;
use std::{env, path::PathBuf};

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    compio::runtime::Runtime::new()
        .expect("Failed to create compio runtime")
        .block_on(f)
}

#[derive(FromArgs, PartialEq, Debug)]
/// bwbio key management CLI
struct KmgrCmd {
    #[argh(subcommand)]
    cmd: Command,
}

#[derive(FromArgs, PartialEq, Debug)]
#[argh(subcommand)]
enum Command {
    List(ListCmd),
    Import(ImportCmd),
    WebviewImport(WebviewImportCmd),
    Export(ExportCmd),
    Delete(DeleteCmd),
    Check(CheckCmd),
    HelloDelete(HelloDeleteCmd),
}

/// List stored Bitwarden user keys.
#[derive(FromArgs, PartialEq, Debug)]
#[argh(subcommand, name = "list")]
struct ListCmd {}

/// Import a Bitwarden user key (interactive, Windows Hello required).
#[derive(FromArgs, PartialEq, Debug)]
#[argh(subcommand, name = "import")]
struct ImportCmd {}

/// Import a Bitwarden user key through an embedded webview (Windows Hello required).
#[derive(FromArgs, PartialEq, Debug)]
#[argh(subcommand, name = "webview-import")]
struct WebviewImportCmd {
    /// optional Bitwarden web vault URL (defaults to vault.bitwarden.com or BW_VAULT_URL)
    #[argh(positional)]
    vault_url: Option<String>,
}

/// Export a stored user key (Windows Hello required).
#[derive(FromArgs, PartialEq, Debug)]
#[argh(subcommand, name = "export")]
struct ExportCmd {
    #[argh(positional)]
    user_id: Option<String>,
}

/// Delete a stored user key.
#[derive(FromArgs, PartialEq, Debug)]
#[argh(subcommand, name = "delete")]
struct DeleteCmd {
    #[argh(positional)]
    user_id: Option<String>,
}

/// Check whether a stored user key exists.
#[derive(FromArgs, PartialEq, Debug)]
#[argh(subcommand, name = "check")]
struct CheckCmd {
    #[argh(positional)]
    user_id: Option<String>,
}

/// Delete the Windows Hello credential used by bwbio.
#[derive(FromArgs, PartialEq, Debug)]
#[argh(subcommand, name = "hello-delete")]
struct HelloDeleteCmd {}

pub fn kmgr_cli() {
    let cmd: KmgrCmd = argh::from_env();
    let key_name = key_name();
    let key_dir = env::var("BW_KEY_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            env::current_exe()
                .expect("Failed to get current exe path")
                .parent()
                .expect("Failed to get parent dir")
                .to_path_buf()
                .join("keys")
        });
    let kmgr = KeyManager::new(key_name.clone(), key_dir);

    match cmd.cmd {
        Command::List(_) => match kmgr.list_keys() {
            Ok(keys) => {
                if keys.is_empty() {
                    println!("No keys found.");
                } else {
                    for k in keys {
                        println!("Key: {k}");
                    }
                }
            }
            Err(e) => eprintln!("Failed to list keys: {e}"),
        },
        Command::Import(_) => {
            let user_id = prompt_nonempty("User ID");
            let user_key = prompt_nonempty("User Key (base64)");
            match block_on(kmgr.import_key(&user_id, &user_key)) {
                Ok(_) => println!("Key imported successfully."),
                Err(e) => eprintln!("Failed to import key: {e}"),
            }
        }
        Command::WebviewImport(WebviewImportCmd { vault_url }) => {
            let vault_url = vault_url.or_else(|| env::var("BW_VAULT_URL").ok());
            match webview_import::run_webview_import(&kmgr, vault_url) {
                Ok(ImportOutcome::Imported) => println!("Key imported successfully."),
                Ok(ImportOutcome::Cancelled) => println!("Import cancelled."),
                Err(e) => eprintln!("Failed to import key: {e}"),
            }
        }
        Command::Export(ExportCmd { user_id }) => {
            let user_id = user_id.unwrap_or_else(|| prompt_nonempty("User ID"));
            match block_on(kmgr.export_key(&user_id)) {
                Ok(k) => println!("{k}"),
                Err(e) => eprintln!("Failed to export key: {e}"),
            }
        }
        Command::Delete(DeleteCmd { user_id }) => {
            let user_id = user_id.unwrap_or_else(|| prompt_nonempty("User ID"));
            match kmgr.delete_key(&user_id) {
                Ok(_) => println!("Key deleted successfully."),
                Err(e) => eprintln!("Failed to delete key: {e}"),
            }
        }
        Command::Check(CheckCmd { user_id }) => {
            let user_id = user_id.unwrap_or_else(|| prompt_nonempty("User ID"));
            match kmgr.check_key_exists(&user_id) {
                Ok(true) => println!("Key exists."),
                Ok(false) => println!("Key does not exist."),
                Err(e) => eprintln!("Failed to check key: {e}"),
            }
        }
        Command::HelloDelete(_) => match block_on(delete_credential(&key_name)) {
            Ok(_) => println!("Windows Hello credential deleted."),
            Err(e) => eprintln!("Failed to delete Windows Hello credential: {e}"),
        },
    }
}

fn prompt_nonempty(prompt: &str) -> String {
    loop {
        match Input::<String>::new().with_prompt(prompt).interact_text() {
            Ok(s) => {
                let s = s.trim();
                if !s.is_empty() {
                    return s.to_string();
                }
            }
            Err(e) => {
                eprintln!("Failed to read input: {e}");
                std::process::exit(1);
            }
        }
    }
}
