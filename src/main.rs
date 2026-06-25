// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2025 Aalivexy

use bwbio::{browser::launch_native_messaging, cli::kmgr_cli, webview_manager::run_manager};
use std::{env::args, process::exit};

fn main() {
    if args()
        .nth(1)
        .is_some_and(|s| s.starts_with("chrome-extension://"))
    {
        launch_native_messaging().unwrap_or_else(|e| {
            eprintln!("Error launching native messaging: {e}");
            exit(1);
        });
        return;
    }

    if args().len() == 1 {
        run_manager().unwrap_or_else(|e| {
            eprintln!("Error running manager: {e}");
            exit(1);
        });
    } else {
        kmgr_cli();
    }
}
