// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2025 Aalivexy

use bwbio::{browser::launch_native_messaging, config::Config, manager::run_manager};
use std::env::args;

fn main() -> anyhow::Result<()> {
    let config = Config::load();
    if args()
        .nth(1)
        .is_some_and(|s| s.starts_with("chrome-extension://"))
    {
        launch_native_messaging(config)
    } else {
        run_manager(config)
    }
}
