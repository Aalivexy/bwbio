// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2025 Aalivexy

use bwbio::{app::run_manager, config::Config, native_messaging::NativeMessagingSession};
use std::env::args;

fn main() -> anyhow::Result<()> {
    let config = Config::load()?;
    if args()
        .nth(1)
        .is_some_and(|s| s.starts_with("chrome-extension://"))
    {
        NativeMessagingSession::new(config).run()
    } else {
        run_manager(config)
    }
}
