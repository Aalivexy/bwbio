// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2025 Aalivexy

use anyhow::Result;
use winio::prelude::*;

pub fn center_point(window_size: Size) -> Result<Point> {
    Ok(match Monitor::all()?.first() {
        Some(monitor) => {
            let region = monitor.client_scaled();
            region.origin + region.size / 2.0 - window_size / 2.0
        }
        None => Point::zero(),
    })
}
