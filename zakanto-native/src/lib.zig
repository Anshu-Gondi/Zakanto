// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Zakanto-Commercial
//! Zakanto — local-first licensing, cryptographic token verification,
//! and hardware-binding SDK.
//!
//! Copyright (C) 2026 Anshu Gondi
//!
//! This file is part of Zakanto v0.3.0 and later editions (the
//! `zakanto-native/` directory). It is dual-licensed under the GNU
//! General Public License v3 (GPLv3) OR the Zakanto Commercial
//! License — see LICENSE and COMMERCIAL-LICENSE.md at the repository
//! root.
//!
//! This program is free software: you can redistribute it and/or modify
//! it under the terms of the GNU General Public License as published by
//! the Free Software Foundation, either version 3 of the License, or
//! (at your option) any later version.
//!
//! This program is distributed in the hope that it will be useful,
//! but WITHOUT ANY WARRANTY; without even the implied warranty of
//! MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
//! GNU General Public License for more details.
//!
//! You should have received a copy of the GNU General Public License
//! along with this program.  If not, see <https://www.gnu.org/licenses/>.

pub const types = @import("types.zig");
pub const license = @import("license.zig");
pub const c_api = @import("c_api.zig");
pub const signals = @import("signals.zig");
pub const crypto = @import("crypto.zig");
pub const seal = @import("seal.zig");
pub const enrollment = @import("enrollment.zig");

const build_options = @import("build_options");

pub const encrypter = if (build_options.enable_encrypter)
    @import("encrypter.zig")
else
    struct {};

pub const encrypter_api = if (build_options.enable_encrypter)
    @import("encrypter_api.zig")
else
    struct {};

comptime {
    _ = c_api;
    if (build_options.enable_encrypter) {
        _ = encrypter_api;
    }
}
