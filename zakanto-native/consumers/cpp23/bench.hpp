// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Zakanto-Commercial
//
// Zakanto — local-first licensing, cryptographic token verification,
// and hardware-binding SDK.
//
// Copyright (C) 2026 Anshu Gondi
//
// This file is part of Zakanto v0.3.0 and later editions (the
// `zakanto-native/` directory). It is dual-licensed under the GNU
// General Public License v3 (GPLv3) OR the Zakanto Commercial
// License — see LICENSE and COMMERCIAL-LICENSE.md at the repository
// root.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

#ifndef ZAKANTO_BENCH_HPP
#define ZAKANTO_BENCH_HPP

#include <cstdint>
#include <vector>

namespace bench {

// Full FFI latency distribution for the C ABI. `token` is a valid KZLC
// token (103 bytes), `pubkey` its 32-byte Ed25519 verifying key. Pass
// empty vectors to skip the `verify_kzlc` valid/bad-magic benches.
void run_ffi_benchmarks(const std::vector<uint8_t> &token,
                        const std::vector<uint8_t> &pubkey);

} // namespace bench

#endif // ZAKANTO_BENCH_HPP
