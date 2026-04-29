//
// NFC Unlock for macOS — NFCUnlockManagerApp.swift
// Copyright (C) 2026 Stuart Thomas <stuart.thomas@mac.com>
// Whitby, North Yorkshire, England
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// This file is part of NFC Unlock for macOS.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Commercial licence: stuart.thomas@mac.com
//
// The author asserts his moral rights under ss.77 and 80 of the
// Copyright, Designs and Patents Act 1988 (CDPA).
// Governing law: England and Wales.
//

import SwiftUI

@main
struct NFCUnlockManagerApp: App {
    var body: some Scene {
        MenuBarExtra("NFC Unlock", systemImage: "lock.open.fill") {
            ContentView()
                .frame(width: 700, height: 540)
        }
        .menuBarExtraStyle(.window)
    }
}
