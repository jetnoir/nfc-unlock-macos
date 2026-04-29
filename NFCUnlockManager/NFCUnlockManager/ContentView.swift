//
// NFC Unlock for macOS — ContentView.swift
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

// MARK: - Root view

struct ContentView: View {
    @StateObject private var model = DaemonModel()
    @State private var selectedTab  = 0

    var body: some View {
        VStack(spacing: 0) {
            HeaderBar(model: model)
            Divider()
            TabView(selection: $selectedTab) {
                UsersTab(model: model)
                    .tabItem { Label("Users", systemImage: "person.2") }
                    .tag(0)
                LogTab(model: model)
                    .tabItem { Label("Log", systemImage: "doc.text") }
                    .tag(1)
            }
            .padding(12)
        }
    }
}

// MARK: - Header

struct HeaderBar: View {
    @ObservedObject var model: DaemonModel

    var body: some View {
        HStack(spacing: 12) {
            Circle()
                .fill(model.status.isRunning ? Color.green : Color.red)
                .frame(width: 8, height: 8)
            Text(model.status.isRunning ? "Daemon running" : "Daemon stopped")
                .font(.system(size: 12, weight: .medium))

            if let reader = model.status.readers.first {
                Divider().frame(height: 14)
                Image(systemName: "antenna.radiowaves.left.and.right")
                    .foregroundStyle(.secondary)
                Text(reader)
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }

            Spacer()

            Button(model.status.isRunning ? "Stop" : "Start") {
                if model.status.isRunning { model.stopDaemon { _ in } }
                else                      { model.startDaemon { _ in } }
            }
            .controlSize(.small)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
        .background(.bar)
    }
}

// MARK: - Users tab

struct UsersTab: View {
    @ObservedObject var model: DaemonModel
    @State private var showAdd        = false
    @State private var confirmRemove: NFCUser? = nil
    @State private var confirmErase:  NFCUser? = nil
    @State private var alertMsg: String? = nil
    @State private var alertOK  = true

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Registered Users").font(.headline)
                Spacer()
                Button { showAdd = true } label: { Label("Add", systemImage: "plus") }
                    .buttonStyle(.borderedProminent).controlSize(.small)
            }

            if model.status.users.isEmpty {
                VStack(spacing: 8) {
                    Image(systemName: "person.badge.plus")
                        .font(.largeTitle).foregroundStyle(.secondary)
                    Text("No users registered").foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                List(model.status.users) { user in
                    UserRow(user: user, model: model,
                            onRemove: { confirmRemove = user },
                            onErase:  { confirmErase  = user },
                            onAlert:  { ok, msg in alertOK = ok; alertMsg = msg })
                }
                .listStyle(.inset)
            }
        }
        .sheet(isPresented: $showAdd) {
            AddUserSheet(model: model, isPresented: $showAdd)
        }
        .alert("Remove user?",
               isPresented: Binding(get: { confirmRemove != nil },
                                    set: { if !$0 { confirmRemove = nil } })) {
            Button("Remove", role: .destructive) {
                if let u = confirmRemove { model.removeUser(u.id) { _ in } }
                confirmRemove = nil
            }
            Button("Cancel", role: .cancel) { confirmRemove = nil }
        } message: {
            Text("This deletes the key and deregisters the tag.")
        }
        .alert("Reset tag to factory default?",
               isPresented: Binding(get: { confirmErase != nil },
                                    set: { if !$0 { confirmErase = nil } })) {
            Button("Reset Tag", role: .destructive) {
                if let u = confirmErase {
                    model.eraseTag(u.id) { ok, msg in
                        alertOK = ok
                        alertMsg = ok ? "Tag reset to factory default. User removed." : msg
                    }
                }
                confirmErase = nil
            }
            Button("Cancel", role: .cancel) { confirmErase = nil }
        } message: {
            if let u = confirmErase {
                Text("Tap the tag for \"\(u.id)\" when prompted.\n\nThis will authenticate with the stored key and reset the NTAG 424 DNA to all-zeros — the physical tag will return to factory state and the user record will be removed.")
            }
        }
        .alert(alertOK ? "Success" : "Failed",
               isPresented: Binding(get: { alertMsg != nil },
                                    set: { if !$0 { alertMsg = nil } })) {
            Button("OK") { alertMsg = nil }
        } message: {
            Text(alertMsg ?? "")
        }
    }
}

struct UserRow: View {
    let user: NFCUser
    @ObservedObject var model: DaemonModel
    let onRemove: () -> Void
    let onErase:  () -> Void
    let onAlert:  (Bool, String) -> Void

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: user.isActive ? "person.fill.checkmark" : "person.fill.xmark")
                .foregroundStyle(user.isActive ? Color.green : Color.orange)
                .frame(width: 20)
                .tooltip(user.isActive ? "Tag is active — will unlock the screen." : "Tag is suspended — tap Activate to re-enable.")

            VStack(alignment: .leading, spacing: 2) {
                Text(user.id).fontWeight(.medium)
                Text(user.uid)
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundStyle(.secondary)
            }

            Spacer()

            if user.isActive {
                Button("Suspend") { model.suspendUser(user.id) { _ in } }
                    .buttonStyle(.bordered).controlSize(.mini)
                    .foregroundStyle(Color.orange)
                    .tooltip("Temporarily disable this tag without removing it. Tap Activate to re-enable.")
            } else {
                Button("Activate") { model.activateUser(user.id) { _ in } }
                    .buttonStyle(.bordered).controlSize(.mini)
                    .foregroundStyle(Color.green)
                    .tooltip("Re-enable this tag so it can unlock the screen again.")
            }

            Button {
                model.verifyTag(user.id) { ok, msg in onAlert(ok, msg) }
            } label: {
                Image(systemName: "checkmark.shield")
            }
            .buttonStyle(.bordered).controlSize(.mini)
            .tooltip("Verify — tap the tag to confirm the stored key matches the one on the physical tag.")

            Button { onErase() } label: {
                Image(systemName: "arrow.counterclockwise.circle")
            }
            .buttonStyle(.bordered).controlSize(.mini)
            .foregroundStyle(Color.orange)
            .tooltip("Reset tag — tap the tag to overwrite its key with all-zeros (factory default) and remove this user. The tag can then be re-programmed.")

            Button(role: .destructive) { onRemove() } label: {
                Image(systemName: "trash")
            }
            .buttonStyle(.bordered).controlSize(.mini)
            .tooltip("Remove this user from the app. Does not change the physical tag — the key stays programmed on it.")
        }
        .padding(.vertical, 2)
    }
}

// MARK: - Add User sheet

struct AddUserSheet: View {
    @ObservedObject var model: DaemonModel
    @Binding var isPresented: Bool

    // Mode: program a fresh tag (primary) vs register an already-programmed tag
    @State private var programMode = true

    @State private var username = ""
    @State private var uid      = ""       // only used in manual mode
    @State private var keyHex   = ""
    @State private var saving   = false
    @State private var errorMsg = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {

            // ── Title + mode picker ───────────────────────────────────────────
            HStack {
                Text("Add NFC Tag").font(.title2.weight(.semibold))
                Spacer()
                Picker("", selection: $programMode) {
                    Text("Program new tag").tag(true)
                    Text("Register existing").tag(false)
                }
                .pickerStyle(.segmented)
                .frame(width: 240)
            }

            // ── Explanation ───────────────────────────────────────────────────
            if programMode {
                Label("Tap a factory-fresh NTAG 424 DNA tag when you click **Program & Register**. The app will write the key to the tag and register the user automatically.",
                      systemImage: "info.circle")
                    .font(.caption).foregroundStyle(.secondary)
            } else {
                Label("The tag has already been programmed with this key. Just store the registration — no key will be written to the tag.",
                      systemImage: "info.circle")
                    .font(.caption).foregroundStyle(.secondary)
            }

            Divider()

            // ── Fields ────────────────────────────────────────────────────────
            LabeledField("macOS Username", placeholder: "e.g. stuart", text: $username)

            if !programMode {
                LabeledField("Tag UID (hex)", placeholder: "e.g. 046F30BA1E1E90", text: $uid)
            }

            HStack(alignment: .bottom, spacing: 8) {
                LabeledField("AES-128 Key (32 hex chars)",
                             placeholder: "32 hex characters", text: $keyHex)
                Button("Generate") { keyHex = model.generateKey() }
                    .buttonStyle(.bordered).controlSize(.small)
            }

            if keyHex == String(repeating: "0", count: 32) {
                Label("All-zeros key is fine for testing; generate a unique key for production.",
                      systemImage: "exclamationmark.triangle")
                    .font(.caption).foregroundStyle(Color.orange)
            }

            if !errorMsg.isEmpty {
                Label(errorMsg, systemImage: "xmark.circle.fill")
                    .font(.caption).foregroundStyle(Color.red)
            }

            // ── Buttons ───────────────────────────────────────────────────────
            HStack {
                Spacer()
                Button("Cancel") { isPresented = false }
                    .keyboardShortcut(.cancelAction)
                if programMode {
                    Button("Program & Register") { programAndRegister() }
                        .buttonStyle(.borderedProminent)
                        .keyboardShortcut(.defaultAction)
                        .disabled(!isProgramValid || saving)
                } else {
                    Button("Register") { registerOnly() }
                        .buttonStyle(.borderedProminent)
                        .keyboardShortcut(.defaultAction)
                        .disabled(!isRegisterValid || saving)
                }
            }
        }
        .padding(24)
        .frame(width: 460)
    }

    private var isProgramValid: Bool {
        !username.isEmpty &&
        keyHex.count == 32 &&
        keyHex.allSatisfy(\.isHexDigit)
    }

    private var isRegisterValid: Bool {
        !username.isEmpty &&
        uid.count >= 8 &&
        keyHex.count == 32 &&
        keyHex.allSatisfy(\.isHexDigit)
    }

    private func programAndRegister() {
        saving = true; errorMsg = ""
        model.programTag(username: username, keyHex: keyHex) { ok, msg in
            saving = false
            if ok { isPresented = false }
            else  { errorMsg = msg.isEmpty ? "Failed — ensure the daemon is running and a tag is on the reader." : msg }
        }
    }

    private func registerOnly() {
        saving = true; errorMsg = ""
        model.addUser(username: username, uid: uid.uppercased(), keyHex: keyHex) { ok, msg in
            saving = false
            if ok { isPresented = false }
            else  { errorMsg = msg.isEmpty ? "Failed — check the daemon is installed." : msg }
        }
    }
}

// MARK: - Log tab

struct LogTab: View {
    @ObservedObject var model: DaemonModel

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Daemon Log").font(.headline)
                Spacer()
                Button("Clear") { model.logLines.removeAll() }
                    .buttonStyle(.bordered).controlSize(.small)
            }

            ScrollViewReader { proxy in
                ScrollView {
                    VStack(alignment: .leading, spacing: 1) {
                        ForEach(Array(model.logLines.enumerated()), id: \.offset) { idx, line in
                            Text(line)
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(logColor(for: line))
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .id(idx)
                        }
                    }
                    .padding(8)
                }
                .background(Color(nsColor: .textBackgroundColor))
                .clipShape(RoundedRectangle(cornerRadius: 6))
                .onChange(of: model.logLines.count) {
                    if let last = model.logLines.indices.last {
                        proxy.scrollTo(last, anchor: .bottom)
                    }
                }
            }
        }
    }

    private func logColor(for line: String) -> Color {
        if line.contains("ERROR")    || line.contains("mismatch") { return Color.red }
        if line.contains("SECURITY") || line.contains("rate-limit") { return Color.orange }
        if line.contains("Auth succeeded") || line.contains("Token written") { return Color.green }
        return Color.primary
    }
}

// MARK: - Tooltip (onHover — works inside MenuBarExtra panels where .tooltip() does not)

private struct TooltipModifier: ViewModifier {
    let text: String
    @State private var hovered = false

    func body(content: Content) -> some View {
        content
            .onHover { hovered = $0 }
            .overlay(alignment: .top) {
                if hovered {
                    Text(text)
                        .font(.system(size: 11))
                        .multilineTextAlignment(.center)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 5)
                        .background(
                            RoundedRectangle(cornerRadius: 6)
                                .fill(Color(nsColor: .windowBackgroundColor))
                                .shadow(color: .black.opacity(0.25), radius: 4, y: 2)
                        )
                        .frame(maxWidth: 220)
                        .offset(y: -36)
                        .zIndex(999)
                        .allowsHitTesting(false)
                }
            }
    }
}

extension View {
    func tooltip(_ text: String) -> some View {
        modifier(TooltipModifier(text: text))
    }
}

// MARK: - Helper

struct LabeledField: View {
    let label: String
    let placeholder: String
    @Binding var text: String

    init(_ label: String, placeholder: String, text: Binding<String>) {
        self.label = label
        self.placeholder = placeholder
        self._text = text
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label)
                .font(.system(size: 11, weight: .medium))
                .foregroundStyle(.secondary)
            TextField(placeholder, text: $text)
                .textFieldStyle(.roundedBorder)
                .font(.system(.body, design: .monospaced))
        }
    }
}
