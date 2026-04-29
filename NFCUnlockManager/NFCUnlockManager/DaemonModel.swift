//
// NFC Unlock for macOS — DaemonModel.swift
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

import Foundation
import Combine

// MARK: - User record (mirrors /etc/nfc_users.json)

struct NFCUser: Identifiable, Codable {
    let id: String          // username
    var uid: String
    var status: String

    var isActive: Bool { status == "active" }
}

// MARK: - Daemon status

struct DaemonStatus {
    var isRunning: Bool = false
    var readers: [String] = []
    var users: [NFCUser] = []
    var rawOutput: String = ""
}

// MARK: - Model (polls /etc/nfc_users.json + launchctl + log file)

@MainActor
class DaemonModel: ObservableObject {
    @Published var status   = DaemonStatus()
    @Published var logLines: [String] = []
    @Published var errorMessage: String? = nil

    private let daemonPath  = "/usr/local/bin/nfc_unlockd"
    private let usersPath   = "/etc/nfc_users.json"
    private let logPath     = "/var/log/nfc_unlockd.out.log"
    private let labelName   = "com.antigravity.nfc_unlock"

    private var refreshTimer: AnyCancellable?
    private var logHandle: FileHandle?

    init() {
        startPolling()
        startLogTail()
    }

    // MARK: Polling

    private func startPolling() {
        refresh()
        refreshTimer = Timer.publish(every: 2, on: .main, in: .common)
            .autoconnect()
            .sink { [weak self] _ in self?.refresh() }
    }

    func refresh() {
        status.isRunning = isDaemonRunning()
        status.readers   = readReaders()
        status.users     = readUsers()
    }

    private func isDaemonRunning() -> Bool {
        // launchctl list only sees user-domain services; system daemons need a
        // different check. pgrep is reliable and requires no privileges.
        let (_, status) = shell("pgrep -x nfc_unlockd > /dev/null 2>&1")
        return status == 0
    }

    private func readReaders() -> [String] {
        // Parse --status output for connected readers
        let (out, _) = sudoShell("\(daemonPath) --status 2>/dev/null")
        var readers: [String] = []
        for line in out.components(separatedBy: "\n") {
            let t = line.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("- ") && !t.contains("UID=") {
                readers.append(String(t.dropFirst(2)))
            }
        }
        return readers
    }

    private func readUsers() -> [NFCUser] {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: usersPath)),
              let raw  = try? JSONDecoder().decode([String: UserConfig].self, from: data)
        else { return [] }

        return raw.map { NFCUser(id: $0.key, uid: $0.value.uid, status: $0.value.status) }
                  .sorted { $0.id < $1.id }
    }

    // MARK: Log tail

    private func startLogTail() {
        // Log file may not exist yet if the daemon hasn't run; retry is handled by the poll timer.
        guard FileManager.default.fileExists(atPath: logPath),
              let fh = FileHandle(forReadingAtPath: logPath) else { return }
        fh.seekToEndOfFile()
        logHandle = fh

        // Run on a background queue; hop back to MainActor before mutating @Published state.
        NotificationCenter.default.addObserver(
            forName: .NSFileHandleDataAvailable,
            object: fh, queue: .none
        ) { [weak self] _ in
            let d = fh.availableData
            let s = String(data: d, encoding: .utf8) ?? ""
            if !s.isEmpty {
                DispatchQueue.main.async { self?.appendLog(s) }
            }
            fh.waitForDataInBackgroundAndNotify()
        }
        fh.waitForDataInBackgroundAndNotify()
    }

    private func appendLog(_ text: String) {
        let new = text.components(separatedBy: "\n").filter { !$0.isEmpty }
        logLines.append(contentsOf: new)
        if logLines.count > 200 { logLines = Array(logLines.suffix(200)) }
    }

    // MARK: Actions (all require sudo — launch via AppleScript authorization)

    func startDaemon(completion: @escaping (Bool) -> Void) {
        runPrivileged("launchctl load -w /Library/LaunchDaemons/com.antigravity.nfc_unlock.plist",
                      completion: completion)
    }

    func stopDaemon(completion: @escaping (Bool) -> Void) {
        runPrivileged("launchctl unload -w /Library/LaunchDaemons/com.antigravity.nfc_unlock.plist",
                      completion: completion)
    }

    func addUser(username: String, uid: String, keyHex: String,
                 completion: @escaping (Bool, String) -> Void) {
        let cmd = "\(daemonPath) --add-user \(username) \(uid) \(keyHex)"
        runPrivileged(cmd) { ok in completion(ok, ok ? "" : "Command failed.") }
    }

    func programTag(username: String, keyHex: String,
                    completion: @escaping (Bool, String) -> Void) {
        let cmd = "\(daemonPath) --program-tag \(username) \(keyHex)"
        runPrivileged(cmd) { ok in
            completion(ok, ok ? "" : "Program failed — ensure daemon is running and tag is on reader.")
        }
    }

    func removeUser(_ username: String, completion: @escaping (Bool) -> Void) {
        runPrivileged("\(daemonPath) --remove-user \(username)", completion: completion)
    }

    func suspendUser(_ username: String, completion: @escaping (Bool) -> Void) {
        runPrivileged("\(daemonPath) --suspend-user \(username)", completion: completion)
    }

    func activateUser(_ username: String, completion: @escaping (Bool) -> Void) {
        runPrivileged("\(daemonPath) --activate-user \(username)", completion: completion)
    }

    func verifyTag(_ username: String, completion: @escaping (Bool, String) -> Void) {
        runPrivileged("\(daemonPath) --verify-tag \(username)") { ok in
            completion(ok, ok ? "Tag verified successfully." : "Verification failed — key mismatch or tag not present.")
        }
    }

    func eraseTag(_ username: String, completion: @escaping (Bool, String) -> Void) {
        runPrivileged("\(daemonPath) --erase-tag \(username)") { ok in
            completion(ok, ok ? "Tag reset to factory default. User removed." :
                              "Erase failed — ensure the tag is on the reader and try again.")
        }
    }

    func generateKey() -> String {
        var bytes = Data(count: 16)
        _ = bytes.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 16, $0.baseAddress!) }
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    // MARK: Privileged execution via AppleScript (prompts Touch ID / password once)

    private func runPrivileged(_ command: String, completion: @escaping (Bool) -> Void) {
        let script = "do shell script \"sudo \(command)\" with administrator privileges"
        var error: NSDictionary?
        let result = NSAppleScript(source: script)?.executeAndReturnError(&error)
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { [weak self] in
            self?.refresh()
            completion(result != nil)
        }
    }

    // MARK: Shell helpers

    @discardableResult
    private func shell(_ cmd: String) -> (String, Int32) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/bin/zsh")
        proc.arguments = ["-c", cmd]
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError  = pipe
        try? proc.run(); proc.waitUntilExit()
        let out = String(data: pipe.fileHandleForReading.readDataToEndOfFile(),
                         encoding: .utf8) ?? ""
        return (out, proc.terminationStatus)
    }

    @discardableResult
    private func sudoShell(_ cmd: String) -> (String, Int32) {
        shell(cmd)
    }
}

// Minimal mirror of the JSON structure
private struct UserConfig: Codable {
    var uid: String
    var status: String
}
