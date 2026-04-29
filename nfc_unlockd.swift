//
// NFC Unlock for macOS — nfc_unlockd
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
// ─────────────────────────────────────────────────────────────────────────────
//
// nfc_unlockd — background daemon for NFC-based macOS screensaver/login unlock.
//
// Card detection and all APDUs use raw PC/SC (SCardGetStatusChange /
// SCardTransmit). CryptoTokenKit is NOT used for the auth path — it caused
// silent card-event drops that made the daemon appear dead.
//
// C bridge: pcsc_auth_ctx_open / pcsc_auth_wait_for_card /
//           pcsc_auth_open / pcsc_auth_send / pcsc_auth_close /
//           pcsc_auth_ctx_close  — declared via -import-objc-header pcsc_auth.h
//

import Foundation
import CryptoTokenKit   // kept only for --status reader listing
import Security
import CommonCrypto

// Override print to flush stdout immediately for daemon logging
func print(_ items: Any..., separator: String = " ", terminator: String = "\n") {
    let output = items.map { "\($0)" }.joined(separator: separator)
    Swift.print(output, terminator: terminator)
    fflush(nil)
}


// MARK: - AES-CMAC (OMAC1) per NIST SP 800-38B
class AESCMAC {
    static let Rb: UInt8 = 0x87

    static func cmac(key: Data, message: Data) -> Data {
        guard key.count == 16 else { fatalError("AES-CMAC key must be 16 bytes") }

        let (k1, k2) = generateSubkeys(key: key)

        let blockSize = 16
        let messageLen = message.count
        let blockCount = max(1, (messageLen + blockSize - 1) / blockSize)
        let isCompleteLastBlock = (messageLen % blockSize == 0) && messageLen > 0

        var m: [Data] = []
        for i in 0..<blockCount {
            let start = i * blockSize
            let end = min(start + blockSize, messageLen)
            var block: Data

            if i == blockCount - 1 {
                if isCompleteLastBlock {
                    block = message.subdata(in: start..<end)
                    block = xor(block, k1)
                } else {
                    var paddedBlock = message.subdata(in: start..<end)
                    paddedBlock.append(0x80)
                    while paddedBlock.count < blockSize {
                        paddedBlock.append(0x00)
                    }
                    block = xor(paddedBlock, k2)
                }
            } else {
                block = message.subdata(in: start..<end)
            }
            m.append(block)
        }

        var x = Data(repeating: 0, count: 16)
        for block in m {
            x = xor(x, block)
            x = aesEncryptBlock(key: key, block: x)
        }

        return x
    }

    private static func generateSubkeys(key: Data) -> (Data, Data) {
        let l = aesEncryptBlock(key: key, block: Data(repeating: 0, count: 16))

        var k1 = l
        if (l[0] & 0x80) == 0 {
            k1 = leftShift(k1)
        } else {
            k1 = leftShift(k1)
            k1[15] ^= Rb
        }

        var k2 = k1
        if (k1[0] & 0x80) == 0 {
            k2 = leftShift(k2)
        } else {
            k2 = leftShift(k2)
            k2[15] ^= Rb
        }

        return (k1, k2)
    }

    private static func leftShift(_ data: Data) -> Data {
        var result = data
        var overflow: UInt8 = 0
        for i in (0..<result.count).reversed() {
            let bit = (result[i] & 0x80) >> 7
            result[i] = (result[i] << 1) | overflow
            overflow = bit
        }
        return result
    }

    static func aesEncryptBlock(key: Data, block: Data) -> Data {
        var ciphertext = [UInt8](repeating: 0, count: kCCBlockSizeAES128)
        var length = Int(0)

        CCCrypt(
            CCOperation(kCCEncrypt),
            CCAlgorithm(kCCAlgorithmAES128),
            CCOptions(kCCOptionECBMode),
            (key as NSData).bytes,
            key.count,
            nil,
            (block as NSData).bytes,
            block.count,
            &ciphertext,
            ciphertext.count,
            &length
        )

        return Data(ciphertext[0..<length])
    }

    private static func xor(_ a: Data, _ b: Data) -> Data {
        var result = a
        for i in 0..<min(result.count, b.count) {
            result[i] ^= b[i]
        }
        return result
    }
}

// MARK: - AES Encryption/Decryption
class AESCrypto {
    enum Mode: Equatable {
        case ecb
        case cbc(iv: Data)

        static func == (lhs: Mode, rhs: Mode) -> Bool {
            switch (lhs, rhs) {
            case (.ecb, .ecb):
                return true
            case (.cbc(let iv1), .cbc(let iv2)):
                return iv1 == iv2
            default:
                return false
            }
        }
    }

    static func encrypt(key: Data, data: Data, mode: Mode) -> Data {
        guard key.count == 16 else { fatalError("AES key must be 16 bytes") }

        var ciphertext = [UInt8](repeating: 0, count: data.count + kCCBlockSizeAES128)
        var length = Int(0)

        let isECB = (mode == .ecb)
        let options = isECB ? CCOptions(kCCOptionECBMode) : CCOptions(0)
        let iv: UnsafeRawPointer?

        switch mode {
        case .ecb:
            iv = nil
        case .cbc(let ivData):
            guard ivData.count == 16 else { fatalError("IV must be 16 bytes") }
            iv = (ivData as NSData).bytes
        }

        CCCrypt(
            CCOperation(kCCEncrypt),
            CCAlgorithm(kCCAlgorithmAES128),
            options,
            (key as NSData).bytes,
            key.count,
            iv,
            (data as NSData).bytes,
            data.count,
            &ciphertext,
            ciphertext.count,
            &length
        )

        return Data(ciphertext[0..<length])
    }

    static func decrypt(key: Data, data: Data, mode: Mode) -> Data {
        guard key.count == 16 else { fatalError("AES key must be 16 bytes") }

        var plaintext = [UInt8](repeating: 0, count: data.count + kCCBlockSizeAES128)
        var length = Int(0)

        let options = mode == .ecb ? CCOptions(kCCOptionECBMode) : CCOptions(0)
        let iv: UnsafeRawPointer?

        switch mode {
        case .ecb:
            iv = nil
        case .cbc(let ivData):
            guard ivData.count == 16 else { fatalError("IV must be 16 bytes") }
            iv = (ivData as NSData).bytes
        }

        CCCrypt(
            CCOperation(kCCDecrypt),
            CCAlgorithm(kCCAlgorithmAES128),
            options,
            (key as NSData).bytes,
            key.count,
            iv,
            (data as NSData).bytes,
            data.count,
            &plaintext,
            plaintext.count,
            &length
        )

        return Data(plaintext[0..<length])
    }
}

// MARK: - Data Helpers
extension Data {
    func hex(uppercase: Bool = true) -> String {
        map { String(format: uppercase ? "%02X" : "%02x", $0) }.joined()
    }

    static func fromHex(_ hex: String) -> Data? {
        var data = Data()
        let cleanHex = hex.replacingOccurrences(of: " ", with: "")
        let chars = Array(cleanHex)
        for i in stride(from: 0, to: chars.count, by: 2) {
            guard i + 1 < chars.count,
                  let byte = UInt8(String([chars[i], chars[i + 1]]), radix: 16) else {
                return nil
            }
            data.append(byte)
        }
        return data
    }

    mutating func rotateLeftByOne() {
        guard !isEmpty else { return }
        let firstByte = self[0]
        for i in 0..<count - 1 {
            self[i] = self[i + 1]
        }
        self[count - 1] = firstByte
    }

    func rotatedLeftByOne() -> Data {
        var result = self
        result.rotateLeftByOne()
        return result
    }
}

// MARK: - Key Store (root-owned files under /etc/nfc_keys/)
// The macOS Keychain is unreliable for root LaunchDaemons (may be locked at boot).
// Keys are stored as raw 16-byte files, mode 0600, owned by root.
class KeychainManager {
    static let shared = KeychainManager()
    private let keysDir = "/etc/nfc_keys"

    private init() {
        var isDir: ObjCBool = false
        if !FileManager.default.fileExists(atPath: keysDir, isDirectory: &isDir) {
            try? FileManager.default.createDirectory(atPath: keysDir,
                                                     withIntermediateDirectories: true)
            chmod(keysDir, 0o700)
        }
    }

    private func keyPath(for username: String) -> String {
        let safe = username
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "..", with: "_")
        return "\(keysDir)/\(safe).key"
    }

    func saveMasterKey(_ key: Data, for username: String) throws {
        let path = keyPath(for: username)
        print("KeyStore: Writing key for \(username) to \(path)")
        guard key.count == 16 else {
            throw NSError(domain: "KeyStoreError", code: 1,
                          userInfo: [NSLocalizedDescriptionKey: "Key must be 16 bytes"])
        }
        try key.write(to: URL(fileURLWithPath: path), options: .atomic)
        chmod(path, 0o600)
        print("KeyStore: Key saved.")
    }

    func getMasterKey(for username: String) throws -> Data? {
        let path = keyPath(for: username)
        guard FileManager.default.fileExists(atPath: path) else {
            print("KeyStore: Key file not found for \(username) at \(path).")
            return nil
        }
        let data = try Data(contentsOf: URL(fileURLWithPath: path))
        guard data.count == 16 else {
            print("KeyStore: Key file for \(username) has wrong length (\(data.count) bytes).")
            return nil
        }
        return data
    }

    func deleteMasterKey(for username: String) throws {
        let path = keyPath(for: username)
        if FileManager.default.fileExists(atPath: path) {
            try FileManager.default.removeItem(atPath: path)
        }
    }
}

// MARK: - User Management Database
struct UserConfig: Codable {
    var uid: String
    var status: String
}

class UserManager {
    static let shared = UserManager()
    private let configPath = "/etc/nfc_users.json"
    var users: [String: UserConfig] = [:]

    private init() { load() }

    func load() {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: configPath)) else { return }
        users = (try? JSONDecoder().decode([String: UserConfig].self, from: data)) ?? [:]
    }

    func save() {
        if let data = try? JSONEncoder().encode(users) {
            try? data.write(to: URL(fileURLWithPath: configPath), options: .atomic)
        }
    }

    func addUser(username: String, uid: String) {
        users[username] = UserConfig(uid: uid.uppercased(), status: "active")
        save()
    }

    func removeUser(username: String) {
        users.removeValue(forKey: username)
        try? KeychainManager.shared.deleteMasterKey(for: username)
        save()
    }

    func suspendUser(username: String) {
        users[username]?.status = "suspended"
        save()
    }

    func activateUser(username: String) {
        users[username]?.status = "active"
        save()
    }

    func getUserByUID(_ uid: String) -> String? {
        for (user, config) in users {
            if config.uid.uppercased() == uid.uppercased() && config.status == "active" {
                return user
            }
        }
        return nil
    }
}

// MARK: - NFC Monitor (pure PC/SC, no CryptoTokenKit on the hot path)
class NFCMonitor {
    private let queue = DispatchQueue(label: "com.antigravity.nfc_monitor")

    // Rate limiting
    private var failureLedger: [String: (count: Int, since: Date)] = [:]
    private let failureLock = NSLock()
    private let maxFailures    = 5
    private let lockoutSeconds: TimeInterval = 300

    private func recordFailure(uid: String) {
        failureLock.lock(); defer { failureLock.unlock() }
        if let e = failureLedger[uid], Date().timeIntervalSince(e.since) < lockoutSeconds {
            failureLedger[uid] = (count: e.count + 1, since: e.since)
        } else {
            failureLedger[uid] = (count: 1, since: Date())
        }
    }

    private func resetFailures(uid: String) {
        failureLock.lock(); defer { failureLock.unlock() }
        failureLedger.removeValue(forKey: uid)
    }

    private func isRateLimited(uid: String) -> Bool {
        failureLock.lock(); defer { failureLock.unlock() }
        guard let e = failureLedger[uid] else { return false }
        return e.count >= maxFailures && Date().timeIntervalSince(e.since) < lockoutSeconds
    }

    // MARK: Start

    func start() {
        let rv = pcsc_auth_ctx_open()
        guard rv == 0 else {
            print("ERROR: Failed to establish PC/SC context (rv=\(rv)).")
            exit(1)
        }
        print("NFCUnlockDaemon: PC/SC context established. Waiting for tags...")
        pollLoop()
    }

    // MARK: Poll loop

    private func pollLoop() {
        queue.async { [weak self] in
            guard let self = self else { return }

            var readerBuf = [CChar](repeating: 0, count: 512)
            let r = readerBuf.withUnsafeMutableBufferPointer { buf in
                pcsc_auth_wait_for_card(buf.baseAddress!, Int32(buf.count))
            }

            if r == 0 {
                let readerName = String(cString: readerBuf)
                print("NFCUnlockDaemon: Tag detected on [\(readerName)]")
                self.handleTagDetection(readerName: readerName)
            }

            // Loop back regardless of success/failure
            self.pollLoop()
        }
    }

    // MARK: Tag handler

    private func handleTagDetection(readerName: String) {
        // Open card connection (same context, same handle for UID + auth APDUs)
        let openResult = readerName.withCString { pcsc_auth_open($0) }
        guard openResult == 0 else {
            print("ERROR: SCardConnect failed for reader [\(readerName)].")
            return
        }
        defer { pcsc_auth_close() }

        // ── Read UID: FF CA 00 00 00 ─────────────────────────────────────────
        let uidAPDU: [UInt8] = [0xFF, 0xCA, 0x00, 0x00, 0x00]
        guard let uidRaw = sendRawAPDU(apdu: uidAPDU), uidRaw.count >= 2 else {
            print("ERROR: UID read — no response.")
            return
        }
        let uidSW = (UInt16(uidRaw[uidRaw.count - 2]) << 8) | UInt16(uidRaw[uidRaw.count - 1])
        guard uidSW == 0x9000 else {
            print("ERROR: UID read failed (SW: \(String(format: "%04X", uidSW))).")
            return
        }
        let uidData = uidRaw.subdata(in: 0..<(uidRaw.count - 2))
        let uid = uidData.hex()
        print("NFCUnlockDaemon: Tag UID = \(uid)")

        // ── User lookup (reload from disk so --add-user/--remove-user take effect
        //    without restarting the daemon) ────────────────────────────────────
        UserManager.shared.load()
        guard let username = UserManager.shared.getUserByUID(uid) else {
            print("NFCUnlockDaemon: UID \(uid) not registered.")
            return
        }

        // ── Rate limiting ─────────────────────────────────────────────────────
        if isRateLimited(uid: uid) {
            print("SECURITY: UID \(uid) is rate-limited. Skipping auth.")
            return
        }

        print("NFCUnlockDaemon: Identified user [\(username)]. Starting EV2 auth...")

        do {
            try authenticateAndUnlock(username: username, uid: uid)
        } catch {
            print("ERROR: Auth threw exception: \(error.localizedDescription)")
            recordFailure(uid: uid)
        }
    }

    // MARK: Raw APDU helper

    private func sendRawAPDU(apdu: [UInt8]) -> Data? {
        var response    = [UInt8](repeating: 0, count: 258)
        var responseLen = UInt32(258)

        let result = apdu.withUnsafeBytes { cmdBuf -> Int32 in
            guard let cmdPtr = cmdBuf.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                return -1
            }
            return response.withUnsafeMutableBytes { respBuf -> Int32 in
                guard let respPtr = respBuf.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                    return -1
                }
                return pcsc_auth_send(cmdPtr, UInt32(apdu.count), respPtr, &responseLen)
            }
        }

        guard result == 0, responseLen >= 2 else { return nil }
        return Data(response[0..<Int(responseLen)])
    }

    // MARK: Auth mode

    enum AuthMode {
        case unlock      // Normal path: write token → dismiss screensaver/login window
        case verifyOnly  // Dry-run: mutual auth only, no token written
        case eraseTag    // ChangeKey back to factory all-zeros, then remove user record
    }

    // MARK: EV2 session context (returned by performEV2Auth)

    private struct EV2Session {
        let sesAuthENCKey: Data
        let sesAuthMACKey: Data
        let ti:            Data
    }

    // MARK: Public entry points

    func verifyTagOnly(readerName: String, username: String) throws {
        try authenticateAndUnlock(username: username, uid: "verify", mode: .verifyOnly)
    }

    func eraseTagForUser(readerName: String, username: String) throws {
        try authenticateAndUnlock(username: username, uid: "erase", mode: .eraseTag)
    }

    /// Program a fresh (factory-default) NTAG 424 DNA tag with a new AES-128 key,
    /// then register the user.  The card connection must already be open.
    /// Authenticates with all-zeros (factory default) then sends ChangeKey.
    /// Returns the tag UID so the caller can display or log it.
    @discardableResult
    func programTag(username: String, newKey: Data) throws -> String {
        // Read UID
        let uidAPDU: [UInt8] = [0xFF, 0xCA, 0x00, 0x00, 0x00]
        guard let uidRaw = sendRawAPDU(apdu: uidAPDU),
              uidRaw.count >= 4,
              (UInt16(uidRaw[uidRaw.count-2]) << 8 | UInt16(uidRaw[uidRaw.count-1])) == 0x9000
        else {
            throw NSError(domain: "NFCUnlock", code: -3,
                          userInfo: [NSLocalizedDescriptionKey: "Could not read tag UID"])
        }
        let uid = uidRaw.subdata(in: 0..<(uidRaw.count - 2)).hex()
        print("NFCUnlockDaemon: Programming tag UID=\(uid) for user [\(username)]")

        // Authenticate with the factory all-zeros key
        let factoryKey = Data(repeating: 0, count: 16)
        let session = try performEV2Auth(key: factoryKey, uid: uid)

        // Change the tag's key to the new key
        try changeKey(to: newKey, session: session)
        print("NFCUnlockDaemon: ChangeKey OK — tag programmed with new key.")

        // Register the user (store key + add user record)
        try KeychainManager.shared.saveMasterKey(newKey, for: username)
        UserManager.shared.addUser(username: username, uid: uid)
        print("NFCUnlockDaemon: User [\(username)] registered with UID=\(uid).")
        return uid
    }

    // MARK: EV2 mutual authentication (internal)

    private func authenticateAndUnlock(username: String, uid: String) throws {
        try authenticateAndUnlock(username: username, uid: uid, mode: .unlock)
    }

    private func authenticateAndUnlock(username: String, uid: String, mode: AuthMode) throws {
        guard let key = try KeychainManager.shared.getMasterKey(for: username) else {
            print("ERROR: Master key for \(username) not found.")
            return
        }

        print("NFCUnlockDaemon: Key loaded for \(username).")

        let session = try performEV2Auth(key: key, uid: uid)

        // ── Post-auth action ──────────────────────────────────────────────────
        print("Auth succeeded — user=\(username) uid=\(uid) ti=\(session.ti.hex())")

        switch mode {
        case .verifyOnly:
            return

        case .eraseTag:
            try changeKey(to: Data(repeating: 0, count: 16), session: session)
            UserManager.shared.removeUser(username: username)
            print("NFCUnlockDaemon: Tag erased and user [\(username)] removed.")

        case .unlock:
            let statePath = "/var/run/nfc_unlock.state"
            let token = "\(Date().timeIntervalSince1970)\n\(username)\n"
            try token.write(toFile: statePath, atomically: true, encoding: .utf8)
            chmod(statePath, 0600)
            resetFailures(uid: uid)
            print("NFCUnlockDaemon: Token written.")
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/caffeinate")
            process.arguments = ["-u", "-t", "1"]
            try process.run()
        }
    }

    // MARK: EV2 auth core — takes an explicit key, returns session state

    private func performEV2Auth(key: Data, uid: String) throws -> EV2Session {
        let ivZero = Data(repeating: 0, count: 16)

        // SELECT APPLICATION
        let selectAPDU: [UInt8] = [0x00, 0xA4, 0x04, 0x0C, 0x07,
                                   0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01, 0x00]
        guard let selRaw = sendRawAPDU(apdu: selectAPDU), selRaw.count >= 2 else {
            throw nfcError("SELECT APPLICATION — no response")
        }
        let selSW = u16SW(selRaw)
        guard selSW == 0x9000 else { throw nfcError("SELECT APPLICATION SW=\(swHex(selSW))") }
        print("SELECT APPLICATION OK.")

        // Phase 1: AuthenticateEV2First (INS=0x71)
        let phase1APDU: [UInt8] = [0x90, 0x71, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]
        guard let phase1Raw = sendRawAPDU(apdu: phase1APDU), phase1Raw.count >= 18 else {
            throw nfcError("Phase 1 — no response")
        }
        let sw1 = u16SW(phase1Raw)
        guard sw1 == 0x91AF else { throw nfcError("Phase 1 SW=\(swHex(sw1))"); }
        let rndB = AESCrypto.decrypt(key: key,
                                     data: phase1Raw.subdata(in: 0..<16),
                                     mode: .cbc(iv: ivZero))
        print("NFCUnlockDaemon: Phase 1 OK.")

        // Phase 2: send E(key, RndA || RndB')
        var rndA = Data(count: 16)
        _ = rndA.withUnsafeMutableBytes { SecRandomCopyBytes(nil, 16, $0.baseAddress!) }
        var phase2Plain = rndA; phase2Plain.append(rndB.rotatedLeftByOne())
        let phase2Enc = AESCrypto.encrypt(key: key, data: phase2Plain, mode: .cbc(iv: ivZero))
        var phase2APDU: [UInt8] = [0x90, 0xAF, 0x00, 0x00, 0x20]
        phase2APDU.append(contentsOf: phase2Enc); phase2APDU.append(0x00)

        guard let phase2Raw = sendRawAPDU(apdu: phase2APDU), phase2Raw.count >= 34 else {
            throw nfcError("Phase 2 — no response")
        }
        let sw2 = u16SW(phase2Raw)
        guard sw2 == 0x9100 else { throw nfcError("Phase 2 SW=\(swHex(sw2))") }

        // Session key derivation (AN12196 §6.5.1)
        var svTail = Data()
        svTail.append(rndA.subdata(in: 0..<2))
        for i in 0..<6 { svTail.append(rndA[2 + i] ^ rndB[i]) }
        svTail.append(rndB.subdata(in: 6..<16))
        svTail.append(rndA.subdata(in: 8..<16))
        var svENC = Data([0xA5, 0x5A, 0x00, 0x01, 0x00, 0x80]); svENC.append(svTail)
        var svMAC = Data([0x5A, 0xA5, 0x00, 0x01, 0x00, 0x80]); svMAC.append(svTail)
        let sesAuthENCKey = AESCMAC.cmac(key: key, message: svENC)
        let sesAuthMACKey = AESCMAC.cmac(key: key, message: svMAC)

        // Verify RndA' — three candidates (factory all-zeros key uses master-key path)
        let phase2EncData    = phase2Raw.subdata(in: 0..<32)
        let expectedRndAPrime = rndA.rotatedLeftByOne()
        let candidates: [(String, Data)] = [
            ("SesAuthENCKey", sesAuthENCKey),
            ("SesAuthMACKey", sesAuthMACKey),
            ("MasterKey",     key),
        ]
        var ti     = Data()
        var authOK = false
        for (label, decKey) in candidates {
            let dec = AESCrypto.decrypt(key: decKey, data: phase2EncData, mode: .cbc(iv: ivZero))
            guard dec.count >= 20 else { continue }
            if dec.subdata(in: 4..<20) == expectedRndAPrime {
                ti = dec.subdata(in: 0..<4); authOK = true
                print("NFCUnlockDaemon: RndA' verified [\(label)].")
                break
            }
        }
        guard authOK else {
            recordFailure(uid: uid)
            throw nfcError("RndA' mismatch — tag failed mutual auth")
        }
        return EV2Session(sesAuthENCKey: sesAuthENCKey, sesAuthMACKey: sesAuthMACKey, ti: ti)
    }

    // MARK: ChangeKey (same-key change, AN12196 §9.3.6)
    //
    // Works for any target key — erase (→ zeros) or program (→ new key).
    // PlainData = NewKey(16) || KeyVersion(1) || CRC32_JAMCRC(NewKey)(4)  [21 bytes]
    // EncData   = E_CBC(SesAuthENCKey, IV_ctr, ISO-padded PlainData)       [32 bytes]
    // MAC       = truncated CMAC (odd-indexed bytes) of C4||CtrLE||TI||KeyNo||EncData
    // APDU data = KeyNo(1) || EncData(32) || MAC(8)                        [41 bytes]

    private func changeKey(to newKey: Data, session: EV2Session) throws {
        let keyNo: UInt8      = 0x00
        let keyVersion: UInt8 = 0x00
        let cmdCounter        = 0

        var plainData = newKey
        plainData.append(keyVersion)
        plainData.append(crc32JAMCRC(newKey))

        // Encryption IV: E_ECB(SesAuthENCKey, 0xA55A||TI||CtrLE||0x00*8)
        var ivInput = Data([0xA5, 0x5A])
        ivInput.append(session.ti)
        ivInput.append(UInt8(cmdCounter & 0xFF))
        ivInput.append(UInt8((cmdCounter >> 8) & 0xFF))
        ivInput.append(Data(repeating: 0, count: 8))
        let encIV = AESCrypto.encrypt(key: session.sesAuthENCKey, data: ivInput, mode: .ecb)

        var paddedPlain = plainData
        paddedPlain.append(0x80)
        while paddedPlain.count % 16 != 0 { paddedPlain.append(0x00) }
        let encData = AESCrypto.encrypt(key: session.sesAuthENCKey,
                                        data: paddedPlain, mode: .cbc(iv: encIV))

        var macInput = Data([0xC4])
        macInput.append(UInt8(cmdCounter & 0xFF))
        macInput.append(UInt8((cmdCounter >> 8) & 0xFF))
        macInput.append(session.ti)
        macInput.append(Data([keyNo]))
        macInput.append(encData)
        let fullMAC  = AESCMAC.cmac(key: session.sesAuthMACKey, message: macInput)
        let truncMAC = Data([1,3,5,7,9,11,13,15].map { fullMAC[$0] })

        var cmdData = Data([keyNo]); cmdData.append(encData); cmdData.append(truncMAC)
        var apdu: [UInt8] = [0x90, 0xC4, 0x00, 0x00, UInt8(cmdData.count)]
        apdu.append(contentsOf: cmdData); apdu.append(0x00)

        print("NFCUnlockDaemon: Sending ChangeKey...")
        guard let resp = sendRawAPDU(apdu: apdu), resp.count >= 2 else {
            throw nfcError("ChangeKey — no response")
        }
        let sw = u16SW(resp)
        guard sw == 0x9100 else { throw nfcError("ChangeKey SW=\(swHex(sw))") }
        print("NFCUnlockDaemon: ChangeKey OK.")
    }

    // MARK: Error / SW helpers

    private func nfcError(_ msg: String) -> NSError {
        NSError(domain: "NFCUnlock", code: -1,
                userInfo: [NSLocalizedDescriptionKey: msg])
    }
    private func u16SW(_ d: Data) -> UInt16 {
        (UInt16(d[d.count-2]) << 8) | UInt16(d[d.count-1])
    }
    private func swHex(_ sw: UInt16) -> String { String(format: "%04X", sw) }

    // MARK: CRC32 JAMCRC (DESFire / NTAG 424 DNA variant — no final XOR)

    private func crc32JAMCRC(_ data: Data) -> Data {
        let poly: UInt32 = 0xEDB88320
        var crc: UInt32  = 0xFFFFFFFF
        for byte in data {
            crc ^= UInt32(byte)
            for _ in 0..<8 {
                crc = (crc & 1) != 0 ? (crc >> 1) ^ poly : crc >> 1
            }
        }
        // JAMCRC: omit the final 0xFFFFFFFF XOR that standard CRC32 applies
        return Data([UInt8(crc & 0xFF), UInt8((crc >> 8) & 0xFF),
                     UInt8((crc >> 16) & 0xFF), UInt8((crc >> 24) & 0xFF)])
    }
}

// MARK: - Execution Entrypoint
let args = CommandLine.arguments

if args.contains("--add-user") {
    guard let index = args.firstIndex(of: "--add-user"), index + 3 < args.count else {
        print("Usage: nfc_unlockd --add-user <username> <uid_hex> <key_hex>")
        exit(1)
    }
    let username = args[index + 1]
    let uid      = args[index + 2]
    let keyHex   = args[index + 3]

    guard let keyData = Data.fromHex(keyHex), keyData.count == 16 else {
        print("Error: AES key must be exactly 16 bytes (32 hex chars).")
        exit(1)
    }

    do {
        try KeychainManager.shared.saveMasterKey(keyData, for: username)
        UserManager.shared.addUser(username: username, uid: uid)
        print("Success: user [\(username)] UID=[\(uid)] registered.")
        exit(0)
    } catch {
        print("Error: \(error.localizedDescription)")
        exit(1)
    }

} else if args.contains("--remove-user") {
    guard let index = args.firstIndex(of: "--remove-user"), index + 1 < args.count else {
        print("Usage: nfc_unlockd --remove-user <username>")
        exit(1)
    }
    UserManager.shared.removeUser(username: args[index + 1])
    print("Success: removed user [\(args[index + 1])].")
    exit(0)

} else if args.contains("--suspend-user") {
    guard let index = args.firstIndex(of: "--suspend-user"), index + 1 < args.count else {
        print("Usage: nfc_unlockd --suspend-user <username>")
        exit(1)
    }
    UserManager.shared.suspendUser(username: args[index + 1])
    print("Success: suspended user [\(args[index + 1])].")
    exit(0)

} else if args.contains("--activate-user") {
    guard let index = args.firstIndex(of: "--activate-user"), index + 1 < args.count else {
        print("Usage: nfc_unlockd --activate-user <username>")
        exit(1)
    }
    UserManager.shared.activateUser(username: args[index + 1])
    print("Success: activated user [\(args[index + 1])].")
    exit(0)

} else if args.contains("--verify-tag") {
    // Dry-run EV2 mutual auth to confirm the tag + stored key are in sync.
    // Does NOT write a token or unlock the screen.
    guard let index = args.firstIndex(of: "--verify-tag"), index + 1 < args.count else {
        print("Usage: nfc_unlockd --verify-tag <username>")
        exit(1)
    }
    let username = args[index + 1]

    guard (try? KeychainManager.shared.getMasterKey(for: username)) != nil else {
        print("Error: No key found for \(username). Register with --add-user first.")
        exit(1)
    }

    guard pcsc_auth_ctx_open() == 0 else {
        print("Error: Could not open PC/SC context.")
        exit(1)
    }
    defer { pcsc_auth_ctx_close() }

    print("Waiting for tag — tap your NTAG 424 DNA tag now...")
    var readerBuf = [CChar](repeating: 0, count: 512)
    let waitResult = readerBuf.withUnsafeMutableBufferPointer { buf in
        pcsc_auth_wait_for_card(buf.baseAddress!, Int32(buf.count))
    }
    guard waitResult == 0 else { print("Error: No tag detected."); exit(1) }
    let readerName = String(cString: readerBuf)

    guard pcsc_auth_open(readerName) == 0 else {
        print("Error: Could not connect to tag.")
        exit(1)
    }
    defer { pcsc_auth_close() }

    // Quick UID check
    var uidResp = [UInt8](repeating: 0, count: 258)
    var uidLen  = UInt32(258)
    let uidAPDU: [UInt8] = [0xFF, 0xCA, 0x00, 0x00, 0x00]
    _ = uidAPDU.withUnsafeBytes { cmd in
        cmd.baseAddress.map { pcsc_auth_send($0.assumingMemoryBound(to: UInt8.self),
                                             UInt32(uidAPDU.count), &uidResp, &uidLen) }
    }
    if uidLen >= 2 {
        let uidData = Data(uidResp[0..<Int(uidLen) - 2])
        let uid = uidData.hex()
        print("Tag UID: \(uid)")
        if let user = UserManager.shared.getUserByUID(uid), user == username {
            print("UID matches registered user [\(username)]. ✓")
        } else {
            print("Warning: UID \(uid) is not registered to \(username).")
        }
    }

    // Run EV2 auth (but skip token write)
    // We reuse the full auth but check only RndA'
    let monitor = NFCMonitor()
    do {
        try monitor.verifyTagOnly(readerName: readerName, username: username)
        print("Key verification: PASSED ✓")
        exit(0)
    } catch {
        print("Key verification: FAILED ✗ — \(error.localizedDescription)")
        exit(2)
    }

} else if args.contains("--program-tag") {
    // Authenticate with the factory all-zeros key, write a new AES-128 key onto
    // the tag via ChangeKey (INS=0xC4), then register the user automatically.
    // UID is read from the tag — no need to supply it manually.
    guard let index = args.firstIndex(of: "--program-tag"), index + 2 < args.count else {
        print("Usage: nfc_unlockd --program-tag <username> <new_key_hex>")
        exit(1)
    }
    let username  = args[index + 1]
    let newKeyHex = args[index + 2]
    guard let newKey = Data.fromHex(newKeyHex), newKey.count == 16 else {
        print("Error: key must be 32 hex characters (16 bytes).")
        exit(1)
    }

    guard pcsc_auth_ctx_open() == 0 else { print("Error: PC/SC context failed."); exit(1) }
    defer { pcsc_auth_ctx_close() }

    print("Waiting for tag — tap your NTAG 424 DNA tag now...")
    var readerBuf = [CChar](repeating: 0, count: 512)
    let waitResult = readerBuf.withUnsafeMutableBufferPointer { buf in
        pcsc_auth_wait_for_card(buf.baseAddress!, Int32(buf.count))
    }
    guard waitResult == 0 else { print("Error: No tag detected."); exit(1) }
    let readerName = String(cString: readerBuf)

    guard pcsc_auth_open(readerName) == 0 else { print("Error: Could not connect."); exit(1) }
    defer { pcsc_auth_close() }

    let monitor = NFCMonitor()
    do {
        let uid = try monitor.programTag(username: username, newKey: newKey)
        print("Success: tag UID=\(uid) programmed and user [\(username)] registered.")
        exit(0)
    } catch {
        print("Error: \(error.localizedDescription)")
        exit(2)
    }

} else if args.contains("--erase-tag") {
    // Factory-reset the NTAG 424 DNA: authenticate with the stored key then send
    // ChangeKey (INS=0xC4) to overwrite key 0 with all-zeros.  The user record
    // and key file are removed from the daemon config on success.
    //
    // Use this to safely decommission a tag, or to recover a tag whose programmed
    // key you have stored but no longer want registered.
    guard let index = args.firstIndex(of: "--erase-tag"), index + 1 < args.count else {
        print("Usage: nfc_unlockd --erase-tag <username>")
        exit(1)
    }
    let username = args[index + 1]

    guard (try? KeychainManager.shared.getMasterKey(for: username)) != nil else {
        print("Error: No key found for \(username). Cannot authenticate to erase.")
        exit(1)
    }

    guard pcsc_auth_ctx_open() == 0 else {
        print("Error: Could not open PC/SC context.")
        exit(1)
    }
    defer { pcsc_auth_ctx_close() }

    print("Waiting for tag — tap the NTAG 424 DNA tag for user [\(username)]...")
    var readerBuf = [CChar](repeating: 0, count: 512)
    let waitResult = readerBuf.withUnsafeMutableBufferPointer { buf in
        pcsc_auth_wait_for_card(buf.baseAddress!, Int32(buf.count))
    }
    guard waitResult == 0 else { print("Error: No tag detected."); exit(1) }
    let readerName = String(cString: readerBuf)

    guard pcsc_auth_open(readerName) == 0 else {
        print("Error: Could not connect to tag.")
        exit(1)
    }
    defer { pcsc_auth_close() }

    let monitor = NFCMonitor()
    do {
        try monitor.eraseTagForUser(readerName: readerName, username: username)
        print("Tag erased successfully. Key reset to all-zeros (factory default).")
        print("User [\(username)] has been removed from the daemon config.")
        print("The tag can now be re-programmed with a new key.")
        exit(0)
    } catch {
        print("Error: Erase failed — \(error.localizedDescription)")
        exit(2)
    }

} else if args.contains("--generate-key") {
    // Generate a cryptographically random 16-byte AES key and print it as hex.
    // Use this key with --add-user, then program the same key onto the tag
    // (via the Whitbyjet app or any NTAG 424 DNA personalisation tool).
    var keyBytes = Data(count: 16)
    let result = keyBytes.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 16, $0.baseAddress!) }
    guard result == errSecSuccess else {
        print("Error: SecRandomCopyBytes failed (\(result)).")
        exit(1)
    }
    let hex = keyBytes.hex(uppercase: false)
    print("Generated AES-128 key: \(hex)")
    print("")
    print("Next steps:")
    print("  1. Program this key onto your NTAG 424 DNA tag using your tag")
    print("     personalisation tool (e.g. Whitbyjet app → Change Key).")
    print("  2. Register the user:")
    print("     sudo nfc_unlockd --add-user <username> <uid_hex> \(hex)")
    print("")
    print("Keep this key safe — it cannot be recovered once the window closes.")
    exit(0)

} else if args.contains("--help") || args.contains("-h") {
    print("""
    NFC Unlock for macOS — nfc_unlockd
    Copyright (C) 2026 Stuart Thomas. AGPL-3.0-or-later.

    Secure background daemon that authenticates NXP NTAG 424 DNA tags via
    EV2 mutual authentication (AES-128) and writes a short-lived token that
    the pam_nfc.so PAM module consumes to unlock the screensaver or login window.

    USAGE
      nfc_unlockd                          Run the daemon (called by launchd)
      nfc_unlockd --status                 Show reader list and registered users
      nfc_unlockd --add-user <user> <uid> <key_hex>
                                           Register a new NFC tag for a macOS user
      nfc_unlockd --remove-user <user>     Remove a user's tag registration
      nfc_unlockd --suspend-user <user>    Temporarily disable a user's tag
      nfc_unlockd --activate-user <user>   Re-enable a suspended tag
      nfc_unlockd --verify-tag <user>      Dry-run EV2 auth (no token written)
      nfc_unlockd --erase-tag <user>       ChangeKey to all-zeros, remove user record
      nfc_unlockd --generate-key           Print a random AES-128 key as 32 hex chars
      nfc_unlockd --help                   Show this help

    ARGUMENTS
      <user>      macOS short username (e.g. stuart)
      <uid>       Tag UID as hex string (e.g. 046F30BA1E1E90)
      <key_hex>   AES-128 key as 32 hex characters (e.g. 00000000000000000000000000000000)

    FILES
      /etc/nfc_users.json                  User → UID mapping and status
      /etc/nfc_keys/<user>.key             AES-128 key, root-owned, mode 0600
      /var/run/nfc_unlock.state            Short-lived auth token (5-second TTL)
      /var/log/nfc_unlockd.out.log         Daemon log
      /Library/LaunchDaemons/com.antigravity.nfc_unlock.plist
                                           launchd plist (loaded at boot)

    MANAGED BY
      Use the NFC Unlock Manager menu-bar app for a graphical interface.

    MORE INFORMATION
      https://github.com/jetnoir/nfc-unlock-macos
      Commercial licensing: stuart.thomas@mac.com
    """)
    exit(0)

} else if args.contains("--status") {
    print("=== macOS NFC Unlock — Status ===")
    if let manager = TKSmartCardSlotManager.default {
        let names = manager.slotNames
        print("Connected readers: \(names.count)")
        for name in names { print("  - \(name)") }
    }
    print("Registered users: \(UserManager.shared.users.count)")
    for (user, config) in UserManager.shared.users {
        let hasKey = (try? KeychainManager.shared.getMasterKey(for: user)) != nil
        print("  - \(user)  UID=\(config.uid)  status=\(config.status)  key=\(hasKey ? "OK" : "MISSING")")
    }
    exit(0)

} else {
    print("NFCUnlockDaemon: Starting. UID=\(getuid())")
    let monitor = NFCMonitor()
    monitor.start()
    withExtendedLifetime(monitor) {
        dispatchMain()
    }
}
