//
//  nfc_unlockd.swift
//  Secure background service for unlocking macOS with NTAG 424 DNA
//
//  Copyright 2026 Stuart Thomas. All rights reserved.
//  Protected under the Copyright, Designs and Patents Act 1988 (CDPA).
//  Unauthorised copying, modification, distribution, or use of this
//  software, via any medium, is strictly prohibited.
//

import Foundation
import CryptoTokenKit
import Security
import CommonCrypto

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

    private static func aesEncryptBlock(key: Data, block: Data) -> Data {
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

// MARK: - Keychain Manager
class KeychainManager {
    static let shared = KeychainManager()
    private let service = "com.antigravity.nfc_unlock"

    private init() {}

    func saveMasterKey(_ key: Data, for username: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: username,
            kSecValueData as String: key,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]
        SecItemDelete(query as CFDictionary)
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw NSError(domain: "KeychainError", code: Int(status), userInfo: [NSLocalizedDescriptionKey: "Failed to store key for user \(username)."])
        }
    }

    func getMasterKey(for username: String) throws -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: username,
            kSecReturnData as String: true
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else {
            throw NSError(domain: "KeychainError", code: Int(status), userInfo: [NSLocalizedDescriptionKey: "Failed to retrieve key for user \(username)."])
        }
        return result as? Data
    }

    func deleteMasterKey(for username: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: username
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw NSError(domain: "KeychainError", code: Int(status), userInfo: [NSLocalizedDescriptionKey: "Failed to erase key for user \(username)."])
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

    private init() {
        load()
    }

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

// MARK: - NFC Monitor & Authentication
class NFCMonitor {
    var slotManager: TKSmartCardSlotManager?
    var observation: NSKeyValueObservation?

    func start() {
        guard let manager = TKSmartCardSlotManager.default else {
            print("ERROR: Unable to access TKSmartCardSlotManager.")
            return
        }
        self.slotManager = manager
        print("NFCUnlockDaemon: Polling for smartcard readers...")
        pollSlots()
    }

    private func pollSlots() {
        guard let manager = slotManager else { return }
        let names = manager.slotNames

        if names.isEmpty {
            DispatchQueue.global().asyncAfter(deadline: .now() + 2.0) {
                self.pollSlots()
            }
            return
        }

        let slotName = names.first!
        print("NFCUnlockDaemon: Observing slot [\(slotName)]")

        manager.getSlot(withName: slotName) { [weak self] slot in
            guard let slot = slot else { return }
            self?.observation = slot.observe(\.state, options: [.initial, .new]) { slot, _ in
                switch slot.state {
                case .validCard:
                    print("NFCUnlockDaemon: Tag detected.")
                    self?.handleCardInsertion(slot: slot)
                case .empty:
                    print("NFCUnlockDaemon: Slot is empty.")
                case .missing:
                    print("NFCUnlockDaemon: Slot missing.")
                case .probing:
                    print("NFCUnlockDaemon: Probing for tag...")
                case .muteCard:
                    print("NFCUnlockDaemon: Card is unresponsive (mute).")
                @unknown default:
                    break
                }
            }
        }
    }

    private func handleCardInsertion(slot: TKSmartCardSlot) {
        guard let card = slot.makeSmartCard() else {
            print("ERROR: Failed to configure TKSmartCard context.")
            return
        }

        card.beginSession { [weak self] (success, error) in
            guard success, error == nil else {
                print("ERROR: Failed to begin smartcard communication session: \(String(describing: error))")
                return
            }
            defer { card.endSession() }

            do {
                // Read the Tag's UID first to identify corresponding user
                card.cla = 0xFF
                let (sw, uidData) = try card.send(ins: 0xCA, p1: 0x00, p2: 0x00, data: nil, le: 0x00)
                
                guard sw == 0x9000 else {
                    print("ERROR: Failed to fetch hardware UID (SW: \(String(format: "%04X", sw))).")
                    return
                }
                
                let uid = uidData.hex()
                print("NFCUnlockDaemon: Read Tag UID: \(uid)")
                
                guard let targetUser = UserManager.shared.getUserByUID(uid) else {
                    print("NFCUnlockDaemon: UID \(uid) does not correspond to an active configured user.")
                    return
                }
                
                print("NFCUnlockDaemon: Identified User: \(targetUser). Running mutual authentication...")
                try self?.authenticateAndUnlock(card: card, username: targetUser)
            } catch {
                print("ERROR: Cryptographic authentication aborted: \(error.localizedDescription)")
            }
        }
    }

    private func authenticateAndUnlock(card: TKSmartCard, username: String) throws {
        guard let key = try KeychainManager.shared.getMasterKey(for: username) else {
            print("ERROR: Master key for \(username) not resolved from Keychain.")
            return
        }

        // Phase 1: Send proprietary command 0x71
        card.cla = 0x90
        let (sw, phase1Response) = try card.send(ins: 0x71, p1: 0x00, p2: 0x00, data: Data([0x00, 0x00]), le: 0x00)
        guard sw == 0x91AF || (sw & 0xFF00 == 0x9100 && sw & 0xFF == 0xAF) else {
            print("ERROR: Authentication Phase 1 failed (SW: \(String(format: "%04X", sw))).")
            return
        }

        let encryptedRndB = phase1Response
        let ivZero = Data(repeating: 0, count: 16)
        let rndB = AESCrypto.decrypt(key: key, data: encryptedRndB, mode: .cbc(iv: ivZero))

        // Phase 2: Generate RndA challenge
        var rndA = Data(count: 16)
        _ = rndA.withUnsafeMutableBytes { buffer in
            SecRandomCopyBytes(nil, 16, buffer.baseAddress!)
        }

        let rndBPrime = rndB.rotatedLeftByOne()
        var phase2PlainData = rndA
        phase2PlainData.append(rndBPrime)

        let phase2Encrypted = AESCrypto.encrypt(key: key, data: phase2PlainData, mode: .cbc(iv: ivZero))

        card.cla = 0x90
        let (sw2, phase2Response) = try card.send(ins: 0xAF, p1: 0x00, p2: 0x00, data: phase2Encrypted, le: 0x00)
        guard sw2 == 0x9100 || sw2 == 0x9000 else {
            print("ERROR: Authentication Phase 2 failed (SW: \(String(format: "%04X", sw2))).")
            return
        }

        let expectedRndAPrime = rndA.rotatedLeftByOne()

        // Formulate session key candidates
        var svTail = Data()
        svTail.append(rndA.subdata(in: 0..<2))
        for i in 0..<6 { svTail.append(rndA[2 + i] ^ rndB[i]) }
        svTail.append(rndB.subdata(in: 6..<16))
        svTail.append(rndA.subdata(in: 8..<16))

        var svA55A = Data([0xA5, 0x5A, 0x00, 0x01, 0x00, 0x80])
        svA55A.append(svTail)
        var sv5AA5 = Data([0x5A, 0xA5, 0x00, 0x01, 0x00, 0x80])
        sv5AA5.append(svTail)

        let keyA55A = AESCMAC.cmac(key: key, message: svA55A)
        let key5AA5 = AESCMAC.cmac(key: key, message: sv5AA5)

        let candidates: [(String, Data)] = [
            ("A55A", keyA55A),
            ("5AA5", key5AA5),
            ("K", key)
        ]

        var authSucceeded = false
        for (label, decKey) in candidates {
            let dec = AESCrypto.decrypt(key: decKey, data: phase2Response, mode: .cbc(iv: ivZero))
            guard dec.count >= 20 else { continue }
            let rndAP = dec.subdata(in: 4..<20)
            if rndAP == expectedRndAPrime {
                authSucceeded = true
                print("NFCUnlockDaemon: Challenge validated against candidate [\(label)].")
                break
            }
        }

        guard authSucceeded else {
            print("ERROR: Failed cryptographic verification. Unauthorised tag.")
            return
        }

        print("NFCUnlockDaemon: Cryptographic verification succeeded for \(username).")

        let statePath = "/var/run/nfc_unlock.state"
        let token = "\(Date().timeIntervalSince1970)\n"
        try token.write(toFile: statePath, atomically: true, encoding: .utf8)
        chmod(statePath, 0600)

        print("NFCUnlockDaemon: Authorisation token cached.")

        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/caffeinate")
        process.arguments = ["-u", "-t", "1"]
        try process.run()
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
    let uid = args[index + 2]
    let keyHex = args[index + 3]
    
    guard let keyData = Data.fromHex(keyHex), keyData.count == 16 else {
        print("Error: AES key must comprise exactly 16 bytes.")
        exit(1)
    }
    
    do {
        try KeychainManager.shared.saveMasterKey(keyData, for: username)
        UserManager.shared.addUser(username: username, uid: uid)
        print("Success: Configured user [\(username)] with UID [\(uid)].")
        exit(0)
    } catch {
        print("Error: Administrative update failed: \(error.localizedDescription)")
        exit(1)
    }
} else if args.contains("--remove-user") {
    guard let index = args.firstIndex(of: "--remove-user"), index + 1 < args.count else {
        print("Usage: nfc_unlockd --remove-user <username>")
        exit(1)
    }
    let username = args[index + 1]
    UserManager.shared.removeUser(username: username)
    print("Success: Removed user [\(username)].")
    exit(0)
} else if args.contains("--suspend-user") {
    guard let index = args.firstIndex(of: "--suspend-user"), index + 1 < args.count else {
        print("Usage: nfc_unlockd --suspend-user <username>")
        exit(1)
    }
    let username = args[index + 1]
    UserManager.shared.suspendUser(username: username)
    print("Success: Suspended user [\(username)].")
    exit(0)
} else if args.contains("--activate-user") {
    guard let index = args.firstIndex(of: "--activate-user"), index + 1 < args.count else {
        print("Usage: nfc_unlockd --activate-user <username>")
        exit(1)
    }
    let username = args[index + 1]
    UserManager.shared.activateUser(username: username)
    print("Success: Activated user [\(username)].")
    exit(0)
} else if args.contains("--status") {
    print("=== macOS NFC Background Service Status ===")
    if let manager = TKSmartCardSlotManager.default {
        let names = manager.slotNames
        print("Connected Readers: \(names.count)")
        for name in names {
            print(" - \(name)")
            let semaphore = DispatchSemaphore(value: 0)
            manager.getSlot(withName: name) { slot in
                guard let slot = slot, slot.state == .validCard, let card = slot.makeSmartCard() else {
                    semaphore.signal()
                    return
                }
                card.beginSession { success, _ in
                    if success {
                        card.cla = 0xFF
                        if let (sw, uidData) = try? card.send(ins: 0xCA, p1: 0x00, p2: 0x00, data: nil, le: 0x00), sw == 0x9000 {
                            print("   [Active Tag UID: \(uidData.hex())]")
                        }
                        card.endSession()
                    }
                    semaphore.signal()
                }
            }
            _ = semaphore.wait(timeout: .now() + 1.0)
        }
    }
    print("Registered Users: \(UserManager.shared.users.count)")
    for (user, config) in UserManager.shared.users {
        let hasKey = (try? KeychainManager.shared.getMasterKey(for: user)) != nil
        print(" - \(user) (UID: \(config.uid), Status: \(config.status), Key: \(hasKey ? "Set" : "Missing"))")
    }
    exit(0)
} else {
    let monitor = NFCMonitor()
    monitor.start()
    dispatchMain()
}
