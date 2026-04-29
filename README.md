# NFC Unlock for macOS

**Unlock your Mac screensaver and login window by tapping an NXP NTAG 424 DNA NFC tag.**

No password. No Touch ID. Just tap.

> The first native macOS implementation of NTAG 424 DNA EV2 mutual authentication for screensaver and login-window unlock.

---

## Features

- **EV2 mutual authentication** — AES-128 CMAC challenge-response; the tag proves it holds the key without ever transmitting it
- **Menu-bar GUI** — add users, suspend/activate tags, verify keys, view live daemon log — no Terminal required
- **Zero-latency daemon** — pure PC/SC (`SCardGetStatusChange`), no polling delay
- **Multi-stack PAM** — installs into all macOS screensaver PAM stacks automatically (screensaver, screensaver_la, screensaver_aks, login)
- **Username binding** — each token is tied to a specific macOS user; tapping user A's tag at user B's lock screen is rejected
- **Rate limiting** — 5 failures per 5 minutes per UID before the tag is silenced
- **Secure key storage** — AES-128 keys stored in root-owned files (`/etc/nfc_keys/`, mode 0600), never in the log
- **Hot config reload** — add/remove users without restarting the daemon
- **macOS 14+ (Sonoma)** — uses only system frameworks: CommonCrypto, PCSC, Security, PAM

---

## Quick Start

### 1. Build

```bash
# Compile the C bridge
SDK=$(xcrun --show-sdk-path)
clang -c pcsc_auth.c -I"${SDK}/usr/include" \
      -F"${SDK}/System/Library/Frameworks" -o pcsc_auth.o

# Build the daemon
xcrun swiftc -O nfc_unlockd.swift pcsc_auth.o -o nfc_unlockd \
  -import-objc-header pcsc_auth.h \
  -F"${SDK}/System/Library/Frameworks" \
  -Xlinker -framework -Xlinker PCSC

# Build the PAM module
clang -fPIC -dynamiclib -lpam pam_nfc.c -o pam_nfc.so

# Sign both
codesign --force --sign - --entitlements entitlements.plist \
         --options runtime nfc_unlockd
codesign --force --sign - pam_nfc.so
```

### 2. Deploy

```bash
sudo bash deploy.sh
```

This installs the daemon, PAM module, launchd plist, and patches all screensaver PAM stacks.

### 3. Register a tag

**Via the GUI** (recommended): click the lock icon in the menu bar → Users tab → **+ Add**.

**Via the command line**:

```bash
# Generate a random AES-128 key
sudo nfc_unlockd --generate-key

# Register the tag (UID printed on the tag or read from --status output)
sudo nfc_unlockd --add-user stuart 046F30BA1E1E90 <32-hex-key>
```

### 4. Unlock

Lock your screen (⌃⌘Q), tap your tag, then press **Enter** (PAM fires on credential submission).

---

## Hardware Requirements

| Component | Requirement |
|-----------|-------------|
| NFC Reader | Any PC/SC-compatible ACR reader (tested: ACS ACR1552) |
| NFC Tag | NXP NTAG 424 DNA (not NTAG 213/215/216 — EV2 is required) |
| macOS | 14.0 Sonoma or later |
| Architecture | Apple Silicon or Intel |

---

## Architecture

```
┌─────────────────────────────────────┐
│  NFC Unlock Manager.app             │  Menu-bar GUI (SwiftUI)
│  (menu bar, users, log)             │  Communicates via AppleScript +
└──────────────┬──────────────────────┘  log file tail
               │ launchctl / pgrep
┌──────────────▼──────────────────────┐
│  nfc_unlockd  (root daemon)         │  PC/SC → EV2 auth → token write
│  /usr/local/bin/nfc_unlockd         │
└──────────────┬──────────────────────┘
               │ writes /var/run/nfc_unlock.state
┌──────────────▼──────────────────────┐
│  pam_nfc.so  (PAM module)           │  Reads token, checks TTL + username
│  /usr/local/lib/pam/pam_nfc.so      │  Returns PAM_SUCCESS once then deletes
└─────────────────────────────────────┘
```

---

## Protocol Details

### EV2 Mutual Authentication (AN12196)

1. **SELECT APPLICATION** — `00 A4 04 0C 07 D2 76 00 00 85 01 01 00`
2. **Phase 1** — `AuthenticateEV2First` (INS=0x71): reader sends key number; tag returns `E(key, RndB)`
3. **Phase 2** — reader sends `E(key, RndA || RndB')` (RndB rotated left 1 byte); tag returns TI || `E(SesAuthENCKey, RndA')`
4. **Verify** — reader checks `RndA'` equals `RndA` rotated left 1 byte

Session keys are derived per AN12196 §6.5.1 using AES-128 CMAC with the `A55A` / `5AA5` diversification vectors.

### Token File

`/var/run/nfc_unlock.state` — root-owned, mode 0600:

```
<unix_timestamp>
<macOS_username>
```

PAM checks the timestamp is within 5 seconds, validates the username matches the PAM user, then deletes the file (single-use).

---

## Command Reference

```
nfc_unlockd                             Run the daemon (called by launchd)
nfc_unlockd --status                    Show reader list and registered users
nfc_unlockd --add-user <u> <uid> <key>  Register a new NFC tag
nfc_unlockd --remove-user <u>           Remove a user's tag registration
nfc_unlockd --suspend-user <u>          Temporarily disable a tag
nfc_unlockd --activate-user <u>         Re-enable a suspended tag
nfc_unlockd --verify-tag <u>            Dry-run EV2 auth (no token written)
nfc_unlockd --generate-key              Print a random AES-128 key (32 hex chars)
nfc_unlockd --help                      Show help
```

---

## Files

| Path | Purpose |
|------|---------|
| `/usr/local/bin/nfc_unlockd` | Daemon binary |
| `/usr/local/lib/pam/pam_nfc.so` | PAM module |
| `/etc/nfc_users.json` | User → UID mapping and status |
| `/etc/nfc_keys/<user>.key` | AES-128 key (root, mode 0600) |
| `/var/run/nfc_unlock.state` | Auth token (5-second TTL, single-use) |
| `/var/log/nfc_unlockd.out.log` | Daemon log |
| `/Library/LaunchDaemons/com.antigravity.nfc_unlock.plist` | launchd plist |

---

## Tested Against

- ✅ ACS ACR1552 NFC reader
- ✅ NXP NTAG 424 DNA (factory-default all-zeros key)
- ✅ NXP NTAG 424 DNA (custom AES-128 key)
- ✅ macOS 15 Sequoia (Apple Silicon M-series)
- ✅ Screensaver unlock (all PAM stacks: screensaver, screensaver_la, screensaver_aks)
- ✅ Login window unlock (pam.d/login)

---

## Licence

AGPL-3.0-or-later. See [LICENSE](LICENSE) for full terms including the dual-licence (AGPL / commercial) and English law provisions.

Commercial licensing (for proprietary or embedded use): stuart.thomas@mac.com

---

## Author

**Stuart Thomas**
Whitby, North Yorkshire, England
stuart.thomas@mac.com · https://stuart-thomas.com

---

*Copyright © 2026 Stuart Thomas. All rights reserved.*
*Protected under the Copyright, Designs and Patents Act 1988 (CDPA).*
*Moral rights asserted under sections 77 and 80.*
