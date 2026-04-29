# Secure NFC Unlock for macOS Tahoe

This solution provides a native background service enabling cryptographic unlocking of a Mac using an NTAG 424 DNA tag.

## Cryptographic Key Configuration

To store the AES-128 pre-shared key into the macOS Keychain:
```bash
./nfc_unlockd --setup-key [32-character-hex-key]
```

## Compilation and Codesigning

### Build the Service Daemons
```bash
swiftc -O nfc_unlockd.swift -o nfc_unlockd
clang -fPIC -dynamiclib -lpam pam_nfc.c -o pam_nfc.so
```

### Apple Silicon Codesigning
To enable entitlement boundaries for execution context (specifically `com.apple.security.smartcard`):
```bash
codesign --force --sign - --entitlements entitlements.plist --options runtime nfc_unlockd
codesign --force --sign - pam_nfc.so
```

## Installation

1. **Daemon Integration**:
   ```bash
   sudo cp nfc_unlockd /usr/local/bin/
   sudo cp com.antigravity.nfc_unlock.plist /Library/LaunchDaemons/
   sudo launchctl load -w /Library/LaunchDaemons/com.antigravity.nfc_unlock.plist
   ```

2. **PAM Integration**:
   ```bash
   sudo cp pam_nfc.so /usr/local/lib/pam/
   ```
   Add the authentication logic to the top of `/etc/pam.d/screensaver`:
   ```text
   auth       sufficient     /usr/local/lib/pam/pam_nfc.so
   ```

All components require administrative oversight.
