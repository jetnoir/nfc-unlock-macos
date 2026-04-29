# Operations Manual — macOS NFC Unlock Infrastructure

## System Architecture

Three components work together:

1. **Background Daemon (`nfc_unlockd`)** — runs as root via LaunchDaemon. Uses raw
   PC/SC (`SCardGetStatusChange` / `SCardTransmit`) for card detection, UID read,
   and NTAG 424 DNA EV2 mutual authentication. Writes a short-lived token to
   `/var/run/nfc_unlock.state` on success and wakes the display via `caffeinate`.

2. **PAM Module (`pam_nfc.so`)** — validates the token at the lock screen. Installed
   into all macOS screensaver and login PAM stacks so it fires regardless of which
   auth method the OS selects (Touch ID path, password path, AKS, etc.).

3. **Key Store (`/etc/nfc_keys/`)** — root-owned directory (mode 0700). Each user's
   16-byte AES master key is stored as `<username>.key` (mode 0600).

### Token File

Path: `/var/run/nfc_unlock.state`  
Format:
```
<unix_timestamp_float>\n
<username>\n
```
Written atomically, mode 0600, owner root. Single-use — unlinked by PAM on first
successful read.

### Authentication Flow

```
Tag tapped
  → SCardGetStatusChange detects card presence
  → SCardTransmit: FF CA 00 00 00 → UID (7 bytes)
  → Lookup UID in /etc/nfc_users.json → username
  → Rate-limit check (5 failures / 5 min → 5-min lockout)
  → SCardTransmit: SELECT APPLICATION (AID D2760000850101)
  → EV2 Phase 1 (INS=0x71): card returns E_k(RndB)
  → EV2 Phase 2 (INS=0xAF): PCD sends E_k(RndA || RndB'), card returns
    E_SesKey(TI || RndA' || PDcap2 || PCDcap2)
  → Verify RndA' — mutual auth confirmed
  → Write /var/run/nfc_unlock.state, chmod 0600
  → caffeinate -u -t 1 (wakes display)
  → User presses Enter at lock screen
  → PAM: pam_nfc.so checks token owner / age (<5 s) / username match
  → unlink token → PAM_SUCCESS → screen unlocks
```

### PAM Configuration

Installed in all screensaver stacks by `deploy.sh`:

```
auth       sufficient     /usr/local/lib/pam/pam_nfc.so
```

Stacks patched:
- `/etc/pam.d/screensaver`        (password fallback)
- `/etc/pam.d/screensaver_la`     (Touch ID / Local Authentication)
- `/etc/pam.d/screensaver_aks`    (Secure Enclave / AKS)
- `/etc/pam.d/screensaver_new`    (Sonoma+ password)
- `/etc/pam.d/screensaver_new_la` (Sonoma+ LA)
- `/etc/pam.d/screensaver_new_aks`(Sonoma+ AKS)
- `/etc/pam.d/login`              (login window)

## Security Controls

- **Mutual authentication**: tag proves knowledge of master key; Mac verifies
  RndA' — neither side can be spoofed without the key.
- **Rate limiting**: 5 consecutive auth failures for a UID within 5 minutes
  triggers a 5-minute lockout (in-memory, resets on daemon restart).
- **Username binding**: token encodes the authenticated username; PAM rejects
  any mismatch, preventing cross-user token abuse at the login window.
- **Token TTL**: 5-second window; single-use (unlinked on first PAM read).
- **Key isolation**: keys stored at `/etc/nfc_keys/` (root:wheel, 0700); each
  key file is 0600. Not stored in Keychain (inaccessible to root LaunchDaemons).
- **Hot config reload**: `UserManager` re-reads `/etc/nfc_users.json` on every
  tap — `--add-user` / `--remove-user` take effect immediately, no restart needed.

## Build

```bash
SDK=$(xcrun --show-sdk-path)

# Compile PC/SC bridge
xcrun clang -c pcsc_auth.c -o pcsc_auth.o -F"${SDK}/System/Library/Frameworks"

# Compile + link daemon
xcrun swiftc -O nfc_unlockd.swift pcsc_auth.o -o nfc_unlockd \
  -import-objc-header pcsc_auth.h \
  -F"${SDK}/System/Library/Frameworks" \
  -Xlinker -framework -Xlinker PCSC

# Sign
codesign --force --sign - --entitlements entitlements.plist --options runtime nfc_unlockd

# PAM module
clang -fPIC -dynamiclib -lpam pam_nfc.c -o pam_nfc.so
```

## Deployment

```bash
sudo bash deploy.sh
sudo nfc_unlockd --add-user <username> <uid_hex> <key_hex>
```

## Daemon Controls

```bash
sudo launchctl load   -w /Library/LaunchDaemons/com.antigravity.nfc_unlock.plist
sudo launchctl unload -w /Library/LaunchDaemons/com.antigravity.nfc_unlock.plist
sudo tail -f /var/log/nfc_unlockd.out.log
sudo tail -f /var/log/nfc_unlockd.err.log
```

## Troubleshooting

**Tag not detected / daemon silent**: check `nfc_unlockd.err.log` for PC/SC errors.
Confirm reader is visible: `sudo nfc_unlockd --status`.

**SW=0x9140 on Phase 1**: SELECT APPLICATION not sent (old binary). Redeploy.

**Auth always fails (RndA' mismatch)**: master key mismatch. Re-register the user:
```bash
sudo nfc_unlockd --add-user <username> <uid_hex> <correct_key_hex>
```

**Screensaver doesn't dismiss after Enter**: confirm all screensaver PAM stacks have
the NFC line (`sudo bash deploy.sh` patches them all). Check that the tap happened
within 5 seconds before pressing Enter.

**"Key file not found"**: user was removed (`--remove-user`) but daemon still has
stale in-memory mapping — this can't happen now (config is reloaded on every tap).
If it persists, re-run `--add-user`.

**Login window — nothing happens**: confirm `/etc/pam.d/login` has the NFC line.
Tap must be within 5 seconds of pressing Enter.

## Emergency Backout

```bash
# Remove PAM lines from all stacks
for f in screensaver screensaver_la screensaver_aks \
         screensaver_new screensaver_new_la screensaver_new_aks login; do
    sudo sed -i '' '/pam_nfc/d' /etc/pam.d/$f 2>/dev/null
done

# Stop and remove daemon
sudo launchctl unload -w /Library/LaunchDaemons/com.antigravity.nfc_unlock.plist
sudo rm -f /Library/LaunchDaemons/com.antigravity.nfc_unlock.plist
sudo rm -f /usr/local/bin/nfc_unlockd
sudo rm -f /usr/local/lib/pam/pam_nfc.so
sudo rm -rf /etc/nfc_keys
sudo rm -f /etc/nfc_users.json
sudo rm -f /var/run/nfc_unlock.state
```

## Log Patterns

```
NFCUnlockDaemon: PC/SC context established. Waiting for tags...
NFCUnlockDaemon: Tag detected on [ACS ACR1552 1S CL Reader(2)]
NFCUnlockDaemon: Tag UID = 046F30BA1E1E90
Auth succeeded — user=stuart uid=046F30BA1E1E90 ti=566D70E4
NFCUnlockDaemon: Token written.
SECURITY: UID 046F30BA1E1E90 is rate-limited. Skipping auth.
ERROR: RndA' mismatch — tag failed mutual auth.
```
