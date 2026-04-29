# User Manual — NFC Unlock for macOS

## How to Unlock

### Screensaver / Lock Screen

1. **Tap** your NTAG 424 DNA tag on the ACS reader.
2. **Press Enter** at the lock screen (leave the password field empty).
3. Done — the screen unlocks immediately.

> The NFC token is valid for **5 seconds** after the tap.
> Tap first, then press Enter within that window.
> If you miss it, just tap again.

### Login Window (boot / Switch User)

1. Select your user account in the login window.
2. **Tap** the tag on the reader.
3. Leave the password field **empty** and press **Enter**.
4. Done.

---

## Administrative Commands

All commands require `sudo`.

### Register a tag
```bash
sudo nfc_unlockd --add-user <username> <uid_hex> <key_hex>
```
Example (all-zeros test key):
```bash
sudo nfc_unlockd --add-user stuart 046F30BA1E1E90 00000000000000000000000000000000
```

### Remove a user
```bash
sudo nfc_unlockd --remove-user <username>
```

> **Note:** After adding or removing a user, the running daemon picks up the
> change automatically on the next tap — no restart needed.

### Suspend / re-activate a user
```bash
sudo nfc_unlockd --suspend-user <username>
sudo nfc_unlockd --activate-user <username>
```

### Show readers and registered users
```bash
sudo nfc_unlockd --status
```

---

## Watching the Log

```bash
sudo tail -f /var/log/nfc_unlockd.out.log
```

A successful unlock looks like:
```
Auth succeeded — user=stuart uid=046F30BA1E1E90 ti=566D70E4
NFCUnlockDaemon: Token written.
```
