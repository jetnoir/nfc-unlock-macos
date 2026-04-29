# Operations Manual — macOS NFC Unlock Infrastructure

## System Architecture

The security loop runs across two isolated system contexts:

1. **Background Daemon (`nfc_unlockd`)**: Executes with persistent root level access to probe connected hardware slots.
2. **Bridged PAM Module (`pam_nfc.so`)**: Validates secure cached timestamp intervals under authorization scenarios.

## Component Maintenance

- **Log Aggregation**: 
  - `/var/log/nfc_unlockd.out.log`
  - `/var/log/nfc_unlockd.err.log`
- **Daemon Controls**:
  - Load: `sudo launchctl load -w /Library/LaunchDaemons/com.antigravity.nfc_unlock.plist`
  - Unload: `sudo launchctl unload -w /Library/LaunchDaemons/com.antigravity.nfc_unlock.plist`

## Troubleshooting

- **Card Not Detected**:
  Run `./nfc_unlockd --status` to verify hardware integration boundaries. Ensure the `com.apple.security.smartcard` entitlements have signed constraints.
- **Challenge Authentication Failures**:
  Verify AES configurations via local CLI parameters.

## Emergency Backout Instructions

Should authentication states corrupt, execute removal commands:

1. Strip PAM integrations inside `/etc/pam.d/screensaver` by deleting:
   `auth       sufficient     /usr/local/lib/pam/pam_nfc.so`
2. Clean execution paths:
   ```bash
   sudo launchctl unload -w /Library/LaunchDaemons/com.antigravity.nfc_unlock.plist
   sudo rm /Library/LaunchDaemons/com.antigravity.nfc_unlock.plist
   sudo rm /usr/local/bin/nfc_unlockd
   sudo rm /usr/local/lib/pam/pam_nfc.so
   sudo rm /etc/nfc_users.json
   ```
