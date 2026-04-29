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
- **Cleanup protocols**: Remove `/var/run/nfc_unlock.state` to revoke rogue authentications.
