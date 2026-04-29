#!/bin/bash
set -e

PAM_LINE="auth       sufficient     /usr/local/lib/pam/pam_nfc.so"

install_pam_line() {
    local pam_file="$1"
    if ! grep -qF "pam_nfc.so" "$pam_file"; then
        # Insert before the first 'auth' line
        sudo sed -i '' "1s|^|${PAM_LINE}\n|" "$pam_file"
        echo "PAM: Installed NFC line in $pam_file"
    else
        echo "PAM: NFC line already present in $pam_file"
    fi
}

echo "Stopping daemon..."
sudo launchctl unload -w /Library/LaunchDaemons/com.antigravity.nfc_unlock.plist 2>/dev/null || true

echo "Copying binaries..."
sudo cp nfc_unlockd /usr/local/bin/
sudo mkdir -p /usr/local/lib/pam
sudo cp pam_nfc.so /usr/local/lib/pam/

echo "Copying plist..."
sudo cp com.antigravity.nfc_unlock.plist /Library/LaunchDaemons/

echo "Configuring PAM..."
# macOS dynamically selects the screensaver PAM stack depending on the
# authentication method available (Touch ID → screensaver_la, AKS →
# screensaver_aks, password → screensaver, etc.).  Install into all of
# them so the NFC check fires regardless of which stack macOS picks.
for pam_file in \
    /etc/pam.d/screensaver \
    /etc/pam.d/screensaver_la \
    /etc/pam.d/screensaver_aks \
    /etc/pam.d/screensaver_new \
    /etc/pam.d/screensaver_new_la \
    /etc/pam.d/screensaver_new_aks \
    /etc/pam.d/login
do
    [ -f "$pam_file" ] && install_pam_line "$pam_file"
done

echo "Starting daemon..."
sudo launchctl load -w /Library/LaunchDaemons/com.antigravity.nfc_unlock.plist
echo "Daemon restarted. Checking status..."
sudo launchctl list | grep nfc_unlock
