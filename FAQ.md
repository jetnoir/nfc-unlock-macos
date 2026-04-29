# Frequently Asked Questions — NFC Unlock for macOS

---

## Unlocking

### Why do I have to press Enter after tapping? Why doesn't it just unlock automatically?

macOS PAM (the authentication layer) only runs when a credential is actually submitted
— it doesn't watch for tokens in the background. Tapping the tag writes a short-lived
token; pressing Enter tells macOS to check for it. The sequence is always:

> **Tap tag → see display wake → press Enter**

If you press Enter before tapping, the token won't be there yet. If you tap but
wait more than **5 seconds** before pressing Enter, the token will have expired.
Just tap again and press Enter promptly.

---

### Nothing happens when I press Enter after tapping. What's wrong?

A few things to check, in order:

1. **Watch the display** — it should wake briefly when the tag is tapped (the daemon
   runs `caffeinate` to nudge it). If the display doesn't wake at all, the daemon
   didn't detect the tap. Check that the daemon is running (green dot in the menu bar
   app) and that the tag was placed squarely on the reader.

2. **5-second window** — tap, then press Enter immediately. The token expires in 5
   seconds and is deleted after one use.

3. **Wrong PAM stack** — macOS silently switches between several screensaver
   authentication stacks depending on which method (Touch ID, password, Secure
   Enclave) it decides to offer. Run `sudo bash deploy.sh` to ensure the NFC line is
   installed in all of them.

4. **Check the log** — open the NFC Unlock Manager menu bar app → Log tab. A
   successful tap shows `Auth succeeded` followed by `Token written`. If neither
   appears, the daemon didn't see the tag.

---

### Does it work at the login window (not just the screensaver)?

Yes. Select your user account, tap the tag, leave the password field **empty**, and
press Enter. The same 5-second window applies.

If it works at the screensaver but not the login window, run `sudo bash deploy.sh`
— the login window uses a separate PAM stack (`/etc/pam.d/login`) that may not have
been patched yet.

---

### What if I tap someone else's tag at my lock screen?

Nothing happens. The token written by the daemon contains the authenticated username,
and the PAM module checks that it matches the macOS account being unlocked. A mismatch
is silently rejected — the lock screen stays locked and no error is shown to the user.

---

## Reader & Browser Interference

### My browser popped up a "Passkeys and security keys" dialog when I visited a website. Is something broken?

No — nothing is broken and you haven't been locked out of anything. Here's what
happened:

The ACS ACR1552 reader is a PC/SC-class smartcard reader. Modern browsers (Safari,
Chrome, Firefox) treat connected PC/SC readers as potential **FIDO2 / WebAuthn
hardware security keys** and automatically offer them when a website supports
passkey login.

If you see this dialog on sites like Apple, Google, or GitHub:

1. **Click Cancel** — the dialog goes away immediately.
2. Log in normally (password, Face ID from your phone, or passkey from another device).
3. Your NFC unlock setup is completely unaffected.

This is a browser quirk, not a fault with NFC Unlock. The reader is doing nothing
wrong; the browser just happens to recognise it as a FIDO2 device.

**To prevent the dialog appearing on specific sites:** most browsers let you dismiss
it once and remember the choice. In Chrome, click "Cancel" and then "Don't show
again for this site" if that option appears.

---

### The browser dialog appeared right as I was tapping to unlock — did it interfere?

Possibly. If a browser was active and in the foreground when you tapped, there is a
small chance it grabbed the card reader's attention before the daemon could complete
the EV2 authentication sequence, causing the unlock attempt to fail.

**If this happens:** close or minimise your browser window before tapping, or simply
tap again — the daemon will retry cleanly on the next tap. This only occurs when:

- A browser window is frontmost **and**
- The browser is actively listening for FIDO2 input (e.g. a login page is open)

Normal browsing (reading articles, watching video) does not interfere.

---

### Can I stop the browser offering the reader as a security key?

You can't disable FIDO2 discovery globally without removing the reader, but the
dialog is harmless and easy to dismiss. In practice it only appears on websites
that actively request hardware key authentication — it won't pop up during normal
web browsing.

---

## The Menu Bar App

### The app shows "Daemon stopped" even though unlocking is working fine.

The menu bar app checks for the daemon process using `pgrep`. This is normally
reliable, but the status updates every 2 seconds so there can be a brief lag.
If unlocking works, the daemon is definitely running — the display is cosmetic.

If the status persistently shows stopped while unlocking works, restart the app:
click the lock icon → quit, then relaunch from Applications.

---

### The reader name shows in the header but no users appear in the Users tab.

The user list is read from `/etc/nfc_users.json`. If that file is missing or
unreadable (e.g. wrong permissions after a manual edit), the list will appear empty
even though everything else works. Check with:

```bash
sudo cat /etc/nfc_users.json
```

If the file is present and valid, try quitting and relaunching the menu bar app.

---

### I clicked "Program & Register" but nothing happened / it timed out.

The daemon waits for a tag to be placed on the reader. Make sure:

1. The NFC reader is plugged in and the daemon is running (green dot).
2. The tag is an **NTAG 424 DNA** — not NTAG 213, 215, or 216. Those tags don't
   support EV2 authentication and will not respond to the programming commands.
3. The tag is factory-fresh (has never been programmed with a custom key).
   If the tag has already been programmed with a different key, use **Register**
   mode instead and supply the correct existing key.

---

## Keys & Security

### What happens if I lose my NFC tag?

1. Open the menu bar app → Users tab → click the **trash icon** next to your user.
   This removes your registration and deletes the stored key immediately.
2. The daemon hot-reloads config — the lost tag is rejected on the next tap.
3. The tag itself still has a key programmed on it, but without a matching
   registration in the daemon, it cannot unlock anything.

If you want to also wipe the key from the physical tag (so it can't even be used
with a rebuilt system), use the **↺ Reset** button before discarding the tag.

---

### I've forgotten which key is on my tag. Can I recover it?

No, and intentionally so. Keys are stored write-only in `/etc/nfc_keys/` — there is
no command to export or display them. This means a compromised Mac can't trivially
yield the tag key to an attacker.

If you've lost track of which key is on a tag, use **↺ Reset** to wipe the tag back
to factory defaults, then **Program & Register** to set a fresh key.

---

### Will a macOS update break things?

macOS updates sometimes reset the PAM configuration files in `/etc/pam.d/`, removing
third-party authentication lines including ours. If NFC unlock stops working after
a system update, run:

```bash
sudo bash deploy.sh
```

This re-installs the PAM line in all stacks and restarts the daemon. It is safe to
run multiple times.

---

### Is it safe to leave the reader plugged in all the time?

Yes. The daemon only authenticates tags whose UID is registered in its config.
Unrecognised tags are logged and ignored. The EV2 mutual authentication means
a cloned UID alone is not sufficient — the tag must also hold the correct AES-128
key to pass the challenge-response.

---

## Errors in the Log

| Log message | Meaning |
|-------------|---------|
| `UID … not registered` | Tag was tapped but the UID isn't in the user list. Normal for unregistered tags. |
| `ERROR: Phase 1 failed (SW: 9140)` | SELECT APPLICATION wasn't sent — old binary. Redeploy with `sudo bash deploy.sh`. |
| `ERROR: RndA' mismatch` | The key stored in the app doesn't match the key on the physical tag. Re-register or re-program the tag. |
| `SECURITY: UID … rate-limited` | Five consecutive auth failures within 5 minutes — the tag is blocked for 5 minutes. Wait, then try again. |
| `ChangeKey failed SW=…` | The Reset Tag or Program operation failed. Ensure the tag is held flat on the reader and try again. |
| `Token written` | Everything worked. Press Enter at the lock screen within 5 seconds. |

---

---

## Roadmap / Known Limitations

### Why do I still have to press Enter? Can it unlock completely hands-free?

Not yet — but it's on the roadmap.

The correct way to achieve fully automatic unlock (tap → screen dismisses, no
keypress) is to implement a **CryptoTokenKit (CTK) Token Extension**. This is
Apple's native framework for registering hardware authenticators. With a CTK
extension, macOS would treat the NFC tag exactly like a built-in hardware security
key — the lock screen would accept the tap and dismiss itself with no user
interaction at all.

The reason it isn't implemented yet:

- CTK Token Extensions require a special Apple-granted entitlement
  (`com.apple.token`) that is not available via ad-hoc code signing. A distribution
  certificate from Apple's developer programme is needed before this can ship.
- The implementation is substantial — a full macOS App Extension with
  `TKTokenDriver`, `TKTokenSession`, and `TKToken` classes — roughly equivalent in
  complexity to the rest of this project combined.

**In the meantime**, the tap → Enter sequence works reliably. The 5-second token
window is generous and the UX is already a significant improvement over typing a
password. The Enter press will go away in a future version once the CTK extension
is built and properly signed.

---

*Copyright © 2026 Stuart Thomas. All rights reserved.*
*Protected under the Copyright, Designs and Patents Act 1988 (CDPA).*
