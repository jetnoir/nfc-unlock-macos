# User Manual — Cryptographic Smartcard Protocols

## Unlocking Your Mac

1. Ensure your ACS reader displays a green indicator.
2. Simply tap your configured cryptographic tag against the reader's interface. 

## Administrative Routines

- Register tags securely:
  `sudo ./nfc_unlockd --add-user <username> <uid_hex> <key_hex>`
- Observe registered permissions:
  `./nfc_unlockd --status`
