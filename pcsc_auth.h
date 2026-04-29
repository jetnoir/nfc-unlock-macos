/*
 * NFC Unlock for macOS — pcsc_auth.h
 * Copyright (C) 2026 Stuart Thomas <stuart.thomas@mac.com>
 * Whitby, North Yorkshire, England
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * This file is part of NFC Unlock for macOS.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published
 * by the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Commercial licence: stuart.thomas@mac.com
 *
 * The author asserts his moral rights under ss.77 and 80 of the
 * Copyright, Designs and Patents Act 1988 (CDPA).
 * Governing law: England and Wales.
 *
 * ─────────────────────────────────────────────────────────────────────────────
 *
 * PC/SC bridge — card detection and APDU transport for nfc_unlockd.
 *
 * Uses SCardGetStatusChange for card detection (no CryptoTokenKit) and
 * a persistent SCardHandle across UID read + Phase 1 + Phase 2 so the
 * tag preserves its EV2 auth challenge state between APDUs.
 */
#pragma once
#include <stddef.h>

/*
 * Context management — call once at daemon startup / shutdown.
 * The global SCardContext is shared by all other calls.
 */
int  pcsc_auth_ctx_open(void);
void pcsc_auth_ctx_close(void);

/*
 * Block until a contactless card is placed on any available reader.
 * Fills outReaderName (up to outLen bytes) with the PC/SC reader name.
 * Returns 0 on card present, -1 on error (e.g. reader disconnected).
 *
 * State is preserved between calls so the same physical card placement
 * does not fire twice — the caller must call this again only after the
 * authentication attempt is complete.
 */
int  pcsc_auth_wait_for_card(char *outReaderName, int outLen);

/*
 * Open a card connection on the named reader (obtained from wait_for_card).
 * Returns 0 on success.
 */
int  pcsc_auth_open(const char *readerName);

/*
 * Send a raw APDU on the open connection.
 * resp must be at least 258 bytes; *respLen is updated on return.
 * Returns 0 on success.
 */
int  pcsc_auth_send(const unsigned char *cmd, unsigned int cmdLen,
                    unsigned char *resp, unsigned int *respLen);

/*
 * Disconnect the card, keeping the global context alive for the
 * next wait_for_card cycle.
 */
void pcsc_auth_close(void);
