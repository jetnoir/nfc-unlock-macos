/*
 * pcsc_auth.h — PC/SC bridge for nfc_unlockd
 *
 * Provides a pure PC/SC card-detection + APDU pipeline.
 * CryptoTokenKit is NOT used for card detection; we use
 * SCardGetStatusChange so the same reader handle covers
 * UID read, Phase 1, and Phase 2 without dropping events.
 *
 * Copyright 2026 Stuart Thomas. All rights reserved.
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
