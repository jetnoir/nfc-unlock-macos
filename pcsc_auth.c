/*
 * NFC Unlock for macOS — pcsc_auth.c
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
 */

#include "pcsc_auth.h"
#include <PCSC/wintypes.h>
#include <PCSC/winscard.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>

/* ── Global state ─────────────────────────────────────────────────────────── */

static SCARDCONTEXT g_ctx      = 0;
static SCARDHANDLE  g_card     = 0;
static DWORD        g_proto    = 0;
static int          g_ctx_open = 0;   /* SCardContext established */
static int          g_card_open= 0;   /* SCardConnect live */

/* Reader state tracking for wait_for_card.
 * We keep dwCurrentState across calls so the same card placement
 * never fires twice. */
#define MAX_READERS 8
#define READER_NAME_MAX 256

static SCARD_READERSTATE g_rstates[MAX_READERS];
static char              g_rnames[MAX_READERS][READER_NAME_MAX];
static int               g_nrstates       = 0;
static int               g_rstates_valid  = 0; /* 1 = g_rstates initialised */

/* ── Context management ───────────────────────────────────────────────────── */

int pcsc_auth_ctx_open(void) {
    if (g_ctx_open) return 0;

    LONG rv = SCardEstablishContext(SCARD_SCOPE_SYSTEM, NULL, NULL, &g_ctx);
    if (rv != SCARD_S_SUCCESS) {
        fprintf(stderr, "pcsc_auth_ctx_open: SCardEstablishContext failed: %08lX\n",
                (unsigned long)rv);
        return -1;
    }
    g_ctx_open      = 1;
    g_rstates_valid = 0;
    return 0;
}

void pcsc_auth_ctx_close(void) {
    if (g_card_open) pcsc_auth_close();
    if (g_ctx_open) {
        SCardReleaseContext(g_ctx);
        g_ctx      = 0;
        g_ctx_open = 0;
    }
    g_rstates_valid = 0;
    g_nrstates      = 0;
}

/* ── Reader list helpers ──────────────────────────────────────────────────── */

static int refresh_readers(void) {
    /* Apple's PCSC.framework does not have SCARD_AUTOALLOCATE / SCardFreeMemory.
     * Use a fixed 4 KB buffer — more than enough for any realistic reader list. */
    char    readerbuf[4096];
    DWORD   nreaders = sizeof(readerbuf);

    LONG rv = SCardListReaders(g_ctx, NULL, readerbuf, &nreaders);
    if (rv == SCARD_E_NO_READERS_AVAILABLE) {
        g_nrstates = 0;
        return 0;   /* no readers yet — caller will retry */
    }
    if (rv != SCARD_S_SUCCESS) {
        fprintf(stderr, "pcsc_auth: SCardListReaders failed: %08lX\n",
                (unsigned long)rv);
        return -1;
    }

    g_nrstates = 0;
    char *p = readerbuf;
    while (*p && g_nrstates < MAX_READERS) {
        strlcpy(g_rnames[g_nrstates], p, READER_NAME_MAX);
        memset(&g_rstates[g_nrstates], 0, sizeof(SCARD_READERSTATE));
        g_rstates[g_nrstates].szReader      = g_rnames[g_nrstates];
        g_rstates[g_nrstates].dwCurrentState = SCARD_STATE_UNAWARE;
        g_nrstates++;
        p += strlen(p) + 1;
    }

    if (g_nrstates == 0) return 0;

    /* Sync so we know the current card-present state.
     * Any card already present before the daemon started is noted
     * but NOT reported as a new insertion — we update dwCurrentState
     * from dwEventState so the next blocking call only fires on a
     * genuine NEW presentation. */
    SCardGetStatusChange(g_ctx, 0, g_rstates, g_nrstates);
    for (int i = 0; i < g_nrstates; i++) {
        g_rstates[i].dwCurrentState =
            g_rstates[i].dwEventState & ~SCARD_STATE_CHANGED;
    }

    g_rstates_valid = 1;
    return 1;   /* ready */
}

/* ── Card detection ───────────────────────────────────────────────────────── */

int pcsc_auth_wait_for_card(char *outReaderName, int outLen) {
    if (!g_ctx_open) return -1;

    for (;;) {
        /* Refresh reader list if not yet initialised or after an error */
        if (!g_rstates_valid) {
            int r = refresh_readers();
            if (r < 0)  return -1;
            if (r == 0) { usleep(1000000); continue; } /* no readers yet */
        }

        if (g_nrstates == 0) {
            g_rstates_valid = 0;
            usleep(1000000);
            continue;
        }

        /* Block until any reader state changes (1-second timeout so we
         * can re-check reader list if a reader is plugged/unplugged). */
        LONG rv = SCardGetStatusChange(g_ctx, 1000, g_rstates, g_nrstates);

        if (rv == SCARD_E_TIMEOUT) {
            /* nothing happened — loop */
            continue;
        }
        if (rv != SCARD_S_SUCCESS) {
            /* reader removed, context gone, etc — refresh everything */
            fprintf(stderr, "pcsc_auth: SCardGetStatusChange: %08lX\n",
                    (unsigned long)rv);
            g_rstates_valid = 0;
            usleep(500000);
            continue;
        }

        /* Walk the states looking for a card insertion */
        for (int i = 0; i < g_nrstates; i++) {
            DWORD ev = g_rstates[i].dwEventState;

            /* Update current state for next call regardless */
            g_rstates[i].dwCurrentState = ev & ~SCARD_STATE_CHANGED;

            if ((ev & SCARD_STATE_CHANGED) && (ev & SCARD_STATE_PRESENT)) {
                strlcpy(outReaderName, g_rnames[i], outLen);
                fprintf(stderr, "pcsc_auth: card present on [%s]\n",
                        g_rnames[i]);
                return 0;
            }
        }
        /* No insertion found (could be removal or other change) — loop */
    }
}

/* ── Card connection ──────────────────────────────────────────────────────── */

int pcsc_auth_open(const char *readerName) {
    if (!g_ctx_open) return -1;
    if (g_card_open) pcsc_auth_close();

    LONG rv = SCardConnect(g_ctx, readerName,
                           SCARD_SHARE_SHARED,
                           SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1,
                           &g_card, &g_proto);
    if (rv != SCARD_S_SUCCESS) {
        fprintf(stderr, "pcsc_auth_open: SCardConnect failed: %08lX\n",
                (unsigned long)rv);
        return -1;
    }

    g_card_open = 1;
    return 0;
}

/* ── APDU exchange ────────────────────────────────────────────────────────── */

int pcsc_auth_send(const unsigned char *cmd, unsigned int cmdLen,
                   unsigned char *resp, unsigned int *respLen) {
    if (!g_card_open) return -1;

    DWORD rLen = *respLen;
    const SCARD_IO_REQUEST *pci = (g_proto == SCARD_PROTOCOL_T0)
                                  ? &g_rgSCardT0Pci
                                  : &g_rgSCardT1Pci;

    LONG rv = SCardTransmit(g_card, pci, cmd, (DWORD)cmdLen,
                            NULL, resp, &rLen);
    if (rv != SCARD_S_SUCCESS) {
        fprintf(stderr, "pcsc_auth_send: SCardTransmit failed: %08lX\n",
                (unsigned long)rv);
        return -1;
    }

    *respLen = (unsigned int)rLen;
    return 0;
}

/* ── Disconnect (keep context for next cycle) ─────────────────────────────── */

void pcsc_auth_close(void) {
    if (g_card_open) {
        SCardDisconnect(g_card, SCARD_LEAVE_CARD);
        g_card      = 0;
        g_card_open = 0;
    }
}
