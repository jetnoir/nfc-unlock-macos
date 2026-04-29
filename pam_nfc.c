//
//  pam_nfc.c
//  Pluggable Authentication Module for secure NFC token verification
//
//  Copyright 2026 Stuart Thomas. All rights reserved.
//  Protected under the Copyright, Designs and Patents Act 1988 (CDPA).
//  Unauthorised copying, modification, distribution, or use of this
//  software, via any medium, is strictly prohibited.
//

#include <security/pam_modules.h>
#include <security/pam_appl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <time.h>

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    const char *state_file = "/var/run/nfc_unlock.state";
    struct stat st;

    if (stat(state_file, &st) != 0) {
        return PAM_AUTH_ERR;
    }

    if (st.st_uid != 0) {
        return PAM_AUTH_ERR;
    }

    time_t now = time(NULL);
    if (now - st.st_mtime > 5 || now - st.st_mtime < 0) {
        unlink(state_file);
        return PAM_AUTH_ERR;
    }

    // Validate that the token was issued for the PAM user being authenticated
    FILE *f = fopen(state_file, "r");
    if (!f) {
        return PAM_AUTH_ERR;
    }
    char ts_line[64], user_line[256];
    if (!fgets(ts_line, sizeof(ts_line), f) || !fgets(user_line, sizeof(user_line), f)) {
        fclose(f);
        unlink(state_file);
        return PAM_AUTH_ERR;
    }
    fclose(f);

    size_t len = strlen(user_line);
    if (len > 0 && user_line[len - 1] == '\n') user_line[len - 1] = '\0';

    const char *pam_user = NULL;
    if (pam_get_user(pamh, &pam_user, NULL) != PAM_SUCCESS || pam_user == NULL) {
        unlink(state_file);
        return PAM_AUTH_ERR;
    }

    if (strcmp(pam_user, user_line) != 0) {
        unlink(state_file);
        return PAM_AUTH_ERR;
    }

    unlink(state_file);
    return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    return PAM_SUCCESS;
}

#ifdef PAM_MODULE_ENTRY
PAM_MODULE_ENTRY("pam_nfc");
#endif
