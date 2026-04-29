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
    
    // Check if the secure authorisation token exists
    if (stat(state_file, &st) != 0) {
        return PAM_AUTH_ERR;
    }
    
    // Strict validation: Ensure root is the owner of the token
    if (st.st_uid != 0) {
        return PAM_AUTH_ERR;
    }
    
    // Verify the freshness of the token (expires in 5 seconds)
    time_t now = time(NULL);
    if (now - st.st_mtime > 5 || now - st.st_mtime < 0) {
        unlink(state_file); // Prune expired token
        return PAM_AUTH_ERR;
    }
    
    // Consume the authorisation token to prevent replay attacks
    unlink(state_file);
    
    return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    return PAM_SUCCESS;
}

#ifdef PAM_MODULE_ENTRY
PAM_MODULE_ENTRY("pam_nfc");
#endif
