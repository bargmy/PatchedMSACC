/* Canonical form of an owned FireFive principal name, shared by request
 * translation. Header-only so it can be unit-tested off-device.
 *
 * The including file must provide WCHAR, BOOL, DWORD, TRUE, FALSE and CODE.
 *
 * Canonicalisation only changes the SPELLING of a name that already denotes an
 * owned account: ASCII case, one optional "MicrosoftAccount\" or "FireFive\"
 * prefix, and surrounding blanks. Anything else (session tokens, SIDs, PUIDs,
 * foreign domains, non-ASCII) is still rejected, so nothing that is not an
 * owned account name can reach the server and trigger invalid_credentials. */
#ifndef FIV_LOGIN_H
#define FIV_LOGIN_H

#define FIV_LOGIN_MAX_LOCAL 32
/* 32-char local part + "@firefive.hienob.ir" (19) + NUL. */
#define FIV_LOGIN_CANONICAL_CAPACITY 52

/* Shape bits for a REJECTED login. Flags and a length only, never characters. */
#define FIV_LOGIN_SHAPE_EMPTY      0x00000001u
#define FIV_LOGIN_SHAPE_HAS_AT     0x00000002u
#define FIV_LOGIN_SHAPE_HAS_SLASH  0x00000004u
#define FIV_LOGIN_SHAPE_HAS_UPPER  0x00000008u
#define FIV_LOGIN_SHAPE_HEX16      0x00000010u
#define FIV_LOGIN_SHAPE_NON_ASCII  0x00000020u
#define FIV_LOGIN_SHAPE_BAD_DOMAIN 0x00000040u
#define FIV_LOGIN_SHAPE_BAD_LOCAL  0x00000080u
#define FIV_LOGIN_SHAPE_BLANK      0x00000100u
/* Bits 16..31 carry the length, clamped to 0xFFFF. */

static CODE WCHAR fivLoginFold(WCHAR c) {
    return (c >= L'A' && c <= L'Z') ? (WCHAR)(c + (L'a' - L'A')) : c;
}

/* Returns the text after `prefix` when s starts with it (ASCII case-blind),
 * otherwise NULL. */
static CODE const WCHAR *fivLoginAfterPrefix(const WCHAR *s, const WCHAR *prefix) {
    DWORD i = 0;
    while (prefix[i]) {
        if (fivLoginFold(s[i]) != prefix[i]) return 0;
        ++i;
    }
    return s + i;
}

static CODE BOOL fivLoginLocalChar(WCHAR c) {
    return (c >= L'a' && c <= L'z') || (c >= L'0' && c <= L'9') ||
           c == L'_' || c == L'.' || c == L'-';
}

/* out must hold FIV_LOGIN_CANONICAL_CAPACITY WCHARs. On failure out is empty. */
static CODE BOOL fivCanonicalLogin(const WCHAR *s, WCHAR *out) {
    static const WCHAR suffix[] = L"@firefive.hienob.ir";
    static const WCHAR msaPrefix[] = L"microsoftaccount\\";
    static const WCHAR ffPrefix[] = L"firefive\\";
    const WCHAR *after;
    DWORD n = 0, i, j;
    if (!out) return FALSE;
    out[0] = 0;
    if (!s) return FALSE;
    while (*s == L' ' || *s == L'\t') ++s;
    after = fivLoginAfterPrefix(s, msaPrefix);
    if (!after) after = fivLoginAfterPrefix(s, ffPrefix);
    if (after) s = after;
    while (s[n] && s[n] != L'@') {
        WCHAR c = fivLoginFold(s[n]);
        if (!fivLoginLocalChar(c) || n >= FIV_LOGIN_MAX_LOCAL) { out[0] = 0; return FALSE; }
        out[n] = c;
        ++n;
    }
    if (n < 3) { out[0] = 0; return FALSE; }
    for (i = 0; suffix[i]; ++i) {
        if (fivLoginFold(s[n + i]) != suffix[i]) { out[0] = 0; return FALSE; }
        out[n + i] = suffix[i];
    }
    out[n + i] = 0;
    for (j = n + i; s[j] == L' ' || s[j] == L'\t'; ++j) {}
    if (s[j]) { out[0] = 0; return FALSE; }
    return TRUE;
}

static CODE DWORD fivLoginShape(const WCHAR *s) {
    DWORD shape = 0, n = 0, hex = 0;
    if (!s || !s[0]) return FIV_LOGIN_SHAPE_EMPTY;
    for (; s[n] && n < 0xFFFFu; ++n) {
        WCHAR c = s[n];
        if (c == L'@') shape |= FIV_LOGIN_SHAPE_HAS_AT;
        else if (c == L'\\') shape |= FIV_LOGIN_SHAPE_HAS_SLASH;
        else if (c == L' ' || c == L'\t') shape |= FIV_LOGIN_SHAPE_BLANK;
        if (c >= L'A' && c <= L'Z') shape |= FIV_LOGIN_SHAPE_HAS_UPPER;
        if (c > 127) shape |= FIV_LOGIN_SHAPE_NON_ASCII;
        if ((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') || (c >= L'A' && c <= L'F')) ++hex;
    }
    if (n == 16 && hex == 16) shape |= FIV_LOGIN_SHAPE_HEX16;
    if (shape & FIV_LOGIN_SHAPE_HAS_AT) {
        /* Has an '@' but still rejected: say whether the domain or the local
         * part is the problem (checked case-blind, so case alone is not it). */
        static const WCHAR suffix[] = L"@firefive.hienob.ir";
        DWORD at = 0, k;
        BOOL domainOk = TRUE;
        while (at < n && s[at] && s[at] != L'@') ++at;
        for (k = 0; suffix[k]; ++k) {
            if (k >= n - at || fivLoginFold(s[at + k]) != suffix[k]) { domainOk = FALSE; break; }
        }
        if (domainOk) {
            /* Only blanks may follow the domain (same as fivCanonicalLogin). */
            DWORD j = at + k;
            while (j < n && (s[j] == L' ' || s[j] == L'\t')) ++j;
            if (j < n) domainOk = FALSE;
        }
        if (!domainOk) shape |= FIV_LOGIN_SHAPE_BAD_DOMAIN;
        else shape |= FIV_LOGIN_SHAPE_BAD_LOCAL;
    }
    return shape | (n << 16);
}

#endif
