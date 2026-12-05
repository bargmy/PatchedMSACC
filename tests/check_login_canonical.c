/* Off-device check of fiv_login.h (relogin username canonicalisation).
 *
 *   clang -fshort-wchar -Wall -Wextra -Werror -I../src/adapter \
 *         check_login_canonical.c -o check_login_canonical && ./check_login_canonical
 *
 * Also builds with llvm-mingw on Windows (the shim below steps aside). */
#ifdef _WIN32
#include <windows.h>
#else
#include <stddef.h>
#include <stdint.h>
typedef wchar_t WCHAR;
typedef int BOOL;
typedef uint32_t DWORD;
#define TRUE 1
#define FALSE 0
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CODE
#include "fiv_login.h"

static int failures;
#define CHECK(cond, ...) do { if (!(cond)) { ++failures; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

/* The strict check this replaces, kept verbatim as the reference for the
 * "never accepts more than the old rule, apart from spelling" property. */
static BOOL oldStrict(const WCHAR *s) {
    static const WCHAR suffix[] = L"@firefive.hienob.ir";
    DWORD n = 0, i;
    if (!s) return FALSE;
    while (s[n] && s[n] != L'@') {
        WCHAR c = s[n];
        if (!((c >= L'a' && c <= L'z') || (c >= L'0' && c <= L'9') ||
              c == L'_' || c == L'.' || c == L'-') || n >= 32) return FALSE;
        ++n;
    }
    if (n < 3) return FALSE;
    for (i = 0; ; ++i) {
        if (s[n + i] != suffix[i]) return FALSE;
        if (!suffix[i]) break;
    }
    return TRUE;
}

static unsigned wlen(const WCHAR *s) { unsigned n = 0; while (s[n]) ++n; return n; }
static int same(const WCHAR *a, const WCHAR *b) { while (*a && *a == *b) { ++a; ++b; } return *a == *b; }

static void accepts(const WCHAR *in, const WCHAR *want, int line) {
    WCHAR out[FIV_LOGIN_CANONICAL_CAPACITY + 8];
    for (int i = 0; i < FIV_LOGIN_CANONICAL_CAPACITY + 8; ++i) out[i] = 0x5a5a;
    BOOL ok = fivCanonicalLogin(in, out);
    CHECK(ok, "line %d: expected accept", line);
    CHECK(ok && same(out, want), "line %d: wrong canonical form", line);
    for (int i = FIV_LOGIN_CANONICAL_CAPACITY; i < FIV_LOGIN_CANONICAL_CAPACITY + 8; ++i)
        CHECK(out[i] == 0x5a5a, "line %d: wrote past capacity", line);
}
static void rejects(const WCHAR *in, int line) {
    WCHAR out[FIV_LOGIN_CANONICAL_CAPACITY];
    out[0] = 0x5a5a;
    BOOL ok = fivCanonicalLogin(in, out);
    CHECK(!ok, "line %d: expected reject", line);
    CHECK(out[0] == 0, "line %d: output not cleared on reject", line);
}
#define ACCEPT(in, want) accepts(in, want, __LINE__)
#define REJECT(in) rejects(in, __LINE__)

int main(void) {
    /* Unchanged behaviour for names the old rule accepted. */
    ACCEPT(L"user@firefive.hienob.ir", L"user@firefive.hienob.ir");
    ACCEPT(L"a.b-c_d9@firefive.hienob.ir", L"a.b-c_d9@firefive.hienob.ir");
    ACCEPT(L"abc@firefive.hienob.ir", L"abc@firefive.hienob.ir");
    ACCEPT(L"abcdefghijklmnopqrstuvwxyz012345@firefive.hienob.ir", L"abcdefghijklmnopqrstuvwxyz012345@firefive.hienob.ir"); /* 32 */

    /* Spelling variants of the same account. */
    ACCEPT(L"User@FireFive.Hienob.IR", L"user@firefive.hienob.ir");
    ACCEPT(L"USER@FIREFIVE.HIENOB.IR", L"user@firefive.hienob.ir");
    ACCEPT(L"MicrosoftAccount\\User@firefive.hienob.ir", L"user@firefive.hienob.ir");
    ACCEPT(L"microsoftaccount\\user@firefive.hienob.ir", L"user@firefive.hienob.ir");
    ACCEPT(L"FireFive\\user@firefive.hienob.ir", L"user@firefive.hienob.ir");
    ACCEPT(L"  user@firefive.hienob.ir\t", L"user@firefive.hienob.ir");

    /* Still rejected: anything that is not an owned account name. */
    REJECT(NULL);
    REJECT(L"");
    REJECT(L"0123456789abcdef");                          /* 16-hex PUID/PWID shape */
    REJECT(L"S-1-5-21-1-2-3-1001");                        /* SID */
    REJECT(L"user");                                       /* bare name, no domain */
    REJECT(L"ab@firefive.hienob.ir");                      /* local part too short */
    REJECT(L"abcdefghijklmnopqrstuvwxyz0123456@firefive.hienob.ir"); /* 33 */
    REJECT(L"user@evil.com");
    REJECT(L"user@firefive.hienob.irx");
    REJECT(L"user@firefive.hienob.ir.evil.com");
    REJECT(L"user@@firefive.hienob.ir");
    REJECT(L"us er@firefive.hienob.ir");
    REJECT(L"user@firefive.hienob.ir junk");
    REJECT(L"\\user@firefive.hienob.ir");
    REJECT(L"microsoftaccount\\");
    REJECT(L"microsoftaccount\\firefive\\user@firefive.hienob.ir"); /* one prefix only */
    REJECT(L"otherdomain\\user@firefive.hienob.ir");
    REJECT(L"uüser@firefive.hienob.ir");              /* non-ASCII */
    REJECT(L"Ｕser@firefive.hienob.ir");               /* fullwidth U must not fold */
    REJECT(L"user@firefiveK.hienob.ir");              /* Kelvin sign must not fold to k */

    /* Shape diagnostics carry flags and a length, never text. */
    {
        DWORD s = fivLoginShape(L"0123456789abcdef");
        CHECK((s & FIV_LOGIN_SHAPE_HEX16) && (s >> 16) == 16 && !(s & FIV_LOGIN_SHAPE_HAS_AT), "hex16 shape %08x", (unsigned)s);
        s = fivLoginShape(L"");
        CHECK(s == FIV_LOGIN_SHAPE_EMPTY, "empty shape %08x", (unsigned)s);
        s = fivLoginShape(L"user@evil.com");
        CHECK((s & FIV_LOGIN_SHAPE_BAD_DOMAIN) && !(s & FIV_LOGIN_SHAPE_BAD_LOCAL), "domain shape %08x", (unsigned)s);
        s = fivLoginShape(L"ab@firefive.hienob.ir");
        CHECK((s & FIV_LOGIN_SHAPE_BAD_LOCAL) && !(s & FIV_LOGIN_SHAPE_BAD_DOMAIN), "local shape %08x", (unsigned)s);
        s = fivLoginShape(L"MicrosoftAccount\\a@b");
        CHECK((s & FIV_LOGIN_SHAPE_HAS_SLASH) && (s & FIV_LOGIN_SHAPE_HAS_UPPER), "slash/upper shape %08x", (unsigned)s);
    }

    /* Property: over random strings, the canonical form is accepted by the old
     * strict rule, and every string the old rule accepted is returned
     * unchanged. So only the spelling of an owned name is ever normalised. */
    {
        static const WCHAR safe[] = L"abcdefghijklmnopqrstuvwxyz0123456789_.-";
        static const WCHAR odd[] = L"AZ@\\ \t:/";
        static const WCHAR tail[] = L"@firefive.hienob.ir";
        unsigned seed = 12345u;
        long accepted = 0, oldAccepted = 0, changed = 0;
#define NEXT() (seed = seed * 1103515245u + 12345u, seed >> 16)
        for (long iter = 0; iter < 2000000; ++iter) {
            WCHAR in[128], out[FIV_LOGIN_CANONICAL_CAPACITY];
            unsigned len = NEXT() % 40, k = 0, mode = NEXT() % 4;
            if (mode == 3 && NEXT() % 2) { static const WCHAR p[] = L"MicrosoftAccount\\"; for (unsigned i = 0; p[i]; ++i) in[k++] = p[i]; }
            for (unsigned i = 0; i < len; ++i) {
                if (NEXT() % 12 == 0) in[k++] = odd[NEXT() % (sizeof(odd) / sizeof(WCHAR) - 1)];
                else {
                    WCHAR c = safe[NEXT() % (sizeof(safe) / sizeof(WCHAR) - 1)];
                    if (mode >= 2 && c >= L'a' && c <= L'z' && NEXT() % 2) c = (WCHAR)(c - 0x20);
                    in[k++] = c;
                }
            }
            if (NEXT() % 8) {                            /* usually end with the real domain */
                for (unsigned i = 0; tail[i]; ++i) {
                    WCHAR c = tail[i];
                    if (mode >= 2 && c >= L'a' && c <= L'z' && NEXT() % 2) c = (WCHAR)(c - 0x20);
                    in[k++] = c;
                }
            }
            in[k] = 0;
            BOOL ok = fivCanonicalLogin(in, out);
            BOOL old = oldStrict(in);
            if (ok) { ++accepted; CHECK(oldStrict(out), "canonical form rejected by the old rule"); CHECK(wlen(out) < FIV_LOGIN_CANONICAL_CAPACITY, "too long"); if (!same(in, out)) ++changed; }
            if (old) { ++oldAccepted; CHECK(ok && same(in, out), "old-accepted name changed or rejected"); }
            if (failures > 20) break;
        }
        printf("property run: %ld accepted by new rule (%ld respelled), %ld by old rule\n", accepted, changed, oldAccepted);
        CHECK(accepted > 10000 && oldAccepted > 10000 && changed > 1000, "property run exercised too few names");
    }

    if (failures) { printf("%d FAILURE(S)\n", failures); return 1; }
    printf("fiv_login.h: all checks passed\n");
    return 0;
}
