/* Canonical, fixed-size FireFive CredentialKey transport validation.
 * FireFive-owned format: Base64 of exactly 32 bytes (44 ASCII characters).
 * No decoding, allocation, secret logging, or Windows API dependency.
 * This is not evidence of native Windows cryptographic compatibility.
 */
#ifndef FIV_KEY_MATERIAL_H
#define FIV_KEY_MATERIAL_H
static int fiv_b64_digit(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}
static int fiv_is_canonical_key_material(const char *material) {
    unsigned int i;
    int last;
    if (!material) return 0;
    for (i = 0; i < 43; ++i) {
        if (fiv_b64_digit((unsigned char)material[i]) < 0) return 0;
    }
    last = fiv_b64_digit((unsigned char)material[42]);
    return material[43] == '=' && material[44] == 0 &&
           last >= 0 && (last & 3) == 0;
}
#endif
