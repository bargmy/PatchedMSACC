#ifndef FIV_RESPONSE_H
#define FIV_RESPONSE_H
#include <windows.h>

/* Owned, validated FIP data. This is NOT a recovered Windows token structure. */
typedef struct FIV_TOKEN_RESULT {
    char audience[257];
    char ticket[129];
    BYTE session_key[32];
    FILETIME expires_at;
} FIV_TOKEN_RESULT;

/* FireFive emulation identity, not a Microsoft account/provider identifier.
 * subject requires at least FIV_SUBJECT_CAPACITY bytes; empty on legacy success
 * or failure. Only a fully validated authenticated response publishes it. */
#define FIV_SUBJECT_CAPACITY 78
#define FIV_AVATAR_URL_CAPACITY 129
__declspec(dllexport) HRESULT WINAPI FivDecodeResponseWithSubject(const char *json, DWORD bytes,
    const char *expected_id, const char *expected_audience, const FILETIME *now,
    FIV_TOKEN_RESULT *result, char *subject, DWORD subject_capacity);
/* Optional owned avatar transport (bounded, additive). Preserves the
 * FIV_TOKEN_RESULT ABI exactly; avatar_url is an optional sibling of
 * subject in result, strictly validated as a canonical owned HTTPS URL.
 * avatar_url requires at least FIV_AVATAR_URL_CAPACITY bytes; empty when
 * the server omitted avatar_url (no-avatar user, backward compatible). */
__declspec(dllexport) HRESULT WINAPI FivDecodeResponseWithAvatar(const char *json, DWORD bytes,
    const char *expected_id, const char *expected_audience, const FILETIME *now,
    FIV_TOKEN_RESULT *result, char *subject, DWORD subject_capacity,
    char *avatar_url, DWORD avatar_capacity);
/* Display-name profile properties (bounded, additive). first_name/last_name
 * are optional paired siblings of subject in result. first_name = canonical
 * DB username (memo), last_name = literal "FireFive". Each requires at
 * least FIV_NAME_MAX_BYTES+1 bytes; empty when omitted (legacy/no-name).
 * last_name if present must equal exactly "FireFive". */
#define FIV_NAME_MAX_BYTES 64
__declspec(dllexport) HRESULT WINAPI FivDecodeResponseWithIdentity(const char *,DWORD,
    const char *,const char *,const FILETIME *,FIV_TOKEN_RESULT *,char *,DWORD,
    char *,DWORD,char *,DWORD,char *,DWORD,char *,DWORD,BOOL *,char *,DWORD,char *,DWORD);
__declspec(dllexport) HRESULT WINAPI FivDecodeResponseWithEnvelope(const char *,DWORD,
    const char *,const char *,const FILETIME *,FIV_TOKEN_RESULT *,char *,DWORD,
    char *,DWORD,char *,DWORD,char *,DWORD,char *,DWORD,BOOL *,char *,DWORD);
__declspec(dllexport) HRESULT WINAPI FivDecodeResponseWithProfileAccess(const char *,DWORD,
    const char *,const char *,const FILETIME *,FIV_TOKEN_RESULT *,char *,DWORD,
    char *,DWORD,char *,DWORD,char *,DWORD,char *,DWORD,BOOL *);
__declspec(dllexport) HRESULT WINAPI FivDecodeResponseWithNativeProfile(const char *,DWORD,
    const char *,const char *,const FILETIME *,FIV_TOKEN_RESULT *,char *,DWORD,
    char *,DWORD,char *,DWORD,char *,DWORD,char *,DWORD);
__declspec(dllexport) HRESULT WINAPI FivDecodeResponseWithProfile(const char *json, DWORD bytes,
    const char *expected_id, const char *expected_audience, const FILETIME *now,
    FIV_TOKEN_RESULT *result, char *subject, DWORD subject_capacity,
    char *avatar_url, DWORD avatar_capacity,
    char *first_name, DWORD first_capacity,
    char *last_name, DWORD last_capacity);

__declspec(dllexport) HRESULT WINAPI FivDecodeResponse(const char *json, DWORD bytes,
    const char *expected_id, const char *expected_audience, const FILETIME *now,
    FIV_TOKEN_RESULT *result);
__declspec(dllexport) HRESULT WINAPI FivMapResponseToNativeXml(const char *json,
    DWORD bytes, const char *expected_id, const char *expected_audience,
    const FILETIME *now, char *xml, DWORD capacity, DWORD *written);
__declspec(dllexport) HRESULT WINAPI FivMapManagementResponse(const char *json,
    DWORD bytes,const char *expected_id,DWORD operation,char *xml,DWORD capacity,DWORD *written);
#endif
