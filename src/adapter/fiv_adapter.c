/* Native FIP transport component. Not yet wired into wlidsvc's token store.
 * No CRT, no proxy discovery, no redirects, fixed HTTPS destination.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winhttp.h>
#include <bcrypt.h>
#include "fiv_response.h"

#define FIV_CODE __attribute__((section(".fiv")))
#define FIV_EXPORT __declspec(dllexport)
#define FIV_MAX_RESPONSE 131071u

static FIV_CODE BOOL append(char *out, DWORD cap, DWORD *used, const char *text) {
    while (*text) {
        if (*used + 1 >= cap) return FALSE;
        out[(*used)++] = *text++;
    }
    out[*used] = 0;
    return TRUE;
}

static FIV_CODE BOOL escaped(char *out, DWORD cap, DWORD *used, const char *text) {
    static const char hex[] = "0123456789abcdef";
    while (*text) {
        unsigned char c = (unsigned char)*text++;
        char piece[7];
        if (c == '"' || c == '\\') {
            piece[0] = '\\'; piece[1] = (char)c; piece[2] = 0;
        } else if (c < 32) {
            piece[0] = '\\'; piece[1] = 'u'; piece[2] = '0'; piece[3] = '0';
            piece[4] = hex[c >> 4]; piece[5] = hex[c & 15]; piece[6] = 0;
        } else { piece[0] = (char)c; piece[1] = 0; }
        if (!append(out, cap, used, piece)) return FALSE;
    }
    return TRUE;
}

static FIV_CODE DWORD boundedLength(const WCHAR *text, DWORD maximum) {
    DWORD n = 0;
    if (!text) return 0;
    while (n <= maximum && text[n]) ++n;
    return n;
}

/* Request IDs are supplied separately so tests never need network access.
 * A caller owns all supplied buffers. Output is cleared on every failure.
 */
FIV_EXPORT FIV_CODE HRESULT WINAPI FivSerializeCredentials(
    const WCHAR *login, const WCHAR *password, const char *id,
    char *output, DWORD capacity, DWORD *written) {
    char *utf8Login = NULL, *utf8Password = NULL;
    DWORD used = 0, n, passwordLength, loginLength;
    HRESULT hr = E_INVALIDARG;
    if (written) *written = 0;
    if (!output || !capacity || !written) return E_INVALIDARG;
    output[0] = 0;
    loginLength = boundedLength(login, 254);
    passwordLength = boundedLength(password, 128);
    if (!loginLength || loginLength > 254 || !passwordLength || passwordLength > 128 || !id)
        return E_INVALIDARG;
    for (n = 0; n <= 128 && id[n]; ++n) {
        char c = id[n];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-')) return E_INVALIDARG;
    }
    if (!n || n > 128) return E_INVALIDARG;
    utf8Login = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 1021);
    utf8Password = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 517);
    if (!utf8Login || !utf8Password) { hr = E_OUTOFMEMORY; goto done; }
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, login, -1, utf8Login, 1021, NULL, NULL) ||
        !WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, password, -1, utf8Password, 517, NULL, NULL)) goto done;
    if (!append(output, capacity, &used, "{\"v\":1,\"op\":\"auth.acquire_tokens\",\"request_id\":\"") ||
        !append(output, capacity, &used, id) ||
        !append(output, capacity, &used, "\",\"request\":{\"login\":\"") ||
        !escaped(output, capacity, &used, utf8Login) ||
        !append(output, capacity, &used, "\",\"password\":\"") ||
        !escaped(output, capacity, &used, utf8Password) ||
        !append(output, capacity, &used, "\"}}")) {
        hr = HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER); goto done;
    }
    *written = used;
    hr = S_OK;
done:
    if (utf8Login) { SecureZeroMemory(utf8Login, 1021); HeapFree(GetProcessHeap(), 0, utf8Login); }
    if (utf8Password) { SecureZeroMemory(utf8Password, 517); HeapFree(GetProcessHeap(), 0, utf8Password); }
    if (FAILED(hr)) SecureZeroMemory(output, capacity);
    return hr;
}

/* Returns validated FIP JSON, NOT a native Windows token. The strict decoder
 * checks schema, request correlation, audience, key encoding and expiry.
 */
FIV_EXPORT FIV_CODE HRESULT WINAPI FivAcquireTokens(
    const WCHAR *login, const WCHAR *password, char *response, DWORD capacity,
    DWORD *written, char *requestId, DWORD idCapacity) {
    HINTERNET session = NULL, connection = NULL, request = NULL;
    unsigned char random[16];
    static const char hex[] = "0123456789abcdef";
    char id[33];
    WCHAR headers[180];
    WCHAR contentType[128];
    const WCHAR jsonType[] = L"application/json";
    FILETIME currentTime;
    FIV_TOKEN_RESULT validated;
    const WCHAR prefix[] = L"Content-Type: application/json\r\nAccept: application/json\r\nX-FireFive-Version: 1\r\nX-FireFive-Request-Id: ";
    char *body = NULL;
    DWORD i, j, bodyLength = 0, received = 0, available, got, status = 0, statusSize = sizeof(status);
    DWORD disable = WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION;
    DWORD protocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
    HRESULT hr = E_INVALIDARG;
    if (written) *written = 0;
    if (requestId && idCapacity) requestId[0] = 0;
    if (!response || capacity < 2 || capacity > FIV_MAX_RESPONSE + 1 || !written || !requestId || idCapacity < 33)
        return E_INVALIDARG;
    response[0] = 0;
    if (BCryptGenRandom(NULL, random, sizeof(random), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
        return E_FAIL;
    for (i = 0; i < 16; ++i) { id[i*2] = hex[random[i] >> 4]; id[i*2+1] = hex[random[i] & 15]; }
    id[32] = 0;
    body = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 4096);
    if (!body) return E_OUTOFMEMORY;
    hr = FivSerializeCredentials(login, password, id, body, 4096, &bodyLength);
    if (FAILED(hr)) goto done;
    session = WinHttpOpen(L"FireFive-FIP/1", WINHTTP_ACCESS_TYPE_NO_PROXY,
                          WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) goto winerror;
    if (!WinHttpSetTimeouts(session, 10000, 10000, 10000, 10000) ||
        !WinHttpSetOption(session, WINHTTP_OPTION_SECURE_PROTOCOLS, &protocols, sizeof(protocols))) goto winerror;
    connection = WinHttpConnect(session, L"firefive.hienob.ir", INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (!connection) goto winerror;
    request = WinHttpOpenRequest(connection, L"POST", L"/fip/v1/rpc", NULL,
                                 WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    if (!request) goto winerror;
    if (!WinHttpSetOption(request, WINHTTP_OPTION_DISABLE_FEATURE, &disable, sizeof(disable))) goto winerror;
    for (i = 0; prefix[i]; ++i) headers[i] = prefix[i];
    for (j = 0; j < 32; ++j) headers[i++] = (WCHAR)id[j];
    headers[i++] = L'\r'; headers[i++] = L'\n'; headers[i] = 0;
    if (!WinHttpSendRequest(request, headers, i, body, bodyLength, bodyLength, 0) ||
        !WinHttpReceiveResponse(request, NULL) ||
        !WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                              WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusSize, WINHTTP_NO_HEADER_INDEX)) goto winerror;
    if (status != 200) { hr = HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED); goto done; }
    statusSize = sizeof(contentType);
    if (!WinHttpQueryHeaders(request, WINHTTP_QUERY_CONTENT_TYPE,
                            WINHTTP_HEADER_NAME_BY_INDEX, contentType, &statusSize,
                            WINHTTP_NO_HEADER_INDEX)) goto winerror;
    for (i = 0; jsonType[i]; ++i) {
        WCHAR c = contentType[i];
        if (c >= L'A' && c <= L'Z') c += L'a'-L'A';
        if (c != jsonType[i]) { hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA); goto done; }
    }
    if (contentType[i] && contentType[i] != L';' && contentType[i] != L' ') {
        hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA); goto done;
    }
    for (;;) {
        if (!WinHttpQueryDataAvailable(request, &available)) goto winerror;
        if (!available) break;
        if (available >= capacity - received) { hr = HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER); goto done; }
        if (!WinHttpReadData(request, response + received, available, &got)) goto winerror;
        if (!got) break;
        received += got;
    }
    if (!received) { hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA); goto done; }
    response[received] = 0;
    GetSystemTimeAsFileTime(&currentTime);
    hr = FivDecodeResponse(response, received, id, "http://Passport.NET/tb", &currentTime, &validated);
    SecureZeroMemory(&validated, sizeof(validated));
    if (FAILED(hr)) goto done;
    for (i = 0; i < 33; ++i) requestId[i] = id[i];
    *written = received;
    hr = S_OK;
    goto done;
winerror:
    hr = HRESULT_FROM_WIN32(GetLastError());
    if (SUCCEEDED(hr)) hr = E_FAIL;
done:
    if (request) WinHttpCloseHandle(request);
    if (connection) WinHttpCloseHandle(connection);
    if (session) WinHttpCloseHandle(session);
    if (body) { SecureZeroMemory(body, 4096); HeapFree(GetProcessHeap(), 0, body); }
    SecureZeroMemory(random, sizeof(random));
    if (FAILED(hr)) { SecureZeroMemory(response, capacity); *written = 0; }
    return hr;
}

BOOL WINAPI FivDllMain(HINSTANCE instance, DWORD reason, LPVOID reserved) {
    (void)instance; (void)reason; (void)reserved;
    return TRUE;
}

/* Keep an absolute relocation so the loader can relocate this CRT-free image
 * when its preferred base is occupied in a host process. */
FIV_EXPORT const void *const FivRelocationAnchor = (const void *)&FivAcquireTokens;
