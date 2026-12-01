/* FireFiveAvatar.exe - own-user avatar worker.
 * Native Win8.1, -nostdlib, no CRT. Entry FivAvatarMain calls ExitProcess.
 * This worker NEVER calls SetUserTile as SYSTEM/LocalService/NetworkService
 * or on any impersonated thread: it runs as the owning user, validates its
 * primary TokenUser SID is non-service and equals the requested SID, and
 * aborts if any thread token is present.
 * Fixed contract: ../common/fiv_avatar_protocol.h (READONLY, do not edit).
 * WIC validate + real setter logic copied from v5 (fiv_pic_setter.c), not
 * modifying v5. Broker: CLSID 032C35F6-11E2-497B-9D78-6AD0288FBD48,
 * IID D6D737FF-9E13-4A65-BE89-A1E013CC6B76, slot 3 SetUserTile
 * (this, master, image, NULL, scale). Slot 4 (CLEAR) is never called.
 * FIV_AVATAR_MOCK_APPLY (TEST ONLY, separate binaries): 1=success, 2=denied.
 * No test hook exists in the production build.
 */
#define WIN32_LEAN_AND_MEAN
#ifndef NTDDI_VERSION
#define NTDDI_VERSION 0x06030000
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0603
#endif
#include <windows.h>
#include <sddl.h>
#include <shellapi.h>
#include <wincodec.h>
#include <objidl.h>
#include <objbase.h>
#include "../common/fiv_avatar_protocol.h"

/* ---- CRT-free helpers (compiler may emit memset/memcpy/memmove) ---- */
void *memset(void *d, int c, unsigned long long n) { BYTE *p = (BYTE *)d; unsigned long long i; for (i = 0; i < n; i++) p[i] = (BYTE)c; return d; }
void *memcpy(void *d, const void *s, unsigned long long n) { BYTE *p = (BYTE *)d; const BYTE *q = (const BYTE *)s; unsigned long long i; for (i = 0; i < n; i++) p[i] = q[i]; return d; }
void *memmove(void *d, const void *s, unsigned long long n) { BYTE *p = (BYTE *)d; const BYTE *q = (const BYTE *)s; unsigned long long i; if (p == q) return d; if (p < q) { for (i = 0; i < n; i++) p[i] = q[i]; } else { for (i = n; i > 0; i--) p[i - 1] = q[i - 1]; } return d; }

static int wideEq(const WCHAR *a, const WCHAR *b) {
    unsigned long long i = 0;
    if (!a || !b) return 0;
    for (;;) { if (a[i] != b[i]) return 0; if (a[i] == 0) return 1; i++; }
}
static unsigned long long wideLen(const WCHAR *a) {
    unsigned long long n = 0; if (!a) return 0; while (a[n]) n++; return n;
}
static int isHexW(WCHAR c) { return (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') || (c >= L'A' && c <= L'F'); }

/* Pipe name must be exactly \\.\pipe\FireFiveAvatar-<32 hex> */
static BOOL validPipeName(const WCHAR *s) {
    static const WCHAR pfx[] = L"\\\\.\\pipe\\FireFiveAvatar-";
    unsigned long long i, pl = 0;
    if (!s) return FALSE;
    while (pfx[pl]) pl++;
    if (wideLen(s) != pl + 32) return FALSE;
    for (i = 0; i < pl; i++) if (s[i] != pfx[i]) return FALSE;
    for (i = 0; i < 32; i++) if (!isHexW(s[pl + i])) return FALSE;
    return TRUE;
}
/* Parse decimal PID, nonzero, no sign/space/overflow-guard. */
static BOOL parsePid(const WCHAR *s, DWORD *out) {
    unsigned long long i, v = 0;
    if (!s || !out || !s[0]) return FALSE;
    for (i = 0; s[i]; i++) {
        if (s[i] < L'0' || s[i] > L'9') return FALSE;
        v = v * 10 + (unsigned long long)(s[i] - L'0');
        if (v > 0xFFFFFFFFULL) return FALSE;
    }
    if (v == 0) return FALSE;
    *out = (DWORD)v; return TRUE;
}
/* TEST ONLY: FIV_AVATAR_TEST_TIMEOUT_MS (e.g. 250) shrinks the deadline in a
 * separate test binary so stalled-peer tests run fast. Production (undefined)
 * uses the fixed 45s FIV_AVATAR_TIMEOUT_MS from the shared protocol header. */
#ifdef FIV_AVATAR_TEST_TIMEOUT_MS
#define FIV_EFFECTIVE_TIMEOUT_MS FIV_AVATAR_TEST_TIMEOUT_MS
#else
#define FIV_EFFECTIVE_TIMEOUT_MS FIV_AVATAR_TIMEOUT_MS
#endif
static DWORD remainingMs(ULONGLONG start) {
    ULONGLONG el = GetTickCount64() - start;
    if (el >= FIV_EFFECTIVE_TIMEOUT_MS) return 0;
    return (DWORD)(FIV_EFFECTIVE_TIMEOUT_MS - el);
}

/* ---- identity helpers ---- */
static BOOL sidIsService(PSID sid) {
    LPWSTR str = NULL; BOOL svc = FALSE;
    if (!sid || !IsValidSid(sid)) return TRUE; /* invalid => treat as service/fail */
    if (!ConvertSidToStringSidW(sid, &str) || !str) { if (str) LocalFree(str); return TRUE; }
    if (lstrcmpiW(str, L"S-1-5-18") == 0 || lstrcmpiW(str, L"S-1-5-19") == 0 || lstrcmpiW(str, L"S-1-5-20") == 0) svc = TRUE;
    if (!svc) {
        SID_IDENTIFIER_AUTHORITY nt=SECURITY_NT_AUTHORITY;
        PSID_IDENTIFIER_AUTHORITY a=GetSidIdentifierAuthority(sid); BOOL same=TRUE;
        for (DWORD i=0;i<sizeof(nt.Value);i++) if(a->Value[i]!=nt.Value[i]) same=FALSE;
        if(same && *GetSidSubAuthorityCount(sid)>=1 && *GetSidSubAuthority(sid,0)==SECURITY_SERVICE_ID_BASE_RID) svc=TRUE;
    }
    LocalFree(str);
    return svc;
}
/* Get primary TokenUser SID copied into out (cap bytes). S_OK on success. */
static HRESULT ownPrimarySid(BYTE *out, DWORD cap, DWORD *outLen) {
    HANDLE tok = NULL; DWORD need = 0; BYTE *buf = NULL; HRESULT hr = E_FAIL;
    if (!out || cap < 8 || !outLen) return E_INVALIDARG;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return HRESULT_FROM_WIN32(GetLastError());
    if (!GetTokenInformation(tok, TokenUser, NULL, 0, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need && need <= 65536) {
        buf = (BYTE *)HeapAlloc(GetProcessHeap(), 0, need);
        if (buf && GetTokenInformation(tok, TokenUser, buf, need, &need)) {
            PSID sid = ((TOKEN_USER *)buf)->User.Sid;
            DWORD sl;
            if (sid && IsValidSid(sid)) {
                sl = GetLengthSid(sid);
                if (sl <= cap) { CopySid(cap, (PSID)out, sid); *outLen = sl; hr = S_OK; }
                else hr = HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);
            } else hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        } else hr = HRESULT_FROM_WIN32(GetLastError());
    } else hr = HRESULT_FROM_WIN32(GetLastError());
    if (buf) HeapFree(GetProcessHeap(), 0, buf);
    CloseHandle(tok);
    return hr;
}
static HRESULT probeProcessToken(void) {
    HANDLE h = NULL;
    if (OpenProcessToken(GetCurrentProcess(), 0x8B, &h)) { CloseHandle(h); return S_OK; }
    return HRESULT_FROM_WIN32(GetLastError());
}

/* ---- overlapped exact IO with deadline ---- */
static BOOL readExact(HANDLE h, BYTE *buf, DWORD len, ULONGLONG start) {
    DWORD done = 0;
    if (len == 0) return TRUE;
    if (!buf) return FALSE;
    while (done < len) {
        DWORD want = len - done, got = 0; OVERLAPPED ov; DWORD rem; BOOL ok;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (!ov.hEvent) return FALSE;
        ok = ReadFile(h, buf + done, want, &got, &ov);
        if (!ok && GetLastError() == ERROR_IO_PENDING) {
            rem = remainingMs(start);
            if (rem == 0 || WaitForSingleObject(ov.hEvent, rem) != WAIT_OBJECT_0) {
                /* FAIL-CLOSED on deadline: cancel and exit the process
                 * immediately. NEVER touch ov/event/buffer again (they are
                 * stack/heap owned by this process and the I/O may still be
                 * pending -> would be UAF/double-close). The OS tears down
                 * process I/O safely; the parent 45s job reaps descendants. */
                CancelIoEx(h, &ov);
                ExitProcess(ERROR_TIMEOUT);
            }
            if (!GetOverlappedResult(h, &ov, &got, FALSE)) { CloseHandle(ov.hEvent); return FALSE; }
        } else if (!ok) { CloseHandle(ov.hEvent); return FALSE; }
        CloseHandle(ov.hEvent);
        if (got == 0 || got > want) return FALSE;
        done += got;
    }
    return done == len;
}
static BOOL writeExact(HANDLE h, const BYTE *buf, DWORD len, ULONGLONG start) {
    DWORD done = 0;
    if (len == 0) return TRUE;
    if (!buf) return FALSE;
    while (done < len) {
        DWORD want = len - done, put = 0; OVERLAPPED ov; DWORD rem; BOOL ok;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (!ov.hEvent) return FALSE;
        ok = WriteFile(h, buf + done, want, &put, &ov);
        if (!ok && GetLastError() == ERROR_IO_PENDING) {
            rem = remainingMs(start);
            if (rem == 0 || WaitForSingleObject(ov.hEvent, rem) != WAIT_OBJECT_0) {
                /* FAIL-CLOSED on deadline: see readExact. Cancel + immediate
                 * ExitProcess; no post-cancel GetOverlappedResult/reuse. */
                CancelIoEx(h, &ov);
                ExitProcess(ERROR_TIMEOUT);
            }
            if (!GetOverlappedResult(h, &ov, &put, FALSE)) { CloseHandle(ov.hEvent); return FALSE; }
        } else if (!ok) { CloseHandle(ov.hEvent); return FALSE; }
        CloseHandle(ov.hEvent);
        if (put == 0 || put > want) return FALSE;
        done += put;
    }
    return done == len;
}

/* ---- WIC validate (copied logic from v5 wicValidate) ---- */
static BOOL guidEqual(const GUID *a, const GUID *b) {
    int i; if (a->Data1 != b->Data1 || a->Data2 != b->Data2 || a->Data3 != b->Data3) return FALSE;
    for (i = 0; i < 8; i++) if (a->Data4[i] != b->Data4[i]) return FALSE;
    return TRUE;
}
static HRESULT wicValidate(const BYTE *bytes, DWORD len, UINT *outW, UINT *outH) {
    IWICImagingFactory *factory = NULL; IWICStream *stream = NULL; IWICBitmapDecoder *dec = NULL;
    IWICBitmapFrameDecode *frame = NULL; IWICFormatConverter *conv = NULL; BYTE *pixels = NULL; HRESULT hr = E_FAIL;
    if (!bytes || len == 0 || !outW || !outH) return E_INVALIDARG;
    hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (LPVOID *)&factory);
    if (FAILED(hr) || !factory) { if (!factory) hr = E_FAIL; goto done; }
    hr = factory->lpVtbl->CreateStream(factory, &stream);
    if (FAILED(hr) || !stream) { if (!stream && SUCCEEDED(hr)) hr = E_FAIL; goto done; }
    hr = stream->lpVtbl->InitializeFromMemory(stream, (BYTE *)bytes, len);
    if (FAILED(hr)) goto done;
    hr = factory->lpVtbl->CreateDecoderFromStream(factory, (IStream *)stream, NULL, 0, &dec);
    if (FAILED(hr) || !dec) { if (!dec && SUCCEEDED(hr)) hr = E_FAIL; goto done; }
    {
        GUID fmt; memset(&fmt, 0, sizeof(fmt));
        hr = dec->lpVtbl->GetContainerFormat(dec, &fmt);
        if (FAILED(hr)) goto done;
        if (!guidEqual(&fmt, &GUID_ContainerFormatPng) && !guidEqual(&fmt, &GUID_ContainerFormatJpeg)) { hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA); goto done; }
    }
    hr = dec->lpVtbl->GetFrame(dec, 0, &frame);
    if (FAILED(hr) || !frame) { if (!frame && SUCCEEDED(hr)) hr = E_FAIL; goto done; }
    {
        UINT w = 0, h = 0;
        hr = frame->lpVtbl->GetSize(frame, &w, &h);
        if (FAILED(hr)) goto done;
        if (w == 0 || h == 0) { hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA); goto done; }
        if (w > 8192 || h > 8192 || (unsigned long long)w * h > 16777216ULL) { hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA); goto done; }
        if ((unsigned long long)w * h * 4ULL > 67108864ULL) { hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA); goto done; }
        pixels = (BYTE *)HeapAlloc(GetProcessHeap(), 0, (SIZE_T)w * h * 4);
        if (!pixels) { hr = E_OUTOFMEMORY; goto done; }
        hr = factory->lpVtbl->CreateFormatConverter(factory, &conv);
        if (FAILED(hr) || !conv) { if (!conv && SUCCEEDED(hr)) hr = E_FAIL; goto done; }
        hr = conv->lpVtbl->Initialize(conv, (IWICBitmapSource *)frame, &GUID_WICPixelFormat32bppBGRA, WICBitmapDitherTypeNone, NULL, 0.0, WICBitmapPaletteTypeCustom);
        if (FAILED(hr)) goto done;
        hr = conv->lpVtbl->CopyPixels(conv, NULL, w * 4, (UINT)((SIZE_T)w * h * 4), pixels);
        if (FAILED(hr)) goto done;
        *outW = w; *outH = h;
    }
    hr = S_OK;
done:
    if (pixels) HeapFree(GetProcessHeap(), 0, pixels);
    if (conv) conv->lpVtbl->Release(conv);
    if (frame) frame->lpVtbl->Release(frame);
    if (dec) dec->lpVtbl->Release(dec);
    if (stream) stream->lpVtbl->Release(stream);
    if (factory) factory->lpVtbl->Release(factory);
    return hr;
}

/* ---- broker setter (copied logic from v5 realSetter) ---- */
struct IUserTileBroker; typedef struct IUserTileBrokerVtbl IUserTileBrokerVtbl; typedef struct IUserTileBroker IUserTileBroker;
typedef struct IUserTileBrokerVtbl {
    HRESULT (__stdcall *QueryInterface)(IUserTileBroker *, const GUID *, void **);
    unsigned long (__stdcall *AddRef)(IUserTileBroker *);
    unsigned long (__stdcall *Release)(IUserTileBroker *);
    HRESULT (__stdcall *SetUserTile)(IUserTileBroker *, IStream *, IStream *, IStream *, int);
} IUserTileBrokerVtbl;
struct IUserTileBroker { IUserTileBrokerVtbl *lpVtbl; };
static const GUID CLSID_CUserTileBroker = { 0x032C35F6, 0x11E2, 0x497B, { 0x9D, 0x78, 0x6A, 0xD0, 0x28, 0x8F, 0xBD, 0x48 } };
static const GUID IID_IUserTileBroker = { 0xD6D737FF, 0x9E13, 0x4A65, { 0xBE, 0x89, 0xA1, 0xE0, 0x13, 0xCC, 0x6B, 0x76 } };

static HRESULT realSetter(const BYTE *bytes, DWORD len, int scale, HRESULT *activationOut, HRESULT *applyOut) {
    HGLOBAL h1 = NULL, h2 = NULL; IStream *master = NULL, *image = NULL; IUserTileBroker *broker = NULL; HRESULT hr = E_FAIL;
    if (activationOut) *activationOut = E_PENDING;
    if (applyOut) *applyOut = E_PENDING;
#ifdef FIV_AVATAR_MOCK_APPLY
    (void)scale; /* mock never builds streams for a real broker */
#endif
    if (!bytes || len == 0) return E_INVALIDARG;
    __try {
        h1 = GlobalAlloc(GMEM_MOVEABLE, (SIZE_T)len);
        if (!h1) { hr = E_OUTOFMEMORY; __leave; }
        { BYTE *p = (BYTE *)GlobalLock(h1); if (!p) { hr = E_FAIL; __leave; } memcpy(p, bytes, len); GlobalUnlock(h1); }
        hr = CreateStreamOnHGlobal(h1, TRUE, &master);
        if (FAILED(hr)) { GlobalFree(h1); h1 = NULL; if (master) { master->lpVtbl->Release(master); master = NULL; } __leave; }
        if (!master) { hr = E_FAIL; GlobalFree(h1); h1 = NULL; __leave; }
        h1 = NULL;
        h2 = GlobalAlloc(GMEM_MOVEABLE, (SIZE_T)len);
        if (!h2) { hr = E_OUTOFMEMORY; __leave; }
        { BYTE *p = (BYTE *)GlobalLock(h2); if (!p) { hr = E_FAIL; __leave; } memcpy(p, bytes, len); GlobalUnlock(h2); }
        hr = CreateStreamOnHGlobal(h2, TRUE, &image);
        if (FAILED(hr)) { GlobalFree(h2); h2 = NULL; if (image) { image->lpVtbl->Release(image); image = NULL; } __leave; }
        if (!image) { hr = E_FAIL; GlobalFree(h2); h2 = NULL; __leave; }
        h2 = NULL;
#ifdef FIV_AVATAR_MOCK_APPLY
        /* TEST ONLY: no real broker activation, no account change. */
        if (activationOut) *activationOut = S_OK;
#if FIV_AVATAR_MOCK_APPLY == 2
        hr = HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED);
#else
        hr = S_OK;
#endif
        if (applyOut) *applyOut = hr;
        /* Still exercise SetUserTile slot shape against a NULL broker is not
         * possible; mock stands in for broker+SetUserTile entirely. */
        __leave;
#else
        hr = CoCreateInstance(&CLSID_CUserTileBroker, NULL, CLSCTX_INPROC_SERVER, &IID_IUserTileBroker, (LPVOID *)&broker);
        if (activationOut) *activationOut = hr;
        if (FAILED(hr)) { if (broker) { broker->lpVtbl->Release(broker); broker = NULL; } __leave; }
        if (!broker) { if (activationOut) *activationOut = E_FAIL; hr = E_FAIL; __leave; }
        hr = broker->lpVtbl->SetUserTile(broker, master, image, NULL, scale);
        if (applyOut) *applyOut = hr;
#endif
    } __finally {
        if (broker) { broker->lpVtbl->Release(broker); broker = NULL; }
        if (image) { image->lpVtbl->Release(image); image = NULL; }
        if (master) { master->lpVtbl->Release(master); master = NULL; }
        if (h1) { GlobalFree(h1); h1 = NULL; }
        if (h2) { GlobalFree(h2); h2 = NULL; }
    }
    return hr;
}

/* ---- --probe ---- */
/* Luna-staged stdout format (short numeric only, no SID/URLs/images/handles):
 * FIV_PROBE ident=00000000 poh=00000000 chr=00000001 ahr=00000000 applied=0
 * ident = S_OK iff own primary TokenUser is non-service; applied always 0. */
static void writeStdoutNum(HRESULT ident, HRESULT poh, HRESULT com, HRESULT ahr) {
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE); char buf[128]; int p = 0, i;
    static const char hx[] = "0123456789abcdef";
    static const char tpl[] = "FIV_PROBE ident=00000000 poh=00000000 chr=00000000 ahr=00000000 applied=0\n";
    if (h == INVALID_HANDLE_VALUE) return;
    for (i = 0; tpl[i]; i++) buf[p++] = tpl[i];
    { DWORD vals[4]; int offs[4]; int k;
      vals[0] = (DWORD)ident; vals[1] = (DWORD)poh; vals[2] = (DWORD)com; vals[3] = (DWORD)ahr;
      offs[0] = 16; offs[1] = 29; offs[2] = 42; offs[3] = 55;
      for (i = 0; i < 4; i++) for (k = 0; k < 8; k++) buf[offs[i] + k] = hx[(vals[i] >> (28 - 4 * k)) & 15];
    }
    { DWORD w = 0; WriteFile(h, buf, (DWORD)p, &w, NULL); }
}
static DWORD runProbe(void) {
    HRESULT poh, comHr, ahr = E_PENDING; BOOL didCom = FALSE; int idOk = 0;
    BYTE ownSid[68]; DWORD ownLen = 0; HRESULT ownHr;
    poh = probeProcessToken(); /* OpenProcessToken(GetCurrentProcess,0x8B), immediate HRESULT, close */
    ownHr = ownPrimarySid(ownSid, sizeof(ownSid), &ownLen);
    if (ownHr == S_OK && ownLen && !sidIsService((PSID)ownSid)) idOk = 1;
    comHr = CoInitializeEx(NULL, COINIT_MULTITHREADED | COINIT_DISABLE_OLE1DDE);
    if (comHr == S_OK || comHr == S_FALSE) {
        IUserTileBroker *broker = NULL; didCom = TRUE;
        ahr = CoCreateInstance(&CLSID_CUserTileBroker, NULL, CLSCTX_INPROC_SERVER, &IID_IUserTileBroker, (LPVOID *)&broker);
        if (ahr == S_OK && broker) broker->lpVtbl->Release(broker);
        else if (ahr == S_OK && !broker) ahr = E_FAIL;
    }
    writeStdoutNum(idOk ? S_OK : HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED), poh, comHr, ahr);
    if (didCom) CoUninitialize();
    if (idOk && poh == S_OK && ahr == S_OK && (comHr == S_OK || comHr == S_FALSE)) return 0;
    return 1;
}

/* ---- main ---- */
DWORD __stdcall FivAvatarMain(HINSTANCE hInst, HINSTANCE hPrev, LPWSTR lpCmdLine, int nShow) {
    ULONGLONG start = GetTickCount64();
    LPWSTR *argv = NULL; int argc = 0; DWORD exitCode = 2;
    HANDLE pipe = INVALID_HANDLE_VALUE;
    FivAvatarRequest req; FivAvatarResponse resp;
    BYTE *imgBuf = NULL; DWORD imgLen = 0;
    BOOL didCom = FALSE;
    HRESULT identityHr = E_INVALIDARG, pohHr = E_PENDING, comHr = E_PENDING, ahr = E_PENDING, shr = E_PENDING, imgHr = E_PENDING;
    DWORD applied = 0; BOOL headerRead = FALSE, headerOk = FALSE, probeOnly = FALSE;
    (void)hInst; (void)hPrev; (void)nShow;
    (void)lpCmdLine;
    memset(&req, 0, sizeof(req)); memset(&resp, 0, sizeof(resp));
    resp.identityHr = E_INVALIDARG; resp.processTokenHr = E_PENDING; resp.comHr = E_PENDING;
    resp.activationHr = E_PENDING; resp.setterHr = E_PENDING; resp.imageHr = E_PENDING; resp.applied = 0;

    argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) { ExitProcess(2); }
    /* --probe CLI (readonly) */
    if (argc == 2 && wideEq(argv[1], L"--probe")) {
        exitCode = runProbe();
        LocalFree(argv);
        ExitProcess(exitCode);
    }
    /* Normal CLI: --pipe <name> --parent <pid> only. No token/SID/URL/payload args. */
    if (argc != 5 || !wideEq(argv[1], L"--pipe") || !wideEq(argv[3], L"--parent") || !validPipeName(argv[2])) {
        LocalFree(argv); ExitProcess(2);
    }
    {
        WCHAR pipeName[96]; DWORD parentPid = 0; DWORD serverPid = 0;
        BYTE ownSid[68]; DWORD ownLen = 0; HRESULT ownHr;
        BOOL serverOk = FALSE; HRESULT serverHr = E_FAIL;
        BOOL ownOk = FALSE, sidOk = FALSE, threadOk = FALSE;
        if (!parsePid(argv[4], &parentPid)) { LocalFree(argv); ExitProcess(2); }
        /* argv storage is freed below: copy the validated pipe name first. */
        { unsigned long long chars=wideLen(argv[2]);
          if(chars>=sizeof(pipeName)/sizeof(pipeName[0])){LocalFree(argv);ExitProcess(2);}
          memcpy(pipeName,argv[2],(chars+1)*sizeof(WCHAR)); }
        LocalFree(argv); argv = NULL;
        if (!WaitNamedPipeW(pipeName, remainingMs(start))) { ExitProcess(3); }
        pipe = CreateFileW(pipeName, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        if (pipe == INVALID_HANDLE_VALUE) { ExitProcess(3); }
        if (!GetNamedPipeServerProcessId(pipe, &serverPid) || serverPid != parentPid) {
            /* Also: parent server itself validates child via GetNamedPipeClientProcessId before bytes. */
            CloseHandle(pipe); ExitProcess(4);
        }
        /* The OS-queried server PID is bound to the launching parent above.
         * Do NOT require a user process to open a SYSTEM parent's token.
         * This is not proof that the parent is SYSTEM, nor is it needed for
         * cross-account authorization: the worker has no supplied token and
         * can act ONLY as its own NONSERVICE primary user, with request SID
         * equality and no thread impersonation enforced below. A same-user
         * caller already has the authority to change that user's own picture.
         * The production parent separately binds the held spawned child PID
         * before sending bytes and restricts its pipe to SYSTEM + target user. */
        serverOk=TRUE;serverHr=S_OK;
        /* Read fixed packed header first; no image data before header sane. */
        if (!readExact(pipe, (BYTE *)&req, sizeof(req), start)) { CloseHandle(pipe); ExitProcess(5); }
        headerRead = TRUE;
        resp.magic = FIV_AVATAR_MAGIC; resp.version = FIV_AVATAR_VERSION; resp.requestId = req.requestId;
        /* Header validation */
        headerOk = TRUE;
        if (req.magic != FIV_AVATAR_MAGIC) headerOk = FALSE;
        if (req.version != FIV_AVATAR_VERSION) headerOk = FALSE;
        if ((req.flags & ~FIV_AVATAR_FLAG_PROBE_ONLY) != 0) headerOk = FALSE;
        probeOnly = (req.flags & FIV_AVATAR_FLAG_PROBE_ONLY) != 0;
        if (req.imageBytes > FIV_AVATAR_MAX_BYTES) headerOk = FALSE;
        if (!probeOnly && req.imageBytes == 0) headerOk = FALSE;
        if (req.scale < 70 || req.scale > 500) headerOk = FALSE;
        if (req.sidBytes == 0 || req.sidBytes > FIV_AVATAR_MAX_SID) headerOk = FALSE;
        /* Own primary identity (non-service). */
        ownHr = ownPrimarySid(ownSid, sizeof(ownSid), &ownLen);
        if (ownHr == S_OK && ownLen && !sidIsService((PSID)ownSid)) ownOk = TRUE;
        /* Request SID: exact validity + matches own primary SID. */
        if (headerOk && req.sidBytes >= 8 && req.sidBytes <= FIV_AVATAR_MAX_SID) {
            PSID rsid = (PSID)req.sid;
            if (IsValidSid(rsid) && GetLengthSid(rsid) == req.sidBytes && ownHr == S_OK && ownLen == req.sidBytes && EqualSid(rsid, (PSID)ownSid)) sidOk = TRUE;
        }
        /* No inherited RPC impersonation: safest abort on any thread token. */
        {
            HANDLE thrTok = NULL;
            if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &thrTok)) {
                threadOk = FALSE; CloseHandle(thrTok);
            } else if (GetLastError() == ERROR_NO_TOKEN) threadOk = TRUE;
            else threadOk = FALSE; /* e.g. ACCESS_DENIED => a token exists but is inaccessible: abort */
        }
        if (!headerOk) identityHr = E_INVALIDARG;
        else if (!serverOk) identityHr = serverHr;
        else if (!ownOk) identityHr = HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED);
        else if (!sidOk) identityHr = HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED);
        else if (!threadOk) identityHr = E_FAIL;
        else identityHr = S_OK;
        /* Consume bounded image bytes (if the bound itself is sane) so the
         * parent write can complete, even on failure paths. In PROBE_ONLY the
         * image (if present) is consumed/validated-bounded but NEVER set. */
        imgLen = req.imageBytes;
        if (req.imageBytes <= FIV_AVATAR_MAX_BYTES && req.imageBytes > 0) {
            imgBuf = (BYTE *)HeapAlloc(GetProcessHeap(), 0, req.imageBytes);
            if (imgBuf) {
                if (readExact(pipe, imgBuf, req.imageBytes, start)) {
                    if (probeOnly) imgHr = S_OK; /* consumed+bounded; no WIC/setter in probe */
                    else imgHr = E_PENDING;
                } else { imgHr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA); identityHr = (identityHr == S_OK) ? HRESULT_FROM_WIN32(ERROR_INVALID_DATA) : identityHr; }
            } else imgHr = E_OUTOFMEMORY;
        } else if (req.imageBytes > FIV_AVATAR_MAX_BYTES) {
            imgHr = E_INVALIDARG; /* do not read unbounded data */
        } else imgHr = E_PENDING; /* zero bytes */
        /* Read-only process-token probe (never gates identity, never used). */
        pohHr = probeProcessToken();
        /* COM init once, MTA, own user. */
        comHr = CoInitializeEx(NULL, COINIT_MULTITHREADED | COINIT_DISABLE_OLE1DDE);
        if (comHr == S_OK || comHr == S_FALSE) didCom = TRUE;
        if (identityHr == S_OK && didCom) {
            if (probeOnly) {
                /* Probe: CoCreate broker then Release only. NO SetUserTile. */
                IUserTileBroker *broker = NULL;
                ahr = CoCreateInstance(&CLSID_CUserTileBroker, NULL, CLSCTX_INPROC_SERVER, &IID_IUserTileBroker, (LPVOID *)&broker);
                if (ahr == S_OK && broker) broker->lpVtbl->Release(broker);
                else if (ahr == S_OK && !broker) ahr = E_FAIL;
                shr = E_PENDING; applied = 0;
            } else {
                UINT ww = 0, hh = 0;
                HRESULT whr = wicValidate(imgBuf, imgLen, &ww, &hh);
                imgHr = whr;
                if (whr == S_OK) {
                    HRESULT ret = realSetter(imgBuf, imgLen, (int)req.scale, &ahr, &shr);
                    (void)ret;
                    if (shr == S_OK) applied = 1; else applied = 0;
                }
            }
        }
        resp.identityHr = identityHr; resp.processTokenHr = pohHr; resp.comHr = comHr;
        resp.activationHr = ahr; resp.setterHr = shr; resp.imageHr = imgHr; resp.applied = applied;
        (void)headerRead;
        if (writeExact(pipe, (BYTE *)&resp, sizeof(resp), start)) exitCode = applied ? 0 : 1;
        else exitCode = 6;
        if (imgBuf) HeapFree(GetProcessHeap(), 0, imgBuf);
        CloseHandle(pipe); pipe = INVALID_HANDLE_VALUE;
        if (didCom) CoUninitialize();
        ExitProcess(exitCode);
    }
}
