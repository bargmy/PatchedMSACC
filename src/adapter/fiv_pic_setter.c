/* FivPicDiagC MANUAL SETTER v3 (local compile/test ready only; NOT deployed, NOT proven on target).
 * Same exported 4-arg FivPicDiagC signature as getter pair v2; main wrapper UNCHANGED.
 * V3 fixes vs v2 (actual source audit, precise):
 *   See FIV_V3_SOURCE_AUDIT.md for line-by-line v2 findings and v3 resolutions.
 *   Summary: (a) realFetch actual-read loop until 0, checked TLS/secflags + redirect-NEVER
 *      before Send, ContentLength enforced if present, 1MiB inclusive probe without
 *      overflow, cooperative 30s total deadline checked before each read (per-op
 *      WinHttpSetTimeouts 5s each are NOT a total guarantee); (b) wicValidate zero-size
 *      no longer returns S_OK, container format checked (PNG/JPEG only; GIF under PNG
 *      mime rejected), IWICFormatConverter to GUID_WICPixelFormat32bppBGRA, bounds
 *      verified (w,h<=8192, w*h<=16777216, w*h*4<=64MiB); (c) realSetter frees HGLOBAL
 *      when CreateStreamOnHGlobal fails and treats S_OK+NULL stream as E_FAIL, releases
 *      in __finally; (d) fivPicBitsSetter single __finally cleanup for every branch
 *      (removes early-return leaks + double CoUninitialize); (e) numeric stages
 *      fetchHr/wicHr/activationHr/setterHr kept distinct, fetchStatus/fetchLen no
 *      longer clamped to 128; (f) test-only WinHTTP API function table exercises the
 *      EXACT realFetch logic (partial 5,2,0 reads, EOF cap, redirect-flag failure).
 * Production has NO test hooks / NO g_lastRecord global cache. Test seams exist
 * ONLY under -DFIV_TEST_HOOKS (separate test binary). Auth/identity gates are
 * preserved: tokenhelper OpenThreadToken + native generic PUID/CID binding may
 * legitimately yield no action; gates are NOT deleted to force an avatar.
 */
#define WIN32_LEAN_AND_MEAN
#ifndef NTDDI_VERSION
#define NTDDI_VERSION 0x06030000
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0603
#endif
#include <windows.h>
#include <winhttp.h>
#include <wincodec.h>
#include <objidl.h>
#include <sddl.h>
#include <objbase.h>
#include <shellscalingapi.h>
#include "../common/fiv_avatar_protocol.h"
#define FIV_CODE __attribute__((section(".fiv")))
#define FIV_EXPORT __declspec(dllexport)
void *memset(void *d, int c, size_t n) { BYTE *p=(BYTE*)d; size_t i; for(i=0;i<n;++i)p[i]=(BYTE)c; return d; }
static void *memcpylocal(void *d, const void *s, unsigned long long n) { BYTE *p=(BYTE*)d; const BYTE *q=(const BYTE*)s; unsigned long long i; for(i=0;i<n;++i)p[i]=q[i]; return d; }
int wcsncmp(const WCHAR *a, const WCHAR *b, size_t n) { size_t i; for(i=0;i<n;i++){ if(a[i]!=b[i]) return (int)a[i]-(int)b[i]; if(a[i]==0) return 0; } return 0; }
typedef struct NativeCStringW { LPWSTR str; } NativeCStringW;
typedef void (__stdcall *NativeCtorFn)(NativeCStringW *out);
typedef void (__stdcall *NativeDtorFn)(NativeCStringW *out);
typedef HRESULT (__stdcall *NativeGetFn)(void *identity, const WCHAR *name, NativeCStringW *out);
typedef struct FivCallbackTable { NativeCtorFn ctor; NativeDtorFn dtor; NativeGetFn get; } FivCallbackTable;
typedef HRESULT (__stdcall *FivFetchFn)(const WCHAR *objPath, BYTE **outBuf, DWORD *outLen, DWORD *status, WCHAR *ct, DWORD ctCap);
typedef HRESULT (__stdcall *FivSetterFn)(const BYTE *bytes, DWORD len, int scale);
typedef BOOL (__stdcall *FivTokenFn)(int *hasToken, int *nonService, int *match);
typedef BOOL (__stdcall *FivScaleFn)(int *outScale);
#ifdef FIV_TEST_HOOKS
static FivFetchFn g_fetchHook = NULL;
static FivSetterFn g_setterHook = NULL;
static FivTokenFn g_tokenHook = NULL;
static FivScaleFn g_scaleHook = NULL;
FIV_EXPORT FIV_CODE void FivPicSetFetchHook(FivFetchFn fn) { g_fetchHook = fn; }
FIV_EXPORT FIV_CODE void FivPicSetSetterHook(FivSetterFn fn) { g_setterHook = fn; }
FIV_EXPORT FIV_CODE void FivPicSetTokenHook(FivTokenFn fn) { g_tokenHook = fn; }
FIV_EXPORT FIV_CODE void FivPicSetScaleHook(FivScaleFn fn) { g_scaleHook = fn; }
#endif
/* WinHTTP API function table: production uses the real WinHTTP imports directly.
 * Test builds may substitute a mock table via FivPicSetWinHttpApiHook so tests
 * exercise the EXACT realFetch control flow (not a whole-fetch hook that skips
 * the read-loop bug). No network use in tests; table functions are mocks. */
typedef HINTERNET (__stdcall *FivWinHttpOpenFn)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
typedef BOOL (__stdcall *FivWinHttpSetTimeoutsFn)(HINTERNET, int, int, int, int);
typedef HINTERNET (__stdcall *FivWinHttpConnectFn)(HINTERNET, LPCWSTR, INTERNET_PORT, DWORD);
typedef HINTERNET (__stdcall *FivWinHttpOpenRequestFn)(HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR*, DWORD);
typedef BOOL (__stdcall *FivWinHttpSetOptionFn)(HINTERNET, DWORD, LPVOID, DWORD);
typedef BOOL (__stdcall *FivWinHttpSendRequestFn)(HINTERNET, LPCWSTR, DWORD, LPVOID, DWORD, DWORD, DWORD_PTR);
typedef BOOL (__stdcall *FivWinHttpReceiveResponseFn)(HINTERNET, LPVOID);
typedef BOOL (__stdcall *FivWinHttpQueryHeadersFn)(HINTERNET, DWORD, LPCWSTR, LPVOID, LPDWORD, LPDWORD);
typedef BOOL (__stdcall *FivWinHttpReadDataFn)(HINTERNET, LPVOID, DWORD, LPDWORD);
typedef BOOL (__stdcall *FivWinHttpCloseHandleFn)(HINTERNET);
typedef struct FivWinHttpApi {
    FivWinHttpOpenFn openFn;
    FivWinHttpSetTimeoutsFn setTimeoutsFn;
    FivWinHttpConnectFn connectFn;
    FivWinHttpOpenRequestFn openRequestFn;
    FivWinHttpSetOptionFn setOptionFn;
    FivWinHttpSendRequestFn sendRequestFn;
    FivWinHttpReceiveResponseFn receiveResponseFn;
    FivWinHttpQueryHeadersFn queryHeadersFn;
    FivWinHttpReadDataFn readDataFn;
    FivWinHttpCloseHandleFn closeHandleFn;
} FivWinHttpApi;
static const FivWinHttpApi g_realWinHttp = {
    WinHttpOpen, WinHttpSetTimeouts, WinHttpConnect, WinHttpOpenRequest,
    WinHttpSetOption, WinHttpSendRequest, WinHttpReceiveResponse,
    WinHttpQueryHeaders, WinHttpReadData, WinHttpCloseHandle
};
#ifdef FIV_TEST_HOOKS
static const FivWinHttpApi *g_winHttpOverride = NULL;
typedef void (__stdcall *FivWinHttpApiSetFn)(const FivWinHttpApi *api);
FIV_EXPORT FIV_CODE void FivPicSetWinHttpApiHook(const FivWinHttpApi *api) { g_winHttpOverride = api; }
#endif
static const FivWinHttpApi *fivWinHttpApi(void) {
#ifdef FIV_TEST_HOOKS
    if(g_winHttpOverride) return g_winHttpOverride;
#endif
    return &g_realWinHttp;
}
/* CoCreate seam for broker activation (test-only override). The mock stands in
 * for CoCreateInstance at the exact call site inside realSetter, so the TWO
 * critical cases (activation E_ACCESSDENIED vs SetUserTile E_ACCESSDENIED)
 * are exercised through the REAL realSetter control flow, not through the
 * whole g_setterHook bypass. The seam never calls the real CoCreateInstance. */
struct IUserTileBroker; typedef struct IUserTileBrokerVtbl IUserTileBrokerVtbl; typedef struct IUserTileBroker IUserTileBroker;
typedef HRESULT (__stdcall *FivCoCreateBrokerFn)(IUserTileBroker **out);
#ifdef FIV_TEST_HOOKS
static FivCoCreateBrokerFn g_coCreateBrokerHook = NULL;
typedef void (__stdcall *FivCoCreateBrokerSetFn)(FivCoCreateBrokerFn);
FIV_EXPORT FIV_CODE void FivPicSetCoCreateBrokerHook(FivCoCreateBrokerFn fn) { g_coCreateBrokerHook = fn; }
#endif
static const GUID CLSID_FivUserTileStore={0x09C5DD34,0x009D,0x40FA,{0xBC,0xB9,0x01,0x65,0xAD,0x0C,0x15,0xD4}};
static const GUID IID_FivUserTileStore={0xA1BA55E7,0x0F4E,0x454D,{0x89,0xA4,0x23,0x76,0x34,0x7D,0x50,0x4A}};
static const GUID CLSID_CUserTileBroker={0x032C35F6,0x11E2,0x497B,{0x9D,0x78,0x6A,0xD0,0x28,0x8F,0xBD,0x48}};
static const GUID IID_IUserTileBroker={0xD6D737FF,0x9E13,0x4A65,{0xBE,0x89,0xA1,0xE0,0x13,0xCC,0x6B,0x76}};
typedef struct IUserTileBroker IUserTileBroker;
typedef struct IUserTileBrokerVtbl {
    HRESULT (__stdcall *QueryInterface)(IUserTileBroker*, const GUID*, void**);
    unsigned long (__stdcall *AddRef)(IUserTileBroker*);
    unsigned long (__stdcall *Release)(IUserTileBroker*);
    HRESULT (__stdcall *SetUserTile)(IUserTileBroker*, IStream*, IStream*, IStream*, int);
} IUserTileBrokerVtbl;
struct IUserTileBroker { IUserTileBrokerVtbl *lpVtbl; };
#define FIV_MAX_BYTES ((DWORD)(1<<20))
/* Scale resolver: GetScaleFactorForDevice(DEVICE_IMMERSIVE) from shcore.dll (Win8.1, -lshcore).
 * Returns TRUE with *outScale in [70..500]; invalid call (incl 0) -> 100 (fallback).
 * Direct import: if shcore import were unavailable the adapter DLL would fail to load
 * (fail-closed, no setter). Returns FALSE only for null outScale. */
static FIV_CODE BOOL fivResolveScale(int *outScale){
#ifdef FIV_TEST_HOOKS
    if(g_scaleHook){ return g_scaleHook(outScale); }
#endif
    { DEVICE_SCALE_FACTOR v=0;
      if(!outScale) return FALSE;
      v=GetScaleFactorForDevice(DEVICE_IMMERSIVE);
      if(v>=70 && v<=500){ *outScale=(int)v; return TRUE; }
      /* Call failed / invalid (incl 0): fallback to 100 only here. */
      *outScale=100; return TRUE; }
}
FIV_EXPORT FIV_CODE void FivPicFormatBits(DWORD bits, WCHAR out[32]) {
    const WCHAR hex[]=L"0123456789abcdef"; const WCHAR tpl[]=L"FIV pic bits=00000000"; int i;
    for(i=0;i<21;i++)out[i]=tpl[i]; out[21]=0;
    for(i=0;i<8;i++) out[13+i]=hex[((bits>>(28-4*i))&15)];
}
/* Stage bits in FivGetterRecord.stage (numeric, always stack-local in production):
 *   1 activationAttempted (CoCreateInstance for broker called, or setter hook called)
 *   2 activationSucceeded (broker object obtained; mock hook counts as succeeded)
 *   4 setterEntered (SetUserTile called, or setter hook called)
 * No architecture change is derived from these bits alone. */
#define FIV_STAGE_ACTIVATION_ATTEMPTED (1UL)
#define FIV_STAGE_ACTIVATION_SUCCEEDED (2UL)
#define FIV_STAGE_SETTER_ENTERED (4UL)
/* Process-token probe seam (test-only override). */
typedef HRESULT (__stdcall *FivProcessProbeFn)(void);
#ifdef FIV_TEST_HOOKS
static FivProcessProbeFn g_processProbeHook = NULL;
typedef void (__stdcall *FivProcessProbeSetFn)(FivProcessProbeFn);
FIV_EXPORT FIV_CODE void FivPicSetProcessProbeHook(FivProcessProbeFn fn) { g_processProbeHook = fn; }
#endif
/* READ-ONLY probe of the exact upstream native call at 0x4C357:
 * OpenProcessToken(GetCurrentProcess(), 0x8B, &h) where 0x8B =
 * TOKEN_QUERY|TOKEN_DUPLICATE|TOKEN_ASSIGN_PRIMARY|TOKEN_ADJUST_DEFAULT.
 * Despite the requested rights, the handle is NEVER used for identity,
 * fallback, impersonation, AdjustToken, or restricted-token creation;
 * only immediate GetLastError is recorded and the handle closed. */
static FIV_CODE HRESULT fivProbeProcessToken(void){
#ifdef FIV_TEST_HOOKS
    if(g_processProbeHook) return g_processProbeHook();
#endif
    { HANDLE h=NULL;
      if(OpenProcessToken(GetCurrentProcess(),0x8B,&h)){ CloseHandle(h); h=NULL; return S_OK; }
      return HRESULT_FROM_WIN32(GetLastError()); }
}
typedef struct FivGetterRecord { HRESULT h1,h2,h3; DWORD lp,lc,la; BOOL hp,hc,ha; DWORD bits; HRESULT fetchHr,wicHr,comHr,activationHr,setUserTileHr,setterHr,streamHr; DWORD fetchLen,fetchStatus,wicW,wicH; DWORD stage; DWORD tli; HRESULT otf; HRESULT pohr; HRESULT queueHr; DWORD requestId; } FivGetterRecord;
FIV_EXPORT FIV_CODE void FivPicFormatRecord(const FivGetterRecord *r, WCHAR out[512]) {
    const WCHAR hex[]=L"0123456789abcdef"; WCHAR buf[512]; int p=0,i;
    #define APP_STR(s) do{ const WCHAR *_s=(s); while(*_s&&p<510) buf[p++]=*_s++; }while(0)
    #define APP_HR(v) do{ DWORD _v=(DWORD)(v); for(int _i=0;_i<8&&p<510;_i++) buf[p++]=hex[((_v>>(28-4*_i))&15)]; }while(0)
    #define APP_DEC(v) do{ DWORD _v=(DWORD)(v); WCHAR _tmp[16]; int _n=0; if(_v==0)_tmp[_n++]=L'0'; else{ WCHAR _rev[16]; int _rn=0; while(_v){_rev[_rn++]=L'0'+(_v%10); _v/=10;} while(_rn) _tmp[_n++]=_rev[--_rn]; } for(int _i=0;_i<_n&&p<510;_i++) buf[p++]=_tmp[_i]; }while(0)
    APP_STR(L"FIV pic h1="); APP_HR(r->h1); APP_STR(L" h2="); APP_HR(r->h2); APP_STR(L" h3="); APP_HR(r->h3);
    APP_STR(L" lp="); APP_DEC(r->lp); APP_STR(L" lc="); APP_DEC(r->lc); APP_STR(L" la="); APP_DEC(r->la);
    APP_STR(L" bits="); APP_HR(r->bits);
    /* fetchHr=transport, wicHr=image decode, comHr=CoInitializeEx, activationHr=CoCreateInstance(broker),
     * setUserTileHr/setterHr=SetUserTile apply result (E_PENDING if not entered; setterHr mirrors apply only),
     * streamHr=IStream/HGLOCAL stage before activation (E_PENDING if reached activation). Raw digits, no clamp.
     * pohr=read-only OpenProcessToken(GetCurrentProcess(),0x8B) probe; never gates. */
    APP_STR(L" fhr="); APP_HR(r->fetchHr); APP_STR(L" whr="); APP_HR(r->wicHr); APP_STR(L" chr="); APP_HR(r->comHr);
    APP_STR(L" ahr="); APP_HR(r->activationHr); APP_STR(L" shr="); APP_HR(r->setterHr); APP_STR(L" strm="); APP_HR(r->streamHr);
    APP_STR(L" fl="); APP_DEC(r->fetchLen); APP_STR(L" fs="); APP_DEC(r->fetchStatus);
    APP_STR(L" ww="); APP_DEC(r->wicW); APP_STR(L" wh="); APP_DEC(r->wicH); APP_STR(L" stg="); APP_DEC(r->stage);
    /* poh last so otf/poh are never truncated in the 320-wide caller buffer. */
    APP_STR(L" tli="); APP_DEC(r->tli); APP_STR(L" otf="); APP_HR(r->otf); APP_STR(L" poh="); APP_HR(r->pohr);
    APP_STR(L" qhr="); APP_HR(r->queueHr); APP_STR(L" qid="); APP_DEC(r->requestId);
    buf[p]=0;
    for(i=0;i<p;i++) out[i]=buf[i]; out[p]=0;
}
static FIV_CODE HRESULT snapshotV(const WCHAR *src, WCHAR *dst, DWORD cap, DWORD *outLen){
    DWORD i; if(!src||!dst||cap==0) return E_INVALIDARG;
    __try { for(i=0;i<cap;i++){ WCHAR c=src[i]; dst[i]=c; if(c==0){ if(outLen)*outLen=i; return S_OK; } } return HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER); }
    __except (EXCEPTION_EXECUTE_HANDLER) { return HRESULT_FROM_WIN32(ERROR_INVALID_DATA); }
}
static FIV_CODE HRESULT fetchV(FivCallbackTable *tbl, void *identity, const WCHAR *name, WCHAR *dst, DWORD cap, BOOL *present, DWORD *outLen){
    NativeCStringW cstr; HRESULT hr, result; BOOL constructed=FALSE;
    memset(&cstr,0,sizeof(cstr)); dst[0]=0; *present=FALSE; if(outLen)*outLen=0;
    __try { tbl->ctor(&cstr); constructed=TRUE; } __except (EXCEPTION_EXECUTE_HANDLER) { return E_FAIL; }
    if(!constructed) return E_FAIL;
    if(!cstr.str || (DWORD64)cstr.str <= 0x18) return E_FAIL;
    __try {
        hr = tbl->get(identity, name, &cstr);
        if(hr==S_FALSE){
            BOOL empty=FALSE;
            __try { empty = (!cstr.str || cstr.str[0]==0); } __except (EXCEPTION_EXECUTE_HANDLER) { empty=FALSE; }
            if(!empty){ result=HRESULT_FROM_WIN32(ERROR_INVALID_DATA); goto done; }
            dst[0]=0; *present=FALSE; result=S_FALSE; goto done;
        }
        if(FAILED(hr)){ result=hr; goto done; }
        if(hr!=S_OK){ result=HRESULT_FROM_WIN32(ERROR_INVALID_DATA); goto done; }
        {
            HRESULT shr=snapshotV(cstr.str,dst,cap,outLen);
            if(FAILED(shr)){ result=shr; goto done; }
            if(dst[0]==0){ result=HRESULT_FROM_WIN32(ERROR_INVALID_DATA); goto done; }
            *present=TRUE; result=S_OK; goto done;
        }
    done: ;
    } __finally { tbl->dtor(&cstr); }
    return result;
}
static FIV_CODE BOOL isLowerHex(WCHAR c){return (c>=L'0'&&c<=L'9')||(c>=L'a'&&c<=L'f');}
static FIV_CODE BOOL isB32(WCHAR c){return (c>=L'a'&&c<=L'z')||(c>=L'2'&&c<=L'7');}
static FIV_CODE BOOL validateSubject(const WCHAR*s){ static const WCHAR p[]=L"urn:firefive:"; DWORD i; if(!s)return FALSE; for(i=0;i<13;i++)if(s[i]!=p[i])return FALSE; for(i=13;i<77;i++)if(!isLowerHex(s[i]))return FALSE; return s[77]==0; }
static FIV_CODE int hv(WCHAR c){ if(c>=L'0'&&c<=L'9')return c-L'0'; if(c>=L'a'&&c<=L'f')return c-L'a'+10; return -1; }
static FIV_CODE BOOL cidMatches(const WCHAR*cid,const WCHAR*subj){
    BYTE raw[32]; char enc[52]; DWORD i,n=0;
    if(!cid||!subj||!validateSubject(subj))return FALSE;
    if(wcsncmp(cid,L"firefive:",9)!=0)return FALSE;
    for(i=0;i<52;i++)if(!isB32(cid[9+i]))return FALSE;
    if(cid[61])return FALSE;
    for(i=0;i<32;i++){int hi=hv(subj[13+2*i]),lo=hv(subj[14+2*i]); if(hi<0||lo<0)return FALSE; raw[i]=(BYTE)((hi<<4)|lo);}
    for(i=0;i<6;i++){unsigned long long v=((unsigned long long)raw[5*i]<<32)|((unsigned long long)raw[5*i+1]<<24)|((unsigned long long)raw[5*i+2]<<16)|((unsigned long long)raw[5*i+3]<<8)|raw[5*i+4]; DWORD k; for(k=0;k<8;k++)enc[n++]=(char)((v>>(35-5*k))&31);}
    {DWORD v=((DWORD)raw[30]<<8)|raw[31]; enc[n++]=(char)((v>>11)&31);enc[n++]=(char)((v>>6)&31);enc[n++]=(char)((v>>1)&31);enc[n++]=(char)((v<<4)&31);}
    if(n!=52)return FALSE;
    {static const WCHAR t[]=L"abcdefghijklmnopqrstuvwxyz234567"; for(i=0;i<52;i++)if(cid[9+i]!=t[enc[i]&31])return FALSE;}
    return TRUE;
}
/* Strict canonical owned avatar: non-empty, fixed host/path, digits "?v=" digits. Rebuilds object path. */
static FIV_CODE BOOL avatarStrictParse(const WCHAR*s, WCHAR *objPath, DWORD objCap){
    static const WCHAR p[]=L"https://firefive.hienob.ir/api/firefive/avatar/";
    WCHAR id[12], vv[12]; DWORD i=0, d=0, o=0, k;
    static const WCHAR op[]=L"/api/firefive/avatar/";
    if(!s||!s[0]||!objPath||objCap<32)return FALSE;
    for(;p[i];i++)if(s[i]!=p[i])return FALSE;
    if(s[i]==L'0')return FALSE; d=0; while(s[i]>=L'0'&&s[i]<=L'9'){ if(d>=11)return FALSE; id[d++]=s[i]; i++; } if(!d)return FALSE; id[d]=0;
    if(s[i]!=L'?')return FALSE; i++; if(s[i]!=L'v'||s[i+1]!=L'=')return FALSE; i+=2;
    if(s[i]==L'0')return FALSE; d=0; while(s[i]>=L'0'&&s[i]<=L'9'){ if(d>=11)return FALSE; vv[d++]=s[i]; i++; } if(!d||s[i])return FALSE; vv[d]=0;
    /* Check every required WCHAR BEFORE the first write (including ?v= and NUL). */
    { DWORD need=4; for(k=0;op[k];k++)need++; for(k=0;id[k];k++)need++; for(k=0;vv[k];k++)need++; if(need>objCap)return FALSE; }
    for(k=0;op[k];k++)objPath[o++]=op[k];
    for(k=0;id[k];k++)objPath[o++]=id[k];
    objPath[o++]=L'?'; objPath[o++]=L'v'; objPath[o++]=L'=';
    for(k=0;vv[k];k++)objPath[o++]=vv[k];
    objPath[o]=0;
    /* Rebuilt object path must be consistent with strict input (cross-check length only; values already digit-parsed). */
    return o<objCap;
}
FIV_EXPORT FIV_CODE BOOL FivPicParseAvatarStrict(const WCHAR *s, WCHAR *objPath, DWORD objCap){ return avatarStrictParse(s,objPath,objCap); }
static FIV_CODE BOOL contentTypeOk(const WCHAR *ct){
    if(!ct||!ct[0])return FALSE;
    if(lstrcmpiW(ct,L"image/png")==0||lstrcmpiW(ct,L"image/jpeg")==0)return TRUE;
    /* allow charset suffix: image/png; charset=... */
    if(wcsncmp(ct,L"image/png",9)==0&&(ct[9]==L';'||ct[9]==0||ct[9]==L' '))return TRUE;
    if(wcsncmp(ct,L"image/jpeg",10)==0&&(ct[10]==L';'||ct[10]==0||ct[10]==L' '))return TRUE;
    return FALSE;
}
static FIV_CODE HRESULT realFetch(const WCHAR *objPath, BYTE **outBuf, DWORD *outLen, DWORD *status, WCHAR *ct, DWORD ctCap){
    HRESULT hr=E_FAIL; HINTERNET hSess=NULL,hConn=NULL,hReq=NULL; BYTE *buf=NULL; DWORD total=0;
    const FivWinHttpApi *api = fivWinHttpApi();
    ULONGLONG startTick, deadlineMs;
    if(!objPath||!outBuf||!outLen||!status||!ct||!ctCap)return E_INVALIDARG;
    *outBuf=NULL; *outLen=0; *status=0; ct[0]=0;
    /* HTTPS only: server host is FIXED in code (never from subject data), request uses WINHTTP_FLAG_SECURE.
     * objPath is rebuilt from digit-only parse above, so no host/URL injection is possible. */
    startTick=GetTickCount64(); deadlineMs=30000ULL; /* cooperative total deadline (see below) */
    hSess=api->openFn(L"FireFive",WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,0);
    if(!hSess)return HRESULT_FROM_WIN32(GetLastError());
    api->setTimeoutsFn(hSess,5000,5000,5000,5000);
    hConn=api->connectFn(hSess,L"firefive.hienob.ir",INTERNET_DEFAULT_HTTPS_PORT,0);
    if(!hConn){ hr=HRESULT_FROM_WIN32(GetLastError()); goto done; }
    hReq=api->openRequestFn(hConn,L"GET",objPath,NULL,NULL,NULL,WINHTTP_FLAG_SECURE);
    if(!hReq){ hr=HRESULT_FROM_WIN32(GetLastError()); goto done; }
    /* Redirect policy NEVER: fail closed if it cannot be set (closes all handles via goto done).
     * Set immediately after WinHttpOpenRequest and before WinHttpSendRequest. */
    { DWORD redirPolicy=WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
      if(!api->setOptionFn(hReq,WINHTTP_OPTION_REDIRECT_POLICY,&redirPolicy,sizeof(redirPolicy))){ hr=HRESULT_FROM_WIN32(GetLastError()); goto done; } }
    api->setTimeoutsFn(hReq,5000,5000,5000,5000);
    /* Verified TLS: never set SECURITY_FLAG_IGNORE_*; flag 0 keeps certificate validation.
     * Checked (fail-closed): if the security-flags option cannot be applied, do not send. */
    { DWORD sec=0; if(!api->setOptionFn(hReq,WINHTTP_OPTION_SECURITY_FLAGS,&sec,sizeof(sec))){ hr=HRESULT_FROM_WIN32(GetLastError()); goto done; } }
    if(!api->sendRequestFn(hReq,NULL,0,WINHTTP_NO_REQUEST_DATA,0,0,0)){ hr=HRESULT_FROM_WIN32(GetLastError()); goto done; }
    if(!api->receiveResponseFn(hReq,NULL)){ hr=HRESULT_FROM_WIN32(GetLastError()); goto done; }
    {
        DWORD st=0, sz=sizeof(st);
        if(!api->queryHeadersFn(hReq,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,NULL,&st,&sz,NULL)){ hr=HRESULT_FROM_WIN32(GetLastError()); goto done; }
        *status=st;
        /* Reject redirects BEFORE reading body: any non-200 (incl 3xx foreign origin) fails. */
        if(st!=200){ hr=HRESULT_FROM_WIN32(ERROR_INVALID_DATA); goto done; }
    }
    {
        DWORD ctsz=ctCap;
        if(!api->queryHeadersFn(hReq,WINHTTP_QUERY_CONTENT_TYPE,NULL,ct,&ctsz,NULL)){ hr=HRESULT_FROM_WIN32(GetLastError()); goto done; }
        if(!contentTypeOk(ct)){ hr=HRESULT_FROM_WIN32(ERROR_INVALID_DATA); goto done; }
    }
    /* Content-Length actual if present: enforce the 1MiB cap early when the header
     * is present. If absent (e.g. chunked), the body cap below still applies; a
     * not-found error is not a failure, any present value > max fails fast. */
    {
        DWORD cl=0, clsz=sizeof(cl);
        if(api->queryHeadersFn(hReq,WINHTTP_QUERY_CONTENT_LENGTH|WINHTTP_QUERY_FLAG_NUMBER,NULL,&cl,&clsz,NULL)){
            if(cl > FIV_MAX_BYTES){ hr=HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER); goto done; }
        }
    }
    buf=(BYTE*)HeapAlloc(GetProcessHeap(),0,(SIZE_T)FIV_MAX_BYTES+1);
    if(!buf){ hr=E_OUTOFMEMORY; goto done; }
    /* Actual-read loop: for synchronous WinHTTP, WinHttpReadData requires a
     * non-NULL lpdwNumberOfBytesRead output; the returned `got` is the truth.
     * Loop until got==0 (server EOF) -- never trust QueryDataAvailable/availability
     * as EOF (v2 bug: NULL out-param + avail counted as bytes read). Each chunk
     * is at most 8192 bytes; total uses 64-bit arithmetic (no overflow). The
     * want = MAX+1-total scheme makes the 1MiB+1 probe exact: exactly MAX bytes
     * + read-0 succeeds; MAX+1 bytes (total becomes MAX+1) fails oversize. */
    for(;;){
        DWORD want, got;
        if(GetTickCount64()-startTick >= deadlineMs){ hr=HRESULT_FROM_WIN32(ERROR_TIMEOUT); goto done; }
        if(total > FIV_MAX_BYTES){ hr=HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER); goto done; }
        want=(DWORD)((unsigned long long)FIV_MAX_BYTES+1ULL - (unsigned long long)total);
        if(want>8192) want=8192;
        got=0xFFFFFFFFu;
        if(!api->readDataFn(hReq,buf+total,want,&got)){ hr=HRESULT_FROM_WIN32(GetLastError()); goto done; }
        if(got>want){ hr=HRESULT_FROM_WIN32(ERROR_INVALID_DATA); goto done; }
        if(got==0) break;
        if((unsigned long long)total + (unsigned long long)got > (unsigned long long)FIV_MAX_BYTES){ hr=HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER); goto done; }
        total+=got;
        if(total > FIV_MAX_BYTES){ hr=HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER); goto done; }
    }
    *outBuf=buf; buf=NULL; *outLen=total; hr=S_OK;
done:
    if(buf)HeapFree(GetProcessHeap(),0,buf);
    if(hReq)api->closeHandleFn(hReq);
    if(hConn)api->closeHandleFn(hConn);
    if(hSess)api->closeHandleFn(hSess);
    return hr;
}
static FIV_CODE BOOL guidEqual(const GUID *a, const GUID *b) {
    if(a->Data1!=b->Data1||a->Data2!=b->Data2||a->Data3!=b->Data3) return FALSE;
    if(a->Data4[0]!=b->Data4[0]||a->Data4[1]!=b->Data4[1]||a->Data4[2]!=b->Data4[2]||a->Data4[3]!=b->Data4[3]) return FALSE;
    if(a->Data4[4]!=b->Data4[4]||a->Data4[5]!=b->Data4[5]||a->Data4[6]!=b->Data4[6]||a->Data4[7]!=b->Data4[7]) return FALSE;
    return TRUE;
}
static FIV_CODE HRESULT wicValidate(const BYTE *bytes, DWORD len, UINT *outW, UINT *outH){
    IWICImagingFactory *factory=NULL; IWICStream *stream=NULL; IWICBitmapDecoder *dec=NULL; IWICBitmapFrameDecode *frame=NULL; IWICFormatConverter *conv=NULL; BYTE *pixels=NULL;
    HRESULT hr=E_FAIL;
    if(!bytes||len==0||!outW||!outH)return E_INVALIDARG;
    hr=CoCreateInstance(&CLSID_WICImagingFactory,NULL,CLSCTX_INPROC_SERVER,&IID_IWICImagingFactory,(LPVOID*)&factory);
    if(FAILED(hr)||!factory){ if(!factory) hr=E_FAIL; goto done; }
    hr=factory->lpVtbl->CreateStream(factory,&stream);
    if(FAILED(hr)||!stream)goto done;
    hr=stream->lpVtbl->InitializeFromMemory(stream,(BYTE*)bytes,len);
    if(FAILED(hr))goto done;
    hr=factory->lpVtbl->CreateDecoderFromStream(factory,(IStream*)stream,NULL,0,&dec);
    if(FAILED(hr)||!dec)goto done;
    /* Container-format gate: only PNG/JPEG containers allowed. A GIF image
     * labelled image/png (MIME lies) is rejected here by its real container. */
    {
        GUID fmt;
        memset(&fmt,0,sizeof(fmt));
        hr=dec->lpVtbl->GetContainerFormat(dec,&fmt);
        if(FAILED(hr))goto done;
        if(!guidEqual(&fmt,&GUID_ContainerFormatPng) && !guidEqual(&fmt,&GUID_ContainerFormatJpeg)){
            hr=HRESULT_FROM_WIN32(ERROR_INVALID_DATA); goto done;
        }
    }
    hr=dec->lpVtbl->GetFrame(dec,0,&frame);
    if(FAILED(hr)||!frame)goto done;
    {
        UINT w=0,h=0;
        hr=frame->lpVtbl->GetSize(frame,&w,&h);
        if(FAILED(hr))goto done;
        /* BUG-FIX v2: v2 did `if(FAILED(hr)||w==0||h==0) goto done;` which, when
         * hr was S_OK but w/h were zero, fell through to `done` returning S_OK
         * with no dims set. Zero dimensions must be a failure now. */
        if(w==0||h==0){ hr=HRESULT_FROM_WIN32(ERROR_INVALID_DATA); goto done; }
        /* Preserved v2 limits (documented): w,h<=8192, w*h<=16,777,216 pixels,
         * hence BGRA pixels w*h*4<=64MiB (64-bit math, no 32-bit overflow). */
        if(w>8192||h>8192||(unsigned long long)w*h>16777216ULL){ hr=HRESULT_FROM_WIN32(ERROR_INVALID_DATA); goto done; }
        if((unsigned long long)w*h*4ULL > 67108864ULL){ hr=HRESULT_FROM_WIN32(ERROR_INVALID_DATA); goto done; }
        pixels=(BYTE*)HeapAlloc(GetProcessHeap(),0,(SIZE_T)w*h*4);
        if(!pixels){ hr=E_OUTOFMEMORY; goto done; }
        /* BUG-FIX v2: calling frame->CopyPixels with stride w*4 does NOT convert
         * the source pixel format; non-BGRA sources would be raw-copied with a
         * wrong stride/bytes. Go through IWICFormatConverter initialized to
         * GUID_WICPixelFormat32bppBGRA, then CopyPixels from the converter
         * into the verified BGRA buffer (full decode; trunc/corrupt fails). */
        hr=factory->lpVtbl->CreateFormatConverter(factory,&conv);
        if(FAILED(hr)||!conv)goto done;
        hr=conv->lpVtbl->Initialize(conv,(IWICBitmapSource*)frame,&GUID_WICPixelFormat32bppBGRA,WICBitmapDitherTypeNone,NULL,0.0,WICBitmapPaletteTypeCustom);
        if(FAILED(hr))goto done;
        hr=conv->lpVtbl->CopyPixels(conv,NULL,w*4,(UINT)((SIZE_T)w*h*4),pixels);
        if(FAILED(hr))goto done;
        *outW=w; *outH=h;
    }
    hr=S_OK;
done:
    if(pixels)HeapFree(GetProcessHeap(),0,pixels);
    if(conv)conv->lpVtbl->Release(conv);
    if(frame)frame->lpVtbl->Release(frame);
    if(dec)dec->lpVtbl->Release(dec);
    if(stream)stream->lpVtbl->Release(stream);
    if(factory)factory->lpVtbl->Release(factory);
    return hr;
}
static FIV_CODE __attribute__((unused)) HRESULT realSetter(const BYTE *bytes, DWORD len, int scale, HRESULT *activationOut, HRESULT *applyOut, HRESULT *streamHrOut){
    HGLOBAL h1=NULL,h2=NULL; IStream *master=NULL,*image=NULL; IUserTileBroker *broker=NULL; HRESULT hr=E_FAIL;
    /* Outs inited E_PENDING: E_PENDING activation means "not attempted" (streams may
     * have failed first); E_PENDING apply means "SetUserTile not entered". */
    if(activationOut) *activationOut=E_PENDING;
    if(applyOut) *applyOut=E_PENDING;
    if(streamHrOut) *streamHrOut=E_PENDING;
    if(!bytes||len==0)return E_INVALIDARG;
    /* __try/__finally releases master/image/broker on every path incl exception. */
    __try {
        h1=GlobalAlloc(GMEM_MOVEABLE,(SIZE_T)len);
        if(!h1){ hr=E_OUTOFMEMORY; if(streamHrOut) *streamHrOut=hr; __leave; }
        { BYTE *p=(BYTE*)GlobalLock(h1); if(!p){ GlobalFree(h1); h1=NULL; hr=E_FAIL; if(streamHrOut) *streamHrOut=hr; __leave; } memcpylocal(p,bytes,len); GlobalUnlock(h1); }
        /* CreateStreamOnHGlobal with fDeleteOnRelease=TRUE transfers HGLOBAL
         * ownership ONLY on success. On failure the caller still owns the
         * handle and must free it (v2 nulled it unconditionally => leak).
         * S_OK with NULL *out is also possible; treat as E_FAIL (never S_OK). */
        hr=CreateStreamOnHGlobal(h1,TRUE,&master);
        if(FAILED(hr)){ if(streamHrOut) *streamHrOut=hr; GlobalFree(h1); h1=NULL; if(master){ master->lpVtbl->Release(master); master=NULL; } __leave; }
        if(!master){ hr=E_FAIL; if(streamHrOut) *streamHrOut=hr; GlobalFree(h1); h1=NULL; __leave; }
        h1=NULL; /* ownership now with master stream */
        h2=GlobalAlloc(GMEM_MOVEABLE,(SIZE_T)len);
        if(!h2){ hr=E_OUTOFMEMORY; if(streamHrOut) *streamHrOut=hr; __leave; }
        { BYTE *p=(BYTE*)GlobalLock(h2); if(!p){ GlobalFree(h2); h2=NULL; hr=E_FAIL; if(streamHrOut) *streamHrOut=hr; __leave; } memcpylocal(p,bytes,len); GlobalUnlock(h2); }
        hr=CreateStreamOnHGlobal(h2,TRUE,&image);
        if(FAILED(hr)){ if(streamHrOut) *streamHrOut=hr; GlobalFree(h2); h2=NULL; if(image){ image->lpVtbl->Release(image); image=NULL; } __leave; }
        if(!image){ hr=E_FAIL; if(streamHrOut) *streamHrOut=hr; GlobalFree(h2); h2=NULL; __leave; }
        h2=NULL; /* ownership now with image stream */
        /* Both IStreams are made: stream stage succeeded (before activation). */
        if(streamHrOut) *streamHrOut=S_OK;
        /* Broker activation (CLSCTX_INPROC_SERVER). Written to *activationOut
         * IMMEDIATELY after the call (including E_ACCESSDENIED) so activation
         * failure is distinguishable from SetUserTile failure. No fallback
         * activation (no LOCAL_SERVER/CreateObjectAsSystem switch, no
         * CoInitializeSecurity, no registry) is attempted -- split only. */
#ifdef FIV_TEST_HOOKS
        if(g_coCreateBrokerHook){
            hr=g_coCreateBrokerHook(&broker);
            if(activationOut) *activationOut=hr;
            if(FAILED(hr)){ if(broker){ broker->lpVtbl->Release(broker); broker=NULL; } __leave; }
            if(!broker){ if(activationOut) *activationOut=E_FAIL; hr=E_FAIL; __leave; }
            hr=broker->lpVtbl->SetUserTile(broker,master,image,NULL,scale);
            if(applyOut) *applyOut=hr;
            __leave;
        }
#endif
        hr=CoCreateInstance(&CLSID_CUserTileBroker,NULL,CLSCTX_INPROC_SERVER,&IID_IUserTileBroker,(LPVOID*)&broker);
        if(activationOut) *activationOut=hr;
        if(FAILED(hr)){ if(broker){ broker->lpVtbl->Release(broker); broker=NULL; } __leave; }
        if(!broker){ if(activationOut) *activationOut=E_FAIL; hr=E_FAIL; __leave; }
        /* SetUserTile is called ONLY IF all gates above passed (caller guarantees validated+token context).
         * vtable slot 3, RCX=this RDX=master R8=image R9=NULL first stack arg=scale. */
        hr=broker->lpVtbl->SetUserTile(broker,master,image,NULL,scale);
        if(applyOut) *applyOut=hr;
    } __finally {
        if(broker){ broker->lpVtbl->Release(broker); broker=NULL; }
        if(image){ image->lpVtbl->Release(image); image=NULL; }
        if(master){ master->lpVtbl->Release(master); master=NULL; }
        /* Leftover handles occur only if an exception struck before ownership
         * transfer; freeing here on null-check is safe (transferred = NULL). */
        if(h1){ GlobalFree(h1); h1=NULL; }
        if(h2){ GlobalFree(h2); h2=NULL; }
    }
    return hr;
}
#ifdef FIV_TEST_HOOKS
static FivGetterRecord g_lastRecord;
FIV_EXPORT FIV_CODE void FivPicGetLastRecord(FivGetterRecord *out) { if(out){ unsigned long long i; FivGetterRecord *d=out; const FivGetterRecord *s=&g_lastRecord; BYTE *dp=(BYTE*)d; const BYTE *sp=(const BYTE*)s; for(i=0;i<sizeof(*s);i++) dp[i]=sp[i]; } }
/* Test-only direct views of the REAL logic (never in production). Wrapping the
 * production static functions lets transport/WIC tests run the exact code
 * without going through the whole-fetch hook; COM broker activation is never
 * reached via these exports (realSetter is not exported). */
FIV_EXPORT FIV_CODE HRESULT FivPicWicValidateForTest(const BYTE *b, DWORD len, UINT *w, UINT *h) { return wicValidate(b,len,w,h); }
FIV_EXPORT FIV_CODE HRESULT FivPicRealFetchForTest(const WCHAR *objPath, BYTE **o, DWORD *ol, DWORD *st, WCHAR *ct, DWORD cap) { return realFetch(objPath,o,ol,st,ct,cap); }
/* Direct realSetter view (test-only). Call ONLY with the CoCreate seam installed
 * (mock broker); never with the real account activation in local tests. */
FIV_EXPORT FIV_CODE HRESULT FivPicRealSetterForTest(const BYTE *b, DWORD len, int scale, HRESULT *act, HRESULT *apply, HRESULT *streamHr) { return realSetter(b,len,scale,act,apply,streamHr); }
#endif
static FIV_CODE DWORD fivPicBitsSetter(void *origRdi, void *origRbp, void *origRsp, FivCallbackTable *tbl, FivGetterRecord *rec){
    DWORD bits=1; HANDLE token=NULL; DWORD needed=0; BYTE *buf=NULL; LPWSTR threadSid=NULL, frameSid=NULL;
    BOOL didCom=FALSE; HRESULT comHr=E_FAIL;
    BYTE *imgBuf=NULL; DWORD imgLen=0, imgStatus=0;
    WCHAR ct[128];
    memset(ct,0,sizeof(ct));
    if(rec){ memset(rec,0,sizeof(*rec)); rec->h1=E_PENDING; rec->h2=E_PENDING; rec->h3=E_PENDING; rec->setterHr=E_PENDING; rec->fetchHr=E_PENDING; rec->wicHr=E_PENDING; rec->comHr=E_PENDING; rec->activationHr=E_PENDING; rec->setUserTileHr=E_PENDING; rec->streamHr=E_PENDING; rec->stage=0; rec->tli=0xFFFFFFFFu; rec->otf=E_PENDING; rec->pohr=E_PENDING; }
    if(rec)rec->queueHr=E_PENDING;
    /* 1) Frame gate FIRST: return numeric bits only if invalid (no resources held yet). */
    BOOL frameOk=(origRdi&&origRbp&&origRsp&&((BYTE*)origRbp-(BYTE*)origRsp)==256);
    if(!frameOk){ if(rec)rec->bits=bits; return bits; }
    /* Single __try/__finally: every early `return` inside the body still runs the
     * __finally cleanup (token/buf/threadSid/imgBuf/CoUninitialize). v2 had early
     * returns that bypassed the post-__try cleanup entirely, leaking all four.
     * Nested __try/__except inside converts a fault to bits=1; the outer finally
     * still runs exactly once. Pointers are freed then nulled inside finally (and
     * never read after free) so an exception cannot double-free. */
    __try {
    __try {
        frameSid=*(LPWSTR*)((BYTE*)origRsp+0x78);
        if((DWORD64)frameSid<0x10000) frameSid=NULL;
        /* Token gate data (real path). No fallback to process/system token. */
#ifdef FIV_TEST_HOOKS
        int hasToken=0,nonService=0,sidMatch=0;
        if(g_tokenHook){
            if(g_tokenHook(&hasToken,&nonService,&sidMatch)){ if(hasToken)bits|=2; if(hasToken&&nonService)bits|=4; if(hasToken&&nonService&&sidMatch)bits|=8; }
        } else
#endif
        {
            if(OpenThreadToken(GetCurrentThread(),TOKEN_QUERY,TRUE,&token)){
                bits|=2;
                if(!GetTokenInformation(token,TokenUser,NULL,0,&needed)){
                    if(GetLastError()==ERROR_INSUFFICIENT_BUFFER && needed && needed<=65536){
                        buf=(BYTE*)HeapAlloc(GetProcessHeap(),0,needed);
                        if(buf && GetTokenInformation(token,TokenUser,buf,needed,&needed)){
                            PSID sid=((TOKEN_USER*)buf)->User.Sid;
                            if(sid && ConvertSidToStringSidW(sid,&threadSid)&&threadSid){
                                if(lstrcmpiW(threadSid,L"S-1-5-18")!=0&&lstrcmpiW(threadSid,L"S-1-5-19")!=0&&lstrcmpiW(threadSid,L"S-1-5-20")!=0){
                                    bits|=4;
                                    if(frameSid&&frameSid[0]==L'S'&&frameSid[1]==L'-'&&lstrcmpiW(threadSid,frameSid)==0) bits|=8;
                                }
                            }
                        }
                    }
                }
            }
        }
        /* 2) Native getter binding */
        if(!tbl || !tbl->ctor || !tbl->dtor || !tbl->get){ if(rec)rec->bits=bits; return bits; }
        WCHAR puidBuf[78],cidBuf[62],avBuf[129]; BOOL hp=FALSE,hc=FALSE,ha=FALSE; DWORD lp=0,lc=0,la=0;
        HRESULT h1=fetchV(tbl,origRdi,L"PUID",puidBuf,78,&hp,&lp);
        if(h1==S_OK&&hp) bits|=64;
        HRESULT h2=fetchV(tbl,origRdi,L"CID",cidBuf,62,&hc,&lc);
        if(h2==S_OK&&hc) bits|=128;
        HRESULT h3=fetchV(tbl,origRdi,L"UserTileUrl",avBuf,129,&ha,&la);
        if(h3==S_OK&&ha) bits|=256;
        if(rec){ rec->h1=h1; rec->h2=h2; rec->h3=h3; rec->lp=lp; rec->lc=lc; rec->la=la; rec->hp=hp; rec->hc=hc; rec->ha=ha; }
        /* "Binding valid" informational bit (PUID+CID re-encode; avatar strict checked separately for setter). */
        { WCHAR tmp[8]; WCHAR *tp=NULL; tmp[0]=0; (void)tp;
          if(h1==S_OK&&hp&&h2==S_OK&&hc&&validateSubject(puidBuf)&&cidMatches(cidBuf,puidBuf)) bits|=512; }
        /* Strict avatar + binding must pass BEFORE token/fetch/setter. S_FALSE empty avatar => no setter. */
        WCHAR objPath[48];
        BOOL bound = (h1==S_OK&&hp&&h2==S_OK&&hc&&validateSubject(puidBuf)&&cidMatches(cidBuf,puidBuf)
                      &&(h3==S_OK&&ha&&ha&&avatarStrictParse(avBuf,objPath,48)));
        if(!bound){ if(rec)rec->bits=bits; return bits; }
        /* 3) Token gate: require all three bits, else no fetch/no setter. No fallback. */
        if((bits&2)==0||(bits&4)==0||(bits&8)==0){ if(rec)rec->bits=bits; return bits; }
        /* 4) Fetch the already-validated own canonical URL only. */
        {
            HRESULT fhr;
#ifdef FIV_TEST_HOOKS
            if(g_fetchHook) fhr=g_fetchHook(objPath,&imgBuf,&imgLen,&imgStatus,ct,128);
            else fhr=realFetch(objPath,&imgBuf,&imgLen,&imgStatus,ct,128);
#else
            fhr=realFetch(objPath,&imgBuf,&imgLen,&imgStatus,ct,128);
#endif
            if(rec){ rec->fetchHr=fhr; rec->fetchLen=imgLen; rec->fetchStatus=imgStatus; }
            if(FAILED(fhr)||!imgBuf||imgLen==0){ if(rec)rec->bits=bits; return bits; }
            if(imgStatus!=200){ if(rec)rec->bits=bits; return bits; }
            if(!contentTypeOk(ct)){ if(rec)rec->bits=bits; return bits; }
            if(imgLen>FIV_MAX_BYTES){ if(rec)rec->bits=bits; return bits; }
            bits|=4096; /* fetch ok */
        }
        /* COM init once for WIC + setter (+ storeQI probe); S_OK/S_FALSE -> CoUninitialize; else skip.
         * comHr=CoInitializeEx only. activationHr (broker CoCreateInstance) and setterHr
         * (SetUserTile apply) stay E_PENDING here; they are filled by realSetter outs. */
        comHr=CoInitializeEx(NULL,COINIT_MULTITHREADED|COINIT_DISABLE_OLE1DDE);
        if(comHr==S_OK||comHr==S_FALSE){ didCom=TRUE; } else { if(rec){rec->comHr=comHr; rec->bits=bits;} return bits; }
        if(rec)rec->comHr=comHr;
        /* WIC full decode + limits (real WIC always here; success-path tests supply
         * a genuinely valid small image so WIC passes; broker is never activated in tests). */
        {
            UINT ww=0,hh=0;
            HRESULT whr=wicValidate(imgBuf,imgLen,&ww,&hh);
            if(rec){ rec->wicHr=whr; rec->wicW=ww; rec->wicH=hh; }
            if(FAILED(whr)){ if(rec)rec->bits=bits; return bits; }
            bits|=8192; /* wic ok */
        }
        /* 4b) Token revalidation at the actual setter boundary (AFTER fetch+WIC).
         * The prefetch gate (bits 2/4/8) is preserved, but it does NOT prove the
         * post-COM thread context still matches: the native broker (B89CC->4C50)
         * uses OpenThreadToken(TOKEN_QUERY, OpenAsSelf=FALSE) and falls back to
         * the process token only on ERROR_NO_TOKEN. Our gate uses TRUE, so
         * TRUE-success + FALSE-denied (ERROR_ACCESS_DENIED 5) is itself the
         * investigation candidate -- but NOT claimed until a real record shows
         * it. Read-only numeric diagnostics only: tli = TokenImpersonationLevel
         * via the existing TRUE handle, otf = OpenAsSelf=FALSE result as HRESULT
         * (immediate GetLastError). No DuplicateToken/AdjustToken/elevate/
         * DACL/process-token fallback. If revalidation fails, NO setter. */
        {
            BOOL reOk=FALSE; DWORD tliVal=0xFFFFFFFFu; HRESULT otfHr=E_PENDING;
#ifdef FIV_TEST_HOOKS
            if(g_tokenHook){
                int h2=0,ns2=0,m2=0;
                if(g_tokenHook(&h2,&ns2,&m2)){
                    if(h2&&ns2&&m2){ tliVal=2u; /* SecurityImpersonation */ otfHr=S_OK; reOk=TRUE; }
                    else if(h2){ tliVal=2u; otfHr=HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED); }
                    else { tliVal=0xFFFFFFFFu; otfHr=HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED); }
                } else { tliVal=0xFFFFFFFFu; otfHr=HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED); }
            } else
#endif
            {
                /* CORRECTED: all queries use FRESH current-thread handles, never
                 * the prefetch `token` object. The old handle would accept a
                 * changed thread identity, so a changed user after fetch could
                 * pass (sidOk on the old SID + otf S_OK on a new handle). */
                HANDLE tokFalse=NULL, tokTrue=NULL;
                BOOL falseOk=OpenThreadToken(GetCurrentThread(),TOKEN_QUERY,FALSE,&tokFalse);
                if(falseOk){ otfHr=S_OK; }
                else { otfHr=HRESULT_FROM_WIN32(GetLastError()); }
                if(falseOk && tokFalse){
                    /* tli + SID/nonservice from the FRESH OpenAsSelf=FALSE handle. */
                    { SECURITY_IMPERSONATION_LEVEL lvl=SecurityAnonymous; DWORD need2=0;
                      if(GetTokenInformation(tokFalse,TokenImpersonationLevel,&lvl,sizeof(lvl),&need2)) tliVal=(DWORD)lvl; }
                    {
                        DWORD need3=0; BYTE *tb=NULL; LPWSTR s2=NULL; BOOL sidOk=FALSE, nonSvc=FALSE;
                        if(!GetTokenInformation(tokFalse,TokenUser,NULL,0,&need3) && GetLastError()==ERROR_INSUFFICIENT_BUFFER && need3 && need3<=65536){
                            tb=(BYTE*)HeapAlloc(GetProcessHeap(),0,need3);
                            if(tb && GetTokenInformation(tokFalse,TokenUser,tb,need3,&need3)){
                                PSID sid2=((TOKEN_USER*)tb)->User.Sid;
                                if(sid2 && ConvertSidToStringSidW(sid2,&s2)&&s2){
                                    if(lstrcmpiW(s2,L"S-1-5-18")!=0&&lstrcmpiW(s2,L"S-1-5-19")!=0&&lstrcmpiW(s2,L"S-1-5-20")!=0) nonSvc=TRUE;
                                    if(frameSid&&frameSid[0]==L'S'&&frameSid[1]==L'-'&&lstrcmpiW(s2,frameSid)==0) sidOk=TRUE;
                                }
                            }
                        }
                        if(s2) LocalFree(s2);
                        if(tb) HeapFree(GetProcessHeap(),0,tb);
                        if(sidOk&&nonSvc) reOk=TRUE;
                    }
                    CloseHandle(tokFalse); tokFalse=NULL;
                } else {
                    /* FALSE denied: keep otf denial; still record fresh-TRUE tli
                     * for diagnosis only. This fresh handle NEVER gates reOk. */
                    if(OpenThreadToken(GetCurrentThread(),TOKEN_QUERY,TRUE,&tokTrue)){
                        SECURITY_IMPERSONATION_LEVEL lvl=SecurityAnonymous; DWORD need2=0;
                        if(GetTokenInformation(tokTrue,TokenImpersonationLevel,&lvl,sizeof(lvl),&need2)) tliVal=(DWORD)lvl;
                        CloseHandle(tokTrue); tokTrue=NULL;
                    }
                    reOk=FALSE;
                }
                /* Both fresh handles are closed here, before the reOk return check. */
                if(tokFalse){ CloseHandle(tokFalse); tokFalse=NULL; }
                if(tokTrue){ CloseHandle(tokTrue); tokTrue=NULL; }
            }
            if(rec){ rec->tli=tliVal; rec->otf=otfHr; }
            if(!reOk){ if(rec)rec->bits=bits; return bits; }
        }
        /* 5) Setter -- ONLY inside validated+token context. Scale fail-closed if shcore import unavailable. */
        {
            HRESULT shr;
            int scale=0;
            if(!fivResolveScale(&scale)){ if(rec)rec->setterHr=E_FAIL; if(rec)rec->bits=bits; return bits; }
            /* scale must be [70..500]; resolver already maps invalid->100, fail-closed above. */
            bits|=1024; /* setter attempt */
            /* READ-ONLY process-token probe immediately before SetUserTile.
             * Mirrors native 0x4C357 OpenProcessToken(process,0x8B); recorded
             * as poh for comparison with shr. NEVER gates, NEVER feeds identity. */
            { HRESULT phr=fivProbeProcessToken(); if(rec)rec->pohr=phr; }
            /* Stage is DERIVED from realSetter outs (attempted=activationOut!=E_PENDING).
             * The whole g_setterHook bypass is hook-only; realSetter-seam tests below
             * prove the split without any account activation. */
#ifdef FIV_TEST_HOOKS
            if(g_setterHook){
                /* Mock hook stands in for broker activation + SetUserTile (never
                 * the real COM broker in tests). Record as activation succeeded
                 * and setter entered so gate tests can assert the stage encoding. */
                shr=g_setterHook(imgBuf,imgLen,scale);
                if(rec){ rec->activationHr=S_OK; rec->setUserTileHr=shr; rec->setterHr=shr; rec->stage=FIV_STAGE_ACTIVATION_ATTEMPTED|FIV_STAGE_ACTIVATION_SUCCEEDED|FIV_STAGE_SETTER_ENTERED; }
            } else
#endif
            {
                DWORD requestId=0;
                HRESULT queued=FivQueueUserAvatar(imgBuf,imgLen,scale,frameSid,&requestId);
                /* The service NEVER calls SetUserTile here. Queue acceptance is
                 * not picture application; only the user worker can report that. */
                if(rec){rec->queueHr=queued;rec->requestId=requestId;rec->stage=0;}
                bits &= ~1024u;
                if(SUCCEEDED(queued))bits|=16384u; /* queued, NOT setter-success */
                shr=E_PENDING;
            }
            if(shr==S_OK) bits|=2048; /* setter success */
        }
        /* storeQI probe (bit 32) inside same COM context, as in getter baseline. */
        { IUnknown*o=NULL; HRESULT hq=CoCreateInstance(&CLSID_FivUserTileStore,NULL,CLSCTX_INPROC_SERVER,&IID_FivUserTileStore,(LPVOID*)&o); if(hq==S_OK&&o){o->lpVtbl->Release(o); bits|=32;} }
        if(rec)rec->bits=bits;
        return bits;
    } __except (EXCEPTION_EXECUTE_HANDLER) { bits=1; if(rec)rec->bits=bits; return bits; }
    } __finally {
        if(imgBuf){ HeapFree(GetProcessHeap(),0,imgBuf); imgBuf=NULL; }
        if(threadSid){ LocalFree(threadSid); threadSid=NULL; }
        if(buf){ HeapFree(GetProcessHeap(),0,buf); buf=NULL; }
        if(token){ CloseHandle(token); token=NULL; }
        if(didCom){ CoUninitialize(); didCom=FALSE; }
        if(rec)rec->bits=bits;
    }
    return bits;
}

FIV_EXPORT FIV_CODE void WINAPI FivPicDiagC(void *origRdi, void *origRbp, void *origRsp, FivCallbackTable *tbl){
    DWORD savedErr=GetLastError(); DWORD bits=1; FivGetterRecord rec; memset(&rec,0,sizeof(rec)); rec.h1=E_PENDING; rec.h2=E_PENDING; rec.h3=E_PENDING; rec.setterHr=E_PENDING; rec.fetchHr=E_PENDING; rec.wicHr=E_PENDING; rec.comHr=E_PENDING; rec.activationHr=E_PENDING; rec.setUserTileHr=E_PENDING; rec.streamHr=E_PENDING; rec.tli=0xFFFFFFFFu; rec.otf=E_PENDING; rec.pohr=E_PENDING;
    rec.queueHr=E_PENDING;
    __try { bits=fivPicBitsSetter(origRdi,origRbp,origRsp,tbl,&rec); rec.bits=bits; }
    __except (EXCEPTION_EXECUTE_HANDLER) { bits=1; rec.bits=1; }
#ifdef FIV_TEST_HOOKS
    { unsigned long long i; BYTE *dp=(BYTE*)&g_lastRecord; const BYTE *sp=(const BYTE*)&rec; for(i=0;i<sizeof(rec);i++) dp[i]=sp[i]; }
#endif
    {
        typedef ULONG (WINAPI *RegFn)(LPCGUID,PVOID,PVOID,PULONGLONG); typedef ULONG (WINAPI *WriteFn)(ULONGLONG,UCHAR,ULONGLONG,PCWSTR); typedef ULONG (WINAPI *UnregFn)(ULONGLONG);
        static const GUID prov={0x716487e1,0x6941,0x4dc7,{0xa6,0x3b,0x76,0xa0,0xb2,0xde,0x57,0x11}};
        WCHAR text[512]; DWORD saved2=GetLastError(); HMODULE mod=GetModuleHandleW(L"advapi32.dll"); ULONGLONG h=0; RegFn reg; WriteFn wr; UnregFn un;
        FivPicFormatRecord(&rec,text);
        if(mod){ reg=(RegFn)(void*)GetProcAddress(mod,"EventRegister"); wr=(WriteFn)(void*)GetProcAddress(mod,"EventWriteString"); un=(UnregFn)(void*)GetProcAddress(mod,"EventUnregister"); if(reg&&wr&&un&&!reg(&prov,NULL,NULL,&h)){wr(h,2,1,text);un(h);} }
        SetLastError(saved2);
    }
    SetLastError(savedErr);
}
