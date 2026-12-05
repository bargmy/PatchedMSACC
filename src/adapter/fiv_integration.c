/* Experimental wlidsvc WinHTTP integration. No Microsoft fallback.
 * Request bodies remain alive through WinHTTP handle closing (including async).
 * Kind 1 translates auth UsernameToken; kind 4 translates PPCRL
 * GetKeyDataRequest (BinarySecurityToken#UserDAToken) and maps its
 * response through FivMapKeyDataResponse. Kinds 2/3 are config checks.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winhttp.h>
#include <bcrypt.h>
#include "fiv_response.h"
#include "fiv_keys.h"
#include "fiv_error_policy.h"
#define CODE __attribute__((section(".fiv")))
#define EXPORT __declspec(dllexport)
#define SLOT_COUNT 128
/* Native CTransport layouts, pinned separately per architecture.
 * x86 6.3.9600.17415 CTransport::ObtainResponse at RVA 0x6882a:
 * request +0x08; buffer +0x18; byte count +0x1c. x64 unchanged. */
#ifdef _WIN64
#define FIV_OWNER_REQUEST_OFFSET 0x10
#define FIV_OWNER_BUFFER_OFFSET 0x28
#define FIV_OWNER_BYTES_OFFSET 0x30
#else
#define FIV_OWNER_REQUEST_OFFSET 0x08
#define FIV_OWNER_BUFFER_OFFSET 0x18
#define FIV_OWNER_BYTES_OFFSET 0x1c
#endif


/* Numeric stage-only ETW diagnostics. Never accept credential/token text here.
 * Resolve ETW dynamically to keep the existing downlevel import contract. */
static CODE void stageStatus(DWORD stage,HRESULT status) {
    typedef ULONG (WINAPI *RegisterFn)(LPCGUID,PVOID,PVOID,PULONGLONG);
    typedef ULONG (WINAPI *WriteFn)(ULONGLONG,UCHAR,ULONGLONG,PCWSTR);
    typedef ULONG (WINAPI *UnregisterFn)(ULONGLONG);
    static const GUID provider={0x716487e1,0x6941,0x4dc7,{0xa6,0x3b,0x76,0xa0,0xb2,0xde,0x57,0x11}};
    const WCHAR hex[]=L"0123456789abcdef";
    WCHAR text[]=L"FIV stage=00 hr=0x00000000";
    DWORD saved=GetLastError(),i;
    HMODULE module=GetModuleHandleW(L"advapi32.dll");
    ULONGLONG handle=0;
    RegisterFn reg;
    WriteFn write;
    UnregisterFn unreg;
    if(!module)goto done;
    reg=(RegisterFn)(void *)GetProcAddress(module,"EventRegister");
    write=(WriteFn)(void *)GetProcAddress(module,"EventWriteString");
    unreg=(UnregisterFn)(void *)GetProcAddress(module,"EventUnregister");
    if(!reg || !write || !unreg)goto done;
    text[10]=hex[(stage>>4)&15];text[11]=hex[stage&15];
    for(i=0;i<8;++i)text[18+i]=hex[((DWORD)status>>(28-i*4))&15];
    if(!reg(&provider,NULL,NULL,&handle)) { write(handle,2,1,text);unreg(handle); }
done:
    SetLastError(saved);
}

HRESULT WINAPI FivTranslateNativeRequest(const BYTE *,DWORD,const char *,char *,DWORD,DWORD *);
HRESULT WINAPI FivTranslateNativeRequestEx(const BYTE *,DWORD,const char *,char *,DWORD,DWORD *,DWORD *,char *,DWORD,DWORD *);
HRESULT WINAPI FivExtractRequestedAudience(const BYTE *,DWORD,char *,DWORD);
HRESULT WINAPI FivClassifyPpcrlDeviceRequest(const BYTE *,DWORD,DWORD *);
DWORD WINAPI FivInspectNativeRequestShape(const BYTE *,DWORD);
DWORD WINAPI FivInspectAudienceCounts(const BYTE *,DWORD);
#ifdef FIV_TARGET_DIAGNOSTIC
DWORD WINAPI FivInspectUnknownTarget(const BYTE *,DWORD,char *,DWORD);
#endif
DWORD WINAPI FivInspectTokenShape(const BYTE *,DWORD);
DWORD WINAPI FivInspectSignedDigest(const BYTE *,DWORD);
DWORD WINAPI FivInspectPolicyProfile(const BYTE *,DWORD);
HRESULT WINAPI FivSerializeSignedExchange(const BYTE *,DWORD,const char *,char *,DWORD,DWORD *);
HRESULT WINAPI FivMapBootstrapExchange(const char *,DWORD,const char *,const FILETIME *,char *,DWORD,DWORD *);
 HRESULT WINAPI FivTranslateManagementRequest(const BYTE *,DWORD,const char *,char *,DWORD,DWORD *,DWORD *);
#ifdef _WIN64
BOOL WINAPI FivReadConnectedCallerAccount(WCHAR *,DWORD);
#endif
typedef struct Slot {
    HINTERNET handle;
    WINHTTP_STATUS_CALLBACK callback;
    DWORD flags, references, bytes, kind, managementOperation;
    BOOL closing, prepared;
    char id[33], body[16384], audience[257];
    /* Kind 4 only: per-slot requested purposes (each 257 bytes) correlated
     * with id above for FivMapKeyDataResponse. Sensitive body (which holds
     * userdatoken) and this list are wiped after response translation. */
    char purposes[32][257];
    DWORD purposeCount;
} Slot;
/* Numeric-only category; called after strict error-envelope parsing. */
CODE void FivTraceResponseErrorCategory(DWORD category){stageStatus(0x88,(HRESULT)category);}
/* Shape flags + length of a relogin username the adapter refused (fiv_login.h).
 * Flags only, never characters. */
CODE void FivTraceLoginShape(DWORD shape){stageStatus(0x8a,(HRESULT)shape);}
#ifdef FIV_RESPONSE_DIAGNOSTIC
CODE void FivTraceDecodeStep(DWORD step,DWORD offset){stageStatus(0xa0,(HRESULT)step);stageStatus(0xa1,(HRESULT)offset);}
#endif
static Slot slots[SLOT_COUNT];
static SRWLOCK lock=SRWLOCK_INIT;
static CODE BOOL wideSamePath(LPCWSTR a,LPCWSTR b) {
    if(!a || !b) return FALSE;
    while(*a && *a!=L'?' && *b) {
        WCHAR x=*a++,y=*b++;
        if(x>=L'A' && x<=L'Z') x+=L'a'-L'A';
        if(y>=L'A' && y<=L'Z') y+=L'a'-L'A';
        if(x!=y) return FALSE;
    }
    return (!*a || *a==L'?') && !*b;
}

static CODE Slot *find(HINTERNET handle) {
    DWORD i;
    for (i=0;i<SLOT_COUNT;++i) if (slots[i].handle==handle) return &slots[i];
    return NULL;
}
static CODE void clearIfClosed(Slot *s) {
    if (s->closing && !s->references) SecureZeroMemory(s,sizeof(*s));
}
static CODE VOID CALLBACK notify(HINTERNET handle,DWORD_PTR context,DWORD status,LPVOID info,DWORD bytes) {
    WINHTTP_STATUS_CALLBACK cb=NULL;
    DWORD flags=0;
    Slot *s;
    AcquireSRWLockExclusive(&lock);
    s=find(handle);
    if (s) {
        cb=s->callback; flags=s->flags;
        if (status==WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING) { s->closing=TRUE; clearIfClosed(s); }
    }
    ReleaseSRWLockExclusive(&lock);
    if (cb && cb!=WINHTTP_INVALID_STATUS_CALLBACK && (flags&status)) cb(handle,context,status,info,bytes);
}

EXPORT CODE HINTERNET WINAPI FivWinHttpOpen(LPCWSTR agent,DWORD access,LPCWSTR proxy,LPCWSTR bypass,DWORD flags) {
    HINTERNET session;
    DWORD tls=WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
    (void)access;(void)proxy;(void)bypass;
    session=WinHttpOpen(agent,WINHTTP_ACCESS_TYPE_NO_PROXY,WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,flags);
    if (session && (!WinHttpSetOption(session,WINHTTP_OPTION_SECURE_PROTOCOLS,&tls,sizeof(tls)) ||
                    !WinHttpSetTimeouts(session,10000,10000,10000,10000))) {
        DWORD error=GetLastError(); WinHttpCloseHandle(session); SetLastError(error); return NULL;
    }
    return session;
}
EXPORT CODE HINTERNET WINAPI FivWinHttpConnect(HINTERNET session,LPCWSTR host,INTERNET_PORT port,DWORD reserved) {
    (void)host;(void)port;
    return WinHttpConnect(session,L"firefive.hienob.ir",INTERNET_DEFAULT_HTTPS_PORT,reserved);
}
EXPORT CODE BOOL WINAPI FivWinHttpGetProxyForUrl(HINTERNET session,LPCWSTR url,
    WINHTTP_AUTOPROXY_OPTIONS *options,WINHTTP_PROXY_INFO *proxy) {
    (void)session;(void)url;(void)options;
    if(!proxy) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    proxy->dwAccessType=WINHTTP_ACCESS_TYPE_NO_PROXY;
    proxy->lpszProxy=NULL; proxy->lpszProxyBypass=NULL;
    return TRUE; /* no PAC/WPAD lookup, no destination-URL disclosure */
}
EXPORT CODE HINTERNET WINAPI FivWinHttpOpenRequest(HINTERNET connection,LPCWSTR method,LPCWSTR path,
    LPCWSTR version,LPCWSTR referer,LPCWSTR const *accept,DWORD flags) {
    HINTERNET request;
    Slot *s=NULL;
    DWORD i,disable=WINHTTP_DISABLE_REDIRECTS|WINHTTP_DISABLE_COOKIES|WINHTTP_DISABLE_AUTHENTICATION;
    WINHTTP_STATUS_CALLBACK previous;
    LPCWSTR configPath=wideSamePath(path,L"/ppcrlconfig600.bin")?L"/ppcrlconfig600.bin":
        wideSamePath(path,L"/wlidclientconfig.bin")?L"/wlidclientconfig.bin":
        wideSamePath(path,L"/ppcrlconfig.srf")?L"/ppcrlconfig.srf":NULL;
    BOOL check=(wideSamePath(method,L"GET") || wideSamePath(method,L"HEAD")) &&
        (wideSamePath(path,L"/ppcrlcheck.xml") || wideSamePath(path,L"/ppcrlcheck.srf") ||
         wideSamePath(path,L"/pcrlcheck.srf"));
    BOOL download=configPath && (wideSamePath(method,L"GET") || wideSamePath(method,L"HEAD"));
    /* Unknown GET/HEAD and other HTTP verbs are not FIP RPC requests. The old
     * bridge silently rewrote them to POST /fip/v1/rpc, where translation later
     * failed. Reject before network I/O, preserving the real operation type. */
    if(!check && !download && !wideSamePath(method,L"POST")) {
        stageStatus(0x70,HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED));
        SetLastError(ERROR_NOT_SUPPORTED);
        return NULL;
    }
    (void)version;(void)referer;(void)accept;(void)flags;
    request=WinHttpOpenRequest(connection,(check||download)?(wideSamePath(method,L"HEAD")?L"HEAD":L"GET"):L"POST",
                              check?L"/ppcrlcheck.xml":download?configPath:L"/fip/v1/rpc",NULL,WINHTTP_NO_REFERER,
                              WINHTTP_DEFAULT_ACCEPT_TYPES,WINHTTP_FLAG_SECURE);
    if (!request) return NULL;
    if (!WinHttpSetOption(request,WINHTTP_OPTION_DISABLE_FEATURE,&disable,sizeof(disable))) {
        DWORD error=GetLastError(); WinHttpCloseHandle(request); SetLastError(error); return NULL;
    }
    AcquireSRWLockExclusive(&lock);
    for (i=0;i<SLOT_COUNT;++i) if (!slots[i].handle) { s=&slots[i]; break; }
    if (s) { SecureZeroMemory(s,sizeof(*s)); s->handle=request; s->kind=check?2:download?3:1; }
    ReleaseSRWLockExclusive(&lock);
    if (!s) { WinHttpCloseHandle(request); SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    previous=WinHttpSetStatusCallback(request,notify,WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS,0);
    if (previous==WINHTTP_INVALID_STATUS_CALLBACK) {
        DWORD error=GetLastError(); WinHttpCloseHandle(request);
        AcquireSRWLockExclusive(&lock); s=find(request); if(s) SecureZeroMemory(s,sizeof(*s)); ReleaseSRWLockExclusive(&lock);
        SetLastError(error); return NULL;
    }
    AcquireSRWLockExclusive(&lock);
    s=find(request); if(s) { s->callback=previous; s->flags=WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS; }
    ReleaseSRWLockExclusive(&lock);
    return request;
}

EXPORT CODE WINHTTP_STATUS_CALLBACK WINAPI FivWinHttpSetStatusCallback(HINTERNET handle,
    WINHTTP_STATUS_CALLBACK cb,DWORD flags,DWORD_PTR reserved) {
    Slot *s;
    WINHTTP_STATUS_CALLBACK previous;
    AcquireSRWLockExclusive(&lock);
    s=find(handle);
    if (s) {
        previous=s->callback; s->callback=cb; s->flags=flags;
        ReleaseSRWLockExclusive(&lock);
        return previous;
    }
    ReleaseSRWLockExclusive(&lock);
    return WinHttpSetStatusCallback(handle,cb,flags,reserved);
}
EXPORT CODE BOOL WINAPI FivWinHttpCloseHandle(HINTERNET handle) {
    /* notify(HANDLE_CLOSING) retires request slots only after WinHTTP finishes.
     * The body is static, bounded storage, never a freed transient buffer. */
    return WinHttpCloseHandle(handle);
}

/* Offline-testable preparation entry; does NOT send a request.
 * Slot kind starts as 1 (RPC candidate) at OpenRequest time, before the
 * body is known. Preparation reclassifies it to 1 (auth) or 4 (keys) from
 * the translated operation and stores kind-4 purposes with the request id. */
EXPORT CODE HRESULT WINAPI FivPrepareRequestForHandle(HINTERNET request,const BYTE *xml,DWORD bytes,
    char *copy,DWORD capacity,DWORD *written) {
    BYTE random[16];
    char id[33],audience[257],*body;
    char *purposes=NULL;
    DWORD i,j,used=0, translatedKind=0, translatedPurposeCount=0,managementOperation=0;
    Slot *s;
    HRESULT hr;
    static const char hex[]="0123456789abcdef";
    if(written) *written=0;
    if(!copy || !capacity || !written) return E_INVALIDARG;
    copy[0]=0;
    if(BCryptGenRandom(NULL,random,sizeof(random),BCRYPT_USE_SYSTEM_PREFERRED_RNG)<0) return E_FAIL;
    for(i=0;i<16;++i) { id[i*2]=hex[random[i]>>4]; id[i*2+1]=hex[random[i]&15]; } id[32]=0;
    SecureZeroMemory(random,sizeof(random));
    body=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,16384);
    if(!body) return E_OUTOFMEMORY;
    purposes=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,32*257);
    if(!purposes) { SecureZeroMemory(body,16384); HeapFree(GetProcessHeap(),0,body); return E_OUTOFMEMORY; }
    hr=FivTranslateNativeRequestEx(xml,bytes,id,body,16384,&used,&translatedKind,purposes,32*257,&translatedPurposeCount);
    if(FAILED(hr)) {
        /* Native PPCRL device and enumeration requests are different from
         * FireFive-owned account bindings. Do not claim enrollment or invent
         * a certificate/query response. Emit operation-only ETW. */
        DWORD ppcrlDeviceOperation=0;
        if(SUCCEEDED(FivClassifyPpcrlDeviceRequest(xml,bytes,&ppcrlDeviceOperation)) &&
           ppcrlDeviceOperation>=1 && ppcrlDeviceOperation<=5) {
            hr=HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
            stageStatus(0x60+ppcrlDeviceOperation,hr);
            goto done;
        }
        /* The original FireFive-owned Device*Request contract is separate.
         * Other unrecognized XML is rejected, never silently accepted. */
        SecureZeroMemory(body,16384);used=0;
        hr=FivSerializeSignedExchange(xml,bytes,id,body,16384,&used);
        stageStatus(0x81,hr);
        if(SUCCEEDED(hr)){translatedKind=6;goto translated;}
         hr=FivTranslateManagementRequest(xml,bytes,id,body,16384,&used,&managementOperation);
         if(FAILED(hr))goto done;
#ifdef _WIN64
        if(managementOperation==1){
            /* Observe the actual Verify caller without logging the account or
             * substituting it for the device's own credentials. */
            WCHAR connected[96];
            BOOL hasCaller=FivReadConnectedCallerAccount(connected,ARRAYSIZE(connected));
            SecureZeroMemory(connected,sizeof(connected));
            stageStatus(0xb2,hasCaller?S_OK:S_FALSE);
        }
#endif
         translatedKind=5;
    }
translated:
#ifdef FIV_TARGET_DIAGNOSTIC
    {char target[81];DWORD n=FivInspectUnknownTarget(xml,bytes,target,sizeof(target));
     if(n){stageStatus(0xb0,(HRESULT)n);for(DWORD x=0;x<n;x+=4){DWORD v=0;for(DWORD y=0;y<4&&x+y<n;y++)v|=(DWORD)(BYTE)target[x+y]<<(y*8);stageStatus(0xb1,(HRESULT)v);}SecureZeroMemory(target,sizeof(target));}}
#endif
    if(translatedKind!=1 && translatedKind!=4 && translatedKind!=5 && translatedKind!=6) {
        hr=HRESULT_FROM_WIN32(ERROR_INVALID_DATA);goto done;
    }
    if(translatedKind==4 && (!translatedPurposeCount || translatedPurposeCount>32)) { hr=HRESULT_FROM_WIN32(ERROR_INVALID_DATA); goto done; }
    if(translatedKind!=4 && translatedPurposeCount) { hr=HRESULT_FROM_WIN32(ERROR_INVALID_DATA); goto done; }
    if(translatedKind==5 && (managementOperation<1 || managementOperation>3)) { hr=HRESULT_FROM_WIN32(ERROR_INVALID_DATA);goto done; }
    for(i=0; i<257;++i)audience[i]=0;
    if(translatedKind==6){
        DWORD profile=FivInspectAudienceCounts(xml,bytes);
        stageStatus(0x84,(HRESULT)FivInspectTokenShape(xml,bytes));
        stageStatus(0x85,(HRESULT)FivInspectSignedDigest(xml,bytes));
        stageStatus(0x87,(HRESULT)FivInspectPolicyProfile(xml,bytes));
        const char *single=NULL;
        if(profile==0x00010101)single="http://Passport.NET/tb";
        else if(profile==0x00020101)single="api:calendar";
        else if(profile==0x000c0101)single="ssl.live.com";
        else if(profile!=0x000d0202){hr=HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);stageStatus(0x83,(HRESULT)profile);goto done;}
        if(single){for(i=0;single[i];i++)audience[i]=single[i];audience[i]=0;}
    }
    if(translatedKind==1){
        hr=FivExtractRequestedAudience(xml,bytes,audience,sizeof(audience));
        /* Observed native password refresh carries two AppliesTo elements but
         * only one Address, Passport.NET/tb. The extra endpoint is not a
         * second service audience. Keep password authentication bound to tb. */
        if(FAILED(hr) && FivInspectAudienceCounts(xml,bytes)==0x00010102){
            const char *target="http://Passport.NET/tb";
            for(i=0;target[i];i++)audience[i]=target[i];audience[i]=0;hr=S_OK;
        }
        if(FAILED(hr) && FivInspectAudienceCounts(xml,bytes)==0x000d0202){
            static const char suffix[]=",\"bootstrap\":true}}";
            if(used<2||body[used-2]!='}'||body[used-1]!='}'){hr=HRESULT_FROM_WIN32(ERROR_INVALID_DATA);goto done;}
            for(i=0;suffix[i];i++)if(used-2+i+1>=16384){hr=HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);goto done;}
            for(j=0;j<=i;j++)body[used-2+j]=suffix[j];used=used-2+i;
            translatedKind=6;hr=S_OK;
        }
        if(FAILED(hr))stageStatus(0x83,(HRESULT)FivInspectAudienceCounts(xml,bytes));
        if(FAILED(hr))goto done;
        /* Keep original generic request exactly as before. For an explicitly
         * requested Calendar scope, add the allowlisted audience into the
         * FIP request JSON; no untrusted quoting or arbitrary scopes. */
        if(translatedKind==1 && audience[0]=='a') {
            static const char appendix[]=",\"audience\":\"api:calendar\"}}";
            if(used<2 || body[used-1]!='}' || body[used-2]!='}') {
                hr=HRESULT_FROM_WIN32(ERROR_INVALID_DATA);goto done;
            }
            for(i=0;appendix[i];++i) {
                if(used-2+i+1>=16384){
                    hr=HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);goto done;
                }
            }
            for(j=0;j<=i;++j)body[used-2+j]=appendix[j];
            used=used-2+i;
        }
    }
    if(used>=capacity) { hr=HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER); goto done; }
    AcquireSRWLockExclusive(&lock);
    s=find(request);
    if(!s || s->kind!=1 || s->closing || s->prepared) hr=HRESULT_FROM_WIN32(ERROR_INVALID_STATE);
    else {
        for(i=0;i<33;++i) s->id[i]=id[i];
        for(i=0;i<=used;++i) { s->body[i]=body[i]; copy[i]=body[i]; }
        if(translatedKind==4) {
            for(i=0;i<translatedPurposeCount*257;++i) s->purposes[0][i]=purposes[i];
            s->purposeCount=translatedPurposeCount;
        }
        s->kind=translatedKind;
        s->managementOperation=managementOperation;
        for(i=0;i<257;++i)s->audience[i]=audience[i];
        s->bytes=used; s->prepared=TRUE; *written=used; hr=S_OK;
    }
    ReleaseSRWLockExclusive(&lock);
done:
    SecureZeroMemory(body,16384); HeapFree(GetProcessHeap(),0,body);
    if(purposes) { SecureZeroMemory(purposes,32*257); HeapFree(GetProcessHeap(),0,purposes); }
    SecureZeroMemory(id,sizeof(id));
    SecureZeroMemory(audience,sizeof(audience));
    if(FAILED(hr)) SecureZeroMemory(copy,capacity);
    return hr;
}

EXPORT CODE BOOL WINAPI FivWinHttpSendRequest(HINTERNET request,LPCWSTR headers,DWORD headerBytes,
    LPVOID optional,DWORD optionalBytes,DWORD totalBytes,DWORD_PTR context) {
    char *copy,*body;
    WCHAR extra[256];
    const WCHAR prefix[]=L"Accept: application/json\r\nX-FireFive-Version: 1\r\nX-FireFive-Native-Identity: pwid64-profile-encrypted-name\r\nX-FireFive-Request-Id: ";
    DWORD used=0,i,j,disable=WINHTTP_DISABLE_REDIRECTS|WINHTTP_DISABLE_COOKIES|WINHTTP_DISABLE_AUTHENTICATION;
    DWORD security=0;
    WINHTTP_PROXY_INFO proxy={WINHTTP_ACCESS_TYPE_NO_PROXY,NULL,NULL};
    HRESULT hr;
    Slot *s;
    BOOL result;
    (void)headers;(void)headerBytes;(void)totalBytes;
    AcquireSRWLockExclusive(&lock); s=find(request);
    if(s && (s->kind==2 || s->kind==3) && !s->closing) {
        LPCWSTR acceptHeader=s->kind==2?L"Accept: application/xml":L"Accept: application/octet-stream";
        ++s->references; ReleaseSRWLockExclusive(&lock);
        if(optionalBytes || totalBytes) { result=FALSE; SetLastError(ERROR_INVALID_DATA); }
        else result=WinHttpSetOption(request,WINHTTP_OPTION_DISABLE_FEATURE,&disable,sizeof(disable)) &&
            WinHttpSetOption(request,WINHTTP_OPTION_PROXY,&proxy,sizeof(proxy)) &&
            WinHttpSetOption(request,WINHTTP_OPTION_SECURITY_FLAGS,&security,sizeof(security)) &&
            WinHttpSendRequest(request,acceptHeader,(DWORD)-1,
                               WINHTTP_NO_REQUEST_DATA,0,0,context);
        {
            DWORD error=GetLastError(); AcquireSRWLockExclusive(&lock); s=find(request);
            if(s) { --s->references; clearIfClosed(s); }
            ReleaseSRWLockExclusive(&lock); SetLastError(error);
        }
        return result;
    }
    ReleaseSRWLockExclusive(&lock);
    copy=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,16384);
    if(!copy) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    hr=FivPrepareRequestForHandle(request,optional,optionalBytes,copy,16384,&used);
    SecureZeroMemory(copy,16384); HeapFree(GetProcessHeap(),0,copy);
    stageStatus(1,hr);
    if(FAILED(hr))stageStatus(0x80,(HRESULT)FivInspectNativeRequestShape(optional,optionalBytes));
    /* Preserve the precise Win32 error returned by request classification,
     * notably ERROR_NOT_SUPPORTED for native PPCRL device operations. The
     * former blanket ERROR_INVALID_DATA discarded that distinction. */
    if(FAILED(hr)) { SetLastError((DWORD)fivWin32ErrorFromHresult((unsigned long)hr)); return FALSE; }
    for(i=0;prefix[i];++i) extra[i]=prefix[i];
    AcquireSRWLockExclusive(&lock);
    s=find(request);
    if(!s || s->closing) { ReleaseSRWLockExclusive(&lock); SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    for(j=0;j<32;++j) extra[i++]=(WCHAR)s->id[j];
    body=s->body; used=s->bytes; ++s->references;
    ReleaseSRWLockExclusive(&lock);
    extra[i++]=L'\r';extra[i++]=L'\n';extra[i]=0;
    result=WinHttpSetOption(request,WINHTTP_OPTION_DISABLE_FEATURE,&disable,sizeof(disable)) &&
           WinHttpSetOption(request,WINHTTP_OPTION_PROXY,&proxy,sizeof(proxy)) &&
           WinHttpSetOption(request,WINHTTP_OPTION_SECURITY_FLAGS,&security,sizeof(security)) &&
           WinHttpAddRequestHeaders(request,L"Content-Type: application/json",(DWORD)-1,
                                     WINHTTP_ADDREQ_FLAG_ADD|WINHTTP_ADDREQ_FLAG_REPLACE) &&
           WinHttpSendRequest(request,extra,i,body,used,used,context);
    {
        DWORD error=GetLastError();
        AcquireSRWLockExclusive(&lock); s=find(request);
        if(s) { --s->references; clearIfClosed(s); }
        ReleaseSRWLockExclusive(&lock); SetLastError(error);
    }
    stageStatus(2,result?S_OK:HRESULT_FROM_WIN32(GetLastError()));
    return result;
}

/* Called before the original response-reader invokes any request parser.
 * This exact owner layout and 128KiB allocation are instruction-verified.
 * Kind 4 maps only through FivMapKeyDataResponse with the per-slot
 * purposes + request id captured at prepare time; kind 1 maps only
 * through the auth response mapper. Cross-kind responses fail closed. */
EXPORT CODE HRESULT WINAPI FivTranslateResponseContext(void *owner) {
    BYTE *p=owner;
    HINTERNET request;
    char *buffer,*xml,id[33],audience[257];
    char *purposes=NULL;
    const char *purposePtrs[32];
    DWORD bytes,written=0,i,slotKind=0,purposeCount=0,managementOperation=0;
    FILETIME now;
    Slot *s;
    HRESULT hr;
    if(!p) return E_INVALIDARG;
    request=*(HINTERNET *)(p+FIV_OWNER_REQUEST_OFFSET); buffer=*(char **)(p+FIV_OWNER_BUFFER_OFFSET); bytes=*(DWORD *)(p+FIV_OWNER_BYTES_OFFSET);
    if(!buffer || !bytes || bytes>=131072) return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    AcquireSRWLockExclusive(&lock); s=find(request);
    if(s && (s->kind==2 || s->kind==3) && !s->closing) { ReleaseSRWLockExclusive(&lock); return S_OK; }
    if(!s || !s->prepared || s->closing) { ReleaseSRWLockExclusive(&lock); stageStatus(3,E_ACCESSDENIED);return E_ACCESSDENIED; }
    for(i=0;i<33;++i) id[i]=s->id[i];
    slotKind=s->kind; purposeCount=s->purposeCount;
    managementOperation=s->managementOperation;
    for(i=0;i<257;++i) audience[i]=s->audience[i];
    if(slotKind==4) {
        if(!purposeCount || purposeCount>32) { ReleaseSRWLockExclusive(&lock); stageStatus(3,E_ACCESSDENIED); return E_ACCESSDENIED; }
        purposes=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,32*257);
        if(!purposes) { ReleaseSRWLockExclusive(&lock); return E_OUTOFMEMORY; }
        for(i=0;i<purposeCount*257;++i) purposes[i]=s->purposes[0][i];
        for(i=0;i<purposeCount;++i) purposePtrs[i]=purposes+i*257;
    } else if(slotKind!=1 && slotKind!=5 && slotKind!=6) { ReleaseSRWLockExclusive(&lock); stageStatus(3,E_ACCESSDENIED); return E_ACCESSDENIED; }
    /* Keep this slot alive while the server response is decoded and rewritten.
     * HANDLE_CLOSING can arrive on another thread during the mapper; without
     * this reference a later request may reuse the slot before cleanup. */
    ++s->references;
    ReleaseSRWLockExclusive(&lock);
    xml=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,131072);
    if(!xml) { hr=E_OUTOFMEMORY; goto finish; }
    GetSystemTimeAsFileTime(&now);
    stageStatus(0x89,(HRESULT)slotKind);
    if(slotKind==4) hr=FivMapKeyDataResponse(buffer,bytes,id,purposePtrs,purposeCount,xml,131072,&written);
    else if(slotKind==5) hr=FivMapManagementResponse(buffer,bytes,id,managementOperation,xml,131072,&written);
    else if(slotKind==6 && !audience[0]) hr=FivMapBootstrapExchange(buffer,bytes,id,&now,xml,131072,&written);
    else hr=FivMapResponseToNativeXml(buffer,bytes,id,audience,&now,xml,131072,&written);
    stageStatus(4,hr);
    if(SUCCEEDED(hr)) {
        SecureZeroMemory(buffer,bytes);
        for(i=0;i<=written;++i) buffer[i]=xml[i];
        *(DWORD *)(p+FIV_OWNER_BYTES_OFFSET)=written;
    }
finish:
    if(xml) { SecureZeroMemory(xml,131072); HeapFree(GetProcessHeap(),0,xml); }
    if(purposes) { SecureZeroMemory(purposes,32*257); HeapFree(GetProcessHeap(),0,purposes); }
    SecureZeroMemory(id,sizeof(id));
    SecureZeroMemory(audience,sizeof(audience));
    AcquireSRWLockExclusive(&lock);
    s=find(request);
    if(s) {
        if(SUCCEEDED(hr)) {
            SecureZeroMemory(s->body,sizeof(s->body));
            SecureZeroMemory(s->purposes,sizeof(s->purposes));
            s->purposeCount=0;
        }
        if(s->references) --s->references;
        clearIfClosed(s);
    }
    ReleaseSRWLockExclusive(&lock);
    return hr;
}
