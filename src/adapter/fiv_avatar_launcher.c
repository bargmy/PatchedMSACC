/* FireFive authenticated-user avatar launcher.
 * This module queues a copied request and launches the sibling worker as a
 * freshly verified, duplicated USER primary token.  The parent never invokes
 * SetUserTile.  S_OK means only "queued"; only the worker response can report
 * an apply result.  No caller-frame pointer survives FivQueueUserAvatar.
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
#include <userenv.h>
#include <bcrypt.h>
#include <wtsapi32.h>
#include <evntprov.h>
#include "../common/fiv_avatar_protocol.h"

#define FIV_MAX_CONCURRENT 1
#define FIV_EVENT_PROVIDER_GUID {0x716487e1,0x6941,0x4dc7,{0xa6,0x3b,0x76,0xa0,0xb2,0xde,0x57,0x11}}
#ifdef FIV_AVATAR_TEST_TIMEOUT_MS
#define FIV_LAUNCH_TIMEOUT_MS FIV_AVATAR_TEST_TIMEOUT_MS
#else
#define FIV_LAUNCH_TIMEOUT_MS FIV_AVATAR_TIMEOUT_MS
#endif

typedef struct FivAvatarTask {
    HMODULE module;
    HANDLE primaryToken;
    DWORD requestId;
    DWORD length;
    DWORD scale;
    DWORD sidLength;
    DWORD flags;
    DWORD sessionId; /* captured from validated RPC USER primary */
    BYTE sid[FIV_AVATAR_MAX_SID];
    BYTE *image;
} FivAvatarTask;

static volatile LONG g_activeWorkers = 0;
#ifdef FIV_AVATAR_TEST_HOOKS
static volatile LONG g_probeOnly = 0;
#define FIV_TEST_EXPORT __declspec(dllexport)
typedef BOOL (WINAPI *FivTestCreateProcessAsUserFn)(HANDLE,LPCWSTR,LPWSTR,LPSECURITY_ATTRIBUTES,LPSECURITY_ATTRIBUTES,BOOL,DWORD,LPVOID,LPCWSTR,LPSTARTUPINFOW,LPPROCESS_INFORMATION);
static FivTestCreateProcessAsUserFn g_testCreateProcessAsUser = NULL;
static HANDLE g_testCompletionEvent = NULL;
static FivAvatarResponse g_testResponse;
typedef BOOL (WINAPI *FivTestWtsQueryUserTokenFn)(ULONG,PHANDLE);
static FivTestWtsQueryUserTokenFn g_testWtsQueryUserToken = NULL;
static DWORD g_testPid = 0;
static HRESULT g_testLaunchHr = E_PENDING, g_testIoHr = E_PENDING;
#endif

static void fivZero(void *p, SIZE_T n) {
    volatile BYTE *q=(volatile BYTE*)p;
    while(n--) *q++=0;
}

static void fivCopy(void *dst, const void *src, SIZE_T n) {
    BYTE *d=(BYTE*)dst; const BYTE *s=(const BYTE*)src;
    while(n--) *d++=*s++;
}

static BOOL fivIsServiceSid(PSID sid) {
    BYTE systemBuf[SECURITY_MAX_SID_SIZE], localBuf[SECURITY_MAX_SID_SIZE], networkBuf[SECURITY_MAX_SID_SIZE];
    DWORD n=sizeof(systemBuf);
    SID_IDENTIFIER_AUTHORITY ntAuth=SECURITY_NT_AUTHORITY;
    if(!sid||!IsValidSid(sid)) return TRUE;
    if(!CreateWellKnownSid(WinLocalSystemSid,NULL,systemBuf,&n)) return TRUE;
    n=sizeof(localBuf);
    if(!CreateWellKnownSid(WinLocalServiceSid,NULL,localBuf,&n)) return TRUE;
    n=sizeof(networkBuf);
    if(!CreateWellKnownSid(WinNetworkServiceSid,NULL,networkBuf,&n)) return TRUE;
    if(EqualSid(sid,systemBuf)||EqualSid(sid,localBuf)||EqualSid(sid,networkBuf)) return TRUE;
    /* Also reject service-account SIDs (S-1-5-80-...), not just the three
       built-in service identities. */
    { PSID_IDENTIFIER_AUTHORITY authority=GetSidIdentifierAuthority(sid); BOOL nt=TRUE;
      for(DWORD i=0;i<sizeof(ntAuth.Value);i++)if(authority->Value[i]!=ntAuth.Value[i])nt=FALSE;
      if(nt && *GetSidSubAuthorityCount(sid)>=1 &&
         *GetSidSubAuthority(sid,0)==SECURITY_SERVICE_ID_BASE_RID) return TRUE; }
    return FALSE;
}

static HRESULT fivReadTokenSid(HANDLE token, PSID expected, DWORD *impLevel, BOOL requirePrimary) {
    DWORD need=0, type=0, level=0;
    union { ULONGLONG align; BYTE bytes[SECURITY_MAX_SID_SIZE + sizeof(TOKEN_USER) + 64]; } local;
    BYTE *stackBuf=local.bytes;
    BYTE *buf=stackBuf;
    HRESULT hr=E_ACCESSDENIED;
    if(impLevel) *impLevel=0xffffffffu;
    if(!GetTokenInformation(token,TokenUser,NULL,0,&need) && GetLastError()!=ERROR_INSUFFICIENT_BUFFER) return HRESULT_FROM_WIN32(GetLastError());
    if(!need || need>65536) return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    if(need>sizeof(local.bytes)) {
        buf=(BYTE*)HeapAlloc(GetProcessHeap(),0,need);
        if(!buf) return E_OUTOFMEMORY;
    }
    if(!GetTokenInformation(token,TokenUser,buf,need,&need)) { hr=HRESULT_FROM_WIN32(GetLastError()); goto done; }
    if(!EqualSid(((TOKEN_USER*)buf)->User.Sid,expected) || fivIsServiceSid(((TOKEN_USER*)buf)->User.Sid)) { hr=E_ACCESSDENIED; goto done; }
    if(!GetTokenInformation(token,TokenType,&type,sizeof(type),&need)) { hr=HRESULT_FROM_WIN32(GetLastError()); goto done; }
    if(requirePrimary && type!=TokenPrimary) { hr=E_ACCESSDENIED; goto done; }
    if(!requirePrimary) {
        if(type!=TokenImpersonation) { hr=E_ACCESSDENIED; goto done; }
        if(!GetTokenInformation(token,TokenImpersonationLevel,&level,sizeof(level),&need)) { hr=HRESULT_FROM_WIN32(GetLastError()); goto done; }
        if(level<SecurityImpersonation) { hr=E_ACCESSDENIED; goto done; }
        if(impLevel) *impLevel=level;
    }
    hr=S_OK;
done:
    if(buf!=stackBuf) HeapFree(GetProcessHeap(),0,buf);
    else fivZero(stackBuf,sizeof(local.bytes));
    return hr;
}


#ifdef FIV_AVATAR_TEST_HOOKS
typedef BOOL (WINAPI *FivTestTokenInfoFn)(HANDLE,TOKEN_INFORMATION_CLASS,LPVOID,DWORD,PDWORD);
static FivTestTokenInfoFn g_testTokenInfo=NULL;
#endif
static BOOL fivWtsTokenInfo(HANDLE token,TOKEN_INFORMATION_CLASS cls,LPVOID buffer,DWORD size,PDWORD need) {
#ifdef FIV_AVATAR_TEST_HOOKS
    if(g_testTokenInfo) return g_testTokenInfo(token,cls,buffer,size,need);
#endif
    return GetTokenInformation(token,cls,buffer,size,need);
}
static HRESULT fivWtsLastError(void) {
    DWORD error=GetLastError();
    return error?HRESULT_FROM_WIN32(error):E_FAIL;
}
static HRESULT fivGetTokenSession(HANDLE token, DWORD *sessionId) {
    DWORD value=0, need=0;
    if(!sessionId) return E_POINTER;
    if(!fivWtsTokenInfo(token,TokenSessionId,&value,sizeof(value),&need))
        return fivWtsLastError();
    if(need!=sizeof(value)) return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    *sessionId=value;
    return S_OK;
}

/* Only Full may move to its linked token, and only in the downward direction.
 * Default and Limited use their supplied token; Limited never follows a link. */
static HRESULT fivElevationUsesLinkedToken(DWORD elevationType, BOOL *useLinked) {
    if(!useLinked) return E_POINTER;
    *useLinked=FALSE;
    if(elevationType==TokenElevationTypeFull) { *useLinked=TRUE; return S_OK; }
    if(elevationType==TokenElevationTypeDefault||elevationType==TokenElevationTypeLimited)
        return S_OK;
    return E_ACCESSDENIED;
}

static HRESULT fivReadElevationType(HANDLE token, DWORD *elevationType) {
    TOKEN_ELEVATION_TYPE value=TokenElevationTypeDefault;
    DWORD need=0;
    if(!elevationType) return E_POINTER;
    if(!fivWtsTokenInfo(token,TokenElevationType,&value,sizeof(value),&need))
        return fivWtsLastError();
    if(need!=sizeof(value)) return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    *elevationType=(DWORD)value;
    return S_OK;
}

static HRESULT fivCheckWtsUserToken(HANDLE token, PSID expectedSid, DWORD expectedSession,
                                    DWORD *elevationType) {
    DWORD actualSession=0, type=0;
    HRESULT hr=fivReadTokenSid(token,expectedSid,NULL,TRUE);
    if(FAILED(hr)) return hr;
    hr=fivGetTokenSession(token,&actualSession);
    if(FAILED(hr)) return hr;
    if(actualSession!=expectedSession) return E_ACCESSDENIED;
    hr=fivReadElevationType(token,&type);
    if(FAILED(hr)) return hr;
    if(elevationType) *elevationType=type;
    return S_OK;
}

/* Obtain the logged-on USER primary for the already-authenticated caller's
 * exact session. No session enumeration, SYSTEM child token, or fallback to
 * another SID/session is permitted. */
static HRESULT fivGetWtsUserPrimary(PSID expectedSid, DWORD expectedSession,
                                    HANDLE *outToken, DWORD *sourceElevationOut) {
    HANDLE raw=NULL, linked=NULL, chosen=NULL, threadToken=NULL;
    TOKEN_LINKED_TOKEN linkedInfo;
    DWORD rawType=0, linkedType=0, need=0;
    HRESULT hr;
    BOOL ok, useLinked=FALSE;
    if(outToken) *outToken=NULL;
    if(sourceElevationOut) *sourceElevationOut=0xffffffffu;
    if(!expectedSid||!outToken||expectedSession==0) return E_INVALIDARG;
    /* This new async thread must be clean; do not silently discard an
       unexpected caller's impersonation context. */
    if(OpenThreadToken(GetCurrentThread(),TOKEN_QUERY,TRUE,&threadToken)) {
        CloseHandle(threadToken);
        return E_ACCESSDENIED;
    } else if(GetLastError()!=ERROR_NO_TOKEN) return HRESULT_FROM_WIN32(GetLastError());
#ifdef FIV_AVATAR_TEST_HOOKS
    if(g_testWtsQueryUserToken) ok=g_testWtsQueryUserToken(expectedSession,&raw);
    else
#endif
        ok=WTSQueryUserToken(expectedSession,&raw);
    if(!ok) { DWORD error=GetLastError(); if(raw&&raw!=INVALID_HANDLE_VALUE) CloseHandle(raw); return error?HRESULT_FROM_WIN32(error):E_FAIL; }
    if(!raw||raw==INVALID_HANDLE_VALUE) return E_HANDLE;
    hr=fivCheckWtsUserToken(raw,expectedSid,expectedSession,&rawType);
    if(FAILED(hr)) goto fail;
    if(sourceElevationOut) *sourceElevationOut=rawType;
    hr=fivElevationUsesLinkedToken(rawType,&useLinked);
    if(FAILED(hr)) goto fail;
    chosen=raw;
    if(useLinked) {
        fivZero(&linkedInfo,sizeof(linkedInfo));
        if(!fivWtsTokenInfo(raw,TokenLinkedToken,&linkedInfo,sizeof(linkedInfo),&need)) {
            hr=fivWtsLastError(); goto fail;
        }
        if(!linkedInfo.LinkedToken||linkedInfo.LinkedToken==INVALID_HANDLE_VALUE) { hr=E_HANDLE; goto fail; }
        linked=linkedInfo.LinkedToken;
        if(need!=sizeof(linkedInfo)) { hr=HRESULT_FROM_WIN32(ERROR_INVALID_DATA); goto fail; }
        hr=fivCheckWtsUserToken(linked,expectedSid,expectedSession,&linkedType);
        if(FAILED(hr)) goto fail;
        if(linkedType!=TokenElevationTypeLimited) { hr=E_ACCESSDENIED; goto fail; }
        chosen=linked;
    }
    /* WTS and TokenLinkedToken already return owned primary token handles.
       Transfer the validated handle; duplicating adds unnecessary DACL/access
       requirements to the standard service-to-user launch route. */
    *outToken=chosen;
    if(chosen==raw) raw=NULL; else linked=NULL;
    if(linked) CloseHandle(linked);
    if(raw) CloseHandle(raw);
    return S_OK;
fail:
    if(linked) CloseHandle(linked);
    if(raw) CloseHandle(raw);
    return hr;
}

static void fivReadLaunchTokenFlags(HANDLE token, DWORD *uiAccess, DWORD *appContainer,
                                   DWORD *elevationType) {
    DWORD value=0, need=0;
    if(uiAccess) *uiAccess=0xffffffffu;
    if(appContainer) *appContainer=0xffffffffu;
    if(uiAccess && GetTokenInformation(token,TokenUIAccess,&value,sizeof(value),&need))
        *uiAccess=value;
    if(appContainer && GetTokenInformation(token,TokenIsAppContainer,&value,sizeof(value),&need))
        *appContainer=value;
    if(elevationType) *elevationType=0xffffffffu;
    if(elevationType) (void)fivReadElevationType(token,elevationType);
}

static BOOL fivGetFreshUserPrimary(LPCWSTR expectedSid, HANDLE *outToken,
                                   BYTE sidBytes[FIV_AVATAR_MAX_SID], DWORD *sidLength,
                                   DWORD *levelOut, DWORD *sessionOut) {
    PSID expected=NULL;
    HANDLE threadToken=NULL, primary=NULL;
    DWORD sidLen, level=0xffffffffu, session=0;
    HRESULT hr;
    *outToken=NULL; *sidLength=0; if(levelOut) *levelOut=0xffffffffu; if(sessionOut) *sessionOut=0;
    if(!expectedSid||!expectedSid[0]) return FALSE;
    if(!ConvertStringSidToSidW(expectedSid,&expected)) return FALSE;
    sidLen=GetLengthSid(expected);
    if(!sidLen||sidLen>FIV_AVATAR_MAX_SID) goto done;
    /* OpenAsSelf=TRUE is deliberate: it opens the thread token while avoiding
       a process-token fallback.  This handle is freshly acquired here. */
    if(!OpenThreadToken(GetCurrentThread(),TOKEN_QUERY|TOKEN_DUPLICATE,TRUE,&threadToken)) goto done;
    hr=fivReadTokenSid(threadToken,expected,&level,FALSE);
    if(FAILED(hr)) goto done;
    if(!DuplicateTokenEx(threadToken,TOKEN_QUERY|TOKEN_DUPLICATE|TOKEN_ASSIGN_PRIMARY,
                         NULL,SecurityImpersonation,TokenPrimary,&primary)) goto done;
    /* Recheck the resulting primary token independently before it escapes. */
    hr=fivReadTokenSid(primary,expected,NULL,TRUE);
    if(FAILED(hr)) goto done;
    hr=fivGetTokenSession(primary,&session);
    if(FAILED(hr)) goto done;
    if(!CopySid(FIV_AVATAR_MAX_SID,sidBytes,expected)) goto done;
    *sidLength=sidLen; if(levelOut) *levelOut=level; *outToken=primary; primary=NULL;
    if(sessionOut) *sessionOut=session;
done:
    if(primary) CloseHandle(primary);
    if(threadToken) CloseHandle(threadToken);
    if(expected) LocalFree(expected);
    return *outToken!=NULL;
}

static BOOL fivGetSiblingWorker(HMODULE module, WCHAR path[MAX_PATH]) {
    DWORD n=GetModuleFileNameW(module,path,MAX_PATH), i;
    if(!n||n>=MAX_PATH) return FALSE;
    for(i=n;i>0;i--) if(path[i-1]==L'\\'||path[i-1]==L'/') break;
    if(i==0) return FALSE;
#ifndef FIV_AVATAR_TEST_HOOKS
    {
        WCHAR moduleDir[MAX_PATH], systemDir[MAX_PATH]; DWORD dirChars=i-1, sysChars;
        if(dirChars>=MAX_PATH) return FALSE;
        fivCopy(moduleDir,path,dirChars*sizeof(WCHAR)); moduleDir[dirChars]=0;
        sysChars=GetSystemDirectoryW(systemDir,MAX_PATH);
        if(!sysChars||sysChars>=MAX_PATH||sysChars!=dirChars||lstrcmpiW(moduleDir,systemDir)!=0) return FALSE;
    }
#endif
    path[i]=0;
    /* Exact sibling of the adapter module; no PATH or current-directory lookup. */
    { static const WCHAR name[]=L"FireFiveAvatar.exe"; DWORD j;
      if(i+sizeof(name)/sizeof(name[0])>MAX_PATH)return FALSE;
      for(j=0;name[j];j++) path[i+j]=name[j]; path[i+j]=0; }
    return TRUE;
}

static BOOL fivGetWorkerDirectory(const WCHAR *workerPath, WCHAR directory[MAX_PATH]) {
    DWORD i=0,last=0;
    if(!workerPath) return FALSE;
    while(workerPath[i]&&i<MAX_PATH-1) { directory[i]=workerPath[i]; if(workerPath[i]==L'\\'||workerPath[i]==L'/') last=i; i++; }
    if(workerPath[i]||last==0) return FALSE;
    directory[last]=0;
    return TRUE;
}

static void fivHex(const BYTE *in, DWORD count, WCHAR *out) {
    static const WCHAR h[]=L"0123456789abcdef"; DWORD i;
    for(i=0;i<count;i++) { out[2*i]=h[in[i]>>4]; out[2*i+1]=h[in[i]&15]; }
    out[2*count]=0;
}

static DWORD fivAppendDec(WCHAR *out, DWORD at, DWORD cap, DWORD value) {
    WCHAR rev[16]; DWORD n=0;
    do { rev[n++]=(WCHAR)(L'0'+value%10); value/=10; } while(value&&n<16);
    while(n&&at+1<cap) out[at++]=rev[--n];
    return at;
}

static DWORD fivAppendText(WCHAR *out, DWORD at, DWORD cap, LPCWSTR text) {
    while(*text&&at+1<cap) out[at++]=*text++;
    return at;
}

static HRESULT fivMakePipeName(WCHAR name[96]) {
    BYTE random[16]; WCHAR hex[33]; DWORD i;
    static const WCHAR prefix[]=L"\\\\.\\pipe\\FireFiveAvatar-";
    if(BCryptGenRandom(NULL,random,sizeof(random),BCRYPT_USE_SYSTEM_PREFERRED_RNG)<0) return E_FAIL;
    fivHex(random,sizeof(random),hex);
    for(i=0;prefix[i];i++) name[i]=prefix[i];
    for(DWORD j=0;hex[j];j++) name[i++]=hex[j];
    name[i]=0; fivZero(random,sizeof(random)); return S_OK;
}

static HRESULT fivCreatePipeSecurity(PSID userSid, PSECURITY_ATTRIBUTES sa,
                                     PSECURITY_DESCRIPTOR *sdOut, PACL *aclOut,
                                     BYTE systemSidBuf[SECURITY_MAX_SID_SIZE]) {
    DWORD sidBytes=SECURITY_MAX_SID_SIZE;
    DWORD aclBytes=sizeof(ACL)+2*(sizeof(ACCESS_ALLOWED_ACE)-sizeof(DWORD))+GetLengthSid(userSid)+SECURITY_MAX_SID_SIZE;
    PACL acl=(PACL)HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,aclBytes);
    PSECURITY_DESCRIPTOR sd=(PSECURITY_DESCRIPTOR)HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,SECURITY_DESCRIPTOR_MIN_LENGTH);
    if(!acl||!sd) { if(acl)HeapFree(GetProcessHeap(),0,acl); if(sd)HeapFree(GetProcessHeap(),0,sd); return E_OUTOFMEMORY; }
    if(!CreateWellKnownSid(WinLocalSystemSid,NULL,systemSidBuf,&sidBytes) ||
       !InitializeAcl(acl,aclBytes,ACL_REVISION) ||
       !AddAccessAllowedAce(acl,ACL_REVISION,GENERIC_ALL,systemSidBuf) ||
       !AddAccessAllowedAce(acl,ACL_REVISION,FILE_GENERIC_READ|FILE_GENERIC_WRITE|SYNCHRONIZE,userSid) ||
       !InitializeSecurityDescriptor(sd,SECURITY_DESCRIPTOR_REVISION) ||
       !SetSecurityDescriptorDacl(sd,TRUE,acl,FALSE)) {
        DWORD e=GetLastError(); HeapFree(GetProcessHeap(),0,acl); HeapFree(GetProcessHeap(),0,sd); return HRESULT_FROM_WIN32(e);
    }
    sa->nLength=sizeof(*sa); sa->lpSecurityDescriptor=sd; sa->bInheritHandle=FALSE;
    *sdOut=sd; *aclOut=acl; return S_OK;
}

static BOOL fivWaitIo(HANDLE event, DWORD start, DWORD timeout) {
    DWORD elapsed=GetTickCount()-start;
    DWORD left=elapsed>=timeout?0:timeout-elapsed;
    return WaitForSingleObject(event,left)==WAIT_OBJECT_0;
}

/* OVERLAPPED state/event must outlive a pending request.  On deadline, cancel
 * and drain completion before either stack object or event handle is released.
 */
static void fivCancelAndDrain(HANDLE handle, OVERLAPPED *ov, HANDLE event) {
    DWORD ignored=0;
    (void)CancelIoEx(handle,ov);
    (void)WaitForSingleObject(event,INFINITE);
    (void)GetOverlappedResult(handle,ov,&ignored,FALSE);
}

static HRESULT fivConnectPipe(HANDLE pipe, DWORD start) {
    OVERLAPPED ov; HANDLE ev=CreateEventW(NULL,TRUE,FALSE,NULL); BOOL ok; DWORD err;
    if(!ev) return HRESULT_FROM_WIN32(GetLastError());
    fivZero(&ov,sizeof(ov)); ov.hEvent=ev;
    ok=ConnectNamedPipe(pipe,&ov);
    if(ok) { CloseHandle(ev); return S_OK; }
    err=GetLastError();
    if(err==ERROR_PIPE_CONNECTED) { CloseHandle(ev); return S_OK; }
    if(err!=ERROR_IO_PENDING) { CloseHandle(ev); return HRESULT_FROM_WIN32(err); }
    if(!fivWaitIo(ev,start,FIV_LAUNCH_TIMEOUT_MS)) { fivCancelAndDrain(pipe,&ov,ev); CloseHandle(ev); return HRESULT_FROM_WIN32(ERROR_TIMEOUT); }
    if(!GetOverlappedResult(pipe,&ov,&err,FALSE)) { DWORD e=GetLastError(); CloseHandle(ev); return HRESULT_FROM_WIN32(e); }
    CloseHandle(ev); return S_OK;
}

static HRESULT fivPipeTransfer(HANDLE pipe, BYTE *buffer, DWORD bytes, BOOL writeOp, DWORD start) {
    DWORD done=0;
    while(done<bytes) {
        OVERLAPPED ov; HANDLE ev=CreateEventW(NULL,TRUE,FALSE,NULL); DWORD n=0, err; BOOL ok;
        if(!ev) return HRESULT_FROM_WIN32(GetLastError());
        if((DWORD)(GetTickCount()-start)>=FIV_LAUNCH_TIMEOUT_MS) { CloseHandle(ev); return HRESULT_FROM_WIN32(ERROR_TIMEOUT); }
        fivZero(&ov,sizeof(ov)); ov.hEvent=ev;
        if(writeOp) ok=WriteFile(pipe,buffer+done,bytes-done,&n,&ov);
        else ok=ReadFile(pipe,buffer+done,bytes-done,&n,&ov);
        if(!ok) {
            err=GetLastError();
            if(err!=ERROR_IO_PENDING) { CloseHandle(ev); return HRESULT_FROM_WIN32(err); }
            if(!fivWaitIo(ev,start,FIV_LAUNCH_TIMEOUT_MS)) { fivCancelAndDrain(pipe,&ov,ev); CloseHandle(ev); return HRESULT_FROM_WIN32(ERROR_TIMEOUT); }
            if(!GetOverlappedResult(pipe,&ov,&n,FALSE)) { DWORD e=GetLastError(); CloseHandle(ev); return HRESULT_FROM_WIN32(e); }
        }
        CloseHandle(ev);
        if(!n||n>bytes-done) return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        done+=n;
    }
    return S_OK;
}

static HRESULT fivCheckClientPid(HANDLE pipe, DWORD expectedPid) {
    ULONG pid=0;
    if(!GetNamedPipeClientProcessId(pipe,&pid)) return HRESULT_FROM_WIN32(GetLastError());
    return pid==expectedPid?S_OK:E_ACCESSDENIED;
}

static HRESULT fivVerifyChildToken(HANDLE process, PSID expectedSid) {
    HANDLE token=NULL; HRESULT hr;
    if(!OpenProcessToken(process,TOKEN_QUERY,&token)) return HRESULT_FROM_WIN32(GetLastError());
    hr=fivReadTokenSid(token,expectedSid,NULL,TRUE); CloseHandle(token); return hr;
}

static void fivEmitResult(DWORD id, DWORD pid, HRESULT launch, HRESULT io,
                          HRESULT identity, HRESULT poh, HRESULT com, HRESULT image,
                          HRESULT activation, HRESULT setter, DWORD tokenSource,
                          DWORD uiAccess, DWORD appContainer, DWORD elevationType,
                          DWORD sourceElevationType, DWORD session, DWORD phase,
                          DWORD rpcUia, DWORD rpcAppc, DWORD rpcElev, BOOL applied) {
    static const GUID provider=FIV_EVENT_PROVIDER_GUID;
    REGHANDLE reg=0; WCHAR msg[512]; int n;
    DWORD saved=GetLastError(), at=0;
    at=fivAppendText(msg,at,512,L"FIV worker id="); at=fivAppendDec(msg,at,512,id);
    at=fivAppendText(msg,at,512,L" pid="); at=fivAppendDec(msg,at,512,pid);
#define APP_HR(label,value) do { at=fivAppendText(msg,at,512,L" " label L"="); { DWORD v=(DWORD)(value); static const WCHAR hx[]=L"0123456789abcdef"; int k; for(k=7;k>=0&&at+1<512;k--) msg[at++]=hx[(v>>(k*4))&15]; } } while(0)
    APP_HR(L"launch",launch); APP_HR(L"io",io); APP_HR(L"ident",identity); APP_HR(L"poh",poh);
    APP_HR(L"chr",com); APP_HR(L"image",image); APP_HR(L"ahr",activation); APP_HR(L"shr",setter);
    APP_HR(L"tsrc",tokenSource); APP_HR(L"uia",uiAccess); APP_HR(L"appc",appContainer);
    APP_HR(L"elev",elevationType); APP_HR(L"srcel",sourceElevationType);
    APP_HR(L"sess",session); APP_HR(L"phase",phase); APP_HR(L"ruia",rpcUia);
    APP_HR(L"rapp",rpcAppc); APP_HR(L"relev",rpcElev);
#undef APP_HR
    at=fivAppendText(msg,at,512,L" applied="); at=fivAppendDec(msg,at,512,applied?1:0); msg[at]=0;
    n=(int)at;
    if(n>0 && EventRegister(&provider,NULL,NULL,&reg)==ERROR_SUCCESS) { EventWriteString(reg,2,1,msg); EventUnregister(reg); }
    SetLastError(saved);
}

static DWORD WINAPI fivWorkerThread(void *parameter) {
    FivAvatarTask *task=(FivAvatarTask*)parameter;
#ifndef FIV_AVATAR_STANDALONE_TEST
    HMODULE pinnedModule=task->module;
#endif
    WCHAR pipeName[96], workerPath[MAX_PATH], workerDirectory[MAX_PATH], commandLine[MAX_PATH+128];
    DWORD start=GetTickCount(), pid=0;
    PSID userSid=NULL;
    HANDLE pipe=INVALID_HANDLE_VALUE, job=NULL;
    PSECURITY_DESCRIPTOR sd=NULL; PACL acl=NULL;
    SECURITY_ATTRIBUTES sa; BYTE systemSid[SECURITY_MAX_SID_SIZE];
    STARTUPINFOW si; PROCESS_INFORMATION pi; LPVOID env=NULL;
    HRESULT launchHr=E_FAIL, ioHr=E_FAIL, identityHr=E_PENDING, poh=E_PENDING, comHr=E_PENDING, ahr=E_PENDING, shr=E_PENDING;
    HRESULT imageHr=E_PENDING;
    DWORD tokenSource=0, tokenUiAccess=0xffffffffu, tokenAppContainer=0xffffffffu;
    DWORD tokenElevationType=0xffffffffu, tokenSourceElevation=0xffffffffu;
    DWORD rpcUiAccess=0xffffffffu, rpcAppContainer=0xffffffffu, rpcElevation=0xffffffffu;
    DWORD diagnosticSession=task->sessionId, phase=1;
    BOOL applied=FALSE, created=FALSE, completedResponse=FALSE;
    FivAvatarRequest req; FivAvatarResponse response;
    DWORD requestId=task->requestId;

    /* Expected binary SID was copied into task->sid by the synchronous caller. */
    userSid=(PSID)task->sid;
    if(!IsValidSid(userSid)) { identityHr=E_INVALIDARG; goto done; }
    identityHr=fivReadTokenSid(task->primaryToken,userSid,NULL,TRUE);
    if(FAILED(identityHr)) goto done;
    fivReadLaunchTokenFlags(task->primaryToken,&rpcUiAccess,&rpcAppContainer,&rpcElevation);
    phase=2;
    { HANDLE wtsToken=NULL; tokenSource=2; identityHr=fivGetWtsUserPrimary(userSid,task->sessionId,&wtsToken,&tokenSourceElevation);
      if(FAILED(identityHr)) goto done; fivReadLaunchTokenFlags(wtsToken,&tokenUiAccess,&tokenAppContainer,&tokenElevationType);
      CloseHandle(task->primaryToken); task->primaryToken=wtsToken; }
    phase=3;
    if(tokenUiAccess!=0||tokenAppContainer!=0) { identityHr=E_ACCESSDENIED; goto done; }
    phase=4;
    if(FAILED(fivMakePipeName(pipeName))) { launchHr=E_FAIL; goto done; }
    requestId=task->requestId;
    if(!fivGetSiblingWorker(task->module,workerPath) || !fivGetWorkerDirectory(workerPath,workerDirectory)) { launchHr=HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER); goto done; }

    sa.nLength=sizeof(sa); sa.lpSecurityDescriptor=NULL; sa.bInheritHandle=FALSE;
    launchHr=fivCreatePipeSecurity(userSid,&sa,&sd,&acl,systemSid);
    if(FAILED(launchHr)) goto done;
    phase=5;
    pipe=CreateNamedPipeW(pipeName,PIPE_ACCESS_DUPLEX|FILE_FLAG_FIRST_PIPE_INSTANCE|FILE_FLAG_OVERLAPPED,
                          PIPE_TYPE_BYTE|PIPE_READMODE_BYTE|PIPE_WAIT|PIPE_REJECT_REMOTE_CLIENTS,
                          1,sizeof(response),sizeof(req)+task->length,0,&sa);
    if(pipe==INVALID_HANDLE_VALUE) { launchHr=HRESULT_FROM_WIN32(GetLastError()); goto done; }

    phase=6;
    job=CreateJobObjectW(NULL,NULL);
    if(!job) { launchHr=HRESULT_FROM_WIN32(GetLastError()); goto done; }
    { JOBOBJECT_EXTENDED_LIMIT_INFORMATION ji; fivZero(&ji,sizeof(ji)); ji.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
      if(!SetInformationJobObject(job,JobObjectExtendedLimitInformation,&ji,sizeof(ji))) { launchHr=HRESULT_FROM_WIN32(GetLastError()); goto done; } }
    phase=7;
    if(!CreateEnvironmentBlock(&env,task->primaryToken,FALSE)) { launchHr=HRESULT_FROM_WIN32(GetLastError()); goto done; }
    fivZero(&si,sizeof(si)); si.cb=sizeof(si);
    fivZero(&pi,sizeof(pi));
    {
        DWORD at=0; at=fivAppendText(commandLine,at,MAX_PATH+128,L"\"");
        at=fivAppendText(commandLine,at,MAX_PATH+128,workerPath);
        at=fivAppendText(commandLine,at,MAX_PATH+128,L"\" --pipe \"");
        at=fivAppendText(commandLine,at,MAX_PATH+128,pipeName);
        at=fivAppendText(commandLine,at,MAX_PATH+128,L"\" --parent ");
        at=fivAppendDec(commandLine,at,MAX_PATH+128,GetCurrentProcessId());
        if(at>=MAX_PATH+127) { launchHr=HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER); goto done; }
        commandLine[at]=0;
    }
    {
    phase=8;
        BOOL processOk;
#ifdef FIV_AVATAR_TEST_HOOKS
        if(g_testCreateProcessAsUser) processOk=g_testCreateProcessAsUser(task->primaryToken,workerPath,commandLine,NULL,NULL,FALSE,
                             CREATE_NO_WINDOW|CREATE_SUSPENDED|CREATE_UNICODE_ENVIRONMENT,env,workerDirectory,&si,&pi);
        else
#endif
        processOk=CreateProcessAsUserW(task->primaryToken,workerPath,commandLine,NULL,NULL,FALSE,
                             CREATE_NO_WINDOW|CREATE_SUSPENDED|CREATE_UNICODE_ENVIRONMENT,env,workerDirectory,&si,&pi);
        if(!processOk) { launchHr=HRESULT_FROM_WIN32(GetLastError()); goto done; }
    }
    created=TRUE; pid=pi.dwProcessId; launchHr=S_OK;
    phase=9;
    if(!AssignProcessToJobObject(job,pi.hProcess)) { launchHr=HRESULT_FROM_WIN32(GetLastError()); goto done; }
    /* If accessible, prove the newly created process uses the expected USER SID. */
    phase=10;
    poh=fivVerifyChildToken(pi.hProcess,userSid);
    if(FAILED(poh)) { launchHr=poh; goto done; }
    phase=11;
    if(ResumeThread(pi.hThread)==(DWORD)-1) { launchHr=HRESULT_FROM_WIN32(GetLastError()); goto done; }
    CloseHandle(pi.hThread); pi.hThread=NULL;
    phase=12;
    ioHr=fivConnectPipe(pipe,start);
    if(FAILED(ioHr)) goto done;
    phase=13;
    ioHr=fivCheckClientPid(pipe,pid);
    if(FAILED(ioHr)) goto done;
    /* Check the impersonated/client PID before sending even SID metadata. */
    fivZero(&req,sizeof(req)); req.magic=FIV_AVATAR_MAGIC; req.version=FIV_AVATAR_VERSION;
    req.requestId=requestId; req.flags=task->flags; req.imageBytes=task->length; req.scale=task->scale; req.sidBytes=task->sidLength;
    phase=14;
    fivCopy(req.sid,task->sid,task->sidLength);
    ioHr=fivPipeTransfer(pipe,(BYTE*)&req,sizeof(req),TRUE,start); if(FAILED(ioHr)) goto done;
    ioHr=fivPipeTransfer(pipe,task->image,task->length,TRUE,start); if(FAILED(ioHr)) goto done;
    fivZero(&response,sizeof(response));
    phase=15;
    ioHr=fivPipeTransfer(pipe,(BYTE*)&response,sizeof(response),FALSE,start); if(FAILED(ioHr)) goto done;
    if(response.magic!=FIV_AVATAR_MAGIC||response.version!=FIV_AVATAR_VERSION||response.requestId!=requestId) { ioHr=HRESULT_FROM_WIN32(ERROR_INVALID_DATA); goto done; }
    completedResponse=TRUE;
    identityHr=response.identityHr; poh=response.processTokenHr; comHr=response.comHr;
    ahr=response.activationHr; shr=response.setterHr; imageHr=response.imageHr; applied=response.applied==1;
    if(response.applied>1 ||
       (response.applied==1 && (identityHr!=S_OK || imageHr!=S_OK || comHr<0 || ahr<0 || shr!=S_OK)) ||
       (response.applied==0 && shr==S_OK)) {
        applied=FALSE; ioHr=HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    }
done:
    if(env) DestroyEnvironmentBlock(env);
    if(created && !completedResponse && pi.hProcess) TerminateProcess(pi.hProcess,ERROR_PROCESS_ABORTED);
    if(pipe!=INVALID_HANDLE_VALUE) { CancelIo(pipe); DisconnectNamedPipe(pipe); CloseHandle(pipe); }
    if(job) CloseHandle(job); /* KILL_ON_JOB_CLOSE cleans up only this owned process tree. */
    if(created && pi.hProcess) {
        if(WaitForSingleObject(pi.hProcess,5000)!=WAIT_OBJECT_0) {
            TerminateProcess(pi.hProcess,ERROR_PROCESS_ABORTED);
            (void)WaitForSingleObject(pi.hProcess,1000);
        }
    }
    if(created && pi.hThread) CloseHandle(pi.hThread);
    if(created && pi.hProcess) CloseHandle(pi.hProcess);
    if(sd) HeapFree(GetProcessHeap(),0,sd);
    if(acl) HeapFree(GetProcessHeap(),0,acl);
    if(userSid) userSid=NULL; /* aliases task storage; do not free */
    if(task->primaryToken) CloseHandle(task->primaryToken);
    if(task->image) { fivZero(task->image,task->length); HeapFree(GetProcessHeap(),0,task->image); }
    fivZero(task,sizeof(*task)); HeapFree(GetProcessHeap(),0,task);
    InterlockedExchange(&g_activeWorkers,0);
    fivEmitResult(requestId,pid,launchHr,ioHr,identityHr,poh,comHr,imageHr,ahr,shr,tokenSource,tokenUiAccess,tokenAppContainer,tokenElevationType,tokenSourceElevation,diagnosticSession,phase,rpcUiAccess,rpcAppContainer,rpcElevation,applied);
#ifndef FIV_AVATAR_STANDALONE_TEST
    FreeLibraryAndExitThread(pinnedModule,0);
#else
#ifdef FIV_AVATAR_TEST_HOOKS
    g_testPid=pid; g_testLaunchHr=launchHr; g_testIoHr=ioHr;
    g_testResponse.magic=FIV_AVATAR_MAGIC; g_testResponse.version=FIV_AVATAR_VERSION;
    g_testResponse.requestId=requestId; g_testResponse.identityHr=identityHr;
    g_testResponse.processTokenHr=poh; g_testResponse.comHr=comHr;
    g_testResponse.activationHr=ahr; g_testResponse.setterHr=shr;
    g_testResponse.imageHr=imageHr; g_testResponse.applied=applied?1:0;
#ifdef FIV_AVATAR_STANDALONE_TEST
    if(g_testCompletionEvent) SetEvent(g_testCompletionEvent);
#else
    (void)g_testCompletionEvent;
#endif
#endif
    return 0;
#endif
}

HRESULT FivQueueUserAvatar(const BYTE *bytes, DWORD len, int scale,
                           LPCWSTR expectedSid, DWORD *requestId) {
    DWORD saved=GetLastError(), level=0xffffffffu, sidLength=0, queuedId=0, sessionId=0;
    HANDLE primary=NULL, thread=NULL;
    HMODULE module=NULL;
    BYTE sid[FIV_AVATAR_MAX_SID];
    FivAvatarTask *task=NULL;
    HRESULT result=E_ACCESSDENIED;
    if(requestId) *requestId=0;
    if(!bytes||!len||len>FIV_AVATAR_MAX_BYTES||scale<70||scale>500||!expectedSid||!requestId) { result=E_INVALIDARG; goto done; }
    if(InterlockedCompareExchange(&g_activeWorkers,1,0)!=0) { result=HRESULT_FROM_WIN32(ERROR_BUSY); goto done; }
    fivZero(sid,sizeof(sid));
    if(!fivGetFreshUserPrimary(expectedSid,&primary,sid,&sidLength,&level,&sessionId)) goto release_active;
    if(!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                           (LPCWSTR)(ULONG_PTR)&FivQueueUserAvatar,&module)) goto release_active;
    task=(FivAvatarTask*)HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,sizeof(*task));
    if(!task) { result=E_OUTOFMEMORY; goto release_module; }
    task->image=(BYTE*)HeapAlloc(GetProcessHeap(),0,len);
    if(!task->image) { result=E_OUTOFMEMORY; goto release_task; }
    fivCopy(task->image,bytes,len); task->length=len; task->scale=(DWORD)scale;
    task->sidLength=sidLength; fivCopy(task->sid,sid,sidLength); task->sessionId=sessionId; task->primaryToken=primary; primary=NULL; task->module=module; module=NULL;
    task->flags=0;
#ifdef FIV_AVATAR_TEST_HOOKS
    if(InterlockedCompareExchange(&g_probeOnly,0,0)) task->flags=FIV_AVATAR_FLAG_PROBE_ONLY;
#endif
    if(BCryptGenRandom(NULL,(BYTE*)&task->requestId,sizeof(task->requestId),BCRYPT_USE_SYSTEM_PREFERRED_RNG)<0 || !task->requestId) task->requestId=GetTickCount()^GetCurrentProcessId();
    queuedId=task->requestId;
    thread=CreateThread(NULL,0,fivWorkerThread,task,0,NULL);
    if(!thread) { result=HRESULT_FROM_WIN32(GetLastError()); goto release_task; }
    CloseHandle(thread); thread=NULL;
    *requestId=queuedId; /* worker owns task after CreateThread succeeds */
    task=NULL; result=S_OK; goto done;
release_task:
    if(task) {
        if(task->image) { fivZero(task->image,task->length); HeapFree(GetProcessHeap(),0,task->image); }
        if(task->primaryToken) CloseHandle(task->primaryToken);
        if(task->module) FreeLibrary(task->module);
        fivZero(task,sizeof(*task)); HeapFree(GetProcessHeap(),0,task);
    }
release_module:
    if(module) FreeLibrary(module);
release_active:
    if(primary) CloseHandle(primary);
    InterlockedExchange(&g_activeWorkers,0);
done:
    fivZero(sid,sizeof(sid)); SetLastError(saved); return result;
}

#ifdef FIV_AVATAR_TEST_HOOKS
/* Test-only local seams. Never compiled into the production adapter. */
FIV_TEST_EXPORT HRESULT FivAvatarTestReadToken(HANDLE token,LPCWSTR sid,DWORD *level) {
    PSID expected=NULL; HRESULT hr;
    if(!ConvertStringSidToSidW(sid,&expected)) return HRESULT_FROM_WIN32(GetLastError());
    hr=fivReadTokenSid(token,expected,level,FALSE); LocalFree(expected); return hr;
}

FIV_TEST_EXPORT void FivAvatarTestSetWtsQueryUserToken(FivTestWtsQueryUserTokenFn fn) {
    g_testWtsQueryUserToken=fn;
}
FIV_TEST_EXPORT void FivAvatarTestSetWtsTokenInfo(FivTestTokenInfoFn fn) {
    g_testTokenInfo=fn;
}
FIV_TEST_EXPORT HRESULT FivAvatarTestValidateWtsToken(LPCWSTR sid,DWORD session) {
    PSID expected=NULL; HANDLE token=NULL; HRESULT hr;
    if(!ConvertStringSidToSidW(sid,&expected)) return HRESULT_FROM_WIN32(GetLastError());
    hr=fivGetWtsUserPrimary(expected,session,&token,NULL);
    if(token) CloseHandle(token);
    LocalFree(expected);
    return hr;
}
/* Test-only no-child service-context probe. Invoke only on the clean async
 * service worker thread; it calls WTS, reports numeric token properties, and
 * closes the selected USER token without creating a process or setting tiles. */
FIV_TEST_EXPORT HRESULT FivAvatarTestProbeWtsToken(LPCWSTR sid,DWORD session,
        DWORD *sourceElevation,DWORD *selectedElevation,DWORD *uiAccess,DWORD *appContainer) {
    PSID expected=NULL; HANDLE token=NULL; HRESULT hr; DWORD src=0xffffffffu;
    if(sourceElevation) *sourceElevation=0xffffffffu;
    if(selectedElevation) *selectedElevation=0xffffffffu;
    if(uiAccess) *uiAccess=0xffffffffu;
    if(appContainer) *appContainer=0xffffffffu;
    if(!ConvertStringSidToSidW(sid,&expected)) return HRESULT_FROM_WIN32(GetLastError());
    hr=fivGetWtsUserPrimary(expected,session,&token,&src);
    if(SUCCEEDED(hr)) {
        if(sourceElevation) *sourceElevation=src;
        fivReadLaunchTokenFlags(token,uiAccess,appContainer,selectedElevation);
    }
    if(token) CloseHandle(token);
    LocalFree(expected);
    return hr;
}

FIV_TEST_EXPORT HRESULT FivAvatarTestElevationPolicy(DWORD type,DWORD *useLinked) {
    BOOL use=FALSE; HRESULT hr=fivElevationUsesLinkedToken(type,&use);
    if(useLinked) *useLinked=use?1:0; return hr;
}
FIV_TEST_EXPORT void FivAvatarTestSetProbeOnly(BOOL enabled) { InterlockedExchange(&g_probeOnly,enabled?1:0); }
FIV_TEST_EXPORT void FivAvatarTestSetCreateProcessAsUser(FivTestCreateProcessAsUserFn fn) { g_testCreateProcessAsUser=fn; }
FIV_TEST_EXPORT void FivAvatarTestSetCompletionEvent(HANDLE event) { g_testCompletionEvent=event; }
FIV_TEST_EXPORT void FivAvatarTestGetResult(DWORD *pid,HRESULT *launch,HRESULT *io,FivAvatarResponse *response) {
    if(pid) *pid=g_testPid; if(launch) *launch=g_testLaunchHr; if(io) *io=g_testIoHr; if(response) *response=g_testResponse;
}
#endif
