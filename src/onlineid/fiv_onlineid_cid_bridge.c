/* API result adaptation only. The original authorized getter runs first.
 * Stored CID, SID, profile permission and non-FireFive results are untouched.
 * No imports, globals or absolute addresses: safe to relocate as raw code. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
typedef const WCHAR *(WINAPI *RawString)(void *,UINT32 *);
typedef HRESULT (WINAPI *DeleteString)(void *);
typedef HRESULT (__attribute__((thiscall)) *GetProperty)(void *,const WCHAR *,void **,BOOL);
#ifdef _WIN64
typedef BYTE (WINAPI *LookupStoredProperty)(const void *,const WCHAR *,void *);
#else
/* Pinned x86 LTCG entry: array/name in ECX/EDX, CString reference on stack. */
typedef BYTE (__attribute__((fastcall)) *LookupStoredProperty)(const void *,const WCHAR *,void *);
#endif
typedef void *(__attribute__((thiscall)) *InitNativeString)(void *);
typedef void (__attribute__((thiscall)) *ReleaseNativeStringData)(void *);
#ifdef _WIN64
#define USER_PERMISSION_OFFSET 0x98
#define USER_IDENTITY_OFFSET 0x38
#define NATIVE_STRING_LENGTH_OFFSET 16
#define NATIVE_STRING_HEADER_SIZE 24
#else
#define USER_PERMISSION_OFFSET 0x58
#define USER_IDENTITY_OFFSET 0x1c
#define NATIVE_STRING_LENGTH_OFFSET 12
#define NATIVE_STRING_HEADER_SIZE 16
#endif
BOOL WINAPI BridgeDllMain(HINSTANCE module,DWORD reason,LPVOID reserved){
    (void)module;(void)reason;(void)reserved;return TRUE;
}

__declspec(dllexport) HRESULT __cdecl FireFiveSafeCidBridge(void *user,void **output,HRESULT original,
    RawString raw,DeleteString release,GetProperty get) {
    UINT32 length=0;void *alias=NULL;const WCHAR *text;DWORD n;BOOL nonzero=FALSE;
    volatile WCHAR name[5];HRESULT result;
    if(FAILED(original)||!user||!output||!*output)return original;
    /* Same access guard used by the unmodified getter. Never grants access. */
    if(*((BYTE *)user+USER_PERMISSION_OFFSET)!=1)return original;
    text=raw(*output,&length);
    if(!text||length!=61)return original;
    if(text[0]!='f'||text[1]!='i'||text[2]!='r'||text[3]!='e'||text[4]!='f'||
       text[5]!='i'||text[6]!='v'||text[7]!='e'||text[8]!=':')return original;
    for(n=9;n<61;n++)if(!((text[n]>='a'&&text[n]<='z')||(text[n]>='2'&&text[n]<='7')))return original;
    /* Last base32 unit encodes one data bit and four canonical zero pad bits. */
    if(text[60]!='a'&&text[60]!='q')return original;
    name[0]='P';name[1]='W';name[2]='I';name[3]='D';name[4]=0;
    result=get((BYTE *)user+USER_IDENTITY_OFFSET,(const WCHAR *)name,&alias,FALSE);
    if(FAILED(result)||!alias){if(alias)release(alias);return original;}
    text=raw(alias,&length);
    if(!text||length!=16){release(alias);return original;}
    for(n=0;n<16;n++){
        if(!((text[n]>='0'&&text[n]<='9')||(text[n]>='a'&&text[n]<='f'))){release(alias);return original;}
        if(text[n]!='0')nonzero=TRUE;
    }
    if(!nonzero){release(alias);return original;}
    release(*output);*output=alias;
    return original;
}

/* Authenticator getters use a property array and ATL CString rather than a
 * UserIdentity/HSTRING. Run their original, access-checked lookup first.
 * Adapt only the exact owned CID shape, using numeric PUID from that same
 * authorized result (IdentityStorage does not expose a PWID property). */
__declspec(dllexport) BOOL __cdecl FireFiveAuthenticatedCidBridge(const void *properties,
    void *output,BOOL original,LookupStoredProperty lookup,InitNativeString init,
    ReleaseNativeStringData release) {
    WCHAR *text;void *alias=NULL;DWORD n;BOOL nonzero=FALSE;
    volatile WCHAR name[5];
    if(!(BYTE)original||!properties||!output||!*(void **)output)return original;
    text=*(WCHAR **)output;
    if(*(int *)((BYTE *)text-NATIVE_STRING_LENGTH_OFFSET)!=61)return original;
    if(text[0]!='f'||text[1]!='i'||text[2]!='r'||text[3]!='e'||text[4]!='f'||
       text[5]!='i'||text[6]!='v'||text[7]!='e'||text[8]!=':')return original;
    for(n=9;n<61;n++)if(!((text[n]>='a'&&text[n]<='z')||(text[n]>='2'&&text[n]<='7')))return original;
    if(text[61]||(text[60]!='a'&&text[60]!='q'))return original;
    name[0]='P';name[1]='U';name[2]='I';name[3]='D';name[4]=0;
    init(&alias);
    if(lookup(properties,(const WCHAR *)name,&alias)&&alias){
        text=(WCHAR *)alias;
        if(*(int *)((BYTE *)text-NATIVE_STRING_LENGTH_OFFSET)==16){
            for(n=0;n<16;n++){
                if(!((text[n]>='0'&&text[n]<='9')||(text[n]>='a'&&text[n]<='f')))break;
                if(text[n]!='0')nonzero=TRUE;
            }
            if(n==16&&!text[16]&&nonzero){void *old=*(void **)output;*(void **)output=alias;alias=old;}
        }
    }
    if(alias)release((BYTE *)alias-NATIVE_STRING_HEADER_SIZE);
    return original;
}
