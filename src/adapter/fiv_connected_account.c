/* Identify the connected FireFive principal of the current security context.
 * This returns a routing hint, never proof of account or device ownership. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <lm.h>
static WCHAR account_lower(WCHAR c){return c>=L'A'&&c<=L'Z'?c+(L'a'-L'A'):c;}
static BOOL account_equal(PCWSTR a,PCWSTR b){
    while(*a&&account_lower(*a)==account_lower(*b)){++a;++b;}
    return *a==*b;
}

static BOOL read_connected_account(WCHAR *output,DWORD capacity,BOOL requireThreadToken){
    HANDLE token=NULL;
    LPBYTE data=NULL;
    union {TOKEN_USER user; BYTE bytes[sizeof(TOKEN_USER)+SECURITY_MAX_SID_SIZE];} identity;
    WCHAR username[257]; DWORD len=257,received=0;
    static const WCHAR suffix[]=L"@firefive.hienob.ir";
    BOOL ok=FALSE;
    if(!output||!capacity)return FALSE;
    output[0]=0;
    if(!OpenThreadToken(GetCurrentThread(),TOKEN_QUERY,TRUE,&token)){
        if(requireThreadToken||GetLastError()!=ERROR_NO_TOKEN||!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token))goto done;
    }
    if(!GetTokenInformation(token,TokenUser,&identity,sizeof(identity),&received)||
       !GetUserNameW(username,&len)||NetUserGetInfo(NULL,username,24,&data)!=NERR_Success||!data)goto done;
    const USER_INFO_24 *row=(const USER_INFO_24 *)data;
    PCWSTR name=row->usri24_internet_principal_name;
    PCWSTR provider=row->usri24_internet_provider_name;
    if(!row->usri24_internet_identity||!row->usri24_user_sid||!EqualSid(row->usri24_user_sid,identity.user.User.Sid)||
       !name||!provider||(!account_equal(provider,L"MicrosoftAccount")&&!account_equal(provider,L"FireFive")))goto done;
    size_t n=0,end=sizeof(suffix)/sizeof(*suffix)-1;
    while(n<=end+32&&name[n])++n;
    if(n<end+3||n>end+32||n>=capacity||!account_equal(name+n-end,suffix))goto done;
    for(size_t i=0;i<n-end;++i){WCHAR c=name[i];if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='_'||c=='.'||c=='-'))goto done;}
    for(size_t i=0;i<=n;++i)output[i]=name[i];
    ok=TRUE;
done:
    if(data)NetApiBufferFree(data);
    if(token)CloseHandle(token);
    return ok;
}

__declspec(dllexport) BOOL WINAPI FivReadConnectedAccount(WCHAR *output,DWORD capacity){
    return read_connected_account(output,capacity,FALSE);
}

/* Service callers must establish the selected user's impersonation context
 * first. Do not fall back to the service account or the active desktop. */
__declspec(dllexport) BOOL WINAPI FivReadConnectedCallerAccount(WCHAR *output,DWORD capacity){
    return read_connected_account(output,capacity,TRUE);
}
