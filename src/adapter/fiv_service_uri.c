/* Called only after native config lookup; does not alter signature validation. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#define CODE __attribute__((section(".fiv")))
typedef void (__thiscall *SetStringFn)(void *,const WCHAR *,int);
#ifdef FIV_URI_TEST
static SetStringFn testSetter;
#endif
/* x64 6.3.9600.21066: native CString PrepareWrite at 0x76f40,
 * independently traced from GetServiceURI. It handles sharing/allocation;
 * length/capacity are DWORDs at buffer-0x10/-0x0c, as native 0x7eb37..4e. */
static CODE void assign_native(HMODULE main,void *object,const WCHAR *text,int length){
#ifdef _WIN64
    typedef void (*PrepareFn)(void *,int);
    ((PrepareFn)((BYTE *)main+0x76f40))(object,length);
    WCHAR *buffer=*(WCHAR **)object;
    if(!buffer||((int *)buffer)[-3]<length)return;
    for(int i=0;i<length;i++)buffer[i]=text[i];
    buffer[length]=0;((int *)buffer)[-4]=length;
#else
    ((SetStringFn)((BYTE *)main+0x61db0))(object,text,length);
#endif
}
static CODE BOOL same(const WCHAR *a,const WCHAR *b){DWORD i;for(i=0;i<96;i++){if(a[i]!=b[i])return FALSE;if(!a[i])return TRUE;}return FALSE;}
__declspec(dllexport) CODE void WINAPI FivRewriteServiceURI(const WCHAR *name,void *string){
    static const WCHAR *keys[]={L"PassportSecurityTokenService",L"MSNPassportSecurityTokenService",L"WLIDSTS_WCF",L"MSNWLIDSTS_WCF",L"OOBESignIn",L"OOBESignUp",L"OOBEIfExists",L"CPSignIn",L"CPSignUp",L"CPIfExists",L"CPAddUserSignIn",L"CPAddUserSignUp",L"CPAddUserIfExists",L"OOBESignInAuthUp",L"OOBESignUpAuthUp",L"OOBEIfExistsAuthUp",L"OOBEConnect",L"CPSignInAuthUp",L"CPSignUpAuthUp",L"CPIfExistsAuthUp",L"CPConnect",L"OOBEUpgradeSignIn",L"OOBEUpgradeSignUp",L"OOBEUpgradeConnect",L"CompleteAccountSignIn",L"CompleteAccountSignUp",L"CompleteAccountConnect",L"InlineClientAuth",L"InlineClientAuthEnd",L"URL_AccountServices",L"URL_AccountSettings"};
    BOOL selected=FALSE;DWORD i,start,tail,length=0;const WCHAR *old;WCHAR *replacement;HMODULE main;
    if(!name||!string)return;
    /* Approve only the configured FireFive origin, preserving original entries
     * and leaving the native site-lock evaluation and signature checks active. */
    if(same(name,L"SignupDomain")){
        const WCHAR *domains=*(const WCHAR **)string;
        const WCHAR approved[]=L"login.live.com,signup.live.com,account.live.com,firefive.hienob.ir";
        if(!domains||!same(domains,L"login.live.com,signup.live.com,account.live.com"))return;
        main=GetModuleHandleW(L"wlidsvc.dll");
#ifdef FIV_URI_TEST
        if(testSetter)testSetter(string,approved,sizeof(approved)/sizeof(approved[0])-1);
        else
#endif
        if(main)assign_native(main,string,approved,sizeof(approved)/sizeof(approved[0])-1);
        return;
    }
    for(i=0;i<sizeof(keys)/sizeof(keys[0]);i++)if(same(name,keys[i])){selected=TRUE;break;}
    if(!selected)return;old=*(const WCHAR **)string;if(!old)return;
    while(length<2048&&old[length])length++;if(length==2048)return;
    if(length>=8&&old[0]=='h'&&old[1]=='t'&&old[2]=='t'&&old[3]=='p'&&old[4]=='s'&&old[5]==':'&&old[6]=='/'&&old[7]=='/')start=8;
    else if(length>=7&&old[0]=='h'&&old[1]=='t'&&old[2]=='t'&&old[3]=='p'&&old[4]==':'&&old[5]=='/'&&old[6]=='/')start=7;
    else return;
    tail=start;while(tail<length&&old[tail]!='/'&&old[tail]!='?'&&old[tail]!='#')tail++;
    if(tail-start>=96)return;
    WCHAR host[96];for(i=start;i<tail;i++)host[i-start]=old[i];host[tail-start]=0;
    if(!same(host,L"login.live.com")&&!same(host,L"account.live.com")&&!same(host,L"account.microsoft.com")&&!same(host,L"signup.live.com"))return;
    const WCHAR prefix[]=L"https://firefive.hienob.ir";DWORD prefixLength=sizeof(prefix)/sizeof(prefix[0])-1;
    replacement=HeapAlloc(GetProcessHeap(),0,(prefixLength+length-tail+1)*sizeof(WCHAR));if(!replacement)return;
    for(i=0;i<prefixLength;i++)replacement[i]=prefix[i];for(i=tail;i<=length;i++)replacement[prefixLength+i-tail]=old[i];
    main=GetModuleHandleW(L"wlidsvc.dll");
#ifdef FIV_URI_TEST
    if(testSetter)testSetter(string,replacement,(int)(prefixLength+length-tail));
    else
#endif
    if(main)assign_native(main,string,replacement,(int)(prefixLength+length-tail));
    HeapFree(GetProcessHeap(),0,replacement);
}
