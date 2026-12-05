/* Local native SOAP credential/key extraction; the server still receives FIP only.
 * Namespace/element strings are present in the hash-pinned original DLL.
 * DTDs and external resolution are prohibited. No network operations here.
 * Supports two mutually exclusive operations:
 *   kind 1: wsse:UsernameToken -> auth.acquire_tokens (unchanged password path)
 *   kind 4: wsse:BinarySecurityToken#UserDAToken + PPCRL GetKeyDataRequest
 *           -> keys.user_data {purposes, userdatoken}
 * A request containing both token kinds, or a key body with an auth token
 * (or vice versa), is ambiguous and is rejected. The UserDAToken text is
 * carried as FIP userdatoken, never as Bearer and never as a raw ticket.
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objidl.h>
#include <xmllite.h>
#include <shlwapi.h>
#include <wincrypt.h>
#include "fiv_ppcrl_policy.h"
#define CODE __attribute__((section(".fiv")))
#include "fiv_login.h"
/* Gibberish relogin recovery: recall the real FireFive email from the
 * installer-written HKLM\Software\Microsoft\MSAccReviver\FireFiveEmail so a
 * garbled username Windows relays at relogin can be canonicalised and used
 * instead of failing closed. */
static CODE BOOL read_msacc_email(WCHAR *out, DWORD out_cch) {
    static const REGSAM views[2] = { KEY_WOW64_64KEY, KEY_WOW64_32KEY };
    DWORD v;
    if (!out || out_cch==0) return FALSE;
    out[0]=0;
    /* The installer writes both views, but a value missing from the first
     * view that opens must not hide one in the other. */
    for (v=0; v<2; ++v) {
        HKEY k; DWORD type=0, bytes=(out_cch-1)*sizeof(WCHAR); LONG r;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\MSAccReviver", 0, KEY_READ|views[v], &k)!=ERROR_SUCCESS) continue;
        r = RegQueryValueExW(k, L"FireFiveEmail", NULL, &type, (LPBYTE)out, &bytes);
        RegCloseKey(k);
        if (r==ERROR_SUCCESS && type==REG_SZ && bytes>=sizeof(WCHAR)) {
            out[bytes/sizeof(WCHAR)] = 0;  /* guarantee termination */
            if (out[0]) return TRUE;
        }
        out[0]=0;
    }
    return FALSE;
}


/* Numeric shape flags of a rejected login (ETW stage 0x8a); defined in fiv_integration.c. */
void FivTraceLoginShape(DWORD shape);
BOOL WINAPI FivReadConnectedCallerAccount(WCHAR *, DWORD);
static const GUID readerId = {0x7279fc81, 0x709d, 0x4095,
    {0xb6, 0x3d, 0x69, 0xfe, 0x4b, 0x0d, 0x90, 0x30}};

HRESULT WINAPI FivSerializeCredentials(const WCHAR *, const WCHAR *, const char *, char *, DWORD, DWORD *);

#define FIV_KEY_LIMIT 32
#define FIV_PURPOSE_MAX_BYTES 256
#define FIV_PURPOSE_WCHAR_MAX 256
#define FIV_TOKEN_WCHAR_MAX 8192

static CODE BOOL same(const WCHAR *a, const WCHAR *b) {
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}

/* Owned FireFive principal names only (see fiv_login.h). Anything that is not
 * an owned account name (session tokens, SIDs, empty values, garbage Windows
 * relays as the username on relogin) is rejected before it reaches the
 * network: sending it produces invalid_credentials and forces account
 * verification, so fail closed instead.
 *
 * The name is canonicalised first (ASCII case, one MicrosoftAccount\ or
 * FireFive\ prefix, surrounding blanks). Windows keeps the member name the
 * user typed or the SAM stored, not necessarily lowercase, and the old
 * strict check rejected such a name outright. */

/* Shape-only diagnostics: known element/namespace flags, never XML values. */
DWORD WINAPI FivInspectNativeRequestShape(const BYTE *xml,DWORD bytes) {
    IStream *stream=NULL;IXmlReader *reader=NULL;DWORD flags=0;HRESULT status;
    const WCHAR *name,*ns;XmlNodeType node;
    if(!xml||!bytes||bytes>131071)return 0x200;
    stream=SHCreateMemStream(xml,bytes);if(!stream)return 0x200;
    status=CreateXmlReader(&readerId,(void**)&reader,NULL);
    if(FAILED(status))goto done;
    if(FAILED(IXmlReader_SetProperty(reader,XmlReaderProperty_DtdProcessing,DtdProcessing_Prohibit))||
       FAILED(IXmlReader_SetProperty(reader,XmlReaderProperty_XmlResolver,0))||
       FAILED(IXmlReader_SetProperty(reader,XmlReaderProperty_MaxElementDepth,32))||
       FAILED(IXmlReader_SetInput(reader,(IUnknown*)stream))) {flags|=0x200;goto done;}
    while((status=IXmlReader_Read(reader,&node))==S_OK){
        if(node!=XmlNodeType_Element)continue;
        if(FAILED(IXmlReader_GetLocalName(reader,&name,NULL))||FAILED(IXmlReader_GetNamespaceUri(reader,&ns,NULL))){flags|=0x200;break;}
        if(same(name,L"Envelope")&&same(ns,L"http://www.w3.org/2003/05/soap-envelope"))flags|=1;
        if(same(name,L"Envelope")&&same(ns,L"http://schemas.xmlsoap.org/soap/envelope/"))flags|=2;
        if(same(name,L"UsernameToken"))flags|=4;
        if(same(name,L"BinarySecurityToken"))flags|=8;
        if(same(name,L"GetKeyDataRequest"))flags|=16;
        if(same(name,L"RequestSecurityToken"))flags|=32;
        if(same(name,L"RequestMultipleSecurityTokens"))flags|=64;
        if(same(ns,L"http://schemas.xmlsoap.org/ws/2003/06/secext"))flags|=128;
        if(same(name,L"EncryptedData"))flags|=256;
        if(same(ns,L"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"))flags|=1024;
        if(same(name,L"Signature"))flags|=2048;
    }
    if(FAILED(status))flags|=0x200;
done:
    if(reader)IXmlReader_Release(reader);IStream_Release(stream);return flags;
}

/* Numeric token shape only: length, alphabet and fixed identifier flags. */
DWORD WINAPI FivInspectTokenShape(const BYTE *xml,DWORD bytes){
    IStream *stream=SHCreateMemStream(xml,bytes);IXmlReader *reader=NULL;
    XmlNodeType node;const WCHAR *name,*value;UINT depth=0,len=0;
    DWORD flags=0,count=0,tokenDepth=0;BOOL active=FALSE,seen=FALSE,url=TRUE,b64=TRUE;
    if(!stream)return 0;
    if(FAILED(CreateXmlReader(&readerId,(void**)&reader,NULL)))goto done;
    if(FAILED(IXmlReader_SetProperty(reader,XmlReaderProperty_DtdProcessing,DtdProcessing_Prohibit))||FAILED(IXmlReader_SetProperty(reader,XmlReaderProperty_XmlResolver,0))||FAILED(IXmlReader_SetProperty(reader,XmlReaderProperty_MaxElementDepth,32))||FAILED(IXmlReader_SetInput(reader,(IUnknown*)stream)))goto done;
    while(IXmlReader_Read(reader,&node)==S_OK){
        if(FAILED(IXmlReader_GetDepth(reader,&depth)))break;
        if(node==XmlNodeType_Element){
            if(FAILED(IXmlReader_GetLocalName(reader,&name,NULL)))break;
            if(active)flags|=0x100000;
            if(!seen&&same(name,L"BinarySecurityToken")){
                seen=TRUE;active=TRUE;tokenDepth=depth;
                if(IXmlReader_MoveToFirstAttribute(reader)==S_OK){do{
                    if(FAILED(IXmlReader_GetLocalName(reader,&name,NULL))||FAILED(IXmlReader_GetValue(reader,&value,&len)))break;
                    if(same(name,L"id")||same(name,L"Id")){
                        if(same(value,L"DeviceDAToken"))flags|=0x200000;
                        if(same(value,L"UserDAToken"))flags|=0x400000;
                        if(same(value,L"FivCompact0"))flags|=0x800000;
                    }
                }while(IXmlReader_MoveToNextAttribute(reader)==S_OK);IXmlReader_MoveToElement(reader);}
            }
        }else if(node==XmlNodeType_EndElement&&active&&depth==tokenDepth+1)active=FALSE;
        else if(active&&(node==XmlNodeType_Text||node==XmlNodeType_CDATA||node==XmlNodeType_Whitespace)){
            if(FAILED(IXmlReader_GetValue(reader,&value,&len)))break;
            for(UINT i=0;i<len;i++){WCHAR ch=value[i];BOOL alnum=(ch>=L'a'&&ch<=L'z')||(ch>=L'A'&&ch<=L'Z')||(ch>=L'0'&&ch<=L'9');if(!alnum&&ch!=L'_'&&ch!=L'-')url=FALSE;if(!alnum&&ch!=L'+'&&ch!=L'/'&&ch!=L'=')b64=FALSE;}
            if(count+len<=65535)count+=len;
        }
    }
    if(url)flags|=0x10000;if(b64)flags|=0x20000;if(seen)flags|=0x40000;
done:if(reader)IXmlReader_Release(reader);IStream_Release(stream);return flags|count;
}
DWORD WINAPI FivInspectAudienceCounts(const BYTE *xml,DWORD bytes){
    IStream *stream=SHCreateMemStream(xml,bytes);IXmlReader *reader=NULL;DWORD flags=0;XmlNodeType node;
    const WCHAR *name,*ns,*value;BOOL address=FALSE;UINT len=0;
    if(!stream)return 0;
    if(FAILED(CreateXmlReader(&readerId,(void**)&reader,NULL)))goto done;
    if(FAILED(IXmlReader_SetProperty(reader,XmlReaderProperty_DtdProcessing,DtdProcessing_Prohibit))||FAILED(IXmlReader_SetProperty(reader,XmlReaderProperty_XmlResolver,0))||FAILED(IXmlReader_SetProperty(reader,XmlReaderProperty_MaxElementDepth,32))||FAILED(IXmlReader_SetInput(reader,(IUnknown*)stream)))goto done;
    while(IXmlReader_Read(reader,&node)==S_OK){
        if(node==XmlNodeType_Element){
            if(FAILED(IXmlReader_GetLocalName(reader,&name,NULL))||FAILED(IXmlReader_GetNamespaceUri(reader,&ns,NULL)))break;
            address=same(name,L"Address");
            if(same(name,L"AppliesTo")&&(flags&255)<255)flags++;
            if(address&&((flags>>8)&255)<255)flags+=256;
        }else if(address && node==XmlNodeType_Text){
            if(FAILED(IXmlReader_GetValue(reader,&value,&len)))break;
            if(same(value,L"http://Passport.NET/tb"))flags|=0x10000;
            else if(same(value,L"api:calendar"))flags|=0x20000;
            else {flags|=0x40000;
                if(same(value,L"ssl.live.com"))flags|=0x80000;
                if(same(value,L"startup.live.com"))flags|=0x100000;
                if(same(value,L"api:accounts"))flags|=0x200000;
                if(same(value,L"api:people"))flags|=0x400000;
                if(same(value,L"contacts.msn.com"))flags|=0x800000;
                if(same(value,L"messengerclear.live.com"))flags|=0x1000000;
            }
            address=FALSE;
        }
    }
done:if(reader)IXmlReader_Release(reader);IStream_Release(stream);return flags;
}
#ifdef FIV_TARGET_DIAGNOSTIC
/* Capture only a bounded protocol identifier, never URLs with query strings,
 * userinfo, whitespace, or non-ASCII data. */
DWORD WINAPI FivInspectUnknownTarget(const BYTE *xml,DWORD bytes,char *out,DWORD cap){
    IStream *stream=SHCreateMemStream(xml,bytes);IXmlReader *reader=NULL;XmlNodeType node;
    const WCHAR *name,*value;UINT len=0;BOOL address=FALSE;DWORD result=0;
    if(!stream||!out||cap<2)return 0;out[0]=0;
    if(FAILED(CreateXmlReader(&readerId,(void**)&reader,NULL)))goto done;
    if(FAILED(IXmlReader_SetProperty(reader,XmlReaderProperty_DtdProcessing,DtdProcessing_Prohibit))||FAILED(IXmlReader_SetProperty(reader,XmlReaderProperty_XmlResolver,0))||FAILED(IXmlReader_SetProperty(reader,XmlReaderProperty_MaxElementDepth,32))||FAILED(IXmlReader_SetInput(reader,(IUnknown*)stream)))goto done;
    while(IXmlReader_Read(reader,&node)==S_OK){
        if(node==XmlNodeType_Element){if(FAILED(IXmlReader_GetLocalName(reader,&name,NULL)))break;address=same(name,L"Address");}
        else if(address&&node==XmlNodeType_Text){
            if(FAILED(IXmlReader_GetValue(reader,&value,&len)))break;address=FALSE;
            if(same(value,L"http://Passport.NET/tb")||same(value,L"api:calendar"))continue;
            if(!len||len>=cap||len>80)break;
            for(UINT i=0;i<len;i++){WCHAR c=value[i];if(!((c>=L'a'&&c<=L'z')||(c>=L'A'&&c<=L'Z')||(c>=L'0'&&c<=L'9')||c==L'.'||c==L'-'||c==L'_'||c==L':'||c==L'/'))goto done;out[i]=(char)c;}
            out[len]=0;result=len;break;
        }
    }
done:if(reader)IXmlReader_Release(reader);if(stream)IStream_Release(stream);return result;
}
#endif
static CODE DWORD findLiteral(const BYTE *xml,DWORD bytes,DWORD start,const char *literal){
    DWORD n=0;while(literal[n])n++;
    for(DWORD i=start;i+n<=bytes;i++){DWORD j=0;while(j<n&&xml[i+j]==(BYTE)literal[j])j++;if(j==n)return i;}
    return 0xffffffffu;
}
DWORD WINAPI FivInspectPolicyProfile(const BYTE *xml,DWORD bytes){
    IStream *stream=SHCreateMemStream(xml,bytes);IXmlReader *reader=NULL;XmlNodeType node;const WCHAR *name,*ns,*value;DWORD count=0,flags=0;UINT length=0;
    if(!stream)return 0;
    if(FAILED(CreateXmlReader(&readerId,(void**)&reader,NULL)))goto done;
    if(FAILED(IXmlReader_SetProperty(reader,XmlReaderProperty_DtdProcessing,DtdProcessing_Prohibit))||FAILED(IXmlReader_SetProperty(reader,XmlReaderProperty_XmlResolver,0))||FAILED(IXmlReader_SetProperty(reader,XmlReaderProperty_MaxElementDepth,32))||FAILED(IXmlReader_SetInput(reader,(IUnknown*)stream)))goto done;
    while(IXmlReader_Read(reader,&node)==S_OK){
        if(node!=XmlNodeType_Element)continue;
        if(FAILED(IXmlReader_GetLocalName(reader,&name,NULL))||FAILED(IXmlReader_GetNamespaceUri(reader,&ns,NULL)))break;
        if(same(name,L"RequestSecurityToken")&&same(ns,L"http://schemas.xmlsoap.org/ws/2005/02/trust")){if(count<255)count++;}
        if(count>=1&&count<=2&&same(name,L"PolicyReference")){
            DWORD kind=15;
            if(same(ns,L"http://schemas.xmlsoap.org/ws/2004/09/policy")&&IXmlReader_MoveToAttributeByName(reader,L"URI",L"")==S_OK&&SUCCEEDED(IXmlReader_GetValue(reader,&value,&length))){
                if(same(value,L"MBI_SSL"))kind=1;else if(same(value,L"MBI"))kind=2;else if(!length)kind=3;else if(same(value,L"MBI_SSL_SHORT"))kind=4;else if(same(value,L"MBI_KEY"))kind=5;
            }
            flags|=kind<<(8+(count-1)*4);IXmlReader_MoveToElement(reader);
        }
    }
done:if(reader)IXmlReader_Release(reader);IStream_Release(stream);return flags|count;
}
static CODE BOOL compareRawDigest(const BYTE *data,DWORD bytes,const BYTE *expected){
    static const char a[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    HCRYPTPROV p=0;HCRYPTHASH h=0;BYTE digest[20];char out[28];DWORD n=20;BOOL match=FALSE;
    if(!CryptAcquireContextW(&p,NULL,NULL,PROV_RSA_AES,CRYPT_VERIFYCONTEXT)||!CryptCreateHash(p,CALG_SHA1,0,0,&h)||!CryptHashData(h,data,bytes,0)||!CryptGetHashParam(h,HP_HASHVAL,digest,&n,0))goto done;
    for(DWORD i=0,j=0;i<20;i+=3){DWORD remain=20-i,v=(DWORD)digest[i]<<16;if(remain>1)v|=(DWORD)digest[i+1]<<8;if(remain>2)v|=digest[i+2];out[j++]=a[(v>>18)&63];out[j++]=a[(v>>12)&63];out[j++]=remain>1?a[(v>>6)&63]:'=';out[j++]=remain>2?a[v&63]:'=';}
    {DWORD i=0;while(i<28&&expected[i]==(BYTE)out[i])i++;match=i==28;}
done:if(h)CryptDestroyHash(h);if(p)CryptReleaseContext(p,0);SecureZeroMemory(digest,sizeof(digest));SecureZeroMemory(out,sizeof(out));return match;
}
/* Compare the native AuthInfo reference digest in memory. Only flags escape. */
DWORD WINAPI FivInspectSignedDigest(const BYTE *xml,DWORD bytes){
    static const char alphabet[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    DWORD start=findLiteral(xml,bytes,0,"<ps:AuthInfo "),end,ref,value,flags=0,n=20;
    BYTE hash[20];char encoded[29];HCRYPTPROV provider=0;HCRYPTHASH handle=0;
    if(start==0xffffffffu)return 0;
    end=findLiteral(xml,bytes,start,"</ps:AuthInfo>");if(end==0xffffffffu)return 0;
    end+=14;flags|=1;
    {DWORD cursor=0;for(DWORD index=0;index<3;index++){
        DWORD item=findLiteral(xml,bytes,cursor,"<Reference URI=\"");if(item==0xffffffffu)break;item+=16;
        DWORD kind=15;if(findLiteral(xml,bytes,item,"#PPAuthInfo\"")==item)kind=1;
        else if(findLiteral(xml,bytes,item,"#Timestamp\"")==item)kind=2;
        else if(findLiteral(xml,bytes,item,"#RSTS\"")==item)kind=3;
        else if(findLiteral(xml,bytes,item,"#RST0\"")==item)kind=4;
        flags|=kind<<(8+index*4);cursor=item;
    }}
    {const char *close="</ps:RequestMultipleSecurityTokens>";DWORD closeLength=0;while(close[closeLength])closeLength++;
     DWORD body=findLiteral(xml,bytes,0,"<ps:RequestMultipleSecurityTokens"),bodyEnd,bodyRef,bodyValue;
     if(body!=0xffffffffu&&(bodyEnd=findLiteral(xml,bytes,body,close))!=0xffffffffu&&(bodyRef=findLiteral(xml,bytes,0,"<Reference URI=\"#RSTS\""))!=0xffffffffu&&(bodyValue=findLiteral(xml,bytes,bodyRef,"<DigestValue>"))!=0xffffffffu&&bodyValue+13+28<=bytes){flags|=0x200000;if(compareRawDigest(xml+body,bodyEnd+closeLength-body,xml+bodyValue+13))flags|=0x100000;}
    }
    ref=findLiteral(xml,bytes,0,"<Reference URI=\"#PPAuthInfo\"");if(ref==0xffffffffu)return flags;
    flags|=2;value=findLiteral(xml,bytes,ref,"<DigestValue>");if(value==0xffffffffu||value+13+28>bytes)return flags;
    value+=13;flags|=4;
    if(!CryptAcquireContextW(&provider,NULL,NULL,PROV_RSA_AES,CRYPT_VERIFYCONTEXT)||!CryptCreateHash(provider,CALG_SHA1,0,0,&handle)||!CryptHashData(handle,xml+start,end-start,0)||!CryptGetHashParam(handle,HP_HASHVAL,hash,&n,0))goto finish;
    for(DWORD i=0,j=0;i<20;i+=3){DWORD remain=20-i;DWORD word=(DWORD)hash[i]<<16;if(remain>1)word|=(DWORD)hash[i+1]<<8;if(remain>2)word|=hash[i+2];encoded[j++]=alphabet[(word>>18)&63];encoded[j++]=alphabet[(word>>12)&63];encoded[j++]=remain>1?alphabet[(word>>6)&63]:'=';encoded[j++]=remain>2?alphabet[word&63]:'=';}
    flags|=16;
    {DWORD i=0;while(i<28&&xml[value+i]==(BYTE)encoded[i])i++;if(i==28)flags|=8;}
finish:if(handle)CryptDestroyHash(handle);if(provider)CryptReleaseContext(provider,0);SecureZeroMemory(hash,sizeof(hash));SecureZeroMemory(encoded,sizeof(encoded));return flags;
}
static CODE BOOL put(char *out, DWORD cap, DWORD *used, const char *text) {
    while (*text) {
        if (*used + 1 >= cap) return FALSE;
        out[(*used)++] = *text++;
    }
    out[*used] = 0;
    return TRUE;
}
static CODE BOOL quoted(char *out, DWORD cap, DWORD *used, const char *value) {
    static const char hex[] = "0123456789abcdef";
    if (!put(out, cap, used, "\"")) return FALSE;
    while (*value) {
        BYTE c = (BYTE)*value++;
        char piece[7];
        if (c == '"' || c == '\\') { piece[0] = '\\'; piece[1] = (char)c; piece[2] = 0; }
        else if (c < 32) {
            piece[0] = '\\'; piece[1] = 'u'; piece[2] = '0'; piece[3] = '0';
            piece[4] = hex[c >> 4]; piece[5] = hex[c & 15]; piece[6] = 0;
        } else { piece[0] = (char)c; piece[1] = 0; }
        if (!put(out, cap, used, piece)) return FALSE;
    }
    return put(out, cap, used, "\"");
}
static CODE BOOL validRequestId(const char *id) {
    DWORD n;
    if (!id) return FALSE;
    for (n = 0; n <= 128 && id[n]; ++n) {
        char c = id[n];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-')) return FALSE;
    }
    return n >= 1 && n <= 128;
}

/* Transport the original signed XML intact. Authorization belongs to the
 * server verifier; never turn its binary token into a login/password pair. */
CODE HRESULT WINAPI FivSerializeSignedExchange(const BYTE *xml,DWORD bytes,
    const char *id,char *json,DWORD capacity,DWORD *written) {
    DWORD used=0,shape;char *source=NULL;HRESULT hr=HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    if(written)*written=0;
    if(!json||!capacity||!written)return E_INVALIDARG;
    SecureZeroMemory(json,capacity);
    if(!xml||!bytes||bytes>12000||!validRequestId(id))return E_INVALIDARG;
    if(!MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,(const char*)xml,(int)bytes,NULL,0))return hr;
    shape=FivInspectNativeRequestShape(xml,bytes);
    if((shape&(1|8|32|1024|2048))!=(1|8|32|1024|2048)||shape&(2|4|16|128|256|512))return hr;
    source=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,bytes+1);if(!source)return E_OUTOFMEMORY;
    CopyMemory(source,xml,bytes);
    /* Reject embedded NUL rather than signing a prefix different from XML. */
    for(DWORD i=0;i<bytes;i++)if(!source[i])goto done;
    if(!put(json,capacity,&used,"{\"v\":1,\"op\":\"auth.exchange_tokens\",\"request_id\":")||
       !quoted(json,capacity,&used,id)||!put(json,capacity,&used,",\"request\":{\"signed_xml\":")||
       !quoted(json,capacity,&used,source)||!put(json,capacity,&used,"}}")){
       hr=HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);goto done;
    }
    *written=used;hr=S_OK;
done:
    SecureZeroMemory(source,bytes+1);HeapFree(GetProcessHeap(),0,source);
    if(FAILED(hr))SecureZeroMemory(json,capacity);
    return hr;
}
/* Returns TRUE only when the current element carries id="UserDAToken".
 * Any other attribute is ignored; a missing/different/multiple id fails. */
static CODE BOOL tokenIdIsUserDAToken(IXmlReader *reader) {
    HRESULT status;
    const WCHAR *name, *ns, *value;
    UINT count;
    BOOL found = FALSE;
    status = IXmlReader_MoveToFirstAttribute(reader);
    if (status == S_FALSE) return FALSE;
    if (FAILED(status)) return FALSE;
    do {
        if (FAILED(IXmlReader_GetLocalName(reader, &name, NULL)) ||
            FAILED(IXmlReader_GetNamespaceUri(reader, &ns, NULL))) return FALSE;
        if (same(name, L"id")) {
            if (found) return FALSE;
            if (FAILED(IXmlReader_GetValue(reader, &value, &count)) ||
                !same(value, L"UserDAToken")) return FALSE;
            found = TRUE;
        }
        status = IXmlReader_MoveToNextAttribute(reader);
        if (FAILED(status)) return FALSE;
    } while (status == S_OK);
    IXmlReader_MoveToElement(reader);
    return found;
}

__declspec(dllexport) CODE HRESULT WINAPI FivTranslateNativeRequestEx(
    const BYTE *xml, DWORD bytes, const char *request_id,
    char *json, DWORD capacity, DWORD *written,
    DWORD *kind, char *purposes, DWORD purposesCapacity, DWORD *purposeCount) {
    static const WCHAR soap[] = L"http://www.w3.org/2003/05/soap-envelope";
    static const WCHAR wsse[] = L"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd";
    static const WCHAR ppcrl[] = L"http://schemas.microsoft.com/Passport/SoapServices/PPCRL";
    IStream *stream = NULL;
    IXmlReader *reader = NULL;
    const WCHAR *name, *ns, *value;
    WCHAR username[255], password[129];
    WCHAR canonicalLogin[FIV_LOGIN_CANONICAL_CAPACITY];
    WCHAR *token = NULL, *purposeW = NULL;
    char *tokenUtf8 = NULL, *purposesUtf8 = NULL;
    DWORD field = 0, fieldDepth = 0;
    DWORD usedUser = 0, usedPassword = 0, fields = 0;
    DWORD tokenLen = 0, purposeCountLocal = 0, currentPurpose = 0;
    DWORD purposeLens[FIV_KEY_LIMIT];
    UINT depth, count, i;
    BOOL root = FALSE;
    BOOL headerSeen = FALSE, headerOpen = FALSE; DWORD headerDepth = 0;
    BOOL bodySeen = FALSE, bodyOpen = FALSE; DWORD bodyDepth = 0;
    BOOL securitySeen = FALSE, securityOpen = FALSE; DWORD securityDepth = 0;
    BOOL authTokenSeen = FALSE, authTokenOpen = FALSE; DWORD authTokenDepth = 0;
    BOOL keyTokenSeen = FALSE, keyTokenOpen = FALSE; DWORD keyTokenDepth = 0;
    BOOL keyReqSeen = FALSE, keyReqOpen = FALSE; DWORD keyReqDepth = 0;
    BOOL keyPurposesSeen = FALSE, keyPurposesOpen = FALSE; DWORD keyPurposesDepth = 0;
    BOOL keyPurposeOpen = FALSE; DWORD keyPurposeDepth = 0;
    /* Old auth parser ignored unknown elements/subtrees (Body RST, signed
     * Security extras, LoginOption, foreign BinarySecurityTokens, comments
     * and stray text outside credential fields). Restored for auth only:
     * ignored subtrees are skipped and recorded; a key-mode request with
     * any ignored/stray content is still rejected at the end. */
    DWORD ignoreDepth = 0;
    BOOL sawIgnored = FALSE;
    XmlNodeType node;
    HRESULT hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA), status;
    DWORD outKind = 0, outPurposeCount = 0;
    DWORD j;
    SecureZeroMemory(username, sizeof(username));
    SecureZeroMemory(password, sizeof(password));
    SecureZeroMemory(canonicalLogin, sizeof(canonicalLogin));
    SecureZeroMemory(purposeLens, sizeof(purposeLens));
    if (written) *written = 0;
    if (kind) *kind = 0;
    if (purposeCount) *purposeCount = 0;
    if (!json || !capacity || !written) return E_INVALIDARG;
    SecureZeroMemory(json, capacity);
    if (!xml || !bytes || bytes > 131071 || !request_id || !validRequestId(request_id)) {
        if (purposes && purposesCapacity) SecureZeroMemory(purposes, purposesCapacity);
        return E_INVALIDARG;
    }
    token = (WCHAR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, (FIV_TOKEN_WCHAR_MAX + 1) * sizeof(WCHAR));
    tokenUtf8 = (char *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, FIV_TOKEN_WCHAR_MAX + 1);
    purposeW = (WCHAR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, (DWORD)FIV_KEY_LIMIT * (FIV_PURPOSE_WCHAR_MAX + 1) * sizeof(WCHAR));
    purposesUtf8 = (char *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, (DWORD)FIV_KEY_LIMIT * (FIV_PURPOSE_MAX_BYTES + 1));
    if (!token || !tokenUtf8 || !purposeW || !purposesUtf8) { hr = E_OUTOFMEMORY; goto done; }
    stream = SHCreateMemStream(xml, bytes);
    if (!stream) { hr = E_OUTOFMEMORY; goto done; }
    status = CreateXmlReader(&readerId, (void **)&reader, NULL);
    if (FAILED(status)) { hr = status; goto done; }
    status = IXmlReader_SetProperty(reader, XmlReaderProperty_DtdProcessing, DtdProcessing_Prohibit);
    if (FAILED(status)) { hr = status; goto done; }
    status = IXmlReader_SetProperty(reader, XmlReaderProperty_XmlResolver, 0);
    if (FAILED(status)) { hr = status; goto done; }
    status = IXmlReader_SetProperty(reader, XmlReaderProperty_MaxElementDepth, 32);
    if (FAILED(status)) { hr = status; goto done; }
    status = IXmlReader_SetInput(reader, (IUnknown *)stream);
    if (FAILED(status)) { hr = status; goto done; }
    while ((status = IXmlReader_Read(reader, &node)) == S_OK) {
        if (FAILED(IXmlReader_GetDepth(reader, &depth))) goto done;
        if (node == XmlNodeType_Element) {
            if (FAILED(IXmlReader_GetLocalName(reader, &name, NULL)) ||
                FAILED(IXmlReader_GetNamespaceUri(reader, &ns, NULL))) goto done;
            if (ignoreDepth) {
                /* Inside an ignored subtree: skip; EndElement clears it. */
            } else if (!depth) {
                if (root || !same(name, L"Envelope") || !same(ns, soap)) goto done;
                root = TRUE;
            } else if (depth == 1 && same(name, L"Header") && same(ns, soap)) {
                if (headerSeen || bodySeen || IXmlReader_IsEmptyElement(reader)) goto done;
                headerSeen = TRUE; headerOpen = TRUE; headerDepth = depth;
            } else if (depth == 1 && same(name, L"Body") && same(ns, soap)) {
                if (!headerSeen || headerOpen || bodySeen) goto done;
                bodySeen = TRUE; bodyDepth = depth;
                bodyOpen = IXmlReader_IsEmptyElement(reader) ? FALSE : TRUE;
            } else if (depth == 1) {
                ignoreDepth = depth; sawIgnored = TRUE;
            } else if (depth == 2 && headerOpen && depth == headerDepth + 1) {
                if (same(name, L"Security") && same(ns, wsse)) {
                    if (securitySeen || IXmlReader_IsEmptyElement(reader)) goto done;
                    securitySeen = TRUE; securityOpen = TRUE; securityDepth = depth;
                } else { ignoreDepth = depth; sawIgnored = TRUE; }
            } else if (depth == 2 && bodyOpen && depth == bodyDepth + 1) {
                if (same(name, L"GetKeyDataRequest") && same(ns, ppcrl)) {
                    if (keyReqSeen || authTokenSeen || IXmlReader_IsEmptyElement(reader)) goto done;
                    keyReqSeen = TRUE; keyReqOpen = TRUE; keyReqDepth = depth;
                } else { ignoreDepth = depth; sawIgnored = TRUE; }
            } else if (depth == 2) {
                if (field || keyTokenOpen || keyPurposeOpen) goto done;
                ignoreDepth = depth; sawIgnored = TRUE;
            } else if (depth == 3 && securityOpen && depth == securityDepth + 1) {
                if (same(name, L"UsernameToken") && same(ns, wsse)) {
                    if (authTokenSeen || keyTokenSeen || IXmlReader_IsEmptyElement(reader)) goto done;
                    authTokenSeen = TRUE; authTokenOpen = TRUE; authTokenDepth = depth;
                } else if (same(name, L"BinarySecurityToken") && same(ns, wsse)) {
                    if (tokenIdIsUserDAToken(reader)) {
                        if (keyTokenSeen || authTokenSeen || IXmlReader_IsEmptyElement(reader)) goto done;
                        keyTokenSeen = TRUE; keyTokenOpen = TRUE; keyTokenDepth = depth;
                    } else { ignoreDepth = depth; sawIgnored = TRUE; }
                } else { ignoreDepth = depth; sawIgnored = TRUE; }
            } else if (depth == 3 && keyReqOpen && depth == keyReqDepth + 1) {
                if (same(name, L"KeyPurposes") && same(ns, ppcrl)) {
                    if (keyPurposesSeen || IXmlReader_IsEmptyElement(reader)) goto done;
                    keyPurposesSeen = TRUE; keyPurposesOpen = TRUE; keyPurposesDepth = depth;
                } else { ignoreDepth = depth; sawIgnored = TRUE; }
            } else if (depth == 3) {
                if (field || keyTokenOpen || keyPurposeOpen) goto done;
                ignoreDepth = depth; sawIgnored = TRUE;
            } else if (depth == 4 && authTokenOpen && depth == authTokenDepth + 1) {
                DWORD selected = same(name, L"Username") ? 1 : same(name, L"Password") ? 2 : 0;
                if (same(name, L"SingleUseCode")) { hr = E_NOTIMPL; goto done; }
                if (!selected) { ignoreDepth = depth; sawIgnored = TRUE; }
                else if (!same(ns, wsse) || (fields & selected) || IXmlReader_IsEmptyElement(reader)) goto done;
                else { fields |= selected; field = selected; fieldDepth = depth; }
            } else if (depth == 4 && keyPurposesOpen && depth == keyPurposesDepth + 1) {
                if (same(name, L"KeyPurpose") && same(ns, ppcrl)) {
                    if (IXmlReader_IsEmptyElement(reader)) goto done;
                    if (purposeCountLocal >= FIV_KEY_LIMIT) goto done;
                    currentPurpose = purposeCountLocal++;
                    purposeLens[currentPurpose] = 0;
                    keyPurposeOpen = TRUE; keyPurposeDepth = depth;
                } else { ignoreDepth = depth; sawIgnored = TRUE; }
            } else {
                if (field || keyTokenOpen || keyPurposeOpen) goto done;
                ignoreDepth = depth; sawIgnored = TRUE;
            }
        } else if (node == XmlNodeType_EndElement) {
            /* XmlLite reports EndElement at the depth after entering its
             * element (verified by debug_xml_reader.py on the test host). */
            if (ignoreDepth) {
                if (depth == ignoreDepth + 1) ignoreDepth = 0;
            } else {
            if (field && depth == fieldDepth + 1) field = 0;
            if (keyPurposeOpen && depth == keyPurposeDepth + 1) {
                DWORD len = purposeLens[currentPurpose];
                char *utf8 = purposesUtf8 + currentPurpose * (FIV_PURPOSE_MAX_BYTES + 1);
                WCHAR *wide = purposeW + currentPurpose * (FIV_PURPOSE_WCHAR_MAX + 1);
                int converted;
                if (!len) goto done;
                converted = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide, (int)len,
                    utf8, FIV_PURPOSE_MAX_BYTES + 1, NULL, NULL);
                if (!converted || converted > FIV_PURPOSE_MAX_BYTES) goto done;
                utf8[converted] = 0;
                for (i = 0; i < (DWORD)converted; ++i) {
                    BYTE c = (BYTE)utf8[i];
                    if (c < 32 || c == 127) goto done;
                }
                /* Only the verified Switch purpose is accepted, verbatim. */
                if (converted != 13) goto done;
                for (i = 0; i < 13; ++i) if (utf8[i] != "CredentialKey"[i]) goto done;
                for (j = 0; j < currentPurpose; ++j) {
                    char *prev = purposesUtf8 + j * (FIV_PURPOSE_MAX_BYTES + 1);
                    DWORD k = 0;
                    while (prev[k] && utf8[k] && prev[k] == utf8[k]) ++k;
                    if (!prev[k] && !utf8[k]) goto done; /* duplicate purpose */
                }
                keyPurposeOpen = FALSE;
            }
            if (authTokenOpen && depth == authTokenDepth + 1) authTokenOpen = FALSE;
            if (keyTokenOpen && depth == keyTokenDepth + 1) keyTokenOpen = FALSE;
            if (securityOpen && depth == securityDepth + 1) securityOpen = FALSE;
            if (keyReqOpen && depth == keyReqDepth + 1) keyReqOpen = FALSE;
            if (keyPurposesOpen && depth == keyPurposesDepth + 1) keyPurposesOpen = FALSE;
            if (headerOpen && depth == headerDepth + 1) headerOpen = FALSE;
            if (bodyOpen && depth == bodyDepth + 1) bodyOpen = FALSE;
            }
        } else if (ignoreDepth) {
            /* Text/comments inside an ignored subtree are skipped. */
        } else if (field && (node == XmlNodeType_Text || node == XmlNodeType_CDATA ||
                             node == XmlNodeType_Whitespace)) {
            DWORD *used = field == 1 ? &usedUser : &usedPassword;
            WCHAR *target = field == 1 ? username : password;
            DWORD maximum = field == 1 ? 254 : 128;
            if (FAILED(IXmlReader_GetValue(reader, &value, &count)) || count > maximum-*used) goto done;
            for (i = 0; i < count; ++i) target[(*used)++] = value[i];
            target[*used] = 0;
        } else if (keyTokenOpen && (node == XmlNodeType_Text || node == XmlNodeType_CDATA ||
                             node == XmlNodeType_Whitespace)) {
            if (FAILED(IXmlReader_GetValue(reader, &value, &count)) || count > FIV_TOKEN_WCHAR_MAX-tokenLen) goto done;
            for (i = 0; i < count; ++i) {
                WCHAR c = value[i];
                if (c <= 32 || c == 127 || c > 126) goto done;
                token[tokenLen++] = c;
            }
            token[tokenLen] = 0;
        } else if (keyPurposeOpen && (node == XmlNodeType_Text || node == XmlNodeType_CDATA ||
                             node == XmlNodeType_Whitespace)) {
            DWORD *used = &purposeLens[currentPurpose];
            WCHAR *target = purposeW + currentPurpose * (FIV_PURPOSE_WCHAR_MAX + 1);
            if (FAILED(IXmlReader_GetValue(reader, &value, &count)) || count > FIV_PURPOSE_WCHAR_MAX-*used) goto done;
            for (i = 0; i < count; ++i) target[(*used)++] = value[i];
            target[*used] = 0;
        } else if (node == XmlNodeType_DocumentType) {
            goto done;
        } else if (node == XmlNodeType_Comment || node == XmlNodeType_ProcessingInstruction) {
            /* Old auth parser rejected these only inside credential fields;
             * outside a leaf they are ignored for auth, but recorded so a
             * key-mode request carrying them is rejected below. */
            if (field || keyTokenOpen || keyPurposeOpen) goto done;
            sawIgnored = TRUE;
        } else if (node == XmlNodeType_Text || node == XmlNodeType_CDATA) {
            /* Stray text outside leaf fields: ignored for auth (old
             * behavior), recorded so key mode rejects it below. */
            if (FAILED(IXmlReader_GetValue(reader, &value, &count))) goto done;
            for (i = 0; i < count; ++i) {
                WCHAR c = value[i];
                if (c != L' ' && c != L'\t' && c != L'\r' && c != L'\n') { sawIgnored = TRUE; break; }
            }
        }
    }
    if (status != S_FALSE || !root) goto done;
    if (authTokenSeen && keyTokenSeen) goto done;
    if (authTokenSeen) {
        if (keyReqSeen || keyPurposesSeen || purposeCountLocal || keyTokenSeen) goto done;
        if (!headerSeen || headerOpen || securityOpen || authTokenOpen || field ||
            fields != 3 || !usedUser || !usedPassword) goto done;
        /* Reject usernames that are not owned FireFive accounts. Windows may
         * relay a session token or system value as the username on relogin
         * (notably after restart); sending that to the server produces
         * invalid_credentials and forces verification. Fail closed instead. */
        if (!fivCanonicalLogin(username, canonicalLogin)) {
            /* Gibberish relogin username: recall the real FireFive email.
             * Windows may relay a session token/system value instead of the
             * owned account name on relogin; sending it produces
             * invalid_credentials. Fail closed if nothing valid can be used. */
            WCHAR recalled[FIV_LOGIN_CANONICAL_CAPACITY];
            /* ETW 0x8a: shape (flags + length only) of the username Windows relayed. */
            FivTraceLoginShape(fivLoginShape(username));
            /* Prefer the connected account of the impersonated caller (right
             * user on multi-user PCs); fall back to the installer-recorded
             * FireFiveEmail. Either way it must pass fivCanonicalLogin. */
            BOOL recovered = FALSE;
            if (FivReadConnectedCallerAccount(recalled, FIV_LOGIN_CANONICAL_CAPACITY) &&
                fivCanonicalLogin(recalled, canonicalLogin)) recovered = TRUE;
            else if (read_msacc_email(recalled, FIV_LOGIN_CANONICAL_CAPACITY) &&
                fivCanonicalLogin(recalled, canonicalLogin)) recovered = TRUE;
            if (recovered) {
                /* recovered from caller account or FireFiveEmail */
            } else {
                hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                goto done;
            }
        }
        outKind = 1;
        hr = FivSerializeCredentials(canonicalLogin, password, request_id, json, capacity, written);
    } else if (keyTokenSeen) {
        DWORD used = 0, converted;
        if (sawIgnored) goto done; /* key requests remain strictly shaped */
        if (authTokenSeen || fields) goto done;
        if (!headerSeen || headerOpen || !securitySeen || securityOpen ||
            keyTokenOpen || !bodySeen || bodyOpen || !keyReqSeen || keyReqOpen ||
            !keyPurposesSeen || keyPurposesOpen || keyPurposeOpen) goto done;
        if (!tokenLen || tokenLen > FIV_TOKEN_WCHAR_MAX) goto done;
        if (!purposeCountLocal || purposeCountLocal > FIV_KEY_LIMIT) goto done;
        converted = (DWORD)WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, token, (int)tokenLen,
            tokenUtf8, FIV_TOKEN_WCHAR_MAX + 1, NULL, NULL);
        if (!converted || converted != tokenLen) goto done;
        tokenUtf8[converted] = 0;
        if (!put(json, capacity, &used, "{\"v\":1,\"op\":\"keys.user_data\",\"request_id\":") ||
            !quoted(json, capacity, &used, request_id) ||
            !put(json, capacity, &used, ",\"request\":{\"purposes\":[")) goto size;
        for (i = 0; i < purposeCountLocal; ++i) {
            if (i && !put(json, capacity, &used, ",")) goto size;
            if (!quoted(json, capacity, &used, purposesUtf8 + i * (FIV_PURPOSE_MAX_BYTES + 1))) goto size;
        }
        if (!put(json, capacity, &used, "],\"userdatoken\":") ||
            !quoted(json, capacity, &used, tokenUtf8) ||
            !put(json, capacity, &used, "}}")) goto size;
        *written = used;
        outKind = 4;
        outPurposeCount = purposeCountLocal;
        hr = S_OK;
        goto publish;
    size:
        hr = HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);
        goto done;
    publish:
        if (outKind == 4 && (purposes || purposeCount)) {
            DWORD need = outPurposeCount * (FIV_PURPOSE_MAX_BYTES + 1);
            if (!purposes || purposesCapacity < need) { hr = E_INVALIDARG; goto done; }
            for (i = 0; i < need; ++i) purposes[i] = purposesUtf8[i];
        }
    } else {
        goto done;
    }
    if (SUCCEEDED(hr)) {
        if (kind) *kind = outKind;
        if (purposeCount) *purposeCount = outPurposeCount;
    }
done:
    if (reader) IXmlReader_Release(reader);
    if (stream) IStream_Release(stream);
    SecureZeroMemory(username, sizeof(username));
    SecureZeroMemory(password, sizeof(password));
    SecureZeroMemory(canonicalLogin, sizeof(canonicalLogin));
    if (token) { SecureZeroMemory(token, (FIV_TOKEN_WCHAR_MAX + 1) * sizeof(WCHAR)); HeapFree(GetProcessHeap(), 0, token); }
    if (tokenUtf8) { SecureZeroMemory(tokenUtf8, FIV_TOKEN_WCHAR_MAX + 1); HeapFree(GetProcessHeap(), 0, tokenUtf8); }
    if (purposeW) { SecureZeroMemory(purposeW, (DWORD)FIV_KEY_LIMIT * (FIV_PURPOSE_WCHAR_MAX + 1) * sizeof(WCHAR)); HeapFree(GetProcessHeap(), 0, purposeW); }
    if (purposesUtf8) { SecureZeroMemory(purposesUtf8, (DWORD)FIV_KEY_LIMIT * (FIV_PURPOSE_MAX_BYTES + 1)); HeapFree(GetProcessHeap(), 0, purposesUtf8); }
    if (FAILED(hr)) {
        SecureZeroMemory(json, capacity); *written = 0;
        if (kind) *kind = 0;
        if (purposeCount) *purposeCount = 0;
        if (purposes && purposesCapacity) {
            DWORD i;
            for (i = 0; i < purposesCapacity; ++i) purposes[i] = 0;
        }
    }
    return hr;
}

__declspec(dllexport) CODE HRESULT WINAPI FivTranslateNativeRequest(
    const BYTE *xml, DWORD bytes, const char *request_id,
    char *json, DWORD capacity, DWORD *written) {
    return FivTranslateNativeRequestEx(xml, bytes, request_id, json, capacity, written,
        NULL, NULL, 0, NULL);
}

/* Extract a single explicitly supported AppliesTo address without interpreting
 * credentials, issuing tickets, or trusting arbitrary audience text. No string
 * or token content is logged. Native XML remains protected by XmlLite.
 * Absent AppliesTo means the legacy default; malformed/unknown is rejected. */
CODE HRESULT WINAPI FivExtractRequestedAudience(const BYTE *xml, DWORD bytes,
    char *audience, DWORD capacity) {
    static const WCHAR policy[] = L"http://schemas.xmlsoap.org/ws/2004/09/policy";
    static const WCHAR addressNs[] = L"http://www.w3.org/2005/08/addressing";
    static const char fallback[] = "http://Passport.NET/tb";
    IStream *stream=NULL;
    IXmlReader *reader=NULL;
    const WCHAR *name,*ns,*value;
    XmlNodeType node;
    UINT depth=0,count=0,i;
    DWORD len=0,appliesDepth=0,addressDepth=0;
    BOOL applies=FALSE,address=FALSE,foundApplies=FALSE,foundAddress=FALSE;
    HRESULT hr=HRESULT_FROM_WIN32(ERROR_INVALID_DATA),status;
    if(!audience||capacity<257)return E_INVALIDARG;
    SecureZeroMemory(audience,capacity);
    if(!xml||!bytes||bytes>131071)return E_INVALIDARG;
    stream=SHCreateMemStream(xml,bytes);
    if(!stream){hr=E_OUTOFMEMORY;goto done;}
    status=CreateXmlReader(&readerId,(void**)&reader,NULL);
    if(FAILED(status)){hr=status;goto done;}
    if(FAILED(IXmlReader_SetProperty(reader,XmlReaderProperty_DtdProcessing,DtdProcessing_Prohibit))||
       FAILED(IXmlReader_SetProperty(reader,XmlReaderProperty_XmlResolver,0))||
       FAILED(IXmlReader_SetProperty(reader,XmlReaderProperty_MaxElementDepth,16))||
       FAILED(IXmlReader_SetInput(reader,(IUnknown*)stream)))goto done;
    while((status=IXmlReader_Read(reader,&node))==S_OK){
        if(FAILED(IXmlReader_GetDepth(reader,&depth)))goto done;
        if(node==XmlNodeType_DocumentType)goto done;
        if(node==XmlNodeType_Element){
            if(FAILED(IXmlReader_GetLocalName(reader,&name,NULL))||
               FAILED(IXmlReader_GetNamespaceUri(reader,&ns,NULL)))goto done;
            if(same(name,L"AppliesTo")&&same(ns,policy)){
                if(foundApplies||IXmlReader_IsEmptyElement(reader))goto done;
                foundApplies=TRUE;applies=TRUE;appliesDepth=depth;
            }else if(applies && depth>appliesDepth &&
                     same(name,L"Address")&&same(ns,addressNs)){
                if(foundAddress||address||IXmlReader_IsEmptyElement(reader))goto done;
                address=TRUE;foundAddress=TRUE;addressDepth=depth;
            }
        }else if(node==XmlNodeType_EndElement){
            if(address&&depth==addressDepth+1)address=FALSE;
            if(applies&&depth==appliesDepth+1)applies=FALSE;
        }else if(address && (node==XmlNodeType_Text||node==XmlNodeType_CDATA||node==XmlNodeType_Whitespace)){
            if(FAILED(IXmlReader_GetValue(reader,&value,&count))||count>256-len)goto done;
            for(i=0;i<count;++i){
                WCHAR c=value[i];
                if(!((c>=L'a'&&c<=L'z')||(c>=L'A'&&c<=L'Z')||
                     (c>=L'0'&&c<=L'9')||c==L':'||c==L'/'||
                     c==L'.'||c==L'_'||c==L'-'))goto done;
                audience[len++]=(char)c;
            }
            audience[len]=0;
        }
    }
    if(status!=S_FALSE||address||(foundApplies&&!foundAddress)||
       (foundAddress&&!len))goto done;
    if(!foundApplies){
        for(i=0;fallback[i];++i) audience[i]=fallback[i];
        audience[i]=0;
    }
    /* A new audience requires a separate, genuine FireFive service contract;
     * no generic token may silently be relabeled as a Microsoft ticket. */
    {
        const char *a="api:calendar",*b="http://Passport.NET/tb";
        DWORD x=0,y=0;
        while(a[x]&&audience[x]==a[x])++x;
        while(b[y]&&audience[y]==b[y])++y;
        if(!(!a[x]&&!audience[x])&&!(!b[y]&&!audience[y])){
            hr=HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);goto done;
        }
    }
    hr=S_OK;
done:
    if(reader)IXmlReader_Release(reader);
    if(stream)IStream_Release(stream);
    if(FAILED(hr))SecureZeroMemory(audience,capacity);
    return hr;
}


/* Read-only classification of the genuine PPCRL SOAP device operations.
 * Never replaces Microsoft device-certificate enrollment with a false success.
 * Recognizes only a direct SOAP 1.2 Body request, not decoys in headers or
 * nested extensions. No credential contents are extracted or logged. */
CODE HRESULT WINAPI FivClassifyPpcrlDeviceRequest(const BYTE *xml,DWORD bytes,DWORD *operation) {
    static const WCHAR soap[]=L"http://www.w3.org/2003/05/soap-envelope";
    static const WCHAR ppcrl[]=L"http://schemas.microsoft.com/Passport/SoapServices/PPCRL";
    IStream *stream=NULL;
    IXmlReader *reader=NULL;
    XmlNodeType node;
    UINT depth;
    const WCHAR *name,*ns;
    HRESULT hr=HRESULT_FROM_WIN32(ERROR_INVALID_DATA),status;
    FivPpcrlScan scan={0,0,0,0,0};
    if(operation) *operation=0;
    if(!xml||!bytes||bytes>131071||!operation)return E_INVALIDARG;
    stream=SHCreateMemStream(xml,bytes);
    if(!stream){hr=E_OUTOFMEMORY;goto done;}
    status=CreateXmlReader(&readerId,(void **)&reader,NULL);
    if(FAILED(status)){hr=status;goto done;}
    if(FAILED(IXmlReader_SetProperty(reader,XmlReaderProperty_DtdProcessing,DtdProcessing_Prohibit))||
       FAILED(IXmlReader_SetProperty(reader,XmlReaderProperty_XmlResolver,0))||
       FAILED(IXmlReader_SetProperty(reader,XmlReaderProperty_MaxElementDepth,24))||
       FAILED(IXmlReader_SetInput(reader,(IUnknown *)stream)))goto done;
    while((status=IXmlReader_Read(reader,&node))==S_OK){
        unsigned tag=FIV_PPCRL_OTHER;
        if(FAILED(IXmlReader_GetDepth(reader,&depth)))goto done;
        if(node==XmlNodeType_DocumentType)goto done;
        if(node!=XmlNodeType_Element && node!=XmlNodeType_EndElement)continue;
        if(node==XmlNodeType_Element){
            if(FAILED(IXmlReader_GetLocalName(reader,&name,NULL))||
               FAILED(IXmlReader_GetNamespaceUri(reader,&ns,NULL)))goto done;
            if(same(ns,soap)){
                if(same(name,L"Envelope"))tag=FIV_PPCRL_ENVELOPE;
                else if(same(name,L"Header"))tag=FIV_PPCRL_HEADER;
                else if(same(name,L"Body"))tag=FIV_PPCRL_BODY;
            }else if(same(ns,ppcrl)){
                if(same(name,L"DeviceAssociateRequest"))tag=FIV_PPCRL_ASSOCIATE;
                else if(same(name,L"DeviceDisassociateRequest"))tag=FIV_PPCRL_DISASSOCIATE;
                else if(same(name,L"DeviceUpdatePropertiesRequest"))tag=FIV_PPCRL_UPDATE;
                else if(same(name,L"DeviceQueryPropertiesRequest"))tag=FIV_PPCRL_QUERY;
                else if(same(name,L"EnumerateDevicesRequest"))tag=FIV_PPCRL_ENUMERATE;
            }
        }
        if(!fivPpcrlPolicy(&scan,node==XmlNodeType_Element,depth,tag,
                           node==XmlNodeType_Element && IXmlReader_IsEmptyElement(reader)))goto done;
    }
    if(status==S_FALSE&&fivPpcrlPolicyDone(&scan)){
        *operation=scan.operation;hr=S_OK;
    }
done:
    if(reader) IXmlReader_Release(reader);
    if(stream) IStream_Release(stream);
    return hr;
}
