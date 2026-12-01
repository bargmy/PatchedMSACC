/* Local FIP -> native XML candidate. Never served by the FireFive server.
 * XML paths/namespace URIs come from the original DLL's parser initializers.
 * Native acceptance must still be tested in the target Windows 8.1 service.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "fiv_response.h"
#define CODE __attribute__((section(".fiv")))

/* CRT-free memcpy required for GUID copy under -Os (no implicit memcpy). */
void *memcpy(void *dst, const void *src, size_t n) {
    BYTE *d = (BYTE *)dst; const BYTE *s = (const BYTE *)src; SIZE_T i;
    for (i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}
/* Shape-only diagnostic: numeric booleans/lengths only, never values.
 * Distinguishes server-missing-metadata vs native-not-persisting. */
static CODE void profileTrace(BOOL hasAvatar, BOOL hasFirst, BOOL hasLast,
    DWORD avatarLen, DWORD firstLen, DWORD lastLen, BOOL hasPwid, HRESULT hr) {
    typedef ULONG (WINAPI *RegFn)(LPCGUID,PVOID,PVOID,PULONGLONG);
    typedef ULONG (WINAPI *WriteFn)(ULONGLONG,UCHAR,ULONGLONG,PCWSTR);
    typedef ULONG (WINAPI *UnregFn)(ULONGLONG);
    static const GUID prov={0x716487e1,0x6941,0x4dc7,{0xa6,0x3b,0x76,0xa0,0xb2,0xde,0x57,0x11}};
    static const WCHAR hex[]=L"0123456789abcdef";
    WCHAR text[128]; const WCHAR *tpl=L"FIV profile hr=0x00000000 avatar=0 avLen=000 first=0 fiLen=000 last=0 laLen=000 pwid=0";
    DWORD saved=GetLastError(), i=0, pos=0;
    HMODULE m;
    ULONGLONG h=0; RegFn reg; WriteFn wr; UnregFn un;
    for(i=0;tpl[i];++i) text[i]=tpl[i]; text[i]=0;
    text[i-1]='0'+(hasPwid?1:0);
    m=GetModuleHandleW(L"advapi32.dll");
    if(!m) goto done;
    reg=(RegFn)(void*)GetProcAddress(m,"EventRegister");
    wr=(WriteFn)(void*)GetProcAddress(m,"EventWriteString");
    un=(UnregFn)(void*)GetProcAddress(m,"EventUnregister");
    if(!reg||!wr||!un) goto done;
    for(i=0;i<8;++i) text[12+i]=hex[((DWORD)hr>>(28-i*4))&15];
    text[25]='0'+(hasAvatar?1:0);
    text[31]=hex[(avatarLen>>8)&15]; text[32]=hex[(avatarLen>>4)&15]; text[33]=hex[avatarLen&15];
    text[39]='0'+(hasFirst?1:0);
    text[45]=hex[(firstLen>>8)&15]; text[46]=hex[(firstLen>>4)&15]; text[47]=hex[firstLen&15];
    text[53]='0'+(hasLast?1:0);
    text[59]=hex[(lastLen>>8)&15]; text[60]=hex[(lastLen>>4)&15]; text[61]=hex[lastLen&15];
    (void)pos;
    if(!reg(&prov,NULL,NULL,&h)) { wr(h,2,1,text); un(h); }
done: SetLastError(saved);
}
static CODE DWORD bufLen(const char *s) { DWORD n=0; while(s&&s[n]) ++n; return n; }

typedef struct Writer { char *data; DWORD capacity, used; } Writer;
static CODE BOOL put(Writer *w, const char *s) {
    while (*s) {
        BYTE c=(BYTE)*s;
        if (c<32 && c!='\t' && c!='\n' && c!='\r') return FALSE;
        if (w->used+1 >= w->capacity) return FALSE;
        w->data[w->used++] = *s++;
    }
    w->data[w->used] = 0;
    return TRUE;
}
static CODE BOOL xmlText(Writer *w, const char *s) {
    while (*s) {
        char one[2] = {*s, 0};
        const char *piece = *s == '&' ? "&amp;" : *s == '<' ? "&lt;" :
                            *s == '>' ? "&gt;" : *s == '"' ? "&quot;" : one;
        if (!put(w, piece)) return FALSE;
        ++s;
    }
    return TRUE;
}
/* CID derivation: injective, casefold-safe encoding of the validated subject.
 * Pinned livessp.dll (bae745fb6a38aa253197e248fda734ac89fbdf629b508d9b721766313a188526),
 * SpPrepareCreateConnectedIdentity: the SAM validation-info CID byte length
 * at +0x24 must be < 0x80 (cmp dword [rcx+0x24],0x80 at RVA 0x3449d; the
 * >=0x80 branch logs logonapi.cxx line 3499 "Invalid CID stored in SAM."
 * and returns 0xC00000E5). The validated FireFive subject is 77 UTF-16 code
 * units (154 bytes), so the full subject cannot be the CID.
 * The validated subject is exactly "urn:firefive:" + 64 lowercase hex chars
 * (32 bytes). The CID emitted here is "firefive:" + RFC 4648 base32 of those
 * 32 bytes (lowercase, no padding, canonical zero pad bits) = 9 + 52 = 61
 * UTF-16 code units (122 bytes < 0x80), preserving all 256 bits injectively.
 * Native SID derivation (LsapConvertIdentityToSid, LUNA_CID_FORMAT) uppercases
 * the CID before hashing, so a case-sensitive encoding such as base64url
 * would NOT be injective after normalization; base32's alphabet (a-z, 2-7)
 * is mapped bijectively by uppercase (a-z -> A-Z, digits unchanged), so
 * distinct subjects yield distinct uppercased CIDs. Truncation (192 bits)
 * is deliberately NOT used: it could alias distinct subjects.
 * Legacy PUID retains the full subject. A profile-authorized native client
 * receives the immutable 64-bit alias as PUID; CID/SID stay unchanged.
 * Fail-closed: any subject not in the exact validated format
 * returns FALSE (whole XML is discarded by the caller). */
static CODE BOOL hexNibble(char c, BYTE *out) {
    if (c >= '0' && c <= '9') { *out = (BYTE)(c - '0'); return TRUE; }
    if (c >= 'a' && c <= 'f') { *out = (BYTE)(c - 'a' + 10); return TRUE; }
    return FALSE;
}
static CODE BOOL cidText(Writer *w, const char *subject) {
    static const char b32[] = "abcdefghijklmnopqrstuvwxyz234567";
    BYTE raw[32];
    char enc[52];
    DWORD i, n = 0;
    for (i = 0; i < 32; ++i) {
        BYTE hi, lo;
        if (!hexNibble(subject[13 + 2 * i], &hi) ||
            !hexNibble(subject[14 + 2 * i], &lo)) return FALSE;
        raw[i] = (BYTE)((hi << 4) | lo);
    }
    if (subject[77] != 0) return FALSE;
    for (i = 0; i < 6; ++i) {
        unsigned long long v = ((unsigned long long)raw[5 * i] << 32) |
            ((unsigned long long)raw[5 * i + 1] << 24) |
            ((unsigned long long)raw[5 * i + 2] << 16) |
            ((unsigned long long)raw[5 * i + 3] << 8) | raw[5 * i + 4];
        DWORD k;
        for (k = 0; k < 8; ++k) enc[n++] = b32[(v >> (35 - 5 * k)) & 31];
    }
    {
        DWORD v = ((DWORD)raw[30] << 8) | raw[31];
        enc[n++] = b32[(v >> 11) & 31];
        enc[n++] = b32[(v >> 6) & 31];
        enc[n++] = b32[(v >> 1) & 31];
        enc[n++] = b32[(v << 4) & 31];
    }
    if (n != 52 || !put(w, "firefive:")) return FALSE;
    for (i = 0; i < n; ++i) {
        char one[2];
        one[0] = enc[i];
        one[1] = 0;
        if (!put(w, one)) return FALSE;
    }
    return TRUE;
}
static CODE void decimal(char *out, WORD value, DWORD count) {
    while (count) { out[--count] = (char)('0'+value%10); value /= 10; }
}
static CODE BOOL timeText(const FILETIME *ft, char *out) {
    SYSTEMTIME st;
    if (!FileTimeToSystemTime(ft, &st) || st.wYear > 9999) return FALSE;
    decimal(out, st.wYear, 4); out[4]='-'; decimal(out+5, st.wMonth, 2); out[7]='-';
    decimal(out+8, st.wDay, 2); out[10]='T'; decimal(out+11, st.wHour, 2); out[13]=':';
    decimal(out+14, st.wMinute, 2); out[16]=':'; decimal(out+17, st.wSecond, 2); out[19]='.';
    decimal(out+20, st.wMilliseconds, 3); out[23]='Z'; out[24]=0;
    return TRUE;
}
static CODE void keyText(const BYTE *key, char *out) {
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    DWORD i, n=0;
    for (i=0; i<30; i+=3) {
        out[n++]=alphabet[key[i]>>2];
        out[n++]=alphabet[((key[i]&3)<<4)|(key[i+1]>>4)];
        out[n++]=alphabet[((key[i+1]&15)<<2)|(key[i+2]>>6)];
        out[n++]=alphabet[key[i+2]&63];
    }
    out[n++]=alphabet[key[30]>>2];
    out[n++]=alphabet[((key[30]&3)<<4)|(key[31]>>4)];
    out[n++]=alphabet[(key[31]&15)<<2];
    out[n++]='='; out[n]=0;
}

__declspec(dllexport) CODE HRESULT WINAPI FivMapResponseToNativeXml(
    const char *json, DWORD bytes, const char *expected_id, const char *audience,
    const FILETIME *now, char *xml, DWORD capacity, DWORD *written) {
    FIV_TOKEN_RESULT token;
    char created[25], expires[25], key[45];
    char subject[FIV_SUBJECT_CAPACITY];
    char nativePwid[17];
    char nativeSigninName[65];
    BOOL profileAccess=FALSE;
    char avatarUrl[FIV_AVATAR_URL_CAPACITY], firstName[FIV_NAME_MAX_BYTES+1], lastName[FIV_NAME_MAX_BYTES+1];
    Writer w;
    HRESULT hr;
    if (written) *written=0;
    if (!xml || !capacity || !written) return E_INVALIDARG;
    xml[0]=0;
    SecureZeroMemory(avatarUrl, sizeof(avatarUrl));
    SecureZeroMemory(firstName, sizeof(firstName));
    SecureZeroMemory(lastName, sizeof(lastName));
    hr=FivDecodeResponseWithIdentity(json, bytes, expected_id, audience, now, &token,
        subject, sizeof(subject), avatarUrl, sizeof(avatarUrl),
        firstName, sizeof(firstName), lastName, sizeof(lastName),nativePwid,sizeof(nativePwid),&profileAccess,xml,capacity,nativeSigninName,sizeof(nativeSigninName));
    if (FAILED(hr)) goto done;
    /* The opted-in server seals this envelope to the verified request's old
     * session key. Native CServiceRequest verifies its HMAC and decrypts it;
     * plaintext headers otherwise do not populate that class's identity data. */
    if(xml[0]){*written=bufLen(xml);hr=S_OK;goto done;}
    if (!timeText(now, created) || !timeText(&token.expires_at, expires)) {
        hr=HRESULT_FROM_WIN32(ERROR_INVALID_DATA); goto done;
    }
    keyText(token.session_key, key);
    w.data=xml; w.capacity=capacity; w.used=0;
    if (!put(&w, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<S:Envelope xmlns:S=\"http://www.w3.org/2003/05/soap-envelope\""
        " xmlns:wst=\"http://schemas.xmlsoap.org/ws/2005/02/trust\""
        " xmlns:wsp=\"http://schemas.xmlsoap.org/ws/2004/09/policy\""
        " xmlns:wsa=\"http://www.w3.org/2005/08/addressing\""
        " xmlns:wsse=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd\""
        " xmlns:wsu=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd\">"
        /* FivDecodeResponse has verified ok=true, correlation, token and expiry.
         * Serialize that successful request result explicitly: native setters
         * run only on S_OK; missing nodes return S_FALSE and retain failures. */
        "<S:Header><psf:pp xmlns:psf=\"http://schemas.microsoft.com/Passport/SoapServices/SOAPFault\">"
        "<psf:reqstatus>0x0</psf:reqstatus><psf:authstate>0x0</psf:authstate>"
        "<psf:authreq>0x0</psf:authreq>") ||
        /* ParsePassportHeaderIfPresent selects psf:returnToCaller directly;
         * GetIdentityProperty(ReturnToCaller) reads that dedicated field,
         * not the generic credProperties map. */
        (profileAccess && !put(&w,"<psf:returnToCaller>true</psf:returnToCaller>")) ||
        (subject[0] && (!put(&w, "<psf:PUID>") || !xmlText(&w, profileAccess?nativePwid:subject) ||
                       !put(&w, "</psf:PUID><psf:credProperties><psf:credProperty Name=\"CID\">") ||
                       !cidText(&w, subject) ||
                       !put(&w, "</psf:credProperty>") ||
                       (nativePwid[0] && (!put(&w,"<psf:credProperty Name=\"PWID\" ReturnToCaller=\"true\">") ||
                                         !xmlText(&w,nativePwid) || !put(&w,"</psf:credProperty>"))) ||
                       (nativeSigninName[0]&&(!put(&w,"<psf:credProperty Name=\"AuthMembername\">")||!xmlText(&w,nativeSigninName)||!put(&w,"</psf:credProperty>"))) ||
                       (firstName[0] && (!put(&w, "<psf:credProperty Name=\"FirstName\">") ||
                                         !xmlText(&w, firstName) ||
                                         !put(&w, "</psf:credProperty>"))) ||
                       (firstName[0] && (!put(&w, "<psf:credProperty Name=\"LastName\">") ||
                                         !xmlText(&w, lastName) ||
                                         !put(&w, "</psf:credProperty>"))) ||
                       (avatarUrl[0] && (!put(&w, "<psf:credProperty Name=\"UserTileUrl\">") ||
                                         !xmlText(&w, avatarUrl) ||
                                         !put(&w, "</psf:credProperty>"))) ||
                       (avatarUrl[0] && (!put(&w, "<psf:credProperty Name=\"UserTileURL\">") ||
                                         !xmlText(&w, avatarUrl) ||
                                         !put(&w, "</psf:credProperty>"))) ||
                       !put(&w, "</psf:credProperties>"))) ||
        !put(&w, "</psf:pp>"
        "</S:Header><S:Body><wst:RequestSecurityTokenResponse>"
        "<wst:TokenType>urn:passport:compact</wst:TokenType>"
        "<wsp:AppliesTo><wsa:EndpointReference><wsa:Address>") ||
        !xmlText(&w, token.audience) ||
        !put(&w, "</wsa:Address></wsa:EndpointReference></wsp:AppliesTo>"
             "<wst:Lifetime><wsu:Created>") || !put(&w, created) ||
        !put(&w, "</wsu:Created><wsu:Expires>") || !put(&w, expires) ||
        !put(&w, "</wsu:Expires></wst:Lifetime><wst:RequestedSecurityToken>"
             "<wsse:BinarySecurityToken wsu:Id=\"FivCompact0\">") ||
        !xmlText(&w, token.ticket) ||
        !put(&w, "</wsse:BinarySecurityToken></wst:RequestedSecurityToken>"
             "<wst:RequestedProofToken><wst:BinarySecret>") || !put(&w, key) ||
        !put(&w, "</wst:BinarySecret></wst:RequestedProofToken>"
             "</wst:RequestSecurityTokenResponse></S:Body></S:Envelope>")) {
        hr=HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER); goto done;
    }
    *written=w.used;
    hr=S_OK;
    profileTrace(avatarUrl[0]?TRUE:FALSE, firstName[0]?TRUE:FALSE, lastName[0]?TRUE:FALSE, bufLen(avatarUrl), bufLen(firstName), bufLen(lastName),nativePwid[0]?TRUE:FALSE,S_OK);
done:
    SecureZeroMemory(&token, sizeof(token));
    SecureZeroMemory(key, sizeof(key));
    SecureZeroMemory(subject, sizeof(subject));
    SecureZeroMemory(nativePwid,sizeof(nativePwid));
    SecureZeroMemory(nativeSigninName,sizeof(nativeSigninName));
    SecureZeroMemory(avatarUrl, sizeof(avatarUrl));
    SecureZeroMemory(firstName, sizeof(firstName));
    SecureZeroMemory(lastName, sizeof(lastName));
    if (FAILED(hr)) { SecureZeroMemory(xml, capacity); *written=0; }
    return hr;
}

/* A verified bootstrap response contains exactly Passport.NET/tb and ssl.live.com.
 * Decode the complete response independently for each expected audience, then
 * combine only XML produced by our writer, never unvalidated server XML. */
CODE HRESULT WINAPI FivMapBootstrapExchange(const char *json,DWORD bytes,const char *id,
    const FILETIME *now,char *xml,DWORD capacity,DWORD *written){
    char *first=NULL,*second=NULL;DWORD a=0,b=0;HRESULT hr=E_OUTOFMEMORY;
    const char *boundary="</S:Body></S:Envelope>";DWORD endSize=25;
    if(written)*written=0;
    if(!xml||!capacity||!written)return E_INVALIDARG;
    SecureZeroMemory(xml,capacity);
    first=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,131072);second=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,131072);
    if(!first||!second)goto done;
    hr=FivMapResponseToNativeXml(json,bytes,id,"exchange:http://Passport.NET/tb",now,first,131072,&a);if(FAILED(hr))goto done;
    hr=FivMapResponseToNativeXml(json,bytes,id,"exchange:ssl.live.com",now,second,131072,&b);if(FAILED(hr))goto done;
    /* Both expected audiences validated independently above. A sealed response
     * contains both tickets already; preserve its authenticated XML verbatim. */
    if(a==b&&a){DWORD n=0;while(n<a&&first[n]==second[n])n++;if(n==a){if(a>=capacity){hr=HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);goto done;}CopyMemory(xml,first,a+1);*written=a;hr=S_OK;goto done;}}
    /* Search only deterministic output from the validated writer. */
    DWORD body=0,tail=0;
    for(DWORD i=0;i+8<b;i++){const char *mark="<S:Body>";DWORD j=0;while(mark[j]&&second[i+j]==mark[j])j++;if(!mark[j]){body=i+8;break;}}
    while(boundary[tail])tail++;endSize=tail;
    if(!body||a<endSize||b<body+endSize){hr=HRESULT_FROM_WIN32(ERROR_INVALID_DATA);goto done;}
    for(DWORD j=0;j<endSize;j++)if(first[a-endSize+j]!=boundary[j]||second[b-endSize+j]!=boundary[j]){hr=HRESULT_FROM_WIN32(ERROR_INVALID_DATA);goto done;}
    DWORD extra=b-body-endSize;
    if(a+extra>=capacity){hr=HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);goto done;}
    CopyMemory(xml,first,a-endSize);CopyMemory(xml+a-endSize,second+body,extra);CopyMemory(xml+a-endSize+extra,boundary,endSize+1);
    /* Keep generated token IDs unique inside the combined document. */
    const char *tag="FivCompact0";
    for(DWORD i=a-endSize;i+11<a-endSize+extra;i++){DWORD j=0;while(tag[j]&&xml[i+j]==tag[j])j++;if(!tag[j])xml[i+10]='1';}
    *written=a+extra;hr=S_OK;
done:
    if(first){SecureZeroMemory(first,131072);HeapFree(GetProcessHeap(),0,first);}if(second){SecureZeroMemory(second,131072);HeapFree(GetProcessHeap(),0,second);}
    if(FAILED(hr)){SecureZeroMemory(xml,capacity);*written=0;}return hr;
}
