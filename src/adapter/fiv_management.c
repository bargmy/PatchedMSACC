/* Recovered management XML -> FIP translation. No enrollment success is
 * fabricated. Device PUID/password values come from the native serializer.
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objidl.h>
#include <xmllite.h>
#include <shlwapi.h>
#ifdef _WIN64
#include <wincred.h>
#include <ncrypt.h>
BOOL WINAPI FivReadConnectedCallerAccount(WCHAR *,DWORD);
BOOL FivHashEnrollmentBytes(const BYTE *,DWORD,BYTE [32]);
BOOL FivSignDeviceChallenge(NCRYPT_KEY_HANDLE,const BYTE *,DWORD,BYTE [91],BYTE [64]);
#endif
#define CODE __attribute__((section(".fiv")))
static const GUID readerId={0x7279fc81,0x709d,0x4095,{0xb6,0x3d,0x69,0xfe,0x4b,0x0d,0x90,0x30}};
static CODE BOOL same(const WCHAR *a,const WCHAR *b) {
    while(*a && *a==*b) { ++a;++b; } return *a==*b;
}
static CODE BOOL put(char *out,DWORD cap,DWORD *used,const char *s) {
    while(*s) { if(*used+1>=cap)return FALSE;out[(*used)++]=*s++; }out[*used]=0;return TRUE;
}
static CODE BOOL quoted(char *out,DWORD cap,DWORD *used,const WCHAR *value) {
    char utf8[2049];DWORD i;BOOL ok=FALSE;
    static const char hex[]="0123456789abcdef";
    if(!WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,value,-1,utf8,sizeof(utf8),NULL,NULL))return FALSE;
    if(!put(out,cap,used,"\""))goto done;
    for(i=0;utf8[i];++i) {
        BYTE c=(BYTE)utf8[i];char piece[7];
        if(c=='"'||c=='\\'){piece[0]='\\';piece[1]=(char)c;piece[2]=0;}
        else if(c<32){piece[0]='\\';piece[1]='u';piece[2]='0';piece[3]='0';piece[4]=hex[c>>4];piece[5]=hex[c&15];piece[6]=0;}
        else {piece[0]=(char)c;piece[1]=0;}
        if(!put(out,cap,used,piece))goto done;
    }
    ok=put(out,cap,used,"\"");
done:SecureZeroMemory(utf8,sizeof(utf8));return ok;
}

#ifdef _WIN64
/* Read only the selected caller's FireFive enrollment entry. Never read a
 * Windows sign-in credential or an entry from the service account. */
static CODE HRESULT append_registration(char *out,DWORD cap,DWORD *used,const WCHAR *name,const WCHAR *password) {
    static const char domain[]="FireFive device enrollment v1\n";
    static const char suffix[]="\nFireFive device registration v1\n";
    static const char hex[]="0123456789abcdef";
    static const char b64[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    static const WCHAR prefix[]=L"FireFive.DeviceEnrollment.v1/";
    WCHAR account[96],target[128];
    CREDENTIALW *grant=NULL;
    NCRYPT_PROV_HANDLE provider=0;
    NCRYPT_KEY_HANDLE key=0;
    char *pair=NULL, message[256],id[44],encoded[87];
    BYTE digest[32]={0},spki[91]={0},sig[64]={0};
    DWORD n=0,j=0,size=0,parts=0,bits=0,value=0;
    HRESULT hr=E_ACCESSDENIED;
    if(!FivReadConnectedCallerAccount(account,ARRAYSIZE(account)))return S_FALSE;
    for(;prefix[n];++n)target[n]=prefix[n];
    for(j=0;account[j];++j){WCHAR c=account[j];target[n+j]=c>=L'A'&&c<=L'Z'?c+32:c;}
    target[n+j]=0;
    if(!CredReadW(target,CRED_TYPE_GENERIC,0,&grant))return GetLastError()==ERROR_NOT_FOUND?S_FALSE:E_ACCESSDENIED;
    n=grant->CredentialBlobSize;
    const BYTE *src=grant->CredentialBlob;
    j=sizeof(domain)-1;
    if(!src||n<j+1+1+64+1+43||n>j+16+1+64+1+43)goto done;
    for(DWORD i=0;i<j;++i)if(src[i]!=(BYTE)domain[i])goto done;
    if(src[j]<'1'||src[j]>'9')goto done;
    while(j<n&&src[j]>='0'&&src[j]<='9')++j;
    if(j>=n||src[j++]!='\n'||n-j!=64+1+43)goto done;
    for(DWORD i=0;i<64;++i){BYTE c=src[j++];if(!((c>='a'&&c<='f')||(c>='0'&&c<='9')))goto done;}
    if(src[j++]!='\n')goto done;
    for(DWORD i=0;i<43;++i){BYTE c=src[j+i];if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='-'||c=='_'))goto done;id[i]=(char)c;}
    id[43]=0;
    pair=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,4096);if(!pair){hr=E_OUTOFMEMORY;goto done;}
    if(!put(pair,4096,&size,"[")||!quoted(pair,4096,&size,name)||!put(pair,4096,&size,",")||
       !quoted(pair,4096,&size,password)||!put(pair,4096,&size,"]")||!FivHashEnrollmentBytes((BYTE *)pair,size,digest))goto done;
    for(DWORD i=0;i<n;++i)message[i]=(char)src[i];
    for(DWORD i=0;i<sizeof(suffix)-1;++i)message[n++]=suffix[i];
    for(DWORD i=0;i<32;++i){message[n++]=hex[digest[i]>>4];message[n++]=hex[digest[i]&15];}
    if(NCryptOpenStorageProvider(&provider,MS_KEY_STORAGE_PROVIDER,0)!=ERROR_SUCCESS||
       NCryptOpenKey(provider,&key,target,0,NCRYPT_SILENT_FLAG)!=ERROR_SUCCESS||
       !FivSignDeviceChallenge(key,(BYTE *)message,n,spki,sig))goto done;
    for(DWORD i=0;i<64;++i){value=(value<<8)|sig[i];bits+=8;while(bits>=6){bits-=6;encoded[parts++]=b64[(value>>bits)&63];}}
    if(bits)encoded[parts++]=b64[(value<<(6-bits))&63];
    encoded[parts]=0;
    if(!put(out,cap,used,",\"account\":")||!quoted(out,cap,used,account)||!put(out,cap,used,",\"challenge_id\":\"")||
       !put(out,cap,used,id)||!put(out,cap,used,"\",\"signature\":\"")||!put(out,cap,used,encoded)||!put(out,cap,used,"\"")){
        hr=HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);goto done;
    }
    hr=S_OK;
done:
    if(key)NCryptFreeObject(key);
    if(provider)NCryptFreeObject(provider);
    if(grant)CredFree(grant);
    if(pair){SecureZeroMemory(pair,4096);HeapFree(GetProcessHeap(),0,pair);}
    SecureZeroMemory(digest,sizeof(digest));SecureZeroMemory(message,sizeof(message));
    SecureZeroMemory(sig,sizeof(sig));SecureZeroMemory(encoded,sizeof(encoded));
    return hr;
}
#endif

__declspec(dllexport) CODE HRESULT WINAPI FivTranslateManagementRequest(const BYTE *xml,DWORD bytes,
    const char *id,char *output,DWORD capacity,DWORD *written,DWORD *operation) {
    IStream *stream=NULL;IXmlReader *reader=NULL;XmlNodeType node;
    WCHAR values[3][513];DWORD lengths[3]={0,0,0},field=0,mask=0,kind=0,used=0,i;
    BOOL auth=FALSE,authSeen=FALSE,clientSeen=FALSE;
    UINT depth,n;const WCHAR *name,*ns,*text;HRESULT hr=HRESULT_FROM_WIN32(ERROR_INVALID_DATA),status;
    SecureZeroMemory(values,sizeof(values));
    if(written)*written=0;if(operation)*operation=0;
    if(!output||!capacity||!written||!operation)return E_INVALIDARG;
    SecureZeroMemory(output,capacity);
    if(!xml||!bytes||bytes>131071||!id)return E_INVALIDARG;
    for(i=0;i<=128&&id[i];++i)if(!((id[i]>='a'&&id[i]<='z')||(id[i]>='A'&&id[i]<='Z')||(id[i]>='0'&&id[i]<='9')||id[i]=='-'||id[i]=='_'))return E_INVALIDARG;
    if(!i||i>128)return E_INVALIDARG;
    stream=SHCreateMemStream(xml,bytes);if(!stream){hr=E_OUTOFMEMORY;goto done;}
    status=CreateXmlReader(&readerId,(void **)&reader,NULL);if(FAILED(status)){hr=status;goto done;}
    if(FAILED(IXmlReader_SetProperty(reader,XmlReaderProperty_DtdProcessing,DtdProcessing_Prohibit))||
       FAILED(IXmlReader_SetProperty(reader,XmlReaderProperty_XmlResolver,0))||
       FAILED(IXmlReader_SetProperty(reader,XmlReaderProperty_MaxElementDepth,8))||
       FAILED(IXmlReader_SetInput(reader,(IUnknown *)stream)))goto done;
    while((status=IXmlReader_Read(reader,&node))==S_OK) {
        if(FAILED(IXmlReader_GetDepth(reader,&depth)))goto done;
        if(node==XmlNodeType_Element) {
            if(FAILED(IXmlReader_GetLocalName(reader,&name,NULL))||FAILED(IXmlReader_GetNamespaceUri(reader,&ns,NULL))||*ns)goto done;
            if(!depth) {
                if(kind)goto done;
                kind=same(name,L"DeviceAddRequest")?1:same(name,L"DeviceCloseRequest")?2:same(name,L"DeviceUpdateRequest")?3:0;
                if(!kind||IXmlReader_IsEmptyElement(reader))goto done;
            }else if(depth==1&&same(name,L"ClientInfo")) {
                if(clientSeen||!IXmlReader_IsEmptyElement(reader))goto done;clientSeen=TRUE;
            }else if(depth==1&&same(name,L"Authentication")) {
                if(authSeen||IXmlReader_IsEmptyElement(reader))goto done;auth=TRUE;authSeen=TRUE;
            }else if(depth==2&&auth&&!field) {
                DWORD f=same(name,L"Membername")?1:same(name,L"Puid")?1:same(name,L"Password")?2:same(name,L"NewPassword")?3:0;
                if(!f||(mask&(1u<<(f-1)))||IXmlReader_IsEmptyElement(reader))goto done;
                if(f==1&&!same(name,kind==1?L"Membername":L"Puid"))goto done;
                if(f==3&&kind!=3)goto done;
                mask|=1u<<(f-1);field=f;
            }else goto done;
        }else if(node==XmlNodeType_EndElement) {
            if(field&&depth==3)field=0;
            if(auth&&depth==2)auth=FALSE;
        }else if(field&&(node==XmlNodeType_Text||node==XmlNodeType_CDATA||node==XmlNodeType_Whitespace)) {
            DWORD f=field-1,max=f==0?256:128;
            if(FAILED(IXmlReader_GetValue(reader,&text,&n))||n>max-lengths[f])goto done;
            for(i=0;i<n;++i)values[f][lengths[f]++]=text[i];values[f][lengths[f]]=0;
        }else if(node==XmlNodeType_DocumentType||(field&&(node==XmlNodeType_Comment||node==XmlNodeType_ProcessingInstruction)))goto done;
    }
    if(status!=S_FALSE||!kind||!clientSeen||!authSeen||auth||field||(mask&3)!=3||!lengths[0]||!lengths[1])goto done;
    if(!put(output,capacity,&used,"{\"v\":1,\"op\":\"")||
       !put(output,capacity,&used,kind==1?"credential.add":kind==2?"device.delete":"device.update")||
       !put(output,capacity,&used,"\",\"request_id\":\"")||!put(output,capacity,&used,id)||
       !put(output,capacity,&used,kind==1?"\",\"request\":{\"membername\":":"\",\"request\":{\"puid\":")||
       !quoted(output,capacity,&used,values[0])||!put(output,capacity,&used,",\"password\":")||
       !quoted(output,capacity,&used,values[1])){hr=HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);goto done;}
    if(mask&4)if(!put(output,capacity,&used,",\"new_password\":")||!quoted(output,capacity,&used,values[2])){hr=HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);goto done;}
#ifdef _WIN64
    if(kind==1){HRESULT registration=append_registration(output,capacity,&used,values[0],values[1]);if(FAILED(registration)){hr=registration;goto done;}}
#endif
    if(!put(output,capacity,&used,"}}")){hr=HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);goto done;}
    *written=used;*operation=kind;hr=S_OK;
done:
    if(reader)IXmlReader_Release(reader);if(stream)IStream_Release(stream);
    SecureZeroMemory(values,sizeof(values));
    if(FAILED(hr)){SecureZeroMemory(output,capacity);*written=0;*operation=0;}return hr;
}
