#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "fiv_keys.h"
#define CODE __attribute__((section(".fiv")))
static CODE BOOL put(char *out,DWORD cap,DWORD *n,const char *text) {
    while(*text){if(*n+1>=cap)return FALSE;out[(*n)++]=*text++;}out[*n]=0;return TRUE;
}
static CODE BOOL escaped(char *out,DWORD cap,DWORD *n,const char *text) {
    while(*text) {
        BYTE c=(BYTE)*text;char one[2]={*text,0};
        if(c<32||c==127)return FALSE;
        if(!put(out,cap,n,c=='&'?"&amp;":c=='<'?"&lt;":c=='>'?"&gt;":c=='\"'?"&quot;":c=='\''?"&apos;":one))return FALSE;
        ++text;
    }return TRUE;
}
__declspec(dllexport) CODE HRESULT WINAPI FivMapKeyDataResponse(const char *json,DWORD bytes,
    const char *request_id,const char *const *purposes,DWORD count,char *xml,DWORD capacity,DWORD *written) {
    FIV_KEY_DATA *data;DWORD i,used=0;HRESULT hr;
    if(written)*written=0;if(!xml||!capacity||!written)return E_INVALIDARG;
    SecureZeroMemory(xml,capacity);
    data=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,sizeof(*data));if(!data)return E_OUTOFMEMORY;
    hr=FivDecodeKeyDataResponse(json,bytes,request_id,purposes,count,data);if(FAILED(hr))goto done;
    if(!put(xml,capacity,&used,"<S:Envelope xmlns:S=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:ps=\"http://schemas.microsoft.com/Passport/SoapServices/PPCRL\"><S:Body><ps:GetKeyDataResponse><ps:KeyPurposes>"))goto size;
    for(i=0;i<data->count;++i) {
        FIV_KEY_RECORD *record=&data->records[i];
        if(!put(xml,capacity,&used,"<ps:KeyPurpose name=\"")||!escaped(xml,capacity,&used,record->purpose)||
           !put(xml,capacity,&used,"\"><ps:KeyData><ps:Property name=\"KeyMaterial\">")||
           !escaped(xml,capacity,&used,record->material)||
           !put(xml,capacity,&used,"</ps:Property><ps:Property name=\"TimeStamp\">")||
           !escaped(xml,capacity,&used,record->version)||
           !put(xml,capacity,&used,"</ps:Property></ps:KeyData></ps:KeyPurpose>"))goto size;
    }
    if(!put(xml,capacity,&used,"</ps:KeyPurposes></ps:GetKeyDataResponse></S:Body></S:Envelope>"))goto size;
    *written=used;hr=S_OK;goto done;
size:hr=HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);
done:
    SecureZeroMemory(data,sizeof(*data));HeapFree(GetProcessHeap(),0,data);
    if(FAILED(hr)){SecureZeroMemory(xml,capacity);*written=0;}return hr;
}
