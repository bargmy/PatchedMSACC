#include "fiv_onlineid_cid_bridge.c"
#include <stdio.h>
#include <wchar.h>
#include <stdint.h>
typedef HRESULT (WINAPI *CreateString)(PCWSTR,UINT32,void **);
static CreateString create;
static RawString raw;
static DeleteString release;
static const WCHAR *next_alias;
static unsigned calls;
static void *expected_identity;
static HRESULT __attribute__((thiscall)) fakeGet(void *identity,const WCHAR *name,void **out,BOOL required){
    if(identity!=expected_identity||wcscmp(name,L"PWID")||required)return E_UNEXPECTED;
    calls++;return create(next_alias,(UINT32)wcslen(next_alias),out);
}
static HRESULT __cdecl builtin(void *user,void **out,HRESULT hr){return FireFiveSafeCidBridge(user,out,hr,raw,release,fakeGet);}
#ifdef _WIN64
static GetProperty wrappedGet;
static HRESULT originalStatus;
static unsigned raiseMode;
static HRESULT fakeWrapperGet(void *identity,const WCHAR *name,void **out,BOOL required){
    if(!wcscmp(name,L"CID")){if(raiseMode==1)RaiseException(0xe0420030,0,0,NULL);return originalStatus;}
    if(raiseMode==2)RaiseException(0xe0420030,0,0,NULL);
    return fakeGet(identity,name,out,required);
}
static HRESULT __cdecl wrapped(void *user,void **out,HRESULT hr){originalStatus=hr;return wrappedGet((BYTE *)user+USER_IDENTITY_OFFSET,L"CID",out,TRUE);}
#endif
int main(int argc,char **argv){
    HMODULE module=LoadLibraryW(L"combase.dll");BYTE user[256]={0};unsigned tests=0;
    const WCHAR *owned=L"firefive:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const WCHAR *inputs[]={owned,L"0000000000000011",L"other:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",L"firefive:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab"};
    const WCHAR *aliases[]={L"0000000000000001",L"0000000000000000",L"000000000000000A",L"00000000000000",L""};
    create=(CreateString)(void*)GetProcAddress(module,"WindowsCreateString");
    raw=(RawString)(void*)GetProcAddress(module,"WindowsGetStringRawBuffer");
    release=(DeleteString)(void*)GetProcAddress(module,"WindowsDeleteString");
    if(!create||!raw||!release)return 1;
    HRESULT (__cdecl *invoke)(void *,void **,HRESULT)=builtin;
#ifndef _WIN64
    if(argc==2){
        FILE *file=fopen(argv[1],"rb");long bytes;BYTE *disk,*image,*wrapper;
        IMAGE_NT_HEADERS32 *pe;IMAGE_SECTION_HEADER *section;
        if(!file)return 10;fseek(file,0,SEEK_END);bytes=ftell(file);rewind(file);
        if(bytes<4096||bytes>4000000)return 11;
        disk=malloc((size_t)bytes);if(!disk||fread(disk,1,(size_t)bytes,file)!=(size_t)bytes)return 12;fclose(file);
        pe=(IMAGE_NT_HEADERS32 *)(disk+((IMAGE_DOS_HEADER *)disk)->e_lfanew);
        if(pe->Signature!=IMAGE_NT_SIGNATURE||pe->FileHeader.Machine!=IMAGE_FILE_MACHINE_I386)return 13;
        image=VirtualAlloc(NULL,pe->OptionalHeader.SizeOfImage,MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READWRITE);
        if(!image)return 14;
        memcpy(image,disk,pe->OptionalHeader.SizeOfHeaders);section=IMAGE_FIRST_SECTION(pe);
        for(unsigned n=0;n<pe->FileHeader.NumberOfSections;n++)memcpy(image+section[n].VirtualAddress,disk+section[n].PointerToRawData,section[n].SizeOfRawData);
        free(disk);
        /* Synthetic identity callback and genuine Windows HSTRING APIs. No
         * original auth/account methods are called by this isolated image. */
        image[0x32598]=0xe9;*(DWORD *)(image+0x32599)=(DWORD)((uintptr_t)fakeGet-(uintptr_t)(image+0x3259d));
        *(RawString *)(image+0x87254)=raw;*(DeleteString *)(image+0x8725c)=release;
        image[0x64a69]=0xc3;
        wrapper=VirtualAlloc(NULL,4096,MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READWRITE);
        if(!wrapper)return 15;
        {const BYTE code[]={0x55,0x89,0xe5,0x83,0xec,0x40,0x8b,0x45,0x10,0xe8,0,0,0,0,0x8b,0x45,0xec,0xc9,0xc3};memcpy(wrapper,code,sizeof(code));}
        *(DWORD *)(wrapper+10)=(DWORD)((uintptr_t)(image+0x96000)-(uintptr_t)(wrapper+14));
        FlushInstructionCache(GetCurrentProcess(),NULL,0);invoke=(void *)wrapper;
    }
#else
    if(argc==2){
        FILE *file=fopen(argv[1],"rb");long bytes;BYTE *disk,*image;
        IMAGE_NT_HEADERS64 *pe;IMAGE_SECTION_HEADER *section;
        if(!file)return 10;fseek(file,0,SEEK_END);bytes=ftell(file);rewind(file);
        if(bytes<4096||bytes>4000000)return 11;
        disk=malloc((size_t)bytes);if(!disk||fread(disk,1,(size_t)bytes,file)!=(size_t)bytes)return 12;fclose(file);
        pe=(IMAGE_NT_HEADERS64 *)(disk+((IMAGE_DOS_HEADER *)disk)->e_lfanew);
        if(pe->Signature!=IMAGE_NT_SIGNATURE||pe->FileHeader.Machine!=IMAGE_FILE_MACHINE_AMD64)return 13;
        image=VirtualAlloc(NULL,pe->OptionalHeader.SizeOfImage,MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READWRITE);if(!image)return 14;
        memcpy(image,disk,pe->OptionalHeader.SizeOfHeaders);section=IMAGE_FIRST_SECTION(pe);
        for(unsigned n=0;n<pe->FileHeader.NumberOfSections;n++)memcpy(image+section[n].VirtualAddress,disk+section[n].PointerToRawData,section[n].SizeOfRawData);
        DWORD table=pe->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress,count=pe->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size/sizeof(RUNTIME_FUNCTION);
        free(disk);
        image[0x301f0]=0x48;image[0x301f1]=0xb8;*(uintptr_t *)(image+0x301f2)=(uintptr_t)fakeWrapperGet;image[0x301fa]=0xff;image[0x301fb]=0xe0;
        *(RawString *)(image+0xb54f0)=raw;*(DeleteString *)(image+0xb54d8)=release;
        if(!RtlAddFunctionTable((RUNTIME_FUNCTION *)(image+table),count,(DWORD64)(uintptr_t)image))return 16;
        DWORD64 foundBase=0;
        if(!RtlLookupFunctionEntry((DWORD64)(uintptr_t)(image+0xbc010),&foundBase,NULL)||foundBase!=(DWORD64)(uintptr_t)image)return 17;
        wrappedGet=(GetProperty)(void *)(image+0xbc000);invoke=wrapped;FlushInstructionCache(GetCurrentProcess(),NULL,0);
    }
#endif
    expected_identity=user+USER_IDENTITY_OFFSET;
    for(unsigned a=0;a<4;a++)for(unsigned b=0;b<5;b++)for(unsigned allowed=0;allowed<2;allowed++)for(unsigned failed=0;failed<2;failed++){
        void *value=NULL,*original;HRESULT status=failed?E_ACCESSDENIED:S_OK,result;
        unsigned before=calls;UINT32 length;const WCHAR *actual;BOOL replace=a==0&&b==0&&allowed&&!failed;
        user[USER_PERMISSION_OFFSET]=(BYTE)allowed;next_alias=aliases[b];
        if(FAILED(create(inputs[a],(UINT32)wcslen(inputs[a]),&value)))return 2;
        original=value;
        result=invoke(user,&value,status);
        if(result!=status)return 3;
        actual=raw(value,&length);
        if(wcscmp(actual,replace?aliases[b]:inputs[a]))return 4;
        if(!replace&&value!=original)return 5;
        if((calls!=before)!=(a==0&&allowed&&!failed))return 6;
        release(value);tests++;
    }
    printf("PASS %u native HSTRING cases: owned CID adaptation, permission/error preservation, non-owned IDs, malformed aliases, ownership cleanup\n",tests);
#ifdef _WIN64
    if(wrappedGet){
        for(raiseMode=1;raiseMode<=2;raiseMode++){
            void *value=NULL;BOOL caught=FALSE;user[USER_PERMISSION_OFFSET]=1;next_alias=L"0000000000000001";
            if(FAILED(create(owned,(UINT32)wcslen(owned),&value)))return 18;
            __try{invoke(user,&value,S_OK);}
            __except(GetExceptionCode()==0xe0420030?EXCEPTION_EXECUTE_HANDLER:EXCEPTION_CONTINUE_SEARCH){caught=TRUE;}
            release(value);if(!caught)return 19;
        }
        printf("PASS Win64 unwind through original-getter callback and relocated helper; both native exceptions preserved\n");
    }
#endif
    return 0;
}
