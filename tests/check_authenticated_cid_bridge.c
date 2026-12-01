#include "fiv_onlineid_cid_bridge.c"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <stddef.h>
typedef struct {void *manager;int length,capacity,refs;
#ifdef _WIN64
int padding;
#endif
WCHAR text[128];} TestString;
_Static_assert(offsetof(TestString,text)==NATIVE_STRING_HEADER_SIZE,"native string layout");
static TestString originalString,aliasString,emptyString;
static BYTE originalFound,aliasFound;
static unsigned releases,lookups;
static void *expectedProperties;
static void initText(TestString *s,const WCHAR *value){memset(s,0,sizeof(*s));s->length=(int)wcslen(value);s->capacity=127;s->refs=1;wcscpy(s->text,value);}
static void *__attribute__((thiscall)) nativeInit(void *out){*(void **)out=emptyString.text;return out;}
static void __attribute__((thiscall)) nativeRelease(void *data){if(data!=&originalString&&data!=&aliasString&&data!=&emptyString)abort();releases++;}
#ifdef _WIN64
#define LOOKUP_CC WINAPI
#else
#define LOOKUP_CC __attribute__((fastcall))
#endif
static BYTE LOOKUP_CC nativeLookup(const void *props,const WCHAR *name,void *out){
 if(props!=expectedProperties)abort();
 if(!wcscmp(name,L"CID")){*(void **)out=originalString.text;return originalFound;}
 if(wcscmp(name,L"PUID"))abort();lookups++;
 if(aliasFound)*(void **)out=aliasString.text;
 return aliasFound;
}
static BYTE LOOKUP_CC builtin(const void *props,const WCHAR *name,void *out){BYTE ok=nativeLookup(props,name,out);return (BYTE)FireFiveAuthenticatedCidBridge(props,out,ok,nativeLookup,nativeInit,nativeRelease);}
static void patchJump(BYTE *at,void *destination){
#ifdef _WIN64
 at[0]=0x48;at[1]=0xb8;memcpy(at+2,&destination,8);at[10]=0xff;at[11]=0xe0;
#else
 at[0]=0xe9;*(DWORD *)(at+1)=(DWORD)((BYTE *)destination-(at+5));
#endif
}
int main(int argc,char **argv){
 LookupStoredProperty invoke=builtin;BYTE *image=NULL;
 if(argc==2){
  FILE *f=fopen(argv[1],"rb");if(!f)return 10;fseek(f,0,SEEK_END);long size=ftell(f);rewind(f);
  BYTE *disk=malloc((size_t)size);if(!disk||fread(disk,1,(size_t)size,f)!=(size_t)size)return 11;fclose(f);
  IMAGE_NT_HEADERS *pe=(void *)(disk+((IMAGE_DOS_HEADER *)disk)->e_lfanew);
#ifdef _WIN64
  if(pe->FileHeader.Machine!=IMAGE_FILE_MACHINE_AMD64)return 12;
#else
  if(pe->FileHeader.Machine!=IMAGE_FILE_MACHINE_I386)return 12;
#endif
  image=VirtualAlloc(NULL,pe->OptionalHeader.SizeOfImage,MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READWRITE);if(!image)return 13;
  memcpy(image,disk,pe->OptionalHeader.SizeOfHeaders);IMAGE_SECTION_HEADER *section=IMAGE_FIRST_SECTION(pe);DWORD bridge=0;
  for(unsigned n=0;n<pe->FileHeader.NumberOfSections;n++){memcpy(image+section[n].VirtualAddress,disk+section[n].PointerToRawData,section[n].SizeOfRawData);if(!memcmp(section[n].Name,".ffcid",6))bridge=section[n].VirtualAddress;}
  free(disk);if(!bridge)return 14;
#ifdef _WIN64
  patchJump(image+0x80918,(void *)nativeLookup);patchJump(image+0x4a274,(void *)nativeInit);patchJump(image+0x3fa90,(void *)nativeRelease);
#else
  patchJump(image+0x68442,(void *)nativeLookup);patchJump(image+0x2d7f6,(void *)nativeInit);patchJump(image+0x2ba00,(void *)nativeRelease);
#endif
  FlushInstructionCache(GetCurrentProcess(),NULL,0);
  invoke=(LookupStoredProperty)(void *)(image+bridge+0x80);
 }
 const WCHAR *sources[]={L"firefive:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",L"other:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",L"firefive:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab",L"0000000000000001"};
 const WCHAR *aliases[]={L"0000000000000001",L"0000000000000000",L"000000000000000G",L"000000000000001",L""};
 unsigned total=0;initText(&emptyString,L"");expectedProperties=&total;
 for(unsigned a=0;a<4;a++)for(unsigned b=0;b<5;b++)for(unsigned c=0;c<2;c++)for(unsigned d=0;d<2;d++){
  initText(&originalString,sources[a]);initText(&aliasString,aliases[b]);originalFound=(BYTE)c;aliasFound=(BYTE)d;
  void *out=emptyString.text;unsigned before=lookups,beforeRelease=releases;BOOL replace=a==0&&b==0&&c&&d;
  BYTE status=invoke(expectedProperties,L"CID",&out);
  if(status!=originalFound||wcscmp((WCHAR *)out,replace?aliases[b]:sources[a]))return 20;
  if((lookups!=before)!=(a==0&&c))return 21;
  if(releases-beforeRelease!=(unsigned)(a==0&&c))return 22;
  total++;
 }
 printf("PASS %u authenticated CID cases (%s): owned PUID substitution, native failure/foreign/malformed/zero guards, calling convention and string ownership\n",total,image?"relocated native wrapper":"source helper");
 return 0;
}
