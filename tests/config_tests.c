#define MSACC_UNIT_TEST
#define _WIN32_WINNT 0x0603
#include <stdio.h>
#include "installer.c"
static BOOL rejection_tests(void){
    static const char dtd[]="<!DOCTYPE Signature [<!ENTITY x SYSTEM 'file:///not-accessed'>]><Signature xmlns='http://www.w3.org/2000/09/xmldsig#'><Configuration xmlns='http://schemas.microsoft.com/Passport/PPCRL'>&x;</Configuration></Signature>";
    static const char wrong_ns[]="<Signature xmlns='http://www.w3.org/2000/09/xmldsig#'><Configuration xmlns='urn:unexpected'><Settings/></Configuration></Signature>";
    static const char unknown_host[]="<Signature xmlns='http://www.w3.org/2000/09/xmldsig#'><Configuration xmlns='http://schemas.microsoft.com/Passport/PPCRL'><Settings><ConfigServerURI>https://unrelated.example/config</ConfigServerURI></Settings></Configuration></Signature>";
    BYTE *result=NULL;DWORD size,changes;
    if(validate_config_xml((const BYTE *)dtd,sizeof(dtd)-1)||validate_config_xml((const BYTE *)wrong_ns,sizeof(wrong_ns)-1)||rewrite_config_xml((const BYTE *)unknown_host,sizeof(unknown_host)-1,&result,&size,&changes))return FALSE;
    puts("PASS DTD/external-entity, wrong-namespace and unknown-endpoint rejection");return TRUE;
}
int wmain(int argc,WCHAR **argv){
    BYTE *xml=NULL,*patched=NULL;DWORD size=0,written=0,changes=0;BYTE sha[32];
    if(argc!=3)return 2;instance=GetModuleHandleW(NULL);if(!init_crypto())return 3;
    if(!rejection_tests())return 8;
    BOOL ok=config_resource(argv[1],&xml,&size);printf("resource=%d size=%lu error=%lu\n",ok,size,GetLastError());if(!ok)return 4;
    ok=validate_config_xml(xml,size);printf("validate=%d error=%lu\n",ok,GetLastError());if(!ok)return 5;
    ok=rewrite_config_xml(xml,size,&patched,&written,&changes);printf("rewrite=%d bytes=%lu changes=%lu stage=%ls\n",ok,written,changes,failure_stage);if(!ok)return 6;
    HeapFree(GetProcessHeap(),0,xml);HeapFree(GetProcessHeap(),0,patched);
    ok=build_config_candidate(argv[1],argv[2],sha);printf("candidate=%d stage=%ls last=%lu\n",ok,failure_stage,GetLastError());return ok?0:7;
}
