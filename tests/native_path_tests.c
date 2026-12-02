/* Read-only integration regression: x86 launcher must read native System32. */
#define MSACC_UNIT_TEST
#define _WIN32_WINNT 0x0603
#include <stdio.h>
#include "installer.c"
int main(void){
    SYSTEM_INFO system;WCHAR windows[MAX_PATH],path[MAX_PATH];BOOL redirected=FALSE;
    GetNativeSystemInfo(&system);
    native64=system.wProcessorArchitecture==PROCESSOR_ARCHITECTURE_AMD64;
    if(!IsWow64Process(GetCurrentProcess(),&redirected)||!init_crypto())return 2;
    wow64=redirected;select_payloads();
    HMODULE kernel=GetModuleHandleW(L"kernel32.dll");
    disable_redirection=(DisableRedirectionFn)(void *)GetProcAddress(kernel,"Wow64DisableWow64FsRedirection");
    restore_redirection=(RestoreRedirectionFn)(void *)GetProcAddress(kernel,"Wow64RevertWow64FsRedirection");
    if(!GetWindowsDirectoryW(windows,MAX_PATH)||!join_path(system_directory,windows,L"System32")||!target_path(0,path))return 3;
    HANDLE raw=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
    DWORD raw_error=raw==INVALID_HANDLE_VALUE?GetLastError():0;
    if(raw!=INVALID_HANDLE_VALUE)CloseHandle(raw);
    BOOL compatible=validate_input_main();
    /* A newer host can have the correct native PE architecture while failing
     * the Windows 8.1 compatibility check. Missing or redirected files still fail. */
    BOOL ok=compatible||failure_code==ERROR_REVISION_MISMATCH;
    printf("%s native System32 DLL validation: wow64=%u ordinary_open_error=%lu validation_error=%lu (read-only)\n",ok?"PASS":"FAIL",wow64,raw_error,compatible?0:failure_code);
    BCryptCloseAlgorithmProvider(hash_algorithm,0);
    return ok?0:1;
}
