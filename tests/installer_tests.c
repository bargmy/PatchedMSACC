#define MSACC_UNIT_TEST
#define _WIN32_WINNT 0x0603
#include <stdio.h>
#include "installer.c"

static WCHAR test_base[MAX_PATH];
static WCHAR fixture_config[MAX_PATH];
static int errors;
static void expect(BOOL ok,const char *name){printf("%s %s\n",ok?"PASS":"FAIL",name);if(!ok){errors++;printf("stage=%ls code=%lu last=%lu\n",failure_stage,failure_code,GetLastError());}}
static BOOL setup_case(DWORD number,BOOL x64){
    WCHAR leaf[32],directory[MAX_PATH],path[MAX_PATH];const BYTE *bytes;DWORD size;
    native64=x64;wow64=FALSE;select_payloads();
    wsprintfW(leaf,L"case-%u",number);if(!join_path(directory,test_base,leaf)||!CreateDirectoryW(directory,NULL))return FALSE;
    if(!join_path(system_directory,directory,L"system")||!CreateDirectoryW(system_directory,NULL)||!join_path(backup_root,directory,L"state"))return FALSE;
    if(!join_path(wow_system_directory,directory,L"wow")||!CreateDirectoryW(wow_system_directory,NULL))return FALSE;
    for(DWORD i=0;i<file_count;i++)if(is_onlineid(i)){if(!target_path(i,path)||!resource_bytes(stock_onlineid(i),&bytes,&size)||!write_bytes(path,bytes,size,TRUE,FALSE))return FALSE;}
    zero_bytes(&backup_attributes,sizeof(backup_attributes));backup_attributes.nLength=sizeof(backup_attributes);
    test_service_running=TRUE;test_fail_start=FALSE;test_refresh_config_on_start=FALSE;test_stop_calls=0;test_writes=0;test_fail_after_write=0;
    test_service_start_type=SERVICE_DEMAND_START;zero_bytes(&test_endpoint,sizeof(test_endpoint));
    if(!target_path(0,path)||!resource_bytes(original_payload,&bytes,&size)||!write_bytes(path,bytes,size,TRUE,FALSE))return FALSE;
    BYTE config_sha[32];
    if(!join_path(config_target,directory,L"ppcrlconfig600.dll")||!hash_file(fixture_config,config_sha)||!copy_file_verified(fixture_config,config_target,FALSE,TRUE,config_sha))return FALSE;
    return TRUE;
}
static BOOL original_restored(void){WCHAR path[MAX_PATH];if(!target_path(0,path)||!file_matches(path,original_payload->sha))return FALSE;for(DWORD i=1;i<file_count;i++){if(!target_path(i,path))return FALSE;if(is_onlineid(i)){if(!file_matches(path,stock_onlineid(i)->sha))return FALSE;}else if(attributes_of(path)!=INVALID_FILE_ATTRIBUTES)return FALSE;}return TRUE;}
static BOOL write_legacy(const WCHAR *id,State *state){
    LegacyState old;WCHAR path[MAX_PATH];zero_bytes(&old,sizeof(old));
    copy_bytes(old.magic,state->magic,8);old.version=1;old.architecture=state->architecture;old.phase=state->phase;old.previous_phase=state->previous_phase;
    old.original.count=native64?3:2;old.original.service_running=state->original.service_running;old.original.start_type=state->original.start_type;
    copy_bytes(old.original.files,state->original.files,sizeof(old.original.files));copy_bytes(old.undo_main_sha,state->undo_main_sha,32);
    return hash_memory((BYTE *)&old,(DWORD)offsetof(LegacyState,checksum),old.checksum)&&state_path(id,path)&&write_bytes(path,(BYTE *)&old,sizeof(old),FALSE,FALSE);
}
int wmain(int argc,WCHAR **argv){
    WCHAR id[33],directory[MAX_PATH],path[MAX_PATH];State state;BYTE digest[32];DWORD stopped;
    if(argc!=4||lstrlenW(argv[1])>=MAX_PATH||lstrlenW(argv[2])>=MAX_PATH||lstrlenW(argv[3])>=MAX_PATH)return 2;
    lstrcpyW(test_refresh_config_source,argv[3]);
    lstrcpyW(fixture_config,argv[2]);
    lstrcpyW(test_base,argv[1]);instance=GetModuleHandleW(NULL);if(!init_crypto())return 3;
    for(DWORD architecture=0;architecture<2;architecture++){
        if(!setup_case(architecture+1,architecture!=0))return 4;
        WCHAR api_path[MAX_PATH];
        expect(file_count==(architecture?5u:3u)&&payloads[file_count-1].id==103&&
            stock_onlineid(file_count-1)==&onlineid_original32&&target_path(file_count-1,path)&&
            join_path(api_path,architecture?wow_system_directory:system_directory,L"Windows.Security.Authentication.OnlineId.dll")&&
            !lstrcmpW(path,api_path)&&(!architecture||(payloads[3].id==204&&stock_onlineid(3)==&onlineid_original64)),
            "payload selection includes native OnlineId and maps x86 OnlineId to SysWOW64 on x64");
        expect(install_patch(),architecture?"x64 install transaction":"x86 install transaction");
        expect(desired_present()&&test_service_running,"all selected payload hashes and running service verified");
        expect(read_active(id,&state)==1&&state.phase==PH_ACTIVE,"subsequent run exposes valid revert state");
        stopped=test_stop_calls;DWORD prior_captures=test_snapshot_captures;
        expect(install_patch()&&test_stop_calls==stopped,"re-running current installer does not overwrite backups/restart unnecessarily");
        expect(test_snapshot_captures==prior_captures,"current installation creates no redundant recovery snapshot");
        if(read_active(id,&state)!=1)return 24;
        state.installed[0][0]^=1;if(!write_state(id,&state))return 25;
        expect(install_patch()&&read_active(id,&state)==1&&equal_bytes(state.installed[0],payloads[0].sha,32)&&test_snapshot_captures==prior_captures,"verified current files repair recorded hashes without recopying backups");
        expect(revert_patch(),"revert transaction");
        expect(original_restored()&&test_service_running&&hash_file(fixture_config,digest)&&file_matches(config_target,digest),"unpatched main, exact prior config restored and introduced companions removed");
        expect(read_active(id,&state)==0,"successful revert removes active pointer, retains backups");
    }
    if(!setup_case(3,FALSE))return 5;
    test_fail_after_write=1;
    expect(!install_patch(),"injected mid-write failure is reported");
    expect(original_restored()&&test_service_running&&read_active(id,&state)==0,"mid-write failure restores originals/service and clears fresh managed state");
    if(!setup_case(4,TRUE))return 6;
    test_fail_start=TRUE;
    expect(!install_patch(),"injected start failure is reported");
    expect(original_restored()&&test_service_running&&read_active(id,&state)==0&&hash_file(fixture_config,digest)&&file_matches(config_target,digest),"failed new service start rolls back all files, config and previous service state");
    expect(failure_code==ERROR_SERVICE_REQUEST_TIMEOUT&&lstrcmpW(failure_stage,L"Unknown stage")!=0,"service-start error code/stage survives rollback");
    if(!setup_case(5,FALSE)||!install_patch()||read_active(id,&state)!=1||!generation_path(id,directory)||!join_path(path,directory,L"undo-wlidsvc.dll"))return 7;
    stopped=test_stop_calls;
    if(!write_bytes(path,(const BYTE *)"broken",6,FALSE,TRUE))return 8;
    expect(!revert_patch()&&test_stop_calls==stopped&&desired_present(),"corrupt original backup blocks revert before service/file changes");
    if(!setup_case(6,FALSE)||!target_path(0,path)||!write_bytes(path,(const BYTE *)"unsupported",11,FALSE,FALSE))return 9;
    expect(!install_patch()&&test_stop_calls==0&&read_active(id,&state)==0,"invalid non-DLL input fails before modifying service or state");
    if(!setup_case(7,TRUE))return 10;
    /* Adoption of the exact known legacy x64 patch still reverts to STOCK, not another patched DLL. */
    {
        const BYTE *bytes;DWORD size;
        if(!resource_bytes(&payloads[0],&bytes,&size)||!target_path(0,path)||!write_bytes(path,bytes,size,FALSE,FALSE))return 11;
    }
    expect(install_patch()&&revert_patch()&&original_restored(),"known unmanaged FireFive main can revert to verified stock baseline");
    if(!setup_case(8,FALSE)||!target_path(1,path)||!write_bytes(path,(const BYTE *)"prior-companion",15,TRUE,FALSE)||!hash_file(path,digest))return 12;
    expect(install_patch()&&revert_patch()&&file_matches(path,digest),"pre-existing companion is preserved/restored, not deleted");
    if(!setup_case(9,FALSE)||!new_original_state(id,&state)||!begin_operation(id,&state,PH_PREPARE)||!generation_path(state.operation_id,directory))return 13;
    if(!service_change(FALSE)||!apply_payloads(directory,&state.operation))return 14;
    expect(revert_patch()&&original_restored()&&test_service_running&&read_active(id,&state)==0,"interrupted pending installation recovers from durable journal");
    if(!setup_case(10,FALSE))return 15;
    test_fail_after_write=file_count+1;
    expect(!install_patch()&&original_restored()&&hash_file(fixture_config,digest)&&file_matches(config_target,digest),"failure after config replacement restores exact prior config and core files");
    if(!setup_case(11,FALSE)||!install_patch()||read_active(id,&state)!=1||!generation_path(id,directory)||!join_path(path,directory,L"config-before.dll"))return 16;
    stopped=test_stop_calls;
    if(!write_bytes(path,(const BYTE *)"broken",6,FALSE,TRUE))return 17;
    expect(!revert_patch()&&test_stop_calls==stopped&&desired_present(),"corrupt config backup blocks revert before stopping service");
    if(!setup_case(12,FALSE)||!new_original_state(id,&state))return 18;
    /* Generate the exact old state format, without any config metadata. */
    state.phase=PH_ACTIVE;
    if(!write_legacy(id,&state)||!write_active(id))return 19;
    expect(revert_patch()&&original_restored(),"legacy version-1 core-only backup remains readable and revertible");
    if(!setup_case(13,FALSE)||!new_original_state(id,&state))return 20;
    state.phase=PH_ACTIVE;
    if(!write_legacy(id,&state)||!write_active(id))return 21;
    expect(install_patch()&&revert_patch()&&hash_file(fixture_config,digest)&&file_matches(config_target,digest),"legacy active state upgrades with config backup without changing core serialization");
    if(!setup_case(14,FALSE)||!target_path(0,path))return 22;
    WCHAR link[MAX_PATH];if(!join_path(link,system_directory,L"winsxs-original-link.dll")||!CreateHardLinkW(link,path,NULL))return 23;
    expect(install_patch()&&file_matches(link,original_payload->sha)&&revert_patch()&&file_matches(link,original_payload->sha),"install/revert do not rewrite other hard links to original DLL");
    if(!setup_case(15,FALSE))return 24;
    test_fail_config_replace=TRUE;
    expect(!install_patch()&&original_restored()&&hash_file(fixture_config,digest)&&file_matches(config_target,digest),"native config replacement failure rolls back files/config");
    expect(failure_code==ERROR_ACCESS_DENIED&&!lstrcmpW(failure_stage,L"Replace file")&&!lstrcmpW(failure_target,L"ppcrlconfig600.dll"),"native config error, precise stage and filename survive rollback (no error 0)");
    if(!setup_case(16,FALSE))return 25;
    test_refresh_config_on_start=TRUE;
    expect(install_patch()&&file_matches(config_target,native_signed_config_sha)&&desired_present(),"exact signed native config refresh passes final verification");
    stopped=test_stop_calls;
    expect(install_patch()&&test_stop_calls==stopped&&file_matches(config_target,native_signed_config_sha),"native-refreshed config remains idempotent without unnecessary reinstall/restart");
    expect(revert_patch()&&original_restored()&&hash_file(fixture_config,digest)&&file_matches(config_target,digest),"revert after native refresh restores exact original pre-install config");
    if(!setup_case(17,FALSE)||!join_path(path,system_directory,L"unknown-config.dll")||!write_bytes(path,(const BYTE *)"not-accepted",12,TRUE,FALSE))return 26;
    lstrcpyW(test_refresh_config_source,path);test_refresh_config_on_start=TRUE;
    expect(!install_patch()&&failure_code==ERROR_INVALID_DATA&&!lstrcmpW(failure_stage,L"Verify PPCRL config")&&!lstrcmpW(failure_target,L"ppcrlconfig600.dll"),"unknown native config output still rejected with exact filename");
    expect(original_restored()&&hash_file(fixture_config,digest)&&file_matches(config_target,digest),"unknown config refresh failure rolls back all original files");
    for(DWORD architecture=0;architecture<2;architecture++){
        if(!setup_case(18+architecture,architecture!=0)||!target_path(0,path))return 27;
        const BYTE *bytes;DWORD size;BOOL changed=FALSE;
        if(!resource_bytes(original_payload,&bytes,&size))return 28;
        BYTE *different=HeapAlloc(GetProcessHeap(),0,size);if(!different)return 29;
        copy_bytes(different,bytes,size);
        for(DWORD i=0;i+sizeof(VS_FIXEDFILEINFO)<=size;i++){
            DWORD signature,version;
            copy_bytes(&signature,different+i,sizeof(signature));
            copy_bytes(&version,different+i+sizeof(signature),sizeof(version));
            if(signature==VS_FFI_SIGNATURE&&version==0x10000){
                different[i+offsetof(VS_FIXEDFILEINFO,dwFileVersionLS)]^=1;changed=TRUE;break;
            }
        }
        if(!changed||!write_bytes(path,different,size,FALSE,FALSE)||!hash_file(path,digest))return 30;
        HeapFree(GetProcessHeap(),0,different);
        expect(!equal_bytes(digest,original_payload->sha,32),"fixture has a different actual DLL file version and hash");
        expect(install_patch()&&desired_present(),architecture?"different x64 DLL version installs packaged payload":"different x86 DLL version installs packaged payload");
        expect(revert_patch()&&file_matches(path,digest),"revert restores exact different-version DLL, not embedded stock baseline");
        /* A payload of the opposite architecture must still be rejected. */
        if(!resource_bytes(architecture?&original32:&original64,&bytes,&size)||!write_bytes(path,bytes,size,FALSE,FALSE))return 31;
        stopped=test_stop_calls;
        expect(!install_patch()&&failure_code==ERROR_BAD_EXE_FORMAT&&test_stop_calls==stopped&&read_active(id,&state)==0,"opposite-architecture DLL rejected before service or state changes");
    }
    if(!setup_case(20,FALSE)||!target_path(0,path))return 32;
    {
        const BYTE *bytes;DWORD size;
        if(!resource_bytes(original_payload,&bytes,&size))return 33;
        BYTE *different=HeapAlloc(GetProcessHeap(),0,size+1);if(!different)return 34;
        copy_bytes(different,bytes,size);different[size]=0x42;
        if(!write_bytes(path,different,size+1,FALSE,FALSE)||!hash_file(path,digest))return 35;
        HeapFree(GetProcessHeap(),0,different);
    }
    test_fail_start=TRUE;
    expect(!install_patch()&&file_matches(path,digest)&&test_service_running&&read_active(id,&state)==0,"start failure restores exact unknown input DLL and service state");
    for(DWORD arch=0;arch<2;arch++){
        if(!setup_case(21+arch,arch!=0)||!target_path(file_count-1,path))return 36;
        if(!write_bytes(path,(const BYTE *)"unknown API",11,FALSE,FALSE))return 37;
        expect(!install_patch()&&test_stop_calls==0&&read_active(id,&state)==0,"unknown OnlineId build blocked before mutation on either architecture");
        if(!setup_case(23+arch,arch!=0))return 38;
        test_fail_after_write=file_count;
        expect(!install_patch()&&original_restored()&&test_service_running,"failure after last API write restores native and WOW64 account APIs");
        if(!setup_case(25+arch,arch!=0)||!new_original_state(id,&state))return 39;
        state.phase=PH_ACTIVE;
        if(!write_legacy(id,&state)||!write_active(id))return 40;
        expect(install_patch()&&desired_present()&&revert_patch()&&original_restored(),"real v1 journal upgrades and reverts every selected architecture target");
    }
    if(!setup_case(27,TRUE))return 41;
    test_service_running=FALSE;
    expect(install_patch()&&test_service_running&&test_service_start_type==SERVICE_DEMAND_START&&endpoint_is_current()==1,
        "demand-start service actually runs and installs the endpoint");
    test_service_running=FALSE;test_fail_start=TRUE;
    expect(!install_patch()&&!test_service_running&&desired_present()&&read_active(id,&state)==1&&state.phase==PH_ACTIVE,
        "failed restart during reinstall restores the stopped service and active journal");
    expect(install_patch()&&test_service_running,"reinstall starts an already-patched stopped service");
    test_service_start_type=SERVICE_AUTO_START;
    expect(revert_patch()&&!test_service_running&&test_service_start_type==SERVICE_DEMAND_START&&endpoint_is_current()==0,
        "revert restores the original startup type, stopped state and missing endpoint");
    if(!setup_case(28,FALSE))return 42;
    const WCHAR previous_url[]=L"https://login.live.com";
    test_endpoint.exists=TRUE;test_endpoint.type=REG_SZ;test_endpoint.bytes=sizeof(previous_url);
    copy_bytes(test_endpoint.value,previous_url,sizeof(previous_url));
    test_fail_start=TRUE;
    expect(!install_patch()&&test_endpoint.exists&&test_endpoint.type==REG_SZ&&test_endpoint.bytes==sizeof(previous_url)&&
        equal_bytes(test_endpoint.value,previous_url,sizeof(previous_url))&&original_restored(),
        "failed start rolls back the exact prior registry value");
    if(!setup_case(29,FALSE)||!target_path(0,path))return 43;
    {
        const BYTE *stock;DWORD size;IMAGE_DOS_HEADER dos;IMAGE_FILE_HEADER header;IMAGE_SECTION_HEADER section;
        if(!resource_bytes(original_payload,&stock,&size))return 44;
        copy_bytes(&dos,stock,sizeof(dos));
        copy_bytes(&header,stock+dos.e_lfanew+sizeof(DWORD),sizeof(header));
        copy_bytes(&section,stock+dos.e_lfanew+sizeof(DWORD)+sizeof(header)+header.SizeOfOptionalHeader,sizeof(section));
        if(!section.SizeOfRawData||section.PointerToRawData>=size)return 45;
        BYTE *modified=HeapAlloc(GetProcessHeap(),0,size);if(!modified)return 46;
        copy_bytes(modified,stock,size);modified[section.PointerToRawData]^=1;
        BOOL saved=write_bytes(path,modified,size,FALSE,FALSE);
        HeapFree(GetProcessHeap(),0,modified);
        if(!saved)return 47;
        expect(!install_patch()&&failure_code==ERROR_REVISION_MISMATCH&&test_stop_calls==0&&read_active(id,&state)==0,
            "same-architecture service with incompatible mapped bytes is rejected before mutation");
    }
    if(!setup_case(30,FALSE)||!install_patch()||read_active(id,&state)!=1||!generation_path(id,directory)||
       !join_path(path,directory,L"endpoint.bin"))return 48;
    EndpointBackup endpoint_backup;
    if(!small_read(path,(BYTE *)&endpoint_backup,sizeof(endpoint_backup)))return 49;
    endpoint_backup.snapshot.value[0]^=1;
    if(!write_bytes(path,(const BYTE *)&endpoint_backup,sizeof(endpoint_backup),FALSE,TRUE))return 50;
    stopped=test_stop_calls;
    expect(!revert_patch()&&test_stop_calls==stopped&&desired_present()&&endpoint_is_current()==1,
        "corrupt endpoint backup blocks revert before files, service or registry are changed");
    BCryptCloseAlgorithmProvider(hash_algorithm,0);
    printf("RESULT failures=%d (filesystem is an isolated fixture; service control is mocked)\n",errors);
    return errors?1:0;
}
