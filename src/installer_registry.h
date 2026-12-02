/* LoginUrl is part of the machine transaction. Per-account markers are
 * advisory and are refreshed after a successful machine install. */
static const WCHAR endpoint_key[]=L"Software\\Microsoft\\IdentityCRL";
static const WCHAR endpoint_name[]=L"LoginUrl";
static const WCHAR endpoint_value[]=L"https://firefive.hienob.ir";
typedef struct {DWORD exists,type,bytes;BYTE value[4096];} EndpointSnapshot;
typedef struct {EndpointSnapshot snapshot;BYTE sha[32];} EndpointBackup;

static REGSAM machine_registry_view(void){return native64?KEY_WOW64_64KEY:0;}

static LONG registry_close(HKEY key,LONG result){
    LONG closed=RegCloseKey(key);
    return result==ERROR_SUCCESS?closed:result;
}

#ifdef MSACC_UNIT_TEST
static EndpointSnapshot test_endpoint;
#endif

static LONG read_endpoint(EndpointSnapshot *snapshot){
#ifdef MSACC_UNIT_TEST
    *snapshot=test_endpoint;return ERROR_SUCCESS;
#else
    HKEY key=NULL;
    zero_bytes(snapshot,sizeof(*snapshot));
    LONG result=RegOpenKeyExW(HKEY_LOCAL_MACHINE,endpoint_key,0,KEY_QUERY_VALUE|machine_registry_view(),&key);
    if(result==ERROR_FILE_NOT_FOUND||result==ERROR_PATH_NOT_FOUND)return ERROR_SUCCESS;
    if(result!=ERROR_SUCCESS)return result;
    snapshot->bytes=sizeof(snapshot->value);
    result=RegQueryValueExW(key,endpoint_name,NULL,&snapshot->type,snapshot->value,&snapshot->bytes);
    if(result==ERROR_FILE_NOT_FOUND){zero_bytes(snapshot,sizeof(*snapshot));result=ERROR_SUCCESS;}
    else if(result==ERROR_SUCCESS)snapshot->exists=TRUE;
    return registry_close(key,result);
#endif
}

static LONG write_endpoint(const EndpointSnapshot *snapshot){
#ifdef MSACC_UNIT_TEST
    test_endpoint=*snapshot;return ERROR_SUCCESS;
#else
    HKEY key=NULL;
    REGSAM rights=KEY_SET_VALUE|machine_registry_view();
    LONG result=snapshot->exists?
        RegCreateKeyExW(HKEY_LOCAL_MACHINE,endpoint_key,0,NULL,0,rights,NULL,&key,NULL):
        RegOpenKeyExW(HKEY_LOCAL_MACHINE,endpoint_key,0,rights,&key);
    if(!snapshot->exists&&(result==ERROR_FILE_NOT_FOUND||result==ERROR_PATH_NOT_FOUND))return ERROR_SUCCESS;
    if(result!=ERROR_SUCCESS)return result;
    if(snapshot->exists)result=RegSetValueExW(key,endpoint_name,0,snapshot->type,snapshot->value,snapshot->bytes);
    else{
        result=RegDeleteValueW(key,endpoint_name);
        if(result==ERROR_FILE_NOT_FOUND)result=ERROR_SUCCESS;
    }
    return registry_close(key,result);
#endif
}

static BOOL save_endpoint(const WCHAR *directory){
    WCHAR path[MAX_PATH];EndpointBackup backup;
    LONG result=read_endpoint(&backup.snapshot);
    if(result!=ERROR_SUCCESS)return fail(L"Read original FireFive endpoint",(DWORD)result);
    return hash_memory((const BYTE *)&backup.snapshot,sizeof(backup.snapshot),backup.sha)&&
        join_path(path,directory,L"endpoint.bin")&&write_bytes(path,(const BYTE *)&backup,sizeof(backup),TRUE,TRUE);
}

static int load_endpoint(const WCHAR *directory,EndpointSnapshot *snapshot){
    WCHAR path[MAX_PATH];EndpointBackup backup;BYTE sha[32];
    if(!join_path(path,directory,L"endpoint.bin"))return -1;
    if(attributes_of(path)==INVALID_FILE_ATTRIBUTES&&GetLastError()==ERROR_FILE_NOT_FOUND)return 0;
    if(!small_read(path,(BYTE *)&backup,sizeof(backup))||backup.snapshot.exists>1||
       backup.snapshot.bytes>sizeof(backup.snapshot.value)||(!backup.snapshot.exists&&backup.snapshot.bytes)||
       !hash_memory((const BYTE *)&backup.snapshot,sizeof(backup.snapshot),sha)||!equal_bytes(sha,backup.sha,sizeof(sha))){
        fail(L"Validate backed-up FireFive endpoint",ERROR_INVALID_DATA);
        return -1;
    }
    if(snapshot)*snapshot=backup.snapshot;
    return 1;
}

static BOOL restore_endpoint(const WCHAR *directory){
    EndpointSnapshot snapshot;int found=load_endpoint(directory,&snapshot);
    if(found<=0)return found==0; /* Legacy journals never recorded this value. */
    LONG result=write_endpoint(&snapshot);
    return result==ERROR_SUCCESS?TRUE:fail(L"Restore previous FireFive endpoint",(DWORD)result);
}

static BOOL set_firefive_login_url(void){
    EndpointSnapshot snapshot;
    zero_bytes(&snapshot,sizeof(snapshot));
    snapshot.exists=TRUE;snapshot.type=REG_SZ;snapshot.bytes=sizeof(endpoint_value);
    copy_bytes(snapshot.value,endpoint_value,sizeof(endpoint_value));
    LONG result=write_endpoint(&snapshot);
    return result==ERROR_SUCCESS?TRUE:fail(L"Set FireFive account endpoint",(DWORD)result);
}

static int endpoint_is_current(void){
    EndpointSnapshot snapshot;LONG result=read_endpoint(&snapshot);
    if(result!=ERROR_SUCCESS){fail(L"Read FireFive account endpoint",(DWORD)result);return -1;}
    return snapshot.exists&&snapshot.type==REG_SZ&&snapshot.bytes==sizeof(endpoint_value)&&
        equal_bytes(snapshot.value,endpoint_value,sizeof(endpoint_value));
}

#if !defined(MSACC_UNIT_TEST) || defined(MSACC_UI_TEST)
static DWORD record_account_patch(const WCHAR *sid){
    WCHAR path[MAX_PATH];HKEY key=NULL;
    const DWORD patched=1;
    static const WCHAR *const markers[]={L"Patched",L"FireFivePatched"};
    if(!join_path(path,L"Software\\Microsoft\\MSAccReviver\\Account",sid))return GetLastError();
    LONG result=RegCreateKeyExW(HKEY_LOCAL_MACHINE,path,0,NULL,0,KEY_QUERY_VALUE|KEY_SET_VALUE|machine_registry_view(),NULL,&key,NULL);
    if(result!=ERROR_SUCCESS)return (DWORD)result;
    for(DWORD i=0;i<COUNT_OF(markers)&&result==ERROR_SUCCESS;i++){
        DWORD value=0,bytes=sizeof(value),type=0;
        result=RegQueryValueExW(key,markers[i],NULL,&type,(BYTE *)&value,&bytes);
        if(result==ERROR_FILE_NOT_FOUND||result==ERROR_MORE_DATA||
           (result==ERROR_SUCCESS&&(type!=REG_DWORD||bytes!=sizeof(value)||value!=patched)))
            result=RegSetValueExW(key,markers[i],0,REG_DWORD,(const BYTE *)&patched,sizeof(patched));
    }
    return (DWORD)registry_close(key,result);
}
#endif
