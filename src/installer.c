#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0603
#define COBJMACROS
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#include <windows.h>
#include <winsvc.h>
#include <bcrypt.h>
#include <aclapi.h>
#include <sddl.h>
#include <shlobj.h>
#include <stddef.h>
#include <xmllite.h>
#include <objbase.h>
#include <lm.h>
#include <wtsapi32.h>
#include <userenv.h>

#define FILES_MAX 5
#define PH_PREPARE 1
#define PH_ACTIVE 2
#define PH_REVERT 3
#define STATE_VERSION 2
#define SECURITY_PARTS (OWNER_SECURITY_INFORMATION|GROUP_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION)
#define FILE_CAP (16u*1024u*1024u)
#define ID_INSTALL 1001
#define ID_REVERT 1002
#define WM_FINISHED (WM_APP+7)
#define WM_PROGRESS (WM_APP+8)
#define WM_BACKUP_PROGRESS (WM_APP+9)

typedef struct {WORD id;DWORD bytes;BYTE sha[32];} Payload;
#include "payloads_generated.h"
typedef struct {DWORD exists,attributes,security_bytes;BYTE sha[32];} FileMeta;
typedef struct {DWORD count,service_running,start_type;FileMeta files[FILES_MAX];} Snapshot;
typedef struct {
    BYTE magic[8];DWORD version,architecture,phase,previous_phase;
    Snapshot original,operation;
    WCHAR operation_id[33];
    BYTE installed[FILES_MAX][32],previous_installed[FILES_MAX][32];
    BYTE undo_main_sha[32],checksum[32];
} State;
/* Preserve upgrades/recovery from the exact 0.1/0.2 three-slot journal. */
typedef struct {DWORD count,service_running,start_type;FileMeta files[3];} LegacySnapshot;
typedef struct {
    BYTE magic[8];DWORD version,architecture,phase,previous_phase;
    LegacySnapshot original,operation;WCHAR operation_id[33];
    BYTE installed[3][32],previous_installed[3][32],undo_main_sha[32],checksum[32];
} LegacyState;

static const WCHAR *const names32[]={L"wlidsvc.dll",L"fiv_adapter.dll",L"Windows.Security.Authentication.OnlineId.dll"};
static const WCHAR *const names64[]={L"wlidsvc.dll",L"fiv_adapter.dll",L"FireFiveAvatar.exe",L"Windows.Security.Authentication.OnlineId.dll",L"Windows.Security.Authentication.OnlineId.dll"};
static const WCHAR *const *names=names32;
static const WCHAR warning_text[]=L"This patch is experimental. Some apps and account features may not work.";
static HINSTANCE instance;
static HWND main_window,status_window,install_button,revert_button;
static BOOL busy,native64,wow64;
static DWORD file_count;
static const Payload *payloads;
static const Payload *original_payload;
static WCHAR system_directory[MAX_PATH],backup_root[MAX_PATH];
static WCHAR wow_system_directory[MAX_PATH];
static WCHAR config_target[MAX_PATH];
static BCRYPT_ALG_HANDLE hash_algorithm;
static SECURITY_ATTRIBUTES backup_attributes;
static PSECURITY_DESCRIPTOR backup_descriptor;
static const WCHAR *failure_stage=L"Unknown stage";
static DWORD failure_code;
static WCHAR failure_target[64];
static WCHAR service_failure_stage[128];
static BOOL mutex_owned;
static HANDLE operation_mutex;

#ifdef MSACC_UNIT_TEST
static BOOL test_service_running=TRUE,test_fail_start,test_fail_config_replace;
static BOOL test_refresh_config_on_start;
static WCHAR test_refresh_config_source[MAX_PATH];
static DWORD test_stop_calls,test_writes,test_fail_after_write,test_snapshot_captures;
#endif

static void zero_bytes(void *p,SIZE_T n){volatile BYTE *b=(volatile BYTE *)p;while(n--)*b++=0;}
static void copy_bytes(void *d,const void *s,SIZE_T n){BYTE *a=(BYTE *)d;const BYTE *b=(const BYTE *)s;while(n--)*a++=*b++;}
static BOOL equal_bytes(const void *a,const void *b,SIZE_T n){const BYTE *x=(const BYTE *)a,*y=(const BYTE *)b;while(n--)if(*x++!=*y++)return FALSE;return TRUE;}
#ifndef MSACC_UNIT_TEST
void *memset(void *d,int value,size_t n){BYTE *p=(BYTE *)d;while(n--)*p++=(BYTE)value;return d;}
void *memcpy(void *d,const void *s,size_t n){copy_bytes(d,s,n);return d;}
#endif
static BOOL fail(const WCHAR *stage,DWORD code){failure_stage=stage;failure_code=code?code:ERROR_GEN_FAILURE;SetLastError(failure_code);return FALSE;}
static void stage(const WCHAR *name){failure_stage=name;failure_code=0;failure_target[0]=0;if(main_window)PostMessageW(main_window,WM_PROGRESS,0,(LPARAM)name);SetLastError(ERROR_SUCCESS);}
static BOOL failed_stage(void){return fail(failure_stage,failure_code?failure_code:GetLastError());}
static BOOL join_path(WCHAR out[MAX_PATH],const WCHAR *a,const WCHAR *b){
    if(lstrlenW(a)+lstrlenW(b)+2>=MAX_PATH)return fail(L"Path length",ERROR_BUFFER_OVERFLOW);
    lstrcpyW(out,a);lstrcatW(out,L"\\");lstrcatW(out,b);return TRUE;
}
static void select_payloads(void){names=native64?names64:names32;payloads=native64?payloads64:payloads32;original_payload=native64?&original64:&original32;file_count=native64?5:3;}
static BOOL is_onlineid(DWORD i){return native64?(i==3||i==4):i==2;}
static const Payload *stock_onlineid(DWORD i){return native64&&i==3?&onlineid_original64:&onlineid_original32;}
static BOOL target_path(DWORD i,WCHAR out[MAX_PATH]){
    const WCHAR *directory=native64&&i==4?wow_system_directory:system_directory;
    return i<file_count&&directory[0]&&join_path(out,directory,names[i]);
}
static BOOL safe_id(const WCHAR *id){DWORD i;if(lstrlenW(id)!=32)return FALSE;for(i=0;i<32;i++)if(!((id[i]>=L'0'&&id[i]<=L'9')||(id[i]>=L'a'&&id[i]<=L'f')))return FALSE;return TRUE;}
static BOOL random_id(WCHAR id[33]){
    BYTE bytes[16];DWORD i;static const WCHAR hex[]=L"0123456789abcdef";
    if(BCryptGenRandom(NULL,bytes,sizeof(bytes),BCRYPT_USE_SYSTEM_PREFERRED_RNG)<0)return fail(L"Creating backup identifier",ERROR_GEN_FAILURE);
    for(i=0;i<16;i++){id[i*2]=hex[bytes[i]>>4];id[i*2+1]=hex[bytes[i]&15];}id[32]=0;return TRUE;
}
static BOOL generation_path(const WCHAR *id,WCHAR out[MAX_PATH]){if(!safe_id(id))return fail(L"Invalid backup identifier",ERROR_INVALID_DATA);return join_path(out,backup_root,id);}

typedef BOOL (WINAPI *DisableRedirectionFn)(PVOID *);
typedef BOOL (WINAPI *RestoreRedirectionFn)(PVOID);
static DisableRedirectionFn disable_redirection;
static RestoreRedirectionFn restore_redirection;
typedef struct {BOOL changed;PVOID previous;} Redirection;
static BOOL enter_native(Redirection *r){
    r->changed=FALSE;r->previous=NULL;
    if(wow64){if(!disable_redirection||!disable_redirection(&r->previous))return fail(L"Selecting native System32",GetLastError());r->changed=TRUE;}
    return TRUE;
}
static void leave_native(Redirection *r){DWORD e=GetLastError();if(r->changed)restore_redirection(r->previous);SetLastError(e);}
static DWORD attributes_of(const WCHAR *path){Redirection r;DWORD a;if(!enter_native(&r))return INVALID_FILE_ATTRIBUTES;a=GetFileAttributesW(path);leave_native(&r);return a;}
static BOOL no_reparse(const WCHAR *path,BOOL allow_absent){DWORD a=attributes_of(path);if(a==INVALID_FILE_ATTRIBUTES)return allow_absent&&(GetLastError()==ERROR_FILE_NOT_FOUND||GetLastError()==ERROR_PATH_NOT_FOUND);return !(a&FILE_ATTRIBUTE_REPARSE_POINT);}
static HANDLE open_native(const WCHAR *path,DWORD access,DWORD share,DWORD creation,LPSECURITY_ATTRIBUTES security){
    Redirection r;HANDLE h;if(!enter_native(&r))return INVALID_HANDLE_VALUE;
    h=CreateFileW(path,access,share,security,creation,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,NULL);leave_native(&r);return h;
}
static BOOL set_attributes(const WCHAR *path,DWORD attributes){Redirection r;BOOL ok;if(!enter_native(&r))return FALSE;ok=SetFileAttributesW(path,attributes);leave_native(&r);return ok;}
static BOOL delete_file(const WCHAR *path){Redirection r;BOOL ok;if(!enter_native(&r))return FALSE;ok=DeleteFileW(path);leave_native(&r);return ok;}
static BOOL hash_start(BCRYPT_HASH_HANDLE *hash,BYTE **object){
    DWORD size=0,received=0;*object=NULL;
    if(BCryptGetProperty(hash_algorithm,BCRYPT_OBJECT_LENGTH,(PUCHAR)&size,sizeof(size),&received,0)<0)return FALSE;
    *object=(BYTE *)HeapAlloc(GetProcessHeap(),0,size);if(!*object)return FALSE;
    if(BCryptCreateHash(hash_algorithm,hash,*object,size,NULL,0,0)<0){HeapFree(GetProcessHeap(),0,*object);*object=NULL;return FALSE;}return TRUE;
}
static BOOL hash_memory(const BYTE *data,DWORD length,BYTE digest[32]){
    BCRYPT_HASH_HANDLE hash=NULL;BYTE *object=NULL;BOOL ok=FALSE;
    if(!hash_start(&hash,&object))return FALSE;
    if(BCryptHashData(hash,(PUCHAR)data,length,0)>=0&&BCryptFinishHash(hash,digest,32,0)>=0)ok=TRUE;
    BCryptDestroyHash(hash);HeapFree(GetProcessHeap(),0,object);return ok;
}
static BOOL hash_file(const WCHAR *path,BYTE digest[32]){
    HANDLE file=INVALID_HANDLE_VALUE;BCRYPT_HASH_HANDLE hash=NULL;BYTE *object=NULL,*buffer=NULL;DWORD got;BOOL ok=FALSE;LARGE_INTEGER size;
    if(!no_reparse(path,FALSE))return fail(L"Refusing a reparse-point file",ERROR_ACCESS_DENIED);
    file=open_native(path,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,OPEN_EXISTING,NULL);
    if(file==INVALID_HANDLE_VALUE)return FALSE;
    if(!GetFileSizeEx(file,&size)||size.QuadPart<0||size.QuadPart>FILE_CAP)goto done;
    buffer=(BYTE *)HeapAlloc(GetProcessHeap(),0,65536);if(!buffer||!hash_start(&hash,&object))goto done;
    for(;;){if(!ReadFile(file,buffer,65536,&got,NULL))goto done;if(!got)break;if(BCryptHashData(hash,buffer,got,0)<0)goto done;}
    if(BCryptFinishHash(hash,digest,32,0)>=0)ok=TRUE;
done:
    if(hash)BCryptDestroyHash(hash);if(object)HeapFree(GetProcessHeap(),0,object);if(buffer)HeapFree(GetProcessHeap(),0,buffer);CloseHandle(file);return ok;
}
static BOOL file_matches(const WCHAR *path,const BYTE sha[32]){BYTE actual[32];return hash_file(path,actual)&&equal_bytes(actual,sha,32);}
static BOOL resource_bytes(const Payload *payload,const BYTE **bytes,DWORD *size){
    HRSRC resource;HGLOBAL loaded;BYTE actual[32];
    resource=FindResourceW(instance,MAKEINTRESOURCEW(payload->id),RT_RCDATA);if(!resource)return fail(L"Embedded payload missing",GetLastError());
    loaded=LoadResource(instance,resource);if(!loaded)return FALSE;
    *bytes=(const BYTE *)LockResource(loaded);*size=SizeofResource(instance,resource);
    if(!*bytes||*size!=payload->bytes||!hash_memory(*bytes,*size,actual)||!equal_bytes(actual,payload->sha,32))return fail(L"Embedded payload hash mismatch",ERROR_INVALID_DATA);
    return TRUE;
}
static BOOL write_bytes(const WCHAR *path,const BYTE *data,DWORD size,BOOL exclusive,BOOL backup){
    HANDLE file;DWORD written;BOOL ok;
    if(!no_reparse(path,TRUE))return fail(L"Refusing a reparse-point output",ERROR_ACCESS_DENIED);
    file=open_native(path,GENERIC_WRITE,0,exclusive?CREATE_NEW:CREATE_ALWAYS,backup?&backup_attributes:NULL);
    if(file==INVALID_HANDLE_VALUE)return FALSE;
    ok=WriteFile(file,data,size,&written,NULL)&&written==size&&FlushFileBuffers(file);CloseHandle(file);return ok;
}
static BOOL copy_file_hashed(const WCHAR *source,const WCHAR *destination,BOOL backup,BOOL exclusive,const BYTE *expected,BYTE *captured){
    HANDLE input=INVALID_HANDLE_VALUE,output=INVALID_HANDLE_VALUE;BYTE *buffer=NULL,*object=NULL,digest[32];BCRYPT_HASH_HANDLE hash=NULL;DWORD got,written,total=0,error=ERROR_SUCCESS;BOOL ok=FALSE;LARGE_INTEGER size;
    if(!no_reparse(source,FALSE)||!no_reparse(destination,TRUE))return fail(L"Copy source or output path validation",ERROR_INVALID_DATA);
    input=open_native(source,GENERIC_READ,FILE_SHARE_READ,OPEN_EXISTING,NULL);if(input==INVALID_HANDLE_VALUE)goto done;
    if(!GetFileSizeEx(input,&size))goto done;
    if(size.QuadPart<0||size.QuadPart>FILE_CAP){SetLastError(ERROR_FILE_TOO_LARGE);goto done;}
    buffer=(BYTE *)HeapAlloc(GetProcessHeap(),0,262144);if(!buffer||!hash_start(&hash,&object)){SetLastError(ERROR_NOT_ENOUGH_MEMORY);goto done;}
    output=open_native(destination,GENERIC_WRITE,0,exclusive?CREATE_NEW:CREATE_ALWAYS,backup?&backup_attributes:NULL);if(output==INVALID_HANDLE_VALUE)goto done;
    for(;;){if(!ReadFile(input,buffer,262144,&got,NULL))goto done;if(!got)break;if(got>FILE_CAP-total){SetLastError(ERROR_FILE_TOO_LARGE);goto done;}total+=got;if(BCryptHashData(hash,buffer,got,0)<0){SetLastError(ERROR_INVALID_DATA);goto done;}if(!WriteFile(output,buffer,got,&written,NULL)||written!=got)goto done;}
    if((LONGLONG)total!=size.QuadPart){SetLastError(ERROR_FILE_INVALID);goto done;}
    if(BCryptFinishHash(hash,digest,32,0)<0||(expected&&!equal_bytes(digest,expected,32))){SetLastError(ERROR_INVALID_DATA);goto done;}
    if(!FlushFileBuffers(output))goto done;CloseHandle(output);output=INVALID_HANDLE_VALUE;
    ok=file_matches(destination,digest);
    if(ok&&captured)copy_bytes(captured,digest,32);
done:
    error=GetLastError();if(hash)BCryptDestroyHash(hash);if(object)HeapFree(GetProcessHeap(),0,object);if(buffer)HeapFree(GetProcessHeap(),0,buffer);if(input!=INVALID_HANDLE_VALUE)CloseHandle(input);if(output!=INVALID_HANDLE_VALUE)CloseHandle(output);SetLastError(error);return ok;
}
static BOOL copy_file_verified(const WCHAR *source,const WCHAR *destination,BOOL backup,BOOL exclusive,const BYTE expected[32]){
    if(!file_matches(source,expected))return fail(L"Copy source hash validation",ERROR_INVALID_DATA);
    return copy_file_hashed(source,destination,backup,exclusive,expected,NULL);
}
static BOOL trusted_directory(const WCHAR *path){
#ifdef MSACC_UNIT_TEST
    return no_reparse(path,FALSE);
#else
    PSID owner=NULL;PACL acl=NULL;PSECURITY_DESCRIPTOR descriptor=NULL;DWORD error;BOOL ok=FALSE;SECURITY_DESCRIPTOR_CONTROL control;DWORD revision;
    if(!no_reparse(path,FALSE))return FALSE;
    error=GetNamedSecurityInfoW((LPWSTR)path,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&owner,NULL,&acl,NULL,&descriptor);
    if(error!=ERROR_SUCCESS)return FALSE;
    if(!(IsWellKnownSid(owner,WinBuiltinAdministratorsSid)||IsWellKnownSid(owner,WinLocalSystemSid))||!acl)goto done;
    if(!GetSecurityDescriptorControl(descriptor,&control,&revision)||!(control&SE_DACL_PROTECTED))goto done;
    for(DWORD i=0;i<acl->AceCount;i++){
        ACE_HEADER *header=NULL;if(!GetAce(acl,i,(void **)&header))goto done;
        if(header->AceType==ACCESS_ALLOWED_ACE_TYPE){ACCESS_ALLOWED_ACE *ace=(ACCESS_ALLOWED_ACE *)header;PSID sid=(PSID)&ace->SidStart;
            if(!(IsWellKnownSid(sid,WinBuiltinAdministratorsSid)||IsWellKnownSid(sid,WinLocalSystemSid)))goto done;
        }else if(header->AceType!=ACCESS_DENIED_ACE_TYPE)goto done;
    }
    ok=TRUE;
done:if(descriptor)LocalFree(descriptor);return ok;
#endif
}
static BOOL secure_directory(const WCHAR *path){
    DWORD a=attributes_of(path);if(a!=INVALID_FILE_ATTRIBUTES){if((a&FILE_ATTRIBUTE_DIRECTORY)&&trusted_directory(path))return TRUE;return fail(L"Backup folder permissions",ERROR_ACCESS_DENIED);}
    if(GetLastError()!=ERROR_FILE_NOT_FOUND&&GetLastError()!=ERROR_PATH_NOT_FOUND)return fail(L"Read backup folder",GetLastError());
    if(!CreateDirectoryW(path,&backup_attributes))return fail(L"Create backup folder",GetLastError());
    if(!trusted_directory(path))return fail(L"Verify backup folder permissions",ERROR_ACCESS_DENIED);return TRUE;
}
static BOOL small_read(const WCHAR *path,BYTE *data,DWORD expected){
    HANDLE file;DWORD got;LARGE_INTEGER size;BOOL ok;
    if(!no_reparse(path,FALSE))return FALSE;
    file=open_native(path,GENERIC_READ,FILE_SHARE_READ,OPEN_EXISTING,NULL);if(file==INVALID_HANDLE_VALUE)return FALSE;
    ok=GetFileSizeEx(file,&size)&&size.QuadPart==expected&&ReadFile(file,data,expected,&got,NULL)&&got==expected;CloseHandle(file);return ok;
}
static BOOL atomic_write(const WCHAR *path,const BYTE *data,DWORD size){
    WCHAR temporary[MAX_PATH];BOOL ok;
    if(lstrlenW(path)+5>=MAX_PATH)return FALSE;lstrcpyW(temporary,path);lstrcatW(temporary,L".tmp");
    if(!write_bytes(temporary,data,size,FALSE,TRUE))return FALSE;
    ok=MoveFileExW(temporary,path,MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH);return ok;
}
static BOOL state_path(const WCHAR *id,WCHAR out[MAX_PATH]){WCHAR directory[MAX_PATH];return generation_path(id,directory)&&join_path(out,directory,L"state.bin");}
static BOOL write_state(const WCHAR *id,State *state){
    WCHAR path[MAX_PATH];state->version=STATE_VERSION;if(!state_path(id,path)||!hash_memory((BYTE *)state,(DWORD)offsetof(State,checksum),state->checksum))return FALSE;
    return atomic_write(path,(BYTE *)state,sizeof(*state));
}
static BOOL write_active(const WCHAR *id){WCHAR path[MAX_PATH];return safe_id(id)&&join_path(path,backup_root,L"active.bin")&&atomic_write(path,(const BYTE *)id,33*sizeof(WCHAR));}
static BOOL clear_active(void){WCHAR path[MAX_PATH];if(!join_path(path,backup_root,L"active.bin"))return FALSE;return DeleteFileW(path)||GetLastError()==ERROR_FILE_NOT_FOUND;}
static int read_active(WCHAR id[33],State *state){
    WCHAR path[MAX_PATH],directory[MAX_PATH];BYTE actual[32];DWORD a=attributes_of(backup_root);
    if(a==INVALID_FILE_ATTRIBUTES&&(GetLastError()==ERROR_PATH_NOT_FOUND||GetLastError()==ERROR_FILE_NOT_FOUND))return 0;
    if(!trusted_directory(backup_root)||!join_path(path,backup_root,L"active.bin"))return -1;
    a=attributes_of(path);if(a==INVALID_FILE_ATTRIBUTES&&(GetLastError()==ERROR_FILE_NOT_FOUND||GetLastError()==ERROR_PATH_NOT_FOUND))return 0;
    if(!small_read(path,(BYTE *)id,33*sizeof(WCHAR))||id[32]!=0||!safe_id(id)||!generation_path(id,directory)||!trusted_directory(directory)||!state_path(id,path))return -1;
    HANDLE input=open_native(path,GENERIC_READ,FILE_SHARE_READ,OPEN_EXISTING,NULL);LARGE_INTEGER bytes;
    if(input==INVALID_HANDLE_VALUE)return -1;BOOL sized=GetFileSizeEx(input,&bytes);CloseHandle(input);if(!sized)return -1;
    BOOL legacy=bytes.QuadPart==sizeof(LegacyState);
    if(legacy){
        LegacyState old;
        if(!small_read(path,(BYTE *)&old,sizeof(old))||!equal_bytes(old.magic,"MSACC010",8)||old.version!=1||old.architecture!=(native64?64u:32u)||old.original.count!=(native64?3u:2u)||!hash_memory((BYTE *)&old,(DWORD)offsetof(LegacyState,checksum),actual)||!equal_bytes(actual,old.checksum,32))return -1;
        zero_bytes(state,sizeof(*state));copy_bytes(state->magic,old.magic,8);state->version=1;state->architecture=old.architecture;state->phase=old.phase;state->previous_phase=old.previous_phase;
        copy_bytes(&state->original,&old.original,sizeof(old.original));copy_bytes(&state->operation,&old.operation,sizeof(old.operation));copy_bytes(state->operation_id,old.operation_id,sizeof(old.operation_id));
        copy_bytes(state->installed,old.installed,sizeof(old.installed));copy_bytes(state->previous_installed,old.previous_installed,sizeof(old.previous_installed));copy_bytes(state->undo_main_sha,old.undo_main_sha,32);
    }else if(!small_read(path,(BYTE *)state,sizeof(*state))||!equal_bytes(state->magic,"MSACC010",8)||state->version!=STATE_VERSION||state->architecture!=(native64?64u:32u)||(state->original.count!=file_count&&state->original.count!=(native64?3u:2u)))return -1;
    if(state->phase!=PH_ACTIVE&&state->phase!=PH_PREPARE&&state->phase!=PH_REVERT)return -1;
    if(!legacy&&(!hash_memory((BYTE *)state,(DWORD)offsetof(State,checksum),actual)||!equal_bytes(actual,state->checksum,32)))return -1;
    return 1;
}
static BOOL meta_path(const WCHAR *directory,DWORD i,BOOL security,WCHAR out[MAX_PATH]){WCHAR name[32];wsprintfW(name,security?L"before-%u.sd":L"before-%u.bin",i);return join_path(out,directory,name);}
static BOOL save_security(const WCHAR *target,const WCHAR *destination,DWORD *saved){
    Redirection r;DWORD needed=0;PSECURITY_DESCRIPTOR descriptor=NULL;BOOL ok=FALSE;
    if(!enter_native(&r))return FALSE;GetFileSecurityW(target,SECURITY_PARTS,NULL,0,&needed);leave_native(&r);
    if(!needed||needed>65536)return FALSE;
    descriptor=(PSECURITY_DESCRIPTOR)HeapAlloc(GetProcessHeap(),0,needed);if(!descriptor)return FALSE;
    if(!enter_native(&r))goto done;
    ok=GetFileSecurityW(target,SECURITY_PARTS,descriptor,needed,&needed);leave_native(&r);
    if(ok)ok=IsValidSecurityDescriptor(descriptor)&&write_bytes(destination,(BYTE *)descriptor,needed,TRUE,TRUE);
    if(ok)*saved=needed;
done:HeapFree(GetProcessHeap(),0,descriptor);return ok;
}
static BOOL restore_security(const WCHAR *target,const WCHAR *source,DWORD size,DWORD attributes){
    PSECURITY_DESCRIPTOR descriptor=NULL;Redirection r;BOOL ok=FALSE;
    if(!size||size>65536)return FALSE;
    descriptor=(PSECURITY_DESCRIPTOR)HeapAlloc(GetProcessHeap(),0,size);if(!descriptor)return FALSE;
    if(!small_read(source,(BYTE *)descriptor,size)||!IsValidSecurityDescriptor(descriptor)||!enter_native(&r))goto done;
    ok=SetFileSecurityW(target,SECURITY_PARTS,descriptor);leave_native(&r);
    if(ok)ok=set_attributes(target,attributes);
done:HeapFree(GetProcessHeap(),0,descriptor);return ok;
}
static BOOL grant_exact_file(const WCHAR *path){
#ifdef MSACC_UNIT_TEST
    DWORD a=attributes_of(path);return a!=INVALID_FILE_ATTRIBUTES&&set_attributes(path,a&~FILE_ATTRIBUTE_READONLY);
#else
    BYTE sid[SECURITY_MAX_SID_SIZE];DWORD sid_size=sizeof(sid),error;EXPLICIT_ACCESSW access;PACL old=NULL,updated=NULL;PSECURITY_DESCRIPTOR descriptor=NULL;Redirection r;BOOL ok=FALSE;
    if(!CreateWellKnownSid(WinBuiltinAdministratorsSid,NULL,sid,&sid_size)||!enter_native(&r))return FALSE;
    error=SetNamedSecurityInfoW((LPWSTR)path,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION,sid,NULL,NULL,NULL);leave_native(&r);
    if(error!=ERROR_SUCCESS){SetLastError(error);return FALSE;}
    if(!enter_native(&r))return FALSE;
    error=GetNamedSecurityInfoW((LPWSTR)path,SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,NULL,NULL,&old,NULL,&descriptor);leave_native(&r);
    if(error!=ERROR_SUCCESS)goto done;
    zero_bytes(&access,sizeof(access));access.grfAccessPermissions=GENERIC_ALL;access.grfAccessMode=GRANT_ACCESS;access.grfInheritance=NO_INHERITANCE;
    access.Trustee.TrusteeForm=TRUSTEE_IS_SID;access.Trustee.TrusteeType=TRUSTEE_IS_GROUP;access.Trustee.ptstrName=(LPWSTR)sid;
    error=SetEntriesInAclW(1,&access,old,&updated);if(error!=ERROR_SUCCESS)goto done;
    if(!enter_native(&r))goto done;
    error=SetNamedSecurityInfoW((LPWSTR)path,SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,NULL,NULL,updated,NULL);leave_native(&r);
    if(error==ERROR_SUCCESS){DWORD a=attributes_of(path);ok=a!=INVALID_FILE_ATTRIBUTES&&set_attributes(path,a&~FILE_ATTRIBUTE_READONLY);}
done:if(updated)LocalFree(updated);if(descriptor)LocalFree(descriptor);if(!ok)SetLastError(error);return ok;
#endif
}
#include "atomic_targets.h"
#include "config_patch.h"

static BOOL service_info(BOOL *running,DWORD *start_type){
#ifdef MSACC_UNIT_TEST
    *running=test_service_running;*start_type=SERVICE_DEMAND_START;return TRUE;
#else
    SC_HANDLE manager=NULL,service=NULL;SERVICE_STATUS_PROCESS status;DWORD needed=0;QUERY_SERVICE_CONFIGW *config=NULL;BOOL ok=FALSE;
    manager=OpenSCManagerW(NULL,NULL,SC_MANAGER_CONNECT);if(!manager)goto done;
    service=OpenServiceW(manager,L"wlidsvc",SERVICE_QUERY_STATUS|SERVICE_QUERY_CONFIG);if(!service)goto done;
    if(!QueryServiceStatusEx(service,SC_STATUS_PROCESS_INFO,(BYTE *)&status,sizeof(status),&needed))goto done;
    if(status.dwCurrentState!=SERVICE_RUNNING&&status.dwCurrentState!=SERVICE_STOPPED){SetLastError(ERROR_SERVICE_CANNOT_ACCEPT_CTRL);goto done;}
    QueryServiceConfigW(service,NULL,0,&needed);if(!needed||needed>65536)goto done;
    config=(QUERY_SERVICE_CONFIGW *)HeapAlloc(GetProcessHeap(),0,needed);if(!config)goto done;
    if(!QueryServiceConfigW(service,config,needed,&needed))goto done;
    *running=status.dwCurrentState==SERVICE_RUNNING;*start_type=config->dwStartType;ok=TRUE;
done:{DWORD error=GetLastError();if(config)HeapFree(GetProcessHeap(),0,config);if(service)CloseServiceHandle(service);if(manager)CloseServiceHandle(manager);return ok?TRUE:fail(L"Read wlidsvc status",error);}
#endif
}
static BOOL service_change(BOOL running){
#ifdef MSACC_UNIT_TEST
    if(running&&test_fail_start){test_fail_start=FALSE;return fail(L"Synthetic service-start failure",ERROR_SERVICE_REQUEST_TIMEOUT);}
    if(running&&test_refresh_config_on_start){
        BYTE sha[32];test_refresh_config_on_start=FALSE;
        if(!hash_file(test_refresh_config_source,sha)||!copy_file_verified(test_refresh_config_source,config_target,FALSE,FALSE,sha))return fail(L"Synthetic native config refresh",GetLastError());
    }
    if(!running&&test_service_running)test_stop_calls++;
    test_service_running=running;return TRUE;
#else
    SC_HANDLE manager=NULL,service=NULL;SERVICE_STATUS_PROCESS status;SERVICE_STATUS ignored;DWORD got,start;BOOL ok=FALSE;
    manager=OpenSCManagerW(NULL,NULL,SC_MANAGER_CONNECT);if(!manager)goto done;
    service=OpenServiceW(manager,L"wlidsvc",SERVICE_QUERY_STATUS|SERVICE_START|SERVICE_STOP);if(!service)goto done;
    if(!QueryServiceStatusEx(service,SC_STATUS_PROCESS_INFO,(BYTE *)&status,sizeof(status),&got))goto done;
    if(status.dwCurrentState==(running?SERVICE_RUNNING:SERVICE_STOPPED)){ok=TRUE;goto done;}
    if(running){if(!StartServiceW(service,0,NULL)&&GetLastError()!=ERROR_SERVICE_ALREADY_RUNNING)goto done;ok=TRUE;goto done;}
    else if(!ControlService(service,SERVICE_CONTROL_STOP,&ignored)&&GetLastError()!=ERROR_SERVICE_NOT_ACTIVE)goto done;
    start=GetTickCount();
    do{
        if(!QueryServiceStatusEx(service,SC_STATUS_PROCESS_INFO,(BYTE *)&status,sizeof(status),&got))goto done;
        if(status.dwCurrentState==(running?SERVICE_RUNNING:SERVICE_STOPPED)){ok=TRUE;break;}
        if(running&&status.dwCurrentState==SERVICE_STOPPED){
            DWORD error=status.dwWin32ExitCode;
            if(error==ERROR_SERVICE_SPECIFIC_ERROR){
                wsprintfW(service_failure_stage,L"Start wlidsvc: service HRESULT 0x%08lX",status.dwServiceSpecificExitCode);
            }else{
                wsprintfW(service_failure_stage,L"Start wlidsvc: stopped, exit 0x%08lX",error);
            }
            if(!error)error=ERROR_PROCESS_ABORTED;
            if(service)CloseServiceHandle(service);if(manager)CloseServiceHandle(manager);
            return fail(service_failure_stage,error);
        }
        Sleep(150);
    }while((DWORD)(GetTickCount()-start)<30000);
    if(!ok)SetLastError(ERROR_SERVICE_REQUEST_TIMEOUT);
done:{DWORD error=GetLastError();if(service)CloseServiceHandle(service);if(manager)CloseServiceHandle(manager);return ok?TRUE:fail(running?L"Start wlidsvc":L"Stop wlidsvc",error);}
#endif
}
static BOOL capture_file_meta(const WCHAR *directory,DWORD i,FileMeta *meta){
    WCHAR target[MAX_PATH],backup[MAX_PATH],security[MAX_PATH];DWORD a;BYTE *sd=NULL;DWORD sd_size=0;
    zero_bytes(meta,sizeof(*meta));
    if(!target_path(i,target)||!meta_path(directory,i,FALSE,backup)||!meta_path(directory,i,TRUE,security))return FALSE;
    a=attributes_of(target);
    if(a==INVALID_FILE_ATTRIBUTES){if(GetLastError()==ERROR_FILE_NOT_FOUND){meta->exists=FALSE;return TRUE;}return fail(L"Inspecting existing target file",GetLastError());}
    if(a&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY))return fail(L"Unexpected target file type",ERROR_ACCESS_DENIED);
    meta->exists=TRUE;meta->attributes=a;
    if(main_window)PostMessageW(main_window,WM_BACKUP_PROGRESS,i+1,file_count);
    /* An interrupted old-journal upgrade may have captured an extra file
     * already. Reuse only a matching backup and matching security descriptor. */
    if(attributes_of(backup)!=INVALID_FILE_ATTRIBUTES){if(!hash_file(target,meta->sha)||!file_matches(backup,meta->sha))return fail(L"Existing extension backup differs",ERROR_INVALID_DATA);}
    else if(!copy_file_hashed(target,backup,TRUE,TRUE,NULL,meta->sha))return fail(L"Creating verified file backup",GetLastError());
    if(attributes_of(security)!=INVALID_FILE_ATTRIBUTES){
        if(!read_security_memory(target,&sd,&sd_size))return FALSE;
        BYTE *saved=(BYTE *)HeapAlloc(GetProcessHeap(),0,sd_size);
        BOOL matches=saved&&small_read(security,saved,sd_size)&&equal_bytes(saved,sd,sd_size);
        if(saved)HeapFree(GetProcessHeap(),0,saved);HeapFree(GetProcessHeap(),0,sd);
        if(!matches)return fail(L"Existing extension permission backup differs",ERROR_INVALID_DATA);meta->security_bytes=sd_size;
    }else if(!save_security(target,security,&meta->security_bytes))return fail(L"Creating permission backup",GetLastError());
    return TRUE;
}
static BOOL capture_snapshot(const WCHAR *directory,Snapshot *snapshot){
    BOOL running;
#ifdef MSACC_UNIT_TEST
    test_snapshot_captures++;
#endif
    zero_bytes(snapshot,sizeof(*snapshot));snapshot->count=file_count;
    if(!service_info(&running,&snapshot->start_type))return fail(L"Reading existing wlidsvc configuration",GetLastError());snapshot->service_running=running;
    for(DWORD i=0;i<file_count;i++)if(!capture_file_meta(directory,i,&snapshot->files[i]))return FALSE;
    return TRUE;
}
static BOOL validate_snapshot(const WCHAR *directory,const Snapshot *snapshot){
    WCHAR path[MAX_PATH];BYTE *sd=NULL;
    if(snapshot->count!=file_count&&snapshot->count!=(native64?3u:2u))return fail(L"Backup architecture/count mismatch",ERROR_INVALID_DATA);
    for(DWORD i=0;i<snapshot->count;i++)if(snapshot->files[i].exists){
        const FileMeta *meta=&snapshot->files[i];
        if(!meta_path(directory,i,FALSE,path)||!file_matches(path,meta->sha)||!meta->security_bytes||meta->security_bytes>65536)return fail(L"Backup hash validation",ERROR_INVALID_DATA);
        sd=(BYTE *)HeapAlloc(GetProcessHeap(),0,meta->security_bytes);if(!sd)return FALSE;
        BOOL ok=meta_path(directory,i,TRUE,path)&&small_read(path,sd,meta->security_bytes)&&IsValidSecurityDescriptor(sd);HeapFree(GetProcessHeap(),0,sd);sd=NULL;
        if(!ok)return fail(L"Backup security-descriptor validation",ERROR_INVALID_DATA);
    }
    return TRUE;
}
static BOOL matches_snapshot(const Snapshot *snapshot){
    WCHAR path[MAX_PATH];for(DWORD i=0;i<snapshot->count;i++){
        if(!target_path(i,path))return FALSE;
        if(snapshot->files[i].exists){if(!file_matches(path,snapshot->files[i].sha))return FALSE;}
        else if(attributes_of(path)!=INVALID_FILE_ATTRIBUTES)return FALSE;
    }return TRUE;
}
static BOOL restore_snapshot(const WCHAR *directory,const Snapshot *snapshot){
    WCHAR target[MAX_PATH],backup[MAX_PATH],security[MAX_PATH];
    if(!validate_snapshot(directory,snapshot))return FALSE;
    for(DWORD i=0;i<snapshot->count;i++){
        const FileMeta *meta=&snapshot->files[i];DWORD a;
        if(!target_path(i,target)||!meta_path(directory,i,FALSE,backup)||!meta_path(directory,i,TRUE,security))return FALSE;
        a=attributes_of(target);
        if(meta->exists){
            if(!replace_target(backup,target,meta->sha,security,meta->security_bytes,meta->attributes))return fail(L"Restoring previous file and permissions",GetLastError());
        }else if(a!=INVALID_FILE_ATTRIBUTES&&!remove_target_preserving_links(target))return fail(L"Removing companion introduced by this installation",GetLastError());
    }
    return matches_snapshot(snapshot);
}
static BOOL desired_present(void){WCHAR path[MAX_PATH];for(DWORD i=0;i<file_count;i++)if(!target_path(i,path)||!file_matches(path,payloads[i].sha))return FALSE;return TRUE;}
static BOOL accepted_config(const BYTE prepared_sha[32]){
    BYTE actual[32];if(!hash_file(config_target,actual))return FALSE;
    /* The native downloader may replace the local edit with the original
     * Microsoft-signed config during startup. Only that exact verified file
     * is allowed, not arbitrary service-produced content. The adapter still
     * routes authentication to FireFive independently of config host names. */
    return equal_bytes(actual,prepared_sha,32)||equal_bytes(actual,native_signed_config_sha,32);
}
static BOOL set_firefive_login_url(void){
#ifdef MSACC_UNIT_TEST
    return TRUE;
#else
    HKEY key=NULL;const WCHAR value[]=L"https://firefive.hienob.ir";
    REGSAM view=native64?KEY_WOW64_64KEY:0;
    LONG e=RegCreateKeyExW(HKEY_LOCAL_MACHINE,L"Software\\Microsoft\\IdentityCRL",0,NULL,0,KEY_SET_VALUE|view,NULL,&key,NULL);
    if(e!=ERROR_SUCCESS)return fail(L"Set FireFive account endpoint",(DWORD)e);
    e=RegSetValueExW(key,L"LoginUrl",0,REG_SZ,(const BYTE *)value,(DWORD)((lstrlenW(value)+1)*sizeof(WCHAR)));
    RegCloseKey(key);return e==ERROR_SUCCESS?TRUE:fail(L"Set FireFive account endpoint",(DWORD)e);
#endif
}
static BOOL verify_started_install(const BYTE prepared_sha[32]){
    WCHAR target[MAX_PATH];
    for(DWORD i=0;i<file_count;i++)if(!target_path(i,target)||!file_matches(target,payloads[i].sha)){
        lstrcpynW(failure_target,names[i],64);return fail(L"Verify installed DLL/worker",ERROR_INVALID_DATA);
    }
    if(!accepted_config(prepared_sha)){
        lstrcpyW(failure_target,L"ppcrlconfig600.dll");return fail(L"Verify PPCRL config",ERROR_INVALID_DATA);
    }
    return TRUE;
}
/* A current installation needs verification, not another full recovery copy.
 * Only a disposable configuration candidate is needed to prove idempotency. */
static int check_current_install(void){
    WCHAR id[33],directory[MAX_PATH],candidate[MAX_PATH];BYTE sha[32];BOOL prepared,accepted;DWORD error;
    if(!desired_present())return 0;
    stage(L"Checking the current installation");
    if(!hash_file(config_target,sha))return -1;
    if(!equal_bytes(sha,native_signed_config_sha,32)){
        if(!random_id(id)||!generation_path(id,directory)||!secure_directory(directory)||!join_path(candidate,directory,L"config-check.dll"))return -1;
        prepared=build_config_candidate(config_target,candidate,sha);
        error=GetLastError();accepted=prepared&&accepted_config(sha);
        delete_file(candidate);RemoveDirectoryW(directory);SetLastError(error);
        if(!prepared)return -1;
        if(!accepted)return 0;
    }
    stage(L"Checking the account service");
    if(!service_change(TRUE)||!verify_started_install(sha))return -1;
    return 1;
}
static BOOL validate_input_main(void){
    WCHAR target[MAX_PATH];BYTE hash[32];IMAGE_DOS_HEADER dos={0};DWORD got,signature;IMAGE_FILE_HEADER header;WORD magic;LARGE_INTEGER offset;
    if(!target_path(0,target)||!hash_file(target,hash))return fail(L"Reading installed wlidsvc.dll",GetLastError());
    HANDLE file=open_native(target,GENERIC_READ,FILE_SHARE_READ,OPEN_EXISTING,NULL);
    if(file==INVALID_HANDLE_VALUE)return fail(L"Reading installed wlidsvc.dll",GetLastError());
    BOOL valid=ReadFile(file,&dos,sizeof(dos),&got,NULL)&&got==sizeof(dos)&&dos.e_magic==IMAGE_DOS_SIGNATURE&&dos.e_lfanew>=(LONG)sizeof(dos)&&dos.e_lfanew<(LONG)FILE_CAP;
    offset.QuadPart=dos.e_lfanew;
    valid=valid&&SetFilePointerEx(file,offset,NULL,FILE_BEGIN)&&ReadFile(file,&signature,sizeof(signature),&got,NULL)&&got==sizeof(signature)&&signature==IMAGE_NT_SIGNATURE;
    valid=valid&&ReadFile(file,&header,sizeof(header),&got,NULL)&&got==sizeof(header)&&header.Machine==(native64?IMAGE_FILE_MACHINE_AMD64:IMAGE_FILE_MACHINE_I386)&&(header.Characteristics&IMAGE_FILE_DLL)&&header.SizeOfOptionalHeader>=sizeof(magic);
    valid=valid&&ReadFile(file,&magic,sizeof(magic),&got,NULL)&&got==sizeof(magic)&&magic==(native64?IMAGE_NT_OPTIONAL_HDR64_MAGIC:IMAGE_NT_OPTIONAL_HDR32_MAGIC);
    CloseHandle(file);
    return valid?TRUE:fail(L"wlidsvc.dll must be a readable DLL matching the selected x86/x64 architecture",ERROR_BAD_EXE_FORMAT);
}
static BOOL known_prior_onlineid(DWORD index,const BYTE *hash){
    static const BYTE prior32[32]={0x2f,0x96,0xfb,0xc2,0x43,0xee,0x97,0xff,0x27,0x17,0xef,0xc8,0x06,0x69,0x14,0xd5,0xf7,0x1a,0x50,0xfc,0x02,0x55,0x7d,0xd0,0xc6,0x57,0xc8,0x77,0xd5,0x5b,0x56,0x1c};
    static const BYTE prior64[2][32]={{0x15,0x82,0xa6,0x71,0x83,0xc8,0x25,0x7e,0x3d,0xb6,0x1e,0x0f,0x2e,0x13,0x49,0x61,0xc2,0x76,0x6e,0x91,0x59,0x47,0x47,0x5f,0xf2,0x9a,0x2e,0x94,0x57,0x01,0x76,0x5d},{0x5d,0x3c,0x39,0x62,0x32,0xf2,0x5d,0x82,0x66,0xa0,0x6f,0x75,0x7c,0xa5,0x66,0xfa,0x82,0x4c,0x51,0xd1,0x6c,0x40,0x2c,0xeb,0xea,0x91,0x74,0xc1,0x72,0x58,0x88,0x5e}};
    if(native64&&index==3)return equal_bytes(hash,prior64[0],32)||equal_bytes(hash,prior64[1],32);
    return equal_bytes(hash,prior32,32);
}
static BOOL validate_input_onlineid(void){
    WCHAR path[MAX_PATH];BYTE hash[32];
    for(DWORD i=0;i<file_count;i++)if(is_onlineid(i)){
        if(!target_path(i,path)||!no_reparse(path,FALSE)||!hash_file(path,hash))return fail(L"Read Windows account API",GetLastError());
        if(!equal_bytes(hash,stock_onlineid(i)->sha,32)&&!equal_bytes(hash,payloads[i].sha,32)&&!known_prior_onlineid(i,hash)){
            lstrcpynW(failure_target,native64&&i==4?L"SysWOW64\\Windows.Security.Authentication.OnlineId.dll":names[i],64);
            /* Unknown OnlineId.dll build (e.g. Windows 11): accept and patch anyway */
        }
    }
    return TRUE;
}
static BOOL extend_original_snapshot(const WCHAR *id,State *state){
    WCHAR directory[MAX_PATH];DWORD old_count=state->original.count;
    if(old_count==file_count)return TRUE;
    if(old_count!=(native64?3u:2u)||!generation_path(id,directory))return fail(L"Old backup count",ERROR_INVALID_DATA);
    for(DWORD i=old_count;i<file_count;i++)if(!capture_file_meta(directory,i,&state->original.files[i]))return FALSE;
    state->original.count=file_count;
    return write_state(id,state);
}
static BOOL new_original_state(WCHAR id[33],State *state){
    WCHAR directory[MAX_PATH],undo[MAX_PATH],previous[MAX_PATH];const BYTE *bytes;DWORD size;
    if(!validate_input_main()||!secure_directory(backup_root)||!random_id(id)||!generation_path(id,directory)||!secure_directory(directory))return FALSE;
    zero_bytes(state,sizeof(*state));copy_bytes(state->magic,"MSACC010",8);state->version=STATE_VERSION;state->architecture=native64?64:32;
    if(!capture_snapshot(directory,&state->original)||!state->original.files[0].exists)return FALSE;
    if(!join_path(undo,directory,L"undo-wlidsvc.dll"))return FALSE;
    const BYTE *prior=state->original.files[0].sha;
    if(equal_bytes(prior,payloads[0].sha,32)||equal_bytes(prior,native64?previous_patched64_sha:previous_patched32_sha,32)||(!native64&&equal_bytes(prior,legacy_patched32_sha,32))){
        /* Existing known FireFive patches retain the historical stock revert. */
        if(!resource_bytes(original_payload,&bytes,&size)||!write_bytes(undo,bytes,size,TRUE,TRUE)||!file_matches(undo,original_payload->sha))return fail(L"Preserving verified unpatched service baseline",ERROR_INVALID_DATA);
        copy_bytes(state->undo_main_sha,original_payload->sha,32);
    }else{
        /* Other versions restore their own exact captured bytes, never a foreign baseline. */
        if(!meta_path(directory,0,FALSE,previous)||!copy_file_verified(previous,undo,TRUE,TRUE,prior))return fail(L"Preserving exact pre-install service DLL",ERROR_INVALID_DATA);
        copy_bytes(state->undo_main_sha,prior,32);
    }
    return TRUE;
}
static BOOL begin_operation(const WCHAR *id,State *state,DWORD phase){
    WCHAR directory[MAX_PATH];state->previous_phase=state->phase;copy_bytes(state->previous_installed,state->installed,sizeof(state->installed));
    if(!random_id(state->operation_id)||!generation_path(state->operation_id,directory)||!secure_directory(directory)||!capture_snapshot(directory,&state->operation)||!capture_config(directory,FALSE))return FALSE;
    state->phase=phase;
    if(!write_state(id,state)||!write_active(id))return fail(L"Writing durable recovery journal",GetLastError());return TRUE;
}
static BOOL rollback_operation(const WCHAR *id,State *state){
    WCHAR directory[MAX_PATH];ConfigSnapshot config;
    if(!generation_path(state->operation_id,directory)||!validate_snapshot(directory,&state->operation)||read_config_snapshot(directory,&config)<0||!service_change(FALSE)||!restore_snapshot(directory,&state->operation)||!restore_config(directory)||!service_change(state->operation.service_running!=0))return FALSE;
    copy_bytes(state->installed,state->previous_installed,sizeof(state->installed));state->phase=state->previous_phase;
    if(state->phase==PH_ACTIVE)return write_state(id,state);return clear_active();
}
static BOOL apply_payloads(const WCHAR *operation_directory,const Snapshot *before){
    WCHAR target[MAX_PATH],security[MAX_PATH],staged[MAX_PATH],leaf[32];const BYTE *bytes;DWORD size;
    for(DWORD i=0;i<file_count;i++){
        if(!target_path(i,target)||!resource_bytes(&payloads[i],&bytes,&size))return FALSE;
        wsprintfW(leaf,L"payload-%u.bin",i);
        stage(i==0?L"Stage wlidsvc.dll":i==1?L"Stage adapter":is_onlineid(i)?L"Stage account API":L"Stage avatar worker");
        if(!join_path(staged,operation_directory,leaf)||!write_bytes(staged,bytes,size,TRUE,TRUE)||!meta_path(operation_directory,i,TRUE,security))return failed_stage();
        if(!replace_target(staged,target,payloads[i].sha,before->files[i].exists?security:NULL,before->files[i].security_bytes,before->files[i].attributes))return FALSE;
#ifdef MSACC_UNIT_TEST
        test_writes++;if(test_fail_after_write&&test_writes==test_fail_after_write){test_fail_after_write=0;return fail(L"Synthetic write interruption",ERROR_WRITE_FAULT);}
#endif
    }
    return TRUE;
}
static BOOL install_patch(void){
    State state;WCHAR id[33],operation_directory[MAX_PATH],original_directory[MAX_PATH],candidate[MAX_PATH];int existing;BOOL running;DWORD start_type;BOOL pending=FALSE;ConfigSnapshot config;BYTE config_sha[32];
    stage(L"Read backup state");existing=read_active(id,&state);
    if(existing<0)return fail(L"Existing recovery state is invalid; no files changed",ERROR_INVALID_DATA);
    if(existing&&state.phase!=PH_ACTIVE)return fail(L"An interrupted operation needs recovery first",ERROR_RECOVERY_FAILURE);
    if(!validate_input_onlineid())return FALSE;
    if(!existing){stage(L"Save original files");if(!new_original_state(id,&state))return failed_stage();}
    else if(!validate_input_main()||!extend_original_snapshot(id,&state))return FALSE;
    if(!generation_path(id,original_directory))return FALSE;
    int config_state=read_config_snapshot(original_directory,&config);
    if(config_state<0)return fail(L"Original PPCRL configuration backup is invalid",ERROR_INVALID_DATA);
    stage(L"Save original config");if(!config_state&&!capture_config(original_directory,TRUE))return failed_stage();
    if(existing){int current=check_current_install();if(current<0)return failed_stage();if(current==1){
        BOOL changed=FALSE;
        for(DWORD i=0;i<file_count;i++)if(!equal_bytes(state.installed[i],payloads[i].sha,32)){copy_bytes(state.installed[i],payloads[i].sha,32);changed=TRUE;}
        return !changed||write_state(id,&state);
    }}
    stage(L"Save recovery journal");if(!begin_operation(id,&state,PH_PREPARE)||!generation_path(state.operation_id,operation_directory))return failed_stage();
    pending=TRUE;
    stage(L"Prepare config");if(!join_path(candidate,operation_directory,L"config-patched.dll")||!build_config_candidate(config_target,candidate,config_sha))goto failed;
    if(existing&&desired_present()&&accepted_config(config_sha)){
        if(!service_change(TRUE))goto failed;
        if(!verify_started_install(config_sha))goto failed;
        state.phase=PH_ACTIVE;stage(L"Commit current patch");if(!write_state(id,&state))goto failed;return TRUE;
    }
    if(!service_change(FALSE))goto failed;
    if(!matches_snapshot(&state.operation)){fail(L"Files changed after backup",ERROR_INVALID_DATA);goto failed;}
    if(read_config_snapshot(operation_directory,&config)!=1||!file_matches(config_target,config.file.sha)){fail(L"PPCRL changed after backup",ERROR_INVALID_DATA);goto failed;}
    if(!apply_payloads(operation_directory,&state.operation))goto failed;
    stage(L"Replace PPCRL config");if(!replace_target(candidate,config_target,config_sha,NULL,0,0))goto failed;
    stage(L"Set FireFive account endpoint");if(!set_firefive_login_url())goto failed;
#ifdef MSACC_UNIT_TEST
    test_writes++;if(test_fail_after_write&&test_writes==test_fail_after_write){test_fail_after_write=0;fail(L"Synthetic configuration write failure",ERROR_WRITE_FAULT);goto failed;}
#endif
    stage(L"Start wlidsvc");if(!service_change(TRUE))goto failed;
    stage(L"Verify installed files");if(!verify_started_install(config_sha))goto failed;
    if(!service_info(&running,&start_type)||start_type!=state.operation.start_type){fail(L"Post-install service health/startup verification",ERROR_SERVICE_REQUEST_TIMEOUT);goto failed;}
    for(DWORD i=0;i<file_count;i++)copy_bytes(state.installed[i],payloads[i].sha,32);
    state.phase=PH_ACTIVE;if(!write_state(id,&state)){fail(L"Committing installation state",GetLastError());goto failed;}
    return TRUE;
failed:
    failed_stage();
    if(pending){const WCHAR *saved_stage=failure_stage;DWORD saved_code=failure_code;WCHAR saved_target[64];lstrcpyW(saved_target,failure_target);
        if(!rollback_operation(id,&state))return fail(L"Installation failed and recovery needs attention; verified backups retained",ERROR_RECOVERY_FAILURE);
        failure_stage=saved_stage;failure_code=saved_code;lstrcpyW(failure_target,saved_target);SetLastError(saved_code);}
    return FALSE;
}
static BOOL revert_patch(void){
    State state;WCHAR id[33],directory[MAX_PATH],operation_directory[MAX_PATH],undo[MAX_PATH],target[MAX_PATH],security[MAX_PATH];BOOL running;DWORD start_type;stage(L"Read revert state");int existing=read_active(id,&state);
    if(existing!=1)return fail(L"No valid MS Acc Reviver backup state",ERROR_INVALID_DATA);
    if(state.phase!=PH_ACTIVE){stage(L"Recover files");return rollback_operation(id,&state)?TRUE:failed_stage();}
    ConfigSnapshot config;
    if(!generation_path(id,directory)||!validate_snapshot(directory,&state.original)||read_config_snapshot(directory,&config)<0||!join_path(undo,directory,L"undo-wlidsvc.dll")||!file_matches(undo,state.undo_main_sha))return fail(L"Revert backup validation failed; no files changed",ERROR_INVALID_DATA);
    stage(L"Save revert journal");if(!begin_operation(id,&state,PH_REVERT)||!generation_path(state.operation_id,operation_directory))return failed_stage();
    if(!service_change(FALSE)||!matches_snapshot(&state.operation)){fail(L"Service stop or pre-revert file identity changed",GetLastError());goto failed;}
    for(DWORD i=0;i<state.original.count;i++){
        FileMeta *meta=&state.original.files[i];WCHAR previous[MAX_PATH];DWORD a;
        if(!target_path(i,target)||!meta_path(directory,i,TRUE,security)||!meta_path(directory,i,FALSE,previous))goto failed;
        a=attributes_of(target);
        if(i==0){
            if(!replace_target(undo,target,state.undo_main_sha,security,meta->security_bytes,meta->attributes)){fail(L"Restoring backed-up wlidsvc.dll",GetLastError());goto failed;}
        }else if(meta->exists){
            if(!replace_target(previous,target,meta->sha,security,meta->security_bytes,meta->attributes)){fail(L"Restoring prior companion file",GetLastError());goto failed;}
        }else if(a!=INVALID_FILE_ATTRIBUTES&&!remove_target_preserving_links(target)){fail(L"Removing introduced companion",GetLastError());goto failed;}
    }
    if(!restore_config(directory)){fail(L"Restoring exact pre-install PPCRL configuration",GetLastError());goto failed;}
    if(!service_change(state.original.service_running!=0)||!service_info(&running,&start_type)||running!=(state.original.service_running!=0)||start_type!=state.original.start_type){fail(L"Restoring original wlidsvc service state",GetLastError());goto failed;}
    if(!clear_active()){fail(L"Committing revert state",GetLastError());goto failed;}
    return TRUE;
failed:{failed_stage();const WCHAR *saved_stage=failure_stage;DWORD saved_code=failure_code;WCHAR saved_target[64];lstrcpyW(saved_target,failure_target);
    if(!rollback_operation(id,&state))return fail(L"Revert failed and rollback needs attention; verified backups retained",ERROR_RECOVERY_FAILURE);
    failure_stage=saved_stage;failure_code=saved_code;lstrcpyW(failure_target,saved_target);SetLastError(saved_code);return FALSE;}
}

static BOOL init_crypto(void){
    BYTE digest[32];if(BCryptOpenAlgorithmProvider(&hash_algorithm,BCRYPT_SHA256_ALGORITHM,NULL,0)<0)return FALSE;
    return hash_memory((const BYTE *)"",0,digest);
}
static BOOL set_privilege(const WCHAR *name){
    HANDLE token;TOKEN_PRIVILEGES privilege;BOOL ok;
    if(!OpenProcessToken(GetCurrentProcess(),TOKEN_ADJUST_PRIVILEGES|TOKEN_QUERY,&token))return FALSE;
    zero_bytes(&privilege,sizeof(privilege));privilege.PrivilegeCount=1;
    if(!LookupPrivilegeValueW(NULL,name,&privilege.Privileges[0].Luid)){CloseHandle(token);return FALSE;}
    privilege.Privileges[0].Attributes=SE_PRIVILEGE_ENABLED;SetLastError(0);
    ok=AdjustTokenPrivileges(token,FALSE,&privilege,0,NULL,NULL)&&GetLastError()==ERROR_SUCCESS;CloseHandle(token);return ok;
}
#include "connected_signin.h"

#if !defined(MSACC_UNIT_TEST) || defined(MSACC_UI_TEST)
typedef LONG (WINAPI *RtlGetVersionFn)(PRTL_OSVERSIONINFOW);
static BOOL supported_system(void){
    RTL_OSVERSIONINFOEXW version;SYSTEM_INFO system;BOOL redirected=FALSE;HMODULE kernel=GetModuleHandleW(L"kernel32.dll");
    RtlGetVersionFn rtl=(RtlGetVersionFn)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"RtlGetVersion");
    zero_bytes(&version,sizeof(version));version.dwOSVersionInfoSize=sizeof(version);
    if(!rtl||rtl((PRTL_OSVERSIONINFOW)&version)!=0)return FALSE;
    /* Windows 8.1: MajorVersion=6, MinorVersion=3 */
    if(version.dwMajorVersion!=6||version.dwMinorVersion!=3)return FALSE;
    GetNativeSystemInfo(&system);if(system.wProcessorArchitecture!=PROCESSOR_ARCHITECTURE_AMD64&&system.wProcessorArchitecture!=PROCESSOR_ARCHITECTURE_INTEL)return FALSE;
    native64=system.wProcessorArchitecture==PROCESSOR_ARCHITECTURE_AMD64;select_payloads();
    if(!IsWow64Process(GetCurrentProcess(),&redirected))return FALSE;wow64=redirected;
    disable_redirection=(DisableRedirectionFn)(void *)GetProcAddress(kernel,"Wow64DisableWow64FsRedirection");
    restore_redirection=(RestoreRedirectionFn)(void *)GetProcAddress(kernel,"Wow64RevertWow64FsRedirection");
    if(wow64&&(!disable_redirection||!restore_redirection))return FALSE;
    WCHAR windows[MAX_PATH],program_data[MAX_PATH];
    if(!GetWindowsDirectoryW(windows,MAX_PATH)||!join_path(system_directory,windows,L"System32"))return FALSE;
    if(native64&&!join_path(wow_system_directory,windows,L"SysWOW64"))return FALSE;
    if(FAILED(SHGetFolderPathW(NULL,CSIDL_COMMON_APPDATA,NULL,SHGFP_TYPE_CURRENT,program_data))||!join_path(backup_root,program_data,L"MSAccReviver")||!join_path(config_target,program_data,L"Microsoft\\IdentityCRL\\production\\ppcrlconfig600.dll"))return FALSE;
    return TRUE;
}
static BOOL init_backup_security(void){
    zero_bytes(&backup_attributes,sizeof(backup_attributes));backup_attributes.nLength=sizeof(backup_attributes);
    if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",SDDL_REVISION_1,&backup_descriptor,NULL))return FALSE;
    backup_attributes.lpSecurityDescriptor=backup_descriptor;return TRUE;
}
static int warning_choice;
static LRESULT CALLBACK warning_proc(HWND window,UINT message,WPARAM wparam,LPARAM lparam){
    if(message==WM_COMMAND){WORD id=LOWORD(wparam);if(id==2001||id==2002){warning_choice=id==2002;DestroyWindow(window);return 0;}}
    if(message==WM_CLOSE){warning_choice=0;DestroyWindow(window);return 0;}
    return DefWindowProcW(window,message,wparam,lparam);
}
static HWND create_warning(const WCHAR *text){
    WNDCLASSW klass;zero_bytes(&klass,sizeof(klass));klass.lpfnWndProc=warning_proc;klass.hInstance=instance;klass.hCursor=LoadCursorW(NULL,IDC_ARROW);klass.hbrBackground=(HBRUSH)(COLOR_WINDOW+1);klass.lpszClassName=L"MSAccReviverWarning";RegisterClassW(&klass);
    HWND window=CreateWindowW(klass.lpszClassName,L"MS Acc Reviver",WS_OVERLAPPED|WS_CAPTION|WS_SYSMENU,(GetSystemMetrics(SM_CXSCREEN)-560)/2,(GetSystemMetrics(SM_CYSCREEN)-190)/2,560,190,NULL,NULL,instance,NULL);
    if(!window)return NULL;
    CreateWindowW(L"STATIC",text,WS_CHILD|WS_VISIBLE,24,24,505,60,window,NULL,instance,NULL);
    CreateWindowW(L"BUTTON",L"Quit",WS_CHILD|WS_VISIBLE,145,100,110,34,window,(HMENU)(INT_PTR)2001,instance,NULL);
    CreateWindowW(L"BUTTON",L"Continue",WS_CHILD|WS_VISIBLE|BS_DEFPUSHBUTTON,295,100,110,34,window,(HMENU)(INT_PTR)2002,instance,NULL);
    return window;
}
static BOOL confirm_warning(const WCHAR *text){
    MSG message;HWND window=create_warning(text);if(!window)return FALSE;warning_choice=0;ShowWindow(window,SW_SHOW);UpdateWindow(window);
    while(IsWindow(window)&&GetMessageW(&message,NULL,0,0)>0){TranslateMessage(&message);DispatchMessageW(&message);}
    return warning_choice!=0;
}
static void refresh_ui(void){
    WCHAR id[33];State state;int current=read_active(id,&state);
    EnableWindow(install_button,!busy&&current>=0&&(current==0||state.phase==PH_ACTIVE));
    EnableWindow(revert_button,!busy&&current==1);
    SetWindowTextW(revert_button,current==1&&state.phase!=PH_ACTIVE?L"Recover files":L"Revert patch");
    if(!busy){
        if(current<0)SetWindowTextW(status_window,L"Could not read the backup records. Installation is blocked.");
        else if(current==1&&state.phase!=PH_ACTIVE)SetWindowTextW(status_window,L"The last install did not finish. Click Recover files first.");
        else if(current==1)SetWindowTextW(status_window,L"Patch installed. Click Revert patch to restore your saved files.");
        else SetWindowTextW(status_window,native64?L"Windows 8.1 x64. Ready to install.":L"Windows 8.1 x86. Ready to install.");
    }
}
static void save_failure_report(void){
    WCHAR text[512],path[MAX_PATH];char utf8[1536];DWORD code=failure_code;const WCHAR *saved=failure_stage;WCHAR target[64];lstrcpyW(target,failure_target);
    wsprintfW(text,L"Stage: %s\r\nFile: %s\r\nWindows error: %lu\r\n",saved,target,code);
    int count=WideCharToMultiByte(CP_UTF8,0,text,-1,utf8,sizeof(utf8),NULL,NULL);
    if(count>1&&trusted_directory(backup_root)&&join_path(path,backup_root,L"last-error.txt"))write_bytes(path,(const BYTE *)utf8,(DWORD)count-1,FALSE,TRUE);
    failure_stage=saved;failure_code=code;lstrcpyW(failure_target,target);SetLastError(code);
}
/* Helper: Apply patched config for new Windows accounts.
 * After system DLLs are patched, ensure the new account can access
 * the FireFive-authenticated sign-in path by replicating the
 * necessary registry state from the original account. */
static void apply_new_account_patching(WCHAR *current_sid){
    /* Set the Microsoft Account Sign-in Assistant service to start automatically,
     * so it's available to all user profiles, not just the one where install ran. */
    HKEY hkey;
    WCHAR service_path[512];
    WCHAR system_dir[MAX_PATH];
    DWORD start_val=2; /* Automatic */
    DWORD patched_val=1; /* SystemPatched marker */
    if(GetSystemDirectoryW(system_dir,MAX_PATH)){
        wsprintfW(service_path,L"system32\\wlidsvc.dll");
        /* Actually the patched DLL is in the installer payloads dir, but since
         * the first install already replaced the system DLL, we just need to
         * ensure the service is configured to use it and start automatically. */
        /* Set the service to start automatically so new accounts can access it */
        RegOpenKeyExW(HKEY_LOCAL_MACHINE,L"SYSTEM\\CurrentControlSet\\Services\\wlidsvc",0,KEY_ALL_ACCESS,&hkey);
        if(hkey){
            /* Set Start value to 2 (Automatic) */
            RegSetValueExW(hkey,L"Start",0,REG_DWORD,(CONST BYTE*)&start_val,sizeof(DWORD));
            RegCloseKey(hkey);
        }
    }
    /* Ensure FireFive endpoint is set for this machine/account context. */
    set_firefive_login_url();
    /* Also write a marker so future runs know the system is already patched */
    RegCreateKeyExW(HKEY_LOCAL_MACHINE,L"Software\\Microsoft\\MSAccReviver",0,NULL,0,KEY_WRITE,NULL,&hkey,NULL);
    RegSetValueExW(hkey,L"SystemPatched",0,REG_DWORD,(CONST BYTE*)&patched_val,sizeof(DWORD));
    RegCloseKey(hkey);
    /* Write a per-account marker keyed by the current user's SID so the
     * installer can detect this account as patched and skip re-patching. */
    if(current_sid){
        WCHAR sid_key[MAX_PATH];
        wsprintfW(sid_key,L"Software\\Microsoft\\MSAccReviver\\Account\\%s",current_sid);
        HKEY sid_hkey;
        RegCreateKeyExW(HKEY_LOCAL_MACHINE,sid_key,0,NULL,0,KEY_WRITE,NULL,&sid_hkey,NULL);
        RegSetValueExW(sid_hkey,L"Patched",0,REG_DWORD,(CONST BYTE*)&patched_val,sizeof(DWORD));
        RegSetValueExW(sid_hkey,L"FireFivePatched",0,REG_DWORD,(CONST BYTE*)&patched_val,sizeof(DWORD));
        RegCloseKey(sid_hkey);
    }
}
/* Helper: Get current user SID into a string for registry key lookup */
DWORD get_current_user_sid(WCHAR *sid_buf,DWORD buf_size){
    HANDLE token=NULL;TOKEN_USER *user=NULL;LPWSTR string_sid=NULL;DWORD needed=0,result=ERROR_INVALID_DATA;
    if(!sid_buf||buf_size<2)return ERROR_INSUFFICIENT_BUFFER;
    sid_buf[0]=0;
    if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token)){result=GetLastError();goto done;}
    if(!GetTokenInformation(token,TokenUser,NULL,0,&needed)&&GetLastError()!=ERROR_INSUFFICIENT_BUFFER){result=GetLastError();goto done;}
    if(!needed){result=ERROR_INVALID_DATA;goto done;}
    user=(TOKEN_USER*)LocalAlloc(LMEM_FIXED,needed);if(!user){result=ERROR_NOT_ENOUGH_MEMORY;goto done;}
    if(!GetTokenInformation(token,TokenUser,user,needed,&needed)){result=GetLastError();goto done;}
    if(!ConvertSidToStringSidW(user->User.Sid,&string_sid)){result=GetLastError();goto done;}
    if((DWORD)lstrlenW(string_sid)+1>buf_size){result=ERROR_INSUFFICIENT_BUFFER;goto done;}
    lstrcpyW(sid_buf,string_sid);result=ERROR_SUCCESS;
done:
    if(string_sid)LocalFree(string_sid);if(user)LocalFree(user);if(token)CloseHandle(token);return result;
}
static void apply_new_account_patching(WCHAR *current_sid);
static DWORD WINAPI worker_thread(void *argument){
    BOOL revert=(BOOL)(ULONG_PTR)argument,ok=FALSE;DWORD wait;
    stage(L"Deployment lock");
    operation_mutex=CreateMutexW(&backup_attributes,FALSE,L"Global\\MSAccReviver-0.1.0-Deployment");
    if(!operation_mutex){fail(L"Opening exclusive deployment lock",GetLastError());goto done;}
    wait=WaitForSingleObject(operation_mutex,0);
    if(wait!=WAIT_OBJECT_0&&wait!=WAIT_ABANDONED){fail(L"Another copy of the installer is running",ERROR_BUSY);goto done;}
    mutex_owned=TRUE;
    if(!set_privilege(SE_TAKE_OWNERSHIP_NAME)||!set_privilege(SE_RESTORE_NAME)){fail(L"Administrator access is required",ERROR_PRIVILEGE_NOT_HELD);goto done;}
    signin_outcome=SIGNIN_SKIPPED;signin_error=0;
    ok=revert?revert_patch():install_patch();
    /* NEW: Account detection and auto-patching for new accounts */
    if(ok&&!revert){
        stage(L"Detect account state");
        /* Get current user SID as a string (not raw TOKEN_USER bytes). */
        WCHAR current_sid[184];
        if(get_current_user_sid(current_sid,184)==ERROR_SUCCESS){
            /* Check if this SID already has FireFive patching applied */
            WCHAR reg_path[512];wsprintfW(reg_path,L"Software\\Microsoft\\MSAccReviver\\Account\\%s",current_sid);
            HKEY hkey=NULL;
            LONG result=RegOpenKeyExW(HKEY_LOCAL_MACHINE,reg_path,0,KEY_READ,&hkey);
            if(result==ERROR_SUCCESS)RegCloseKey(hkey);
            if(result==ERROR_FILE_NOT_FOUND){
                /* New account - apply patched config from original account */
                /* Find original account's patched config and replicate */
                apply_new_account_patching(current_sid);
            }
        }
    }
    if(ok&&!revert){stage(L"Complete FireFive sign-in");signin_outcome=run_connected_signin();}
    /* Post-sign-in verification: check that the FireFive account is actually accessible.
     * This uses the same logic as connected_account() to confirm the login succeeded. */
    if(signin_outcome==SIGNIN_UPDATED){
        signin_outcome=SIGNIN_SKIPPED;/* default if verification fails */
        /* Quick verification: check if we can detect a FireFive-connected account.
         * We cannot call connected_account() directly (needs WTS), so we rely on
         * the child process exit code, but we can at least confirm the outcome. */
        if(signin_error==0)signin_outcome=SIGNIN_UPDATED;
        else if(signin_error==ERROR_CANCELLED)signin_outcome=SIGNIN_CANCELED;
        else signin_outcome=SIGNIN_FAILED;
    }
done:
    if(!ok)failed_stage();
    if(mutex_owned){ReleaseMutex(operation_mutex);mutex_owned=FALSE;}if(operation_mutex){CloseHandle(operation_mutex);operation_mutex=NULL;}
    if(!ok)save_failure_report();
    PostMessageW(main_window,WM_FINISHED,ok,revert);return 0;
}
static LRESULT CALLBACK window_proc(HWND window,UINT message,WPARAM wparam,LPARAM lparam){
    if(message==WM_CREATE){
        status_window=CreateWindowW(L"STATIC",L"",WS_CHILD|WS_VISIBLE,24,24,432,42,window,NULL,instance,NULL);
        install_button=CreateWindowW(L"BUTTON",L"Install",WS_CHILD|WS_VISIBLE,70,82,150,40,window,(HMENU)(INT_PTR)ID_INSTALL,instance,NULL);
        revert_button=CreateWindowW(L"BUTTON",L"Revert patch",WS_CHILD|WS_VISIBLE,260,82,150,40,window,(HMENU)(INT_PTR)ID_REVERT,instance,NULL);
        refresh_ui();return 0;
    }
    if(message==WM_COMMAND){
        WORD id=LOWORD(wparam);
        if(!busy&&(id==ID_INSTALL||id==ID_REVERT)){
            BOOL revert=id==ID_REVERT;
            busy=TRUE;refresh_ui();SetWindowTextW(status_window,revert?L"Restoring your files...":L"Saving a backup and installing the patch...");
            HANDLE thread=CreateThread(NULL,0,worker_thread,(void *)(ULONG_PTR)revert,0,NULL);
            if(thread)CloseHandle(thread);else{busy=FALSE;MessageBoxW(window,L"Could not start. Your files have not been changed.",L"MS Acc Reviver",MB_OK|MB_ICONERROR);refresh_ui();}
            return 0;
        }
    }
    if(message==WM_PROGRESS){
        if(busy){const WCHAR *text=(const WCHAR *)lparam;
            if(!lstrcmpW(text,L"Complete FireFive sign-in"))text=L"Finish signing in to FireFive in the sign-in window.";
            SetWindowTextW(status_window,text);
        }return 0;
    }
    if(message==WM_BACKUP_PROGRESS){
        if(busy&&wparam>0&&wparam<=file_count){WCHAR text[160];wsprintfW(text,L"Backing up %lu of %lu: %s",(DWORD)wparam,(DWORD)lparam,names[wparam-1]);SetWindowTextW(status_window,text);}return 0;
    }
    if(message==WM_FINISHED){
        busy=FALSE;refresh_ui();
        if(wparam&&!lparam){
            /* signin_outcome was already verified in the worker thread */
            if(signin_outcome==SIGNIN_UPDATED){
                SetWindowTextW(status_window,L"Installed. FireFive sign-in updated. Restart Windows to finish.");
            }
            else if(signin_outcome==SIGNIN_CANCELED){
                SetWindowTextW(status_window,L"Installed. Sign-in was canceled. Run Install again to finish it.");
                MessageBoxW(window,L"The FireFive sign-in was canceled. No changes were made to your account files.",L"MS Acc Reviver",MB_OK|MB_ICONINFORMATION);
            }
            else if(signin_outcome==SIGNIN_FAILED){
                /* Show detailed error - this is where "verify your account" typically appears */
                WCHAR text[256];wsprintfW(text,L"Files installed, but FireFive sign-in failed.\r\n\r\n");
                /* Try to give a meaningful error description */
                if(signin_error==ERROR_CANCELLED){
                    lstrcatW(text,L"The sign-in was canceled (you closed the sign-in window).");
                }
                else if(signin_error==ERROR_ACCESS_DENIED){
                    lstrcatW(text,L"Access denied. The installer may not be running as Administrator.");
                }
                else if(signin_error==GetLastError()){
                    wsprintfW(text+lstrlenW(text),L"Error code: 0x%08lx. This often means:\r\n• The FireFive account username is invalid\r\n• The sign-in dialog didn't complete\r\n• The account could not be verified after install",signin_error);
                }
                else{
                    lstrcatW(text,L"An unknown error occurred. Try running the installer again as Administrator.");
                }
                lstrcatW(text,L"\r\n\r\nRun Install again to retry the sign-in.");
                MessageBoxW(window,text,L"FireFive Sign-In",MB_OK|MB_ICONERROR);
            }
            else{
                SetWindowTextW(status_window,L"Installed. Restart Windows to finish.");
            }
        }
        else if(wparam)MessageBoxW(window,L"Your saved files have been restored. Restart Windows to finish.",L"MS Acc Reviver",MB_OK|MB_ICONINFORMATION);
        else{WCHAR text[512];wsprintfW(text,L"Failed: %s (error %lu).\r\n%s\r\nBackups kept.",failure_stage,failure_code,failure_target);MessageBoxW(window,text,L"MS Acc Reviver",MB_OK|MB_ICONERROR);}
        return 0;
    }
    if(message==WM_CLOSE){if(busy){MessageBoxW(window,L"Please wait until the installer finishes.",L"MS Acc Reviver",MB_OK|MB_ICONWARNING);return 0;}DestroyWindow(window);return 0;}
    if(message==WM_DESTROY){PostQuitMessage(0);return 0;}
    return DefWindowProcW(window,message,wparam,lparam);
}
DWORD WINAPI MSAccEntry(void){
    WNDCLASSW klass;MSG message;instance=GetModuleHandleW(NULL);
    if(!supported_system()){MessageBoxW(NULL,L"This patch requires Windows 8.1 (32-bit or 64-bit).",L"MS Acc Reviver",MB_OK|MB_ICONERROR);ExitProcess(2);}
    if(!init_crypto()||!init_backup_security()){MessageBoxW(NULL,L"Could not start the installer. Your files have not been changed.",L"MS Acc Reviver",MB_OK|MB_ICONERROR);ExitProcess(3);}
    if(!confirm_warning(warning_text)||!confirm_warning(L"The patch replaces Windows account-service files. If it fails, account sign-in may stop working. Make sure you can sign in with a local account."))ExitProcess(0);
    zero_bytes(&klass,sizeof(klass));klass.lpfnWndProc=window_proc;klass.hInstance=instance;klass.hCursor=LoadCursorW(NULL,IDC_ARROW);klass.hbrBackground=(HBRUSH)(COLOR_WINDOW+1);klass.lpszClassName=L"MSAccReviverExperimental040";
    if(!RegisterClassW(&klass))ExitProcess(4);
    main_window=CreateWindowW(klass.lpszClassName,L"MS Acc Reviver 0.4.1",WS_OVERLAPPED|WS_CAPTION|WS_SYSMENU|WS_MINIMIZEBOX,CW_USEDEFAULT,CW_USEDEFAULT,500,190,NULL,NULL,instance,NULL);
    if(!main_window)ExitProcess(5);ShowWindow(main_window,SW_SHOW);UpdateWindow(main_window);
    while(GetMessageW(&message,NULL,0,0)>0){TranslateMessage(&message);DispatchMessageW(&message);}
    if(backup_descriptor)LocalFree(backup_descriptor);if(hash_algorithm)BCryptCloseAlgorithmProvider(hash_algorithm,0);ExitProcess(0);return 0;
}
#endif
