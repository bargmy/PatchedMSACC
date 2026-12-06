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
#include <wincrypt.h>
#include <tlhelp32.h>
static BOOL pin_name(void);
static BOOL register_maintain_task(void);
static void remove_maintenance(void);
static void maintain_log(const WCHAR *line);
static BOOL owned_connected_name(const USER_INFO_24 *user,WCHAR out[65]);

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
#define COUNT_OF(array) (sizeof(array)/sizeof((array)[0]))
_Static_assert(COUNT_OF(names32)==COUNT_OF(payloads32),"x86 payload and target counts differ");
_Static_assert(COUNT_OF(names64)==COUNT_OF(payloads64),"x64 payload and target counts differ");
_Static_assert(COUNT_OF(names64)==FILES_MAX,"x64 targets must fit the rollback state");
_Static_assert(COUNT_OF(names32)<=FILES_MAX,"x86 targets must fit the rollback state");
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
static DWORD test_service_start_type=SERVICE_DEMAND_START;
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
static void select_payloads(void){names=native64?names64:names32;payloads=native64?payloads64:payloads32;original_payload=native64?&original64:&original32;file_count=native64?COUNT_OF(payloads64):COUNT_OF(payloads32);}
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

#ifndef MSACC_UNIT_TEST
static BOOL service_status(SC_HANDLE service,SERVICE_STATUS_PROCESS *status){
    DWORD needed;
    return QueryServiceStatusEx(service,SC_STATUS_PROCESS_INFO,(BYTE *)status,sizeof(*status),&needed);
}
static BOOL wait_service_stable(SC_HANDLE service,SERVICE_STATUS_PROCESS *status){
    DWORD start=GetTickCount();
    do{
        if(!service_status(service,status))return FALSE;
        if(status->dwCurrentState!=SERVICE_START_PENDING&&status->dwCurrentState!=SERVICE_STOP_PENDING)return TRUE;
        Sleep(150);
    }while((DWORD)(GetTickCount()-start)<30000);
    SetLastError(ERROR_SERVICE_REQUEST_TIMEOUT);
    return FALSE;
}
#endif
static BOOL service_info(BOOL *running,DWORD *start_type){
#ifdef MSACC_UNIT_TEST
    *running=test_service_running;*start_type=test_service_start_type;return TRUE;
#else
    SC_HANDLE manager=NULL,service=NULL;SERVICE_STATUS_PROCESS status;DWORD needed=0;
    QUERY_SERVICE_CONFIGW *config=NULL;BOOL ok=FALSE;
    manager=OpenSCManagerW(NULL,NULL,SC_MANAGER_CONNECT);if(!manager)goto done;
    service=OpenServiceW(manager,L"wlidsvc",SERVICE_QUERY_STATUS|SERVICE_QUERY_CONFIG);if(!service)goto done;
    if(!wait_service_stable(service,&status))goto done;
    if(status.dwCurrentState!=SERVICE_RUNNING&&status.dwCurrentState!=SERVICE_STOPPED){SetLastError(ERROR_SERVICE_CANNOT_ACCEPT_CTRL);goto done;}
    if(QueryServiceConfigW(service,NULL,0,&needed)||GetLastError()!=ERROR_INSUFFICIENT_BUFFER||needed<sizeof(*config)||needed>65536)goto done;
    config=(QUERY_SERVICE_CONFIGW *)HeapAlloc(GetProcessHeap(),0,needed);
    if(!config){SetLastError(ERROR_NOT_ENOUGH_MEMORY);goto done;}
    if(!QueryServiceConfigW(service,config,needed,&needed))goto done;
    *running=status.dwCurrentState==SERVICE_RUNNING;*start_type=config->dwStartType;ok=TRUE;
done:{
    DWORD error=GetLastError();
    if(config)HeapFree(GetProcessHeap(),0,config);
    if(service)CloseServiceHandle(service);
    if(manager)CloseServiceHandle(manager);
    if(!ok){fail(L"Read wlidsvc status",error);return FALSE;}
    return TRUE;
}
#endif
}
static BOOL service_change(BOOL running){
#ifdef MSACC_UNIT_TEST
    if(running&&test_fail_start){test_fail_start=FALSE;return fail(L"Synthetic service-start failure",ERROR_SERVICE_REQUEST_TIMEOUT);}
    if(running&&!test_service_running&&test_service_start_type==SERVICE_DISABLED)return fail(L"Start wlidsvc",ERROR_SERVICE_DISABLED);
    if(running&&test_refresh_config_on_start){
        BYTE sha[32];test_refresh_config_on_start=FALSE;
        if(!hash_file(test_refresh_config_source,sha)||!copy_file_verified(test_refresh_config_source,config_target,FALSE,FALSE,sha))return fail(L"Synthetic native config refresh",GetLastError());
    }
    if(!running&&test_service_running)test_stop_calls++;
    test_service_running=running;return TRUE;
#else
    SC_HANDLE manager=NULL,service=NULL;SERVICE_STATUS_PROCESS status;SERVICE_STATUS ignored;
    const WCHAR *operation=running?L"Start wlidsvc":L"Stop wlidsvc";
    DWORD target=running?SERVICE_RUNNING:SERVICE_STOPPED;BOOL ok=FALSE;
    manager=OpenSCManagerW(NULL,NULL,SC_MANAGER_CONNECT);if(!manager)goto done;
    service=OpenServiceW(manager,L"wlidsvc",SERVICE_QUERY_STATUS|(running?SERVICE_START:SERVICE_STOP));if(!service)goto done;
    if(!wait_service_stable(service,&status))goto done;
    if(status.dwCurrentState==target){ok=TRUE;goto done;}
    if(running){
        if(!StartServiceW(service,0,NULL)&&GetLastError()!=ERROR_SERVICE_ALREADY_RUNNING)goto done;
    }else if(!ControlService(service,SERVICE_CONTROL_STOP,&ignored)&&GetLastError()!=ERROR_SERVICE_NOT_ACTIVE)goto done;
    if(!wait_service_stable(service,&status))goto done;
    if(status.dwCurrentState==target){ok=TRUE;goto done;}
    if(running&&status.dwCurrentState==SERVICE_STOPPED){
        DWORD error=status.dwWin32ExitCode;
        if(error==ERROR_SERVICE_SPECIFIC_ERROR){
            wsprintfW(service_failure_stage,L"Start wlidsvc: service HRESULT 0x%08lX",status.dwServiceSpecificExitCode);
        }else{
            wsprintfW(service_failure_stage,L"Start wlidsvc: stopped, exit 0x%08lX",error);
        }
        operation=service_failure_stage;
        SetLastError(error?error:ERROR_PROCESS_ABORTED);
    }else SetLastError(ERROR_SERVICE_CANNOT_ACCEPT_CTRL);
done:{
    DWORD error=GetLastError();if(service)CloseServiceHandle(service);if(manager)CloseServiceHandle(manager);
    return ok?TRUE:fail(operation,error);
}
#endif
}
static BOOL restore_service(const Snapshot *snapshot){
    BOOL running;DWORD type;
    if(!service_info(&running,&type))return FALSE;
    if(type!=snapshot->start_type){
#ifdef MSACC_UNIT_TEST
        test_service_start_type=snapshot->start_type;
#else
        SC_HANDLE manager=OpenSCManagerW(NULL,NULL,SC_MANAGER_CONNECT),service=NULL;
        if(manager)service=OpenServiceW(manager,L"wlidsvc",SERVICE_CHANGE_CONFIG);
        BOOL changed=service&&ChangeServiceConfigW(service,SERVICE_NO_CHANGE,snapshot->start_type,
            SERVICE_NO_CHANGE,NULL,NULL,NULL,NULL,NULL,NULL,NULL);
        DWORD error=GetLastError();
        if(service)CloseServiceHandle(service);
        if(manager)CloseServiceHandle(manager);
        if(!changed)return fail(L"Restore wlidsvc startup type",error);
#endif
    }
    BOOL expected=snapshot->service_running!=0;
    if(!service_change(expected)||!service_info(&running,&type))return FALSE;
    if(running!=expected||type!=snapshot->start_type)return fail(L"Verify restored wlidsvc configuration",ERROR_INVALID_DATA);
    return TRUE;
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
    if(snapshot->service_running>1||
       (snapshot->start_type!=SERVICE_AUTO_START&&snapshot->start_type!=SERVICE_DEMAND_START&&snapshot->start_type!=SERVICE_DISABLED))
        return fail(L"Invalid backed-up wlidsvc configuration",ERROR_INVALID_DATA);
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
#include "installer_registry.h"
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
    BOOL running;DWORD type;
    if(!service_info(&running,&type))return -1;
    if(!running)return 0;
    int endpoint=endpoint_is_current();
    if(endpoint!=1)return endpoint;
    return verify_started_install(sha)?1:-1;
}
/* A stock service with different version-resource bytes or an overlay is
 * compatible only when its loader headers and all other sections match the
 * pinned Windows 8.1 image. Never load the target DLL to inspect it. */
static BOOL file_region_matches(HANDLE file,DWORD offset,const BYTE *expected,DWORD size){
    BYTE buffer[4096];LARGE_INTEGER position;position.QuadPart=offset;
    if(!SetFilePointerEx(file,position,NULL,FILE_BEGIN))return FALSE;
    while(size){
        DWORD got,chunk=size>sizeof(buffer)?sizeof(buffer):size;
        if(!ReadFile(file,buffer,chunk,&got,NULL)||got!=chunk||!equal_bytes(buffer,expected,chunk))return FALSE;
        size-=chunk;expected+=chunk;
    }
    return TRUE;
}
static BOOL compatible_stock_service(HANDLE file,const IMAGE_DOS_HEADER *dos,const IMAGE_FILE_HEADER *header){
    const BYTE *stock=NULL;DWORD bytes=0,header_bytes;
    if(!resource_bytes(original_payload,&stock,&bytes))return FALSE;
    DWORD sections=(DWORD)dos->e_lfanew+sizeof(DWORD)+sizeof(*header)+header->SizeOfOptionalHeader;
    header_bytes=sections+header->NumberOfSections*sizeof(IMAGE_SECTION_HEADER);
    if(!header->NumberOfSections||header_bytes>bytes||!file_region_matches(file,0,stock,header_bytes))return FALSE;
    for(DWORD i=0;i<header->NumberOfSections;i++){
        IMAGE_SECTION_HEADER section;
        copy_bytes(&section,stock+sections+i*sizeof(section),sizeof(section));
        DWORD offset=section.PointerToRawData,size=section.SizeOfRawData;
        if(!size)continue;
        if(offset>bytes||size>bytes-offset)return FALSE;
        if(equal_bytes(section.Name,".rsrc\0\0",IMAGE_SIZEOF_SHORT_NAME)&&
           !(section.Characteristics&(IMAGE_SCN_MEM_EXECUTE|IMAGE_SCN_MEM_WRITE))){
            LARGE_INTEGER length;
            if(!GetFileSizeEx(file,&length)||length.QuadPart<(LONGLONG)offset+size)return FALSE;
        }else if(!file_region_matches(file,offset,stock+offset,size))return FALSE;
    }
    return TRUE;
}
static BOOL validate_input_main(void){
    WCHAR target[MAX_PATH];BYTE hash[32];IMAGE_DOS_HEADER dos={0};DWORD got,signature;IMAGE_FILE_HEADER header;WORD magic;LARGE_INTEGER offset;
    if(!target_path(0,target)||!no_reparse(target,FALSE)||!hash_file(target,hash))return fail(L"Reading installed wlidsvc.dll",GetLastError());
    HANDLE file=open_native(target,GENERIC_READ,FILE_SHARE_READ,OPEN_EXISTING,NULL);
    if(file==INVALID_HANDLE_VALUE)return fail(L"Reading installed wlidsvc.dll",GetLastError());
    BOOL valid=ReadFile(file,&dos,sizeof(dos),&got,NULL)&&got==sizeof(dos)&&dos.e_magic==IMAGE_DOS_SIGNATURE&&dos.e_lfanew>=(LONG)sizeof(dos)&&dos.e_lfanew<(LONG)FILE_CAP;
    offset.QuadPart=dos.e_lfanew;
    valid=valid&&SetFilePointerEx(file,offset,NULL,FILE_BEGIN)&&ReadFile(file,&signature,sizeof(signature),&got,NULL)&&got==sizeof(signature)&&signature==IMAGE_NT_SIGNATURE;
    valid=valid&&ReadFile(file,&header,sizeof(header),&got,NULL)&&got==sizeof(header)&&header.Machine==(native64?IMAGE_FILE_MACHINE_AMD64:IMAGE_FILE_MACHINE_I386)&&(header.Characteristics&IMAGE_FILE_DLL)&&header.SizeOfOptionalHeader>=sizeof(magic);
    valid=valid&&ReadFile(file,&magic,sizeof(magic),&got,NULL)&&got==sizeof(magic)&&magic==(native64?IMAGE_NT_OPTIONAL_HDR64_MAGIC:IMAGE_NT_OPTIONAL_HDR32_MAGIC);
    BOOL known=FALSE;
    if(valid){
        known=equal_bytes(hash,original_payload->sha,32)||equal_bytes(hash,payloads[0].sha,32)||
            equal_bytes(hash,native64?previous_patched64_sha:previous_patched32_sha,32)||
            (!native64&&equal_bytes(hash,legacy_patched32_sha,32))||compatible_stock_service(file,&dos,&header);
    }
    CloseHandle(file);
    if(!valid)return fail(L"wlidsvc.dll must be a readable DLL matching the selected x86/x64 architecture",ERROR_BAD_EXE_FORMAT);
    return known?TRUE:fail(L"Unsupported wlidsvc.dll build; no files changed",ERROR_REVISION_MISMATCH);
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
            return fail(L"Unsupported Windows account API build; no files changed",ERROR_REVISION_MISMATCH);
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
    if(!capture_snapshot(directory,&state->original)||!state->original.files[0].exists||!save_endpoint(directory))return FALSE;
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
    if(!random_id(state->operation_id)||!generation_path(state->operation_id,directory)||!secure_directory(directory)||!capture_snapshot(directory,&state->operation)||!capture_config(directory,FALSE)||!save_endpoint(directory))return FALSE;
    state->phase=phase;
    if(!write_state(id,state)||!write_active(id))return fail(L"Writing durable recovery journal",GetLastError());return TRUE;
}
static BOOL rollback_operation(const WCHAR *id,State *state){
    WCHAR directory[MAX_PATH];ConfigSnapshot config;
    if(!generation_path(state->operation_id,directory)||!validate_snapshot(directory,&state->operation)||
       read_config_snapshot(directory,&config)<0||load_endpoint(directory,NULL)<0||!service_change(FALSE)||
       !restore_snapshot(directory,&state->operation)||!restore_config(directory)||!restore_endpoint(directory)||
       !restore_service(&state->operation))return FALSE;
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
        if(!changed||write_state(id,&state)){pin_name();register_maintain_task();return TRUE;}
        return FALSE;
    }}
    stage(L"Save recovery journal");if(!begin_operation(id,&state,PH_PREPARE)||!generation_path(state.operation_id,operation_directory))return failed_stage();
    pending=TRUE;
    stage(L"Prepare config");if(!join_path(candidate,operation_directory,L"config-patched.dll")||!build_config_candidate(config_target,candidate,config_sha))goto failed;
    if(existing&&desired_present()&&accepted_config(config_sha)){
        if(!set_firefive_login_url()||!service_change(TRUE))goto failed;
        goto verify;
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
verify:
    stage(L"Verify installed files");if(!verify_started_install(config_sha))goto failed;
    if(!service_info(&running,&start_type))goto failed;
    if(!running||start_type!=state.operation.start_type){
        fail(L"Post-install service health/startup verification",running?ERROR_INVALID_DATA:ERROR_SERVICE_NOT_ACTIVE);
        goto failed;
    }
    for(DWORD i=0;i<file_count;i++)copy_bytes(state.installed[i],payloads[i].sha,32);
    state.phase=PH_ACTIVE;if(!write_state(id,&state)){fail(L"Committing installation state",GetLastError());goto failed;}
    pin_name();register_maintain_task();
    return TRUE;
failed:
    failed_stage();
    if(pending){const WCHAR *saved_stage=failure_stage;DWORD saved_code=failure_code;WCHAR saved_target[64];lstrcpyW(saved_target,failure_target);
        if(!rollback_operation(id,&state))return fail(L"Installation failed and recovery needs attention; verified backups retained",ERROR_RECOVERY_FAILURE);
        failure_stage=saved_stage;failure_code=saved_code;lstrcpyW(failure_target,saved_target);SetLastError(saved_code);}
    return FALSE;
}
static BOOL revert_patch(void){
    State state;WCHAR id[33],directory[MAX_PATH],operation_directory[MAX_PATH],undo[MAX_PATH],target[MAX_PATH],security[MAX_PATH];stage(L"Read revert state");int existing=read_active(id,&state);
    if(existing!=1)return fail(L"No valid MS Acc Reviver backup state",ERROR_INVALID_DATA);
    if(state.phase!=PH_ACTIVE){stage(L"Recover files");return rollback_operation(id,&state)?TRUE:failed_stage();}
    ConfigSnapshot config;
    if(!generation_path(id,directory)||!validate_snapshot(directory,&state.original)||read_config_snapshot(directory,&config)<0||
       load_endpoint(directory,NULL)<0||!join_path(undo,directory,L"undo-wlidsvc.dll")||!file_matches(undo,state.undo_main_sha))
        return fail(L"Revert backup validation failed; no files changed",ERROR_INVALID_DATA);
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
    if(!restore_endpoint(directory)||!restore_service(&state.original))goto failed;
    if(!clear_active()){fail(L"Committing revert state",GetLastError());goto failed;}
    remove_maintenance();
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
static BOOL repair_one_path(const WCHAR *path,BOOL directory){
    static const WCHAR directory_sddl[]=L"O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    static const WCHAR file_sddl[]=L"O:BAG:BAD:P(A;FA;;;SY)(A;FA;;;BA)";
    DWORD error;BYTE sid[SECURITY_MAX_SID_SIZE];DWORD sid_size=sizeof(sid);
    PSECURITY_DESCRIPTOR descriptor=NULL;PACL dacl=NULL;BOOL present=FALSE,ok=FALSE;
    if(!CreateWellKnownSid(WinBuiltinAdministratorsSid,NULL,sid,&sid_size))return FALSE;
    error=SetNamedSecurityInfoW((LPWSTR)path,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION,sid,NULL,NULL,NULL);
    if(error!=ERROR_SUCCESS)return FALSE;
    if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(directory?directory_sddl:file_sddl,SDDL_REVISION_1,&descriptor,NULL))return FALSE;
    if(GetSecurityDescriptorDacl(descriptor,&present,&dacl,FALSE)&&present)
        error=SetNamedSecurityInfoW((LPWSTR)path,SE_FILE_OBJECT,DACL_SECURITY_INFORMATION|PROTECTED_DACL_SECURITY_INFORMATION,NULL,NULL,dacl,NULL);
    else error=ERROR_INVALID_SECURITY_DESCR;
    ok=error==ERROR_SUCCESS&&trusted_directory(path);
    if(descriptor)LocalFree(descriptor);
    return ok;
}
static BOOL repair_tree(const WCHAR *path){
    DWORD a=attributes_of(path);BOOL ok;
    if(a==INVALID_FILE_ATTRIBUTES)return FALSE;
    ok=repair_one_path(path,(a&FILE_ATTRIBUTE_DIRECTORY)!=0);
    if(a&FILE_ATTRIBUTE_DIRECTORY){
        WCHAR pattern[MAX_PATH];WIN32_FIND_DATAW data;HANDLE find;
        if(lstrlenW(path)+3>=MAX_PATH)return FALSE;
        lstrcpyW(pattern,path);lstrcatW(pattern,L"\\*");
        find=FindFirstFileW(pattern,&data);
        if(find!=INVALID_HANDLE_VALUE){
            do{
                if(lstrcmpW(data.cFileName,L".")&&lstrcmpW(data.cFileName,L"..")){
                    WCHAR child[MAX_PATH];
                    if(lstrlenW(path)+lstrlenW(data.cFileName)+2>=MAX_PATH||
                       !join_path(child,path,data.cFileName)||!repair_tree(child))ok=FALSE;
                }
            }while(FindNextFileW(find,&data));
            FindClose(find);
        }
    }
    return ok;
}
static BOOL repair_backup_security(void){
    DWORD a=attributes_of(backup_root);
    if(a==INVALID_FILE_ATTRIBUTES)return TRUE;
    if(!(a&FILE_ATTRIBUTE_DIRECTORY))return FALSE;
    return repair_tree(backup_root);
}
static BOOL run_hidden_shell(const WCHAR *args){
    WCHAR cmd[1200]; STARTUPINFOW si; PROCESS_INFORMATION pi; DWORD wait,code=1; BOOL ok=FALSE;
    if(!args||lstrlenW(args)+10>=1200)return FALSE;
    lstrcpyW(cmd,L"cmd.exe /c "); lstrcatW(cmd,args);
    zero_bytes(&si,sizeof(si)); zero_bytes(&pi,sizeof(pi));
    si.cb=sizeof(si); si.dwFlags=STARTF_USESHOWWINDOW; si.wShowWindow=SW_HIDE;
    if(CreateProcessW(NULL,cmd,NULL,NULL,FALSE,CREATE_NO_WINDOW,NULL,NULL,&si,&pi)){
        wait=WaitForSingleObject(pi.hProcess,30000);
        if(wait==WAIT_OBJECT_0&&GetExitCodeProcess(pi.hProcess,&code)&&code==0)ok=TRUE;
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
    return ok;
}
static BOOL install_patch(void);
static BOOL pin_name(void);
static BOOL record_firefive_email(void);
static BOOL maintain_executable(WCHAR out[MAX_PATH]);
static void maintain_log(const WCHAR *line);
typedef HRESULT (WINAPI *WlidInitializeFn)(GUID *,DWORD,DWORD);
typedef HRESULT (WINAPI *WlidCreateIdentityFn)(LPCWSTR,DWORD,HANDLE *);
typedef HRESULT (WINAPI *WlidSetCredentialFn)(HANDLE,LPCWSTR,void *);
typedef HRESULT (WINAPI *WlidLogonIdentityFn)(HANDLE,LPCWSTR,DWORD);
typedef HRESULT (WINAPI *WlidCloseIdentityFn)(HANDLE);
typedef HRESULT (WINAPI *WlidUninitializeFn)(void);
/* Last credential that was found, so the failure counter is charged once per
 * run instead of once per retry. */
static WCHAR relogin_sid[256];
static REGSAM relogin_view;
static WCHAR relogin_account[65];
/* Primary token of the user logged on to `session`. WTSQueryUserToken needs
 * SeTcbPrivilege; the shell (explorer.exe) token is the fallback and needs
 * none, so this also works from a plain elevated admin prompt. */

static BOOL wlid_logon(const WCHAR *account,const WCHAR *password,WCHAR *detail,DWORD detail_cch){
    HMODULE module=LoadLibraryW(L"wlidcli.dll");BOOL ok=FALSE;HANDLE identity=NULL;
    WlidInitializeFn initialize;WlidCreateIdentityFn create;WlidSetCredentialFn set;WlidLogonIdentityFn logon;WlidCloseIdentityFn close;WlidUninitializeFn uninitialize;
    if(detail&&detail_cch)detail[0]=0;
    if(!module){if(detail)wsprintfW(detail,L"wlid: no wlidcli.dll");return FALSE;}
    initialize=(WlidInitializeFn)(void *)GetProcAddress(module,"Initialize");
    create=(WlidCreateIdentityFn)(void *)GetProcAddress(module,"CreateIdentityHandle");
    set=(WlidSetCredentialFn)(void *)GetProcAddress(module,"SetCredential");
    logon=(WlidLogonIdentityFn)(void *)GetProcAddress(module,"LogonIdentity");
    close=(WlidCloseIdentityFn)(void *)GetProcAddress(module,"CloseIdentityHandle");
    uninitialize=(WlidUninitializeFn)(void *)GetProcAddress(module,"Uninitialize");
    if(initialize&&create&&set&&logon&&close&&uninitialize){
        GUID app={0x17c49163,0xc0ac,0x4be1,{0xbd,0x69,0x09,0x06,0xfb,0x2a,0x2a,0x43}};
        HRESULT init=initialize(&app,1,0),made=E_FAIL,cred=E_FAIL,logged=E_FAIL;
        if(SUCCEEDED(init)){
            made=create(account,0,&identity);
            if(SUCCEEDED(made))cred=set(identity,L"ps:password",(void *)password);
            if(SUCCEEDED(cred))logged=logon(identity,L"MBI_SSL",0);
            if(SUCCEEDED(logged))ok=TRUE;
            if(identity)close(identity);
            uninitialize();
        }
        if(detail&&detail_cch)wsprintfW(detail,L"wlid init=0x%08lx create=0x%08lx set=0x%08lx logon=0x%08lx",(DWORD)init,(DWORD)made,(DWORD)cred,(DWORD)logged);
    }else if(detail&&detail_cch)wsprintfW(detail,L"wlid: exports missing");
    FreeLibrary(module);
    return ok;
}
static BOOL owned_firefive_name(const WCHAR *name){
    static const WCHAR suffix[]=L"@firefive.hienob.ir";
    DWORD n=0;
    if(!name)return FALSE;
    while(name[n]&&name[n]!=L'@'){
        WCHAR c=name[n];
        if(!((c>=L'a'&&c<=L'z')||(c>=L'A'&&c<=L'Z')||(c>=L'0'&&c<=L'9')||c==L'_'||c==L'.'||c==L'-')||n>=32)return FALSE;
        ++n;
    }
    if(n<3)return FALSE;
    return lstrcmpiW(name+n,suffix)==0;
}
static void credential_failed(const WCHAR *sid_text,REGSAM view){
    HKEY k=NULL;WCHAR key[512];DWORD failures=0,type=0,bytes=sizeof(failures);
    wsprintfW(key,L"%s\\Software\\Microsoft\\MSAccReviver",sid_text);
    if(RegOpenKeyExW(HKEY_USERS,key,0,KEY_READ|KEY_SET_VALUE|view,&k)!=ERROR_SUCCESS&&
       RegOpenKeyExW(HKEY_USERS,key,0,KEY_READ|KEY_SET_VALUE,&k)!=ERROR_SUCCESS)return;
    if(RegQueryValueExW(k,L"CredentialFailures",NULL,&type,(LPBYTE)&failures,&bytes)!=ERROR_SUCCESS||type!=REG_DWORD)failures=0;
    failures++;
    RegSetValueExW(k,L"CredentialFailures",0,REG_DWORD,(const BYTE *)&failures,sizeof(failures));
    if(failures>=3){
        RegDeleteValueW(k,L"CredentialBlob");
        RegDeleteValueW(k,L"CredentialAccount");
        RegDeleteValueW(k,L"CredentialFailures");
    }
    RegCloseKey(k);
}
static HANDLE session_user_token(DWORD session,DWORD *wts_error,DWORD *explorer_error){
    HANDLE token=NULL,process=NULL,primary=NULL,snapshot;PROCESSENTRY32W entry;
    *wts_error=0;*explorer_error=0;
    if(WTSQueryUserToken(session,&token)&&token)return token;
    *wts_error=GetLastError();token=NULL;
    snapshot=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0);
    if(snapshot==INVALID_HANDLE_VALUE){*explorer_error=GetLastError();return NULL;}
    entry.dwSize=sizeof(entry);
    if(Process32FirstW(snapshot,&entry)){
        do{
            DWORD owner=0;
            if(lstrcmpiW(entry.szExeFile,L"explorer.exe"))continue;
            if(!ProcessIdToSessionId(entry.th32ProcessID,&owner)||owner!=session)continue;
            process=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,entry.th32ProcessID);
            if(process&&OpenProcessToken(process,TOKEN_QUERY|TOKEN_DUPLICATE,&token)&&
               DuplicateTokenEx(token,TOKEN_QUERY|TOKEN_IMPERSONATE|TOKEN_DUPLICATE|TOKEN_ASSIGN_PRIMARY|TOKEN_ADJUST_DEFAULT|TOKEN_ADJUST_SESSIONID,NULL,SecurityImpersonation,TokenPrimary,&primary)){
                CloseHandle(token);token=primary;primary=NULL;CloseHandle(process);process=NULL;break;
            }
            if(primary){CloseHandle(primary);primary=NULL;}
            if(token){CloseHandle(token);token=NULL;}
            if(process){CloseHandle(process);process=NULL;}
        }while(Process32NextW(snapshot,&entry));
    }
    *explorer_error=token?0:GetLastError();
    CloseHandle(snapshot);
    return token;
}
static void remember_account(const WCHAR *account){
    HKEY key=NULL;int i;static const REGSAM views[2]={KEY_WOW64_64KEY,KEY_WOW64_32KEY};
    if(!owned_firefive_name(account))return;
    for(i=0;i<2;i++){
        if(RegCreateKeyExW(HKEY_LOCAL_MACHINE,L"Software\\Microsoft\\MSAccReviver",0,NULL,0,KEY_SET_VALUE|views[i],NULL,&key,NULL)==ERROR_SUCCESS){
            RegSetValueExW(key,L"FireFiveEmail",0,REG_SZ,(const BYTE *)account,(DWORD)((lstrlenW(account)+1)*sizeof(WCHAR)));
            RegCloseKey(key);key=NULL;
        }
    }
}
static int relogin_for_session(DWORD session,WCHAR *detail,DWORD detail_cch){
    HANDLE token=NULL;LPWSTR sid_text=NULL;DWORD needed=0,wts_error=0,explorer_error=0;
    WCHAR account[65]={0},key[512];BYTE *blob=NULL;DWORD blobSize=0;int result=0;BOOL impersonating=FALSE;REGSAM usedView=0;
    int seen_key=0,seen_account=0,seen_owned=0;
    if(detail&&detail_cch)detail[0]=0;
    token=session_user_token(session,&wts_error,&explorer_error);
    if(!token){
        if(detail&&detail_cch)wsprintfW(detail,L"no token wts=0x%08lx explorer=0x%08lx",wts_error,explorer_error);
        return 0;
    }
    /* The sizing call returns FALSE with ERROR_INSUFFICIENT_BUFFER by design;
     * use the returned length instead of testing its return value. */
    GetTokenInformation(token,TokenUser,NULL,0,&needed);
    if(needed&&needed<=65536){
        TOKEN_USER *user=(TOKEN_USER *)HeapAlloc(GetProcessHeap(),0,needed);
        if(user&&GetTokenInformation(token,TokenUser,user,needed,&needed)&&ConvertSidToStringSidW(user->User.Sid,&sid_text)){
            DWORD v;
            wsprintfW(key,L"%s\\Software\\Microsoft\\MSAccReviver",sid_text);
            for(v=0;v<2&&!blob;v++){
                REGSAM view=v?KEY_WOW64_32KEY:KEY_WOW64_64KEY;HKEY k=NULL;
                /* The per-user hive is not redirected; fall back to a plain open. */
                if(RegOpenKeyExW(HKEY_USERS,key,0,KEY_READ|view,&k)!=ERROR_SUCCESS&&
                   RegOpenKeyExW(HKEY_USERS,key,0,KEY_READ,&k)!=ERROR_SUCCESS)continue;
                DWORD type=0,bytes=64*sizeof(WCHAR);
                seen_key=1;
                if(RegQueryValueExW(k,L"CredentialAccount",NULL,&type,(LPBYTE)account,&bytes)==ERROR_SUCCESS&&type==REG_SZ){
                    account[64]=0;seen_account=1;
                    if(owned_firefive_name(account)){
                        seen_owned=1;
                        DWORD n=0;
                        if(RegQueryValueExW(k,L"CredentialBlob",NULL,&type,NULL,&n)==ERROR_SUCCESS&&type==REG_BINARY&&n&&n<=65536){
                            blob=(BYTE *)HeapAlloc(GetProcessHeap(),0,n);
                            if(blob&&RegQueryValueExW(k,L"CredentialBlob",NULL,&type,blob,&n)==ERROR_SUCCESS){blobSize=n;usedView=view;}
                            else if(blob){HeapFree(GetProcessHeap(),0,blob);blob=NULL;}
                        }
                    }
                }
                RegCloseKey(k);
            }
        }
        if(user)HeapFree(GetProcessHeap(),0,user);
    }
    if(!blob&&detail&&detail_cch&&!detail[0])
        wsprintfW(detail,L"no saved credential (sid=%s key=%d account=%d owned=%d)",sid_text?sid_text:L"?",seen_key,seen_account,seen_owned);
    if(blob&&account[0]){
        DATA_BLOB input={blobSize,blob},output={0,NULL};BOOL unprotected=FALSE;
        lstrcpynW(relogin_sid,sid_text?sid_text:L"",256);relogin_view=usedView;lstrcpynW(relogin_account,account,65);
        if(!ImpersonateLoggedOnUser(token)){
            if(detail&&detail_cch)wsprintfW(detail,L"impersonate=0x%08lx",GetLastError());
        }else{
            impersonating=TRUE;
            unprotected=CryptUnprotectData(&input,NULL,NULL,NULL,NULL,0,&output);
            if(!unprotected){
                DWORD user_error=GetLastError();
                /* Old machine-scope blob: decrypt as SYSTEM, then log on as the user. */
                RevertToSelf();impersonating=FALSE;
                unprotected=CryptUnprotectData(&input,NULL,NULL,NULL,NULL,0,&output);
                if(!unprotected){
                    if(detail&&detail_cch)wsprintfW(detail,L"decrypt user=0x%08lx machine=0x%08lx",user_error,GetLastError());
                }else if(!ImpersonateLoggedOnUser(token)){
                    if(detail&&detail_cch)wsprintfW(detail,L"re-impersonate=0x%08lx",GetLastError());
                    LocalFree(output.pbData);unprotected=FALSE;
                }else impersonating=TRUE;
            }
            if(unprotected){
                WCHAR wdetail[160];
                result=wlid_logon(account,(const WCHAR *)output.pbData,wdetail,160)?2:1;
                if(result==1&&detail&&detail_cch)lstrcpynW(detail,wdetail,detail_cch);
                if(output.pbData){SecureZeroMemory(output.pbData,output.cbData);LocalFree(output.pbData);}
            }else result=1;
        }
        if(impersonating)RevertToSelf();
    }
    if(blob){SecureZeroMemory(blob,blobSize);HeapFree(GetProcessHeap(),0,blob);}
    if(sid_text)LocalFree(sid_text);
    if(token)CloseHandle(token);
    return result;
}
static BOOL saved_relogin(void){
    DWORD start=GetTickCount();WCHAR detail[160]={0},line[420];BOOL sawCredential=FALSE,sawActive=FALSE;
    relogin_sid[0]=0;relogin_view=0;relogin_account[0]=0;
    /* Optional: WTSQueryUserToken needs it, the explorer fallback does not. */
    set_privilege(SE_TCB_NAME);
    for(;;){
        PWTS_SESSION_INFOW sessions=NULL;DWORD count=0,i;
        if(WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE,0,1,&sessions,&count)){
            for(i=0;i<count;i++){
                int r;
                if(sessions[i].State!=WTSActive)continue;
                sawActive=TRUE;
                r=relogin_for_session(sessions[i].SessionId,detail,160);
                if(r==2){WTSFreeMemory(sessions);remember_account(relogin_account);maintain_log(L"relogin ok");return TRUE;}
                if(r==1)sawCredential=TRUE;
            }
            WTSFreeMemory(sessions);
        }
        if(GetTickCount()-start>=60000){
            wsprintfW(line,L"relogin failed: %s",detail[0]?detail:(sawActive?L"no user session or credential":L"no active (WTSActive) session"));
            maintain_log(line);
            if(sawCredential&&relogin_sid[0]&&relogin_view)credential_failed(relogin_sid,relogin_view);
            return FALSE;
        }
        Sleep(2000);
    }
}
static BOOL throttle_exists(REGSAM view){
    HKEY key=NULL;LONG r=RegOpenKeyExW(HKEY_LOCAL_MACHINE,L"Software\\Microsoft\\IdentityCRL\\ThrottleCache",0,KEY_READ|view,&key);
    if(r==ERROR_SUCCESS){RegCloseKey(key);return TRUE;}return FALSE;
}
static BOOL delete_throttle(REGSAM view){
    HKEY key=NULL;LONG r=RegOpenKeyExW(HKEY_LOCAL_MACHINE,L"Software\\Microsoft\\IdentityCRL\\ThrottleCache",0,KEY_ALL_ACCESS|view,&key);
    if(r==ERROR_FILE_NOT_FOUND||r==ERROR_PATH_NOT_FOUND)return TRUE;
    if(r!=ERROR_SUCCESS)return FALSE;
    r=RegDeleteTreeW(key,NULL);
    if(r==ERROR_SUCCESS)r=RegDeleteKeyW(key,NULL);
    RegCloseKey(key);
    return r==ERROR_SUCCESS;
}
static void maintain_log(const WCHAR *line){
    WCHAR path[MAX_PATH],old[MAX_PATH],stamped[480];SYSTEMTIME now;char utf8[1200];int n;HANDLE file;DWORD wrote;WIN32_FILE_ATTRIBUTE_DATA info;
    if(!backup_root[0]||!join_path(path,backup_root,L"maintenance.log"))return;
    GetLocalTime(&now);
    /* pid groups lines from concurrent task instances; time orders them. */
    wsprintfW(stamped,L"%04u-%02u-%02u %02u:%02u:%02u pid=%lu %s",now.wYear,now.wMonth,now.wDay,now.wHour,now.wMinute,now.wSecond,(DWORD)GetCurrentProcessId(),line);
    n=WideCharToMultiByte(CP_UTF8,0,stamped,-1,utf8,sizeof(utf8),NULL,NULL);
    if(n<=1)return;
    if(GetFileAttributesExW(path,GetFileExInfoStandard,&info)&&
       ((LONGLONG)info.nFileSizeHigh<<32|info.nFileSizeLow)>256*1024){
        lstrcpyW(old,path);lstrcatW(old,L".old");
        MoveFileExW(path,old,MOVEFILE_REPLACE_EXISTING);
    }
    file=CreateFileW(path,FILE_APPEND_DATA,FILE_SHARE_READ,NULL,OPEN_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
    if(file==INVALID_HANDLE_VALUE)return;
    SetFilePointer(file,0,NULL,FILE_END);
    WriteFile(file,utf8,n-1,&wrote,NULL);
    WriteFile(file,"\r\n",2,&wrote,NULL);
    CloseHandle(file);
}
static BOOL maintain_mode(void){
    DWORD i;BOOL running=FALSE,ok=TRUE;DWORD start_type=0;WCHAR self[MAX_PATH],line[320];BOOL throttled,active_install=FALSE;const WCHAR *failed=L"";
    /* Self-heal: keep the stable maintenance copy identical to this build. */
    maintain_executable(self);
    if(!service_info(&running,&start_type))running=FALSE;
    throttled=throttle_exists(KEY_WOW64_64KEY)||throttle_exists(KEY_WOW64_32KEY);
    if(throttled||!running){
        /* stop -> clear throttle (both views) -> start -> verify */
        if(running&&!service_change(FALSE)){ok=FALSE;failed=L"stop wlidsvc";}
        if(!delete_throttle(KEY_WOW64_64KEY)){ok=FALSE;failed=L"delete throttle 64";}
        if(!delete_throttle(KEY_WOW64_32KEY)){ok=FALSE;failed=L"delete throttle 32";}
        if(!service_change(TRUE)){ok=FALSE;failed=L"start wlidsvc";}
    }
    if(!service_info(&running,&start_type)||!running){ok=FALSE;failed=L"verify wlidsvc";}
    if(!set_firefive_login_url()){ok=FALSE;failed=L"set LoginUrl";}
    /* The adapter's relogin recovery and pin_name() both read FireFiveEmail. */
    if(!record_firefive_email()){ok=FALSE;failed=L"record FireFiveEmail";}
    if(!pin_name()){ok=FALSE;failed=L"pin name";}
    {
        WCHAR id[33];State active;
        if(read_active(id,&active)==1&&active.phase==PH_ACTIVE)active_install=TRUE;
    }
    if(wcsstr(GetCommandLineW(),L"/logon")){
        if(active_install){
            BOOL silent=saved_relogin();
            wsprintfW(line,L"silent relogin %s",silent?L"ok":L"failed");
            maintain_log(line);
        }else maintain_log(L"silent relogin skipped: no active install");
    }
    for(i=0;i<file_count;i++){
        WCHAR path[MAX_PATH];
        if(!target_path(i,path))continue;
        if(!file_matches(path,payloads[i].sha)){
            /* A reverted machine must not be re-patched by the 5-minute task. */
            if(!active_install){maintain_log(L"repatch skipped: no active install");return ok;}
            BOOL repaired=install_patch();
            wsprintfW(line,L"maintain repatch throttled=%d running=%d result=%s",throttled,running,repaired?L"ok":L"failed");
            maintain_log(line);
            return ok&&repaired;
        }
    }
    wsprintfW(line,L"maintain %s throttled=%d running=%d%s%s",ok?L"ok":L"failed",throttled,running,ok?L"":L" at ",ok?L"":failed);
    maintain_log(line);
    return ok;
}
static BOOL maintain_executable(WCHAR out[MAX_PATH]){
    WCHAR exe[MAX_PATH];BYTE sha[32];
    out[0]=0;
    if(!GetModuleFileNameW(NULL,exe,MAX_PATH))return FALSE;
    if(backup_root[0]&&join_path(out,backup_root,L"MSAccReviverMaintain.exe")&&hash_file(exe,sha)){
        if(!file_matches(out,sha))copy_file_verified(exe,out,FALSE,FALSE,sha);
        /* Prefer any existing stable copy over the original (possibly
         * deletable) EXE path even if it is locked and could not refresh. */
        if(file_matches(out,sha)||attributes_of(out)!=INVALID_FILE_ATTRIBUTES)return TRUE;
    }
    out[0]=0;lstrcpyW(out,exe);return TRUE;
}
static BOOL register_maintain_task(void){
    WCHAR exe[MAX_PATH],cmd[1024];BOOL ok=TRUE;
    if(!maintain_executable(exe))return FALSE;
    run_hidden_shell(L"schtasks.exe /delete /tn MSAccAutoMaintainRevive /f");
    run_hidden_shell(L"schtasks.exe /delete /tn MSAccAutoMaintainReviveBoot /f");
    /* ONLOGON runs as SYSTEM, then /logon impersonates the signed-in user. */
    wsprintfW(cmd,L"schtasks.exe /create /tn MSAccAutoMaintainReviveLogon /tr \"\\\"%s\\\" /maintain /logon\" /sc ONLOGON /ru SYSTEM /rl HIGHEST /f",exe);
    if(!run_hidden_shell(cmd))ok=FALSE;
    return ok;
}
static BOOL delete_reg_tree_root(HKEY root,const WCHAR *subkey,REGSAM view){
    HKEY key=NULL;LONG r=RegOpenKeyExW(root,subkey,0,KEY_ALL_ACCESS|view,&key);
    if(r==ERROR_FILE_NOT_FOUND||r==ERROR_PATH_NOT_FOUND)return TRUE;
    if(r!=ERROR_SUCCESS)return FALSE;
    r=RegDeleteTreeW(key,NULL);
    if(r==ERROR_SUCCESS)r=RegDeleteKeyW(key,NULL);
    RegCloseKey(key);
    return r==ERROR_SUCCESS;
}
static void remove_maintenance(void){
    WCHAR path[MAX_PATH];HKEY users=NULL;DWORD idx=0,sidSize=256;WCHAR sid[256];
    run_hidden_shell(L"schtasks.exe /delete /tn MSAccAutoMaintainRevive /f");
    run_hidden_shell(L"schtasks.exe /delete /tn MSAccAutoMaintainReviveBoot /f");
    run_hidden_shell(L"schtasks.exe /delete /tn MSAccAutoMaintainReviveLogon /f");
    delete_reg_tree_root(HKEY_LOCAL_MACHINE,L"Software\\Microsoft\\MSAccReviver",KEY_WOW64_64KEY);
    delete_reg_tree_root(HKEY_LOCAL_MACHINE,L"Software\\Microsoft\\MSAccReviver",KEY_WOW64_32KEY);
    if(backup_root[0]&&join_path(path,backup_root,L"MSAccReviverMaintain.exe"))DeleteFileW(path);
    if(RegOpenKeyExW(HKEY_USERS,NULL,0,KEY_READ,&users)!=ERROR_SUCCESS)return;
    for(;;){
        sidSize=256;
        if(RegEnumKeyExW(users,idx,sid,&sidSize,NULL,NULL,NULL,NULL)!=ERROR_SUCCESS)break;
        idx++;
        if(wcsncmp(sid,L"S-1-5-21-",9)!=0||wcsstr(sid,L"_Classes"))continue;
        {
            WCHAR key[512];HKEY k=NULL;
            wsprintfW(key,L"%s\\Software\\Microsoft\\MSAccReviver",sid);
            delete_reg_tree_root(users,key,KEY_WOW64_64KEY);
            delete_reg_tree_root(users,key,KEY_WOW64_32KEY);
            wsprintfW(key,L"%s\\Software\\Microsoft\\Windows\\CurrentVersion\\AccountPicture",sid);
            if(RegOpenKeyExW(users,key,0,KEY_SET_VALUE|KEY_WOW64_64KEY,&k)==ERROR_SUCCESS){
                RegDeleteValueW(k,L"FirstName");RegDeleteValueW(k,L"LastName");RegDeleteValueW(k,L"DisplayName");
                RegCloseKey(k);k=NULL;
            }
            if(RegOpenKeyExW(users,key,0,KEY_SET_VALUE,&k)==ERROR_SUCCESS){
                RegDeleteValueW(k,L"FirstName");RegDeleteValueW(k,L"LastName");RegDeleteValueW(k,L"DisplayName");
                RegCloseKey(k);
            }
        }
    }
    RegCloseKey(users);
}
static BOOL pin_name(void){
    static const WCHAR suffix[]=L"@firefive.hienob.ir";
    static const REGSAM views[2]={KEY_WOW64_64KEY,KEY_WOW64_32KEY};
    WCHAR email[128]={0},local[64]={0};DWORD n=0,i;BOOL have=FALSE,ok=TRUE;
    HKEY hkUsers=NULL;DWORD idx=0,sidSize=256;WCHAR sid[256];
    for(i=0;i<2&&!have;i++){
        HKEY hk=NULL;DWORD type=0,bytes=(DWORD)(sizeof(email)-sizeof(WCHAR));
        if(RegOpenKeyExW(HKEY_LOCAL_MACHINE,L"Software\\Microsoft\\MSAccReviver",0,KEY_READ|views[i],&hk)!=ERROR_SUCCESS)continue;
        if(RegQueryValueExW(hk,L"FireFiveEmail",NULL,&type,(LPBYTE)email,&bytes)==ERROR_SUCCESS&&type==REG_SZ&&bytes>=sizeof(WCHAR)){
            email[bytes/sizeof(WCHAR)]=0;have=email[0]!=0;
        }
        RegCloseKey(hk);
    }
    /* No connected FireFive account recorded: nothing to pin, not a failure. */
    if(!have)return TRUE;
    /* Same rule as the adapter: 3..32 local characters, then the owned domain. */
    while(email[n]&&email[n]!=L'@'){
        WCHAR c=email[n];
        if(!((c>=L'a'&&c<=L'z')||(c>=L'A'&&c<=L'Z')||(c>=L'0'&&c<=L'9')||c==L'_'||c==L'.'||c==L'-')||n>=32)return FALSE;
        local[n]=c;n++;
    }
    local[n]=0;
    if(n<3||lstrcmpiW(email+n,suffix)!=0)return FALSE;
    if(RegOpenKeyExW(HKEY_USERS,NULL,0,KEY_READ|KEY_WRITE,&hkUsers)!=ERROR_SUCCESS)return FALSE;
    while(RegEnumKeyExW(hkUsers,idx,sid,&sidSize,NULL,NULL,NULL,NULL)==ERROR_SUCCESS){
        sidSize=256;
        if(wcsncmp(sid,L"S-1-5-21-",9)==0&&!wcsstr(sid,L"_Classes")){
            WCHAR key[512];HKEY hk=NULL;
            wsprintfW(key,L"%s\\Software\\Microsoft\\Windows\\CurrentVersion\\AccountPicture",sid);
            /* Explorer / PC settings are 64-bit: write the native view, not WOW64's. */
            if(RegCreateKeyExW(hkUsers,key,0,NULL,0,KEY_SET_VALUE|KEY_WOW64_64KEY,NULL,&hk,NULL)==ERROR_SUCCESS){
                WCHAR disp[128];wsprintfW(disp,L"%s FireFive",local);
                if(RegSetValueExW(hk,L"FirstName",0,REG_SZ,(const BYTE*)local,(DWORD)((lstrlenW(local)+1)*sizeof(WCHAR)))!=ERROR_SUCCESS)ok=FALSE;
                if(RegSetValueExW(hk,L"LastName",0,REG_SZ,(const BYTE*)L"FireFive",(DWORD)((lstrlenW(L"FireFive")+1)*sizeof(WCHAR)))!=ERROR_SUCCESS)ok=FALSE;
                if(RegSetValueExW(hk,L"DisplayName",0,REG_SZ,(const BYTE*)disp,(DWORD)((lstrlenW(disp)+1)*sizeof(WCHAR)))!=ERROR_SUCCESS)ok=FALSE;
                RegCloseKey(hk);
            }else ok=FALSE;
        }
        idx++;
    }
    RegCloseKey(hkUsers);
    return ok;
}
static BOOL record_firefive_email(void){
    USER_INFO_0 *list=NULL;DWORD read=0,total=0,resume=0,i,found=0;WCHAR account[65],candidate[65];HKEY key=NULL;LONG status;BOOL ok=FALSE;
    account[0]=0;
    /* NetUserEnum can return pages; do not conclude found==1 before scanning all pages. */
    for(;;){
        NET_API_STATUS net;
        list=NULL;read=0;total=0;
        net=NetUserEnum(NULL,0,FILTER_NORMAL_ACCOUNT,(LPBYTE *)&list,MAX_PREFERRED_LENGTH,&read,&total,&resume);
        if(net!=NERR_Success&&net!=ERROR_MORE_DATA){
            WCHAR line[96];wsprintfW(line,L"email: NetUserEnum=0x%08lx",(DWORD)net);maintain_log(line);
            if(list)NetApiBufferFree(list);return FALSE;
        }
        for(i=0;i<read;i++){
            USER_INFO_24 *info=NULL;
            if(NetUserGetInfo(NULL,list[i].usri0_name,24,(LPBYTE *)&info)!=NERR_Success)continue;
            if(owned_connected_name(info,candidate)){
                if(!found){lstrcpyW(account,candidate);found=1;}
                else if(lstrcmpiW(account,candidate))found=2;
            }
            NetApiBufferFree(info);
        }
        if(list)NetApiBufferFree(list);list=NULL;
        if(net==NERR_Success)break;
        if(net==ERROR_MORE_DATA&&read==0)return FALSE;
    }
    if(found==0){
        /* No owned account visible right now (lookup can fail transiently, or
         * Windows may have rewritten the principal name). Keep the last good
         * value: it is the adapter's only way to recover the real name at
         * relogin. Nothing to record is not an error. */
        maintain_log(L"email: no owned account visible, keeping last value");
        return TRUE;
    }
    if(found!=1){
        /* Several different owned accounts (two local users, or leftovers
         * from earlier tests). Enumeration cannot say which one is right, so
         * do not guess a new value, but do NOT delete the last good one either:
         * remember_account() writes it after every successful sign-in/relogin,
         * and deleting it here left the adapter with no way to recover the real
         * name when Windows relays a PUID after a restart. Not a failure. */
        maintain_log(L"email: several owned accounts, keeping last recorded value");
        return TRUE;
    }
    /* Write native 64-bit and WOW64 32-bit views; nothing sensitive is stored. */
    status=RegCreateKeyExW(HKEY_LOCAL_MACHINE,L"Software\\Microsoft\\MSAccReviver",0,NULL,0,KEY_SET_VALUE|KEY_WOW64_64KEY,NULL,&key,NULL);
    if(status==ERROR_SUCCESS){
        ok=RegSetValueExW(key,L"FireFiveEmail",0,REG_SZ,(const BYTE *)account,(DWORD)((lstrlenW(account)+1)*sizeof(WCHAR)))==ERROR_SUCCESS;
        RegCloseKey(key);key=NULL;
    }
    key=NULL;
    status=RegCreateKeyExW(HKEY_LOCAL_MACHINE,L"Software\\Microsoft\\MSAccReviver",0,NULL,0,KEY_SET_VALUE|KEY_WOW64_32KEY,NULL,&key,NULL);
    if(status==ERROR_SUCCESS&&ok){
        ok=RegSetValueExW(key,L"FireFiveEmail",0,REG_SZ,(const BYTE *)account,(DWORD)((lstrlenW(account)+1)*sizeof(WCHAR)))==ERROR_SUCCESS;
    }
    if(key)RegCloseKey(key);
    return ok;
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
    if(version.dwMajorVersion!=6||version.dwMinorVersion!=3||version.dwBuildNumber!=9600||version.wProductType!=VER_NT_WORKSTATION)return FALSE;
    GetNativeSystemInfo(&system);if(system.wProcessorArchitecture!=PROCESSOR_ARCHITECTURE_AMD64&&system.wProcessorArchitecture!=PROCESSOR_ARCHITECTURE_INTEL)return FALSE;
    native64=system.wProcessorArchitecture==PROCESSOR_ARCHITECTURE_AMD64;select_payloads();
    if(!IsWow64Process(GetCurrentProcess(),&redirected))return FALSE;wow64=redirected;
    disable_redirection=(DisableRedirectionFn)(void *)GetProcAddress(kernel,"Wow64DisableWow64FsRedirection");
    restore_redirection=(RestoreRedirectionFn)(void *)GetProcAddress(kernel,"Wow64RevertWow64FsRedirection");
    if(wow64&&(!disable_redirection||!restore_redirection))return FALSE;
    WCHAR windows[MAX_PATH],program_data[MAX_PATH];
    const UINT length=GetWindowsDirectoryW(windows,MAX_PATH);
    if(!length||length>=MAX_PATH||!join_path(system_directory,windows,L"System32"))return FALSE;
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
static DWORD account_marker_error;

static BOOL signin_error_text(WCHAR *text,DWORD capacity,DWORD outcome,DWORD code){
    static const WCHAR hex[]=L"0123456789ABCDEF";
    WCHAR number[]=L"0x00000000";
    if(!capacity)return FALSE;
    text[0]=0;
    for(DWORD i=0;i<8;i++)number[9-i]=hex[(code>>(i*4))&15];
    const WCHAR *description=outcome==SIGNIN_VERIFICATION_FAILED?
        L"Files installed. Windows could not verify the FireFive account after sign-in.":
        L"Files installed, but FireFive sign-in failed.";
    return append_wide(text,capacity,description)&&append_wide(text,capacity,L"\r\n\r\nError code: ")&&
        append_wide(text,capacity,number)&&append_wide(text,capacity,L".\r\n\r\nRun Install again to retry the sign-in.");
}
static DWORD WINAPI worker_thread(void *argument){
    BOOL revert=(BOOL)(ULONG_PTR)argument,ok=FALSE;DWORD wait;
    stage(L"Deployment lock");
    operation_mutex=CreateMutexW(&backup_attributes,FALSE,L"Global\\MSAccReviver-0.1.0-Deployment");
    if(!operation_mutex){fail(L"Opening exclusive deployment lock",GetLastError());goto done;}
    wait=WaitForSingleObject(operation_mutex,0);
    if(wait!=WAIT_OBJECT_0&&wait!=WAIT_ABANDONED){fail(L"Another copy of the installer is running",ERROR_BUSY);goto done;}
    mutex_owned=TRUE;
    if(!set_privilege(SE_TAKE_OWNERSHIP_NAME)||!set_privilege(SE_RESTORE_NAME)){fail(L"Administrator access is required",ERROR_PRIVILEGE_NOT_HELD);goto done;}
    signin_outcome=SIGNIN_SKIPPED;signin_error=0;account_marker_error=0;
    ok=revert?revert_patch():install_patch();
    if(ok&&!revert){
        InteractiveAccount interactive;
        zero_bytes(&interactive,sizeof(interactive));
        stage(L"Detect account state");signin_stage=L"account detection";
        DWORD detected=interactive_account(&interactive);
        if(detected==ERROR_SUCCESS){
            account_marker_error=record_account_patch(interactive.sid_text);
            stage(L"Complete FireFive sign-in");signin_outcome=run_connected_signin(&interactive);
        }else if(detected!=ERROR_NO_SUCH_LOGON_SESSION){
            signin_outcome=SIGNIN_FAILED;signin_error=detected;
        }
    }
    if(ok&&!revert){record_firefive_email();pin_name();}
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
            if(signin_outcome==SIGNIN_UPDATED){
                SetWindowTextW(status_window,L"Installed. FireFive sign-in updated. Restart Windows to finish.");
            }else if(signin_outcome==SIGNIN_CANCELED){
                SetWindowTextW(status_window,L"Installed. Sign-in was canceled. Run Install again to finish it.");
                MessageBoxW(window,L"The FireFive sign-in was canceled.",L"MS Acc Reviver",MB_OK|MB_ICONINFORMATION);
            }else if(signin_outcome==SIGNIN_FAILED||signin_outcome==SIGNIN_VERIFICATION_FAILED){
                WCHAR text[256];
                SetWindowTextW(status_window,signin_outcome==SIGNIN_VERIFICATION_FAILED?
                    L"Installed. FireFive account verification failed.":L"Installed. FireFive sign-in failed.");
                MessageBoxW(window,signin_error_text(text,COUNT_OF(text),signin_outcome,signin_error)?text:
                    L"Files installed, but the FireFive account update could not be completed.",
                    L"FireFive Sign-In",MB_OK|MB_ICONERROR);
            }else{
                SetWindowTextW(status_window,L"Installed. FireFive sign-in skipped. Restart Windows to finish.");
            }
            if(account_marker_error){
                WCHAR text[160];
                wsprintfW(text,L"The patch is installed, but Windows could not record this account's patch status (error %lu).",account_marker_error);
                MessageBoxW(window,text,L"MS Acc Reviver",MB_OK|MB_ICONWARNING);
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
    if(wcsstr(GetCommandLineW(),L"/maintain")||wcsstr(GetCommandLineW(),L"/resetstate")){
        BOOL mode_ok=FALSE;DWORD mode_wait=0;
        if(!set_privilege(SE_TAKE_OWNERSHIP_NAME)||!set_privilege(SE_RESTORE_NAME))ExitProcess(ERROR_PRIVILEGE_NOT_HELD);
        if(wcsstr(GetCommandLineW(),L"/resetstate")){
            WCHAR path[MAX_PATH],bad[MAX_PATH];BOOL fixed=repair_backup_security();
            if(fixed&&join_path(path,backup_root,L"active.bin")&&attributes_of(path)!=INVALID_FILE_ATTRIBUTES){
                lstrcpyW(bad,path);lstrcatW(bad,L".old");
                fixed=MoveFileExW(path,bad,MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH)!=FALSE;
            }
            if(backup_descriptor)LocalFree(backup_descriptor);if(hash_algorithm)BCryptCloseAlgorithmProvider(hash_algorithm,0);
            ExitProcess(fixed?0:1);
        }
        operation_mutex=CreateMutexW(&backup_attributes,FALSE,L"Global\\MSAccReviver-0.1.0-Deployment");
        if(!operation_mutex)ExitProcess(1);
        mode_wait=WaitForSingleObject(operation_mutex,0);
        if(mode_wait==WAIT_OBJECT_0||mode_wait==WAIT_ABANDONED){mutex_owned=TRUE;mode_ok=maintain_mode();ReleaseMutex(operation_mutex);mutex_owned=FALSE;}
        CloseHandle(operation_mutex);operation_mutex=NULL;
        if(backup_descriptor)LocalFree(backup_descriptor);if(hash_algorithm)BCryptCloseAlgorithmProvider(hash_algorithm,0);
        ExitProcess(mode_ok?0:1);
    }
    if(!confirm_warning(warning_text)||!confirm_warning(L"The patch replaces Windows account-service files. If it fails, account sign-in may stop working. Make sure you can sign in with a local account."))ExitProcess(0);
    zero_bytes(&klass,sizeof(klass));klass.lpfnWndProc=window_proc;klass.hInstance=instance;klass.hCursor=LoadCursorW(NULL,IDC_ARROW);klass.hbrBackground=(HBRUSH)(COLOR_WINDOW+1);klass.lpszClassName=L"MSAccReviverExperimental040";
    if(!RegisterClassW(&klass))ExitProcess(4);
    main_window=CreateWindowW(klass.lpszClassName,L"MS Acc Reviver 0.4.1",WS_OVERLAPPED|WS_CAPTION|WS_SYSMENU|WS_MINIMIZEBOX,CW_USEDEFAULT,CW_USEDEFAULT,500,190,NULL,NULL,instance,NULL);
    if(!main_window)ExitProcess(5);ShowWindow(main_window,SW_SHOW);UpdateWindow(main_window);
    while(GetMessageW(&message,NULL,0,0)>0){TranslateMessage(&message);DispatchMessageW(&message);}
    if(backup_descriptor)LocalFree(backup_descriptor);if(hash_algorithm)BCryptCloseAlgorithmProvider(hash_algorithm,0);ExitProcess(0);return 0;
}
#endif
