/* Optional, in-memory post-install sign-in for the actual connected account.
 * Only immutable code/account metadata crosses the pipe. Passwords stay in the
 * child's CredUI/native buffers and are never passed in process arguments. */
#ifndef FIREFIVE_SIGNIN_METHOD
#define FIREFIVE_SIGNIN_METHOD L"Run"
#endif
enum {SIGNIN_SKIPPED,SIGNIN_UPDATED,SIGNIN_CANCELED,SIGNIN_FAILED,SIGNIN_VERIFICATION_FAILED};
#define SIGNIN_VERIFY_ERROR ((DWORD)0xA004F501u)
typedef struct {DWORD session;WCHAR sam[257],sid_text[184];BYTE sid[SECURITY_MAX_SID_SIZE];} InteractiveAccount;
static const WCHAR *signin_stage=L"account detection";
static DWORD signin_outcome=SIGNIN_SKIPPED,signin_error;
static BOOL append_wide(WCHAR *out,DWORD capacity,const WCHAR *text){
    DWORD used=0;
    while(used<capacity&&out[used])used++;
    DWORD extra=(DWORD)lstrlenW(text);
    if(used==capacity||extra>=capacity-used){SetLastError(ERROR_INSUFFICIENT_BUFFER);return FALSE;}
    copy_bytes(out+used,text,(extra+1)*sizeof(WCHAR));return TRUE;
}
static BOOL base64_wide(const BYTE *input,DWORD bytes,WCHAR *out,DWORD capacity){
    static const WCHAR alphabet[]=L"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";DWORD n=0;
    if(((bytes+2)/3)*4+1>capacity)return FALSE;
    for(DWORD i=0;i<bytes;i+=3){DWORD left=bytes-i,v=(DWORD)input[i]<<16;if(left>1)v|=(DWORD)input[i+1]<<8;if(left>2)v|=input[i+2];out[n++]=alphabet[(v>>18)&63];out[n++]=alphabet[(v>>12)&63];out[n++]=left>1?alphabet[(v>>6)&63]:L'=';out[n++]=left>2?alphabet[v&63]:L'=';}
    out[n]=0;return TRUE;
}
static WCHAR lower_ascii(WCHAR c){return c>=L'A'&&c<=L'Z'?c+32:c;}
static BOOL owned_connected_name(const USER_INFO_24 *user,WCHAR out[65]){
    const WCHAR *name;DWORD n=0;static const WCHAR suffix[]=L"@firefive.hienob.ir";
    if(!user||!user->usri24_internet_identity||!user->usri24_user_sid||!IsValidSid(user->usri24_user_sid)||!user->usri24_internet_provider_name||!user->usri24_internet_principal_name)return FALSE;
    if(lstrcmpiW(user->usri24_internet_provider_name,L"MicrosoftAccount")&&lstrcmpiW(user->usri24_internet_provider_name,L"FireFive"))return FALSE;
    name=user->usri24_internet_principal_name;
    while(name[n]&&name[n]!=L'@'){
        WCHAR c=lower_ascii(name[n]);if(n>=32||!((c>=L'a'&&c<=L'z')||(c>=L'0'&&c<=L'9')||c==L'_'||c==L'.'||c==L'-'))return FALSE;out[n++]=c;
    }
    if(n<3)return FALSE;
    for(DWORD i=0;;i++){if(lower_ascii(name[n+i])!=suffix[i])return FALSE;if(!suffix[i])break;out[n+i]=suffix[i];}
    out[n+(sizeof(suffix)/sizeof(WCHAR))-1]=0;return TRUE;
}
static BOOL token_has_sid(HANDLE token,PSID sid){
    DWORD needed=0;GetTokenInformation(token,TokenUser,NULL,0,&needed);if(!needed||needed>65536)return FALSE;
    TOKEN_USER *user=(TOKEN_USER *)HeapAlloc(GetProcessHeap(),0,needed);if(!user)return FALSE;
    BOOL ok=GetTokenInformation(token,TokenUser,user,needed,&needed)&&EqualSid(user->User.Sid,sid);HeapFree(GetProcessHeap(),0,user);return ok;
}
static HANDLE open_shell_token(DWORD pid){
    HANDLE process=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid),token=NULL;
    if(process){
        if(!OpenProcessToken(process,TOKEN_QUERY|TOKEN_DUPLICATE,&token))token=NULL;
        DWORD error=token?ERROR_SUCCESS:GetLastError();
        CloseHandle(process);SetLastError(error);
    }
    return token;
}
static HANDLE open_other_users_shell_token(DWORD pid){
    HANDLE installer_token=NULL,shell_token=NULL;
    TOKEN_PRIVILEGES request,previous;DWORD previous_size=sizeof(previous);
    if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY|TOKEN_ADJUST_PRIVILEGES,&installer_token))return NULL;
    if(!LookupPrivilegeValueW(NULL,SE_DEBUG_NAME,&request.Privileges[0].Luid))goto done;
    request.PrivilegeCount=1;request.Privileges[0].Attributes=SE_PRIVILEGE_ENABLED;
    SetLastError(ERROR_SUCCESS);
    if(!AdjustTokenPrivileges(installer_token,FALSE,&request,sizeof(previous),&previous,&previous_size)||
       GetLastError()!=ERROR_SUCCESS)goto done;
    shell_token=open_shell_token(pid);
    DWORD error=GetLastError();
    if(!AdjustTokenPrivileges(installer_token,FALSE,&previous,0,NULL,NULL)){
        error=GetLastError();
        if(shell_token){CloseHandle(shell_token);shell_token=NULL;}
    }
    SetLastError(error);
done:{
    DWORD error=GetLastError();CloseHandle(installer_token);SetLastError(error);return shell_token;
}}
static HANDLE interactive_primary_token(DWORD session,PSID sid){
    HWND shell=GetShellWindow();DWORD shell_pid=0,shell_session=0;HANDLE token=NULL,primary=NULL;
    if(shell)GetWindowThreadProcessId(shell,&shell_pid);
    if(shell_pid&&ProcessIdToSessionId(shell_pid,&shell_session)&&shell_session==session){
        token=open_shell_token(shell_pid);
        if(!token&&GetLastError()==ERROR_ACCESS_DENIED)token=open_other_users_shell_token(shell_pid);
    }
    if(!token||!token_has_sid(token,sid)){
        if(token)CloseHandle(token);token=NULL;
        if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY|TOKEN_DUPLICATE,&token))return NULL;
        if(!token_has_sid(token,sid)){CloseHandle(token);SetLastError(ERROR_NO_TOKEN);return NULL;}
    }
    if(!DuplicateTokenEx(token,TOKEN_QUERY|TOKEN_DUPLICATE|TOKEN_ASSIGN_PRIMARY|TOKEN_IMPERSONATE|TOKEN_ADJUST_DEFAULT|TOKEN_ADJUST_SESSIONID,NULL,SecurityImpersonation,TokenPrimary,&primary))primary=NULL;
    DWORD error=primary?ERROR_SUCCESS:GetLastError();
    CloseHandle(token);SetLastError(error);return primary;
}
static DWORD interactive_account(InteractiveAccount *account){
    DWORD bytes=0,error=ERROR_SUCCESS;WTS_CONNECTSTATE_CLASS *state=NULL;
    LPWSTR name=NULL,domain=NULL,string_sid=NULL;
    WCHAR qualified[514]=L"",resolved_domain[257];
    DWORD sid_bytes=sizeof(account->sid),domain_chars=COUNT_OF(resolved_domain);
    SID_NAME_USE use;
    if(!ProcessIdToSessionId(GetCurrentProcessId(),&account->session))return GetLastError();
    if(!account->session)return ERROR_NO_SUCH_LOGON_SESSION;
    if(!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE,account->session,WTSConnectState,(LPWSTR *)&state,&bytes))return GetLastError();
    BOOL active=state&&bytes>=sizeof(*state)&&*state==WTSActive;
    if(state)WTSFreeMemory(state);
    if(!active)return ERROR_NO_SUCH_LOGON_SESSION;
    if(!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE,account->session,WTSUserName,&name,&bytes))return GetLastError();
    if(!name||!name[0]){error=ERROR_NO_SUCH_LOGON_SESSION;goto done;}
    if(!append_wide(account->sam,COUNT_OF(account->sam),name)){error=GetLastError();goto done;}
    if(!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE,account->session,WTSDomainName,&domain,&bytes)){error=GetLastError();goto done;}
    if((domain&&domain[0]&&(!append_wide(qualified,COUNT_OF(qualified),domain)||!append_wide(qualified,COUNT_OF(qualified),L"\\")))||
       !append_wide(qualified,COUNT_OF(qualified),account->sam)){error=GetLastError();goto done;}
    if(!LookupAccountNameW(NULL,qualified,account->sid,&sid_bytes,resolved_domain,&domain_chars,&use)){error=GetLastError();goto done;}
    if(use!=SidTypeUser){error=ERROR_INVALID_SID;goto done;}
    if(!ConvertSidToStringSidW(account->sid,&string_sid)||
       !append_wide(account->sid_text,COUNT_OF(account->sid_text),string_sid))error=GetLastError();
done:
    if(string_sid)LocalFree(string_sid);
    if(domain)WTSFreeMemory(domain);
    if(name)WTSFreeMemory(name);
    return error;
}

static DWORD connected_account(const InteractiveAccount *interactive,WCHAR account[65],HANDLE *token){
    USER_INFO_24 *user=NULL;
    DWORD result=NetUserGetInfo(NULL,interactive->sam,24,(LPBYTE *)&user);
    if(result==NERR_Success){
        if(!owned_connected_name(user,account)||!EqualSid(user->usri24_user_sid,(PSID)interactive->sid)){
            result=ERROR_NOT_FOUND;
        }else{
            signin_stage=L"user token";
            *token=interactive_primary_token(interactive->session,(PSID)interactive->sid);
            if(!*token)result=GetLastError();
        }
    }else if(result==NERR_UserNotFound)result=ERROR_NOT_FOUND;
    if(user)NetApiBufferFree(user);
    return result;
}
static BOOL pipe_write(HANDLE pipe,const BYTE *data,DWORD bytes){
    OVERLAPPED io;zero_bytes(&io,sizeof(io));io.hEvent=CreateEventW(NULL,TRUE,FALSE,NULL);if(!io.hEvent)return FALSE;
    DWORD wrote=0,error=ERROR_SUCCESS;
    if(!WriteFile(pipe,data,bytes,&wrote,&io)){
        error=GetLastError();
        if(error==ERROR_IO_PENDING){
            DWORD wait=WaitForSingleObject(io.hEvent,30000);
            if(wait==WAIT_OBJECT_0)error=GetOverlappedResult(pipe,&io,&wrote,FALSE)?ERROR_SUCCESS:GetLastError();
            else{
                error=wait==WAIT_TIMEOUT?ERROR_TIMEOUT:GetLastError();
                CancelIoEx(pipe,&io);
                GetOverlappedResult(pipe,&io,&wrote,TRUE);
            }
        }
    }
    CloseHandle(io.hEvent);
    if(error==ERROR_SUCCESS&&wrote!=bytes)error=ERROR_WRITE_FAULT;
    SetLastError(error);return error==ERROR_SUCCESS;
}
static DWORD signin_result(DWORD code){
    switch(code){
    case ERROR_SUCCESS:return SIGNIN_UPDATED;
    case 1:return SIGNIN_SKIPPED;
    case ERROR_CANCELLED:return SIGNIN_CANCELED;
    case (DWORD)HRESULT_FROM_WIN32(ERROR_CANCELLED):return SIGNIN_CANCELED;
    case SIGNIN_VERIFY_ERROR:return SIGNIN_VERIFICATION_FAILED;
    default:return SIGNIN_FAILED;
    }
}
static DWORD run_connected_signin(const InteractiveAccount *interactive){
    static WCHAR account[65],id[33],pipe_name[128],pipe_short[80],descriptor[512],argument[600],argument64[1700],script[8192],encoded[22000],command[24576],shell[MAX_PATH],digest[65];
    HANDLE token=NULL,pipe=INVALID_HANDLE_VALUE;PSECURITY_DESCRIPTOR security=NULL;LPVOID environment=NULL;PROCESS_INFORMATION child;OVERLAPPED connect;BOOL child_started=FALSE,connect_pending=FALSE;DWORD result=SIGNIN_FAILED;
    zero_bytes(&child,sizeof(child));zero_bytes(&connect,sizeof(connect));signin_error=0;
    DWORD detection=connected_account(interactive,account,&token);
    if(detection==ERROR_NOT_FOUND)return SIGNIN_SKIPPED;
    if(detection!=ERROR_SUCCESS){signin_error=detection;return SIGNIN_FAILED;}
    const BYTE *assembly=NULL;DWORD assembly_size=0;
    signin_stage=L"embedded component";
    if(!resource_bytes(&signin_component,&assembly,&assembly_size)||assembly_size>65536||!random_id(id))goto done;
    lstrcpyW(pipe_short,L"MSAccReviver-");lstrcatW(pipe_short,id);lstrcpyW(pipe_name,L"\\\\.\\pipe\\");lstrcatW(pipe_name,pipe_short);
    lstrcpyW(descriptor,L"O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;");lstrcatW(descriptor,interactive->sid_text);lstrcatW(descriptor,L")");
    signin_stage=L"pipe permissions";
    if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(descriptor,SDDL_REVISION_1,&security,NULL))goto done;
    SECURITY_ATTRIBUTES attributes={sizeof(attributes),security,FALSE};
    signin_stage=L"create pipe";
    pipe=CreateNamedPipeW(pipe_name,PIPE_ACCESS_OUTBOUND|FILE_FLAG_OVERLAPPED|FILE_FLAG_FIRST_PIPE_INSTANCE,PIPE_TYPE_BYTE|PIPE_READMODE_BYTE|PIPE_WAIT,1,65536,0,30000,&attributes);
    if(pipe==INVALID_HANDLE_VALUE)goto done;connect.hEvent=CreateEventW(NULL,TRUE,FALSE,NULL);if(!connect.hEvent)goto done;
    BOOL immediate=ConnectNamedPipe(pipe,&connect);DWORD connect_error=GetLastError();
    if(!immediate&&connect_error!=ERROR_PIPE_CONNECTED){
        if(connect_error!=ERROR_IO_PENDING)goto done;
        connect_pending=TRUE;
    }
    lstrcpyW(argument,account);lstrcatW(argument,L"|");lstrcatW(argument,interactive->sid_text);lstrcatW(argument,L"|");lstrcatW(argument,interactive->sam);
    if(!base64_wide((BYTE *)argument,(DWORD)lstrlenW(argument)*2,argument64,1700)){SetLastError(ERROR_INSUFFICIENT_BUFFER);goto done;}
    static const WCHAR hex[]=L"0123456789abcdef";for(DWORD i=0;i<32;i++){digest[2*i]=hex[signin_component.sha[i]>>4];digest[2*i+1]=hex[signin_component.sha[i]&15];}digest[64]=0;
    script[0]=0;
    if(!append_wide(script,8192,L"$ErrorActionPreference='Stop';try{$n=$r.ReadInt32();if($n -lt 1 -or $n -gt 65536){throw 'size'};$b=$r.ReadBytes($n);if($b.Length -ne $n){throw 'length'};$h=[Security.Cryptography.SHA256]::Create();$v=[BitConverter]::ToString($h.ComputeHash($b)).Replace('-','').ToLowerInvariant();$h.Dispose();if($v -ne '")||
       !append_wide(script,8192,digest)||!append_wide(script,8192,L"'){throw 'hash'};$r.Dispose();$a=[Reflection.Assembly]::Load($b);$arg=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('")||
       !append_wide(script,8192,argument64)||!append_wide(script,8192,L"'));$t=$a.GetType('FireFive.InstallSignIn');$m=$t.GetMethod('" FIREFIVE_SIGNIN_METHOD L"');$code=[int]$m.Invoke($null,@($arg));[Environment]::Exit($code)}catch{[Environment]::Exit(-2147467259)}"))goto done;
    /* CreateProcessWithTokenW accepts at most 1024 command characters.
     * Send the full loader through the authenticated pipe after child-PID
     * verification; only this short bootstrap is put on the command line. */
    encoded[0]=0;
    if(!append_wide(encoded,22000,L"$p=New-Object IO.Pipes.NamedPipeClientStream('.', '")||!append_wide(encoded,22000,pipe_short)||
       !append_wide(encoded,22000,L"', [IO.Pipes.PipeDirection]::In);$p.Connect(30000);$r=New-Object IO.BinaryReader($p);$s=[Text.Encoding]::Unicode.GetString($r.ReadBytes($r.ReadInt32()));& ([ScriptBlock]::Create($s))")||!join_path(shell,system_directory,L"WindowsPowerShell\\v1.0\\powershell.exe"))goto done;
    command[0]=0;if(!append_wide(command,24576,L"\"")||!append_wide(command,24576,shell)||!append_wide(command,24576,L"\" -NoProfile -NonInteractive -STA -WindowStyle Hidden -Command \"")||!append_wide(command,24576,encoded)||!append_wide(command,24576,L"\""))goto done;
    if(lstrlenW(command)>=1024){SetLastError(ERROR_BAD_LENGTH);goto done;}
    signin_stage=L"user environment";
    if(!set_privilege(SE_IMPERSONATE_NAME)||!CreateEnvironmentBlock(&environment,token,FALSE))goto done;
    STARTUPINFOW startup;zero_bytes(&startup,sizeof(startup));startup.cb=sizeof(startup);startup.dwFlags=STARTF_USESHOWWINDOW;startup.wShowWindow=SW_HIDE;startup.lpDesktop=L"winsta0\\default";
    Redirection redirect;if(!enter_native(&redirect))goto done;
    signin_stage=L"launch login";
    child_started=CreateProcessWithTokenW(token,0,shell,command,CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT,environment,system_directory,&startup,&child);leave_native(&redirect);
    if(!child_started)goto done;
    signin_stage=L"connect login";
    if(connect_pending){
        DWORD wait=WaitForSingleObject(connect.hEvent,30000),ignored;
        if(wait!=WAIT_OBJECT_0){if(wait==WAIT_TIMEOUT)SetLastError(ERROR_TIMEOUT);goto done;}
        connect_pending=FALSE;
        if(!GetOverlappedResult(pipe,&connect,&ignored,FALSE))goto done;
    }
    signin_stage=L"verify login process";
    ULONG client=0;if(!GetNamedPipeClientProcessId(pipe,&client)||client!=child.dwProcessId){SetLastError(ERROR_ACCESS_DENIED);goto done;}
    signin_stage=L"load login";
    DWORD script_bytes=(DWORD)lstrlenW(script)*sizeof(WCHAR);
    if(!pipe_write(pipe,(BYTE *)&script_bytes,sizeof(script_bytes))||!pipe_write(pipe,(BYTE *)script,script_bytes)||!pipe_write(pipe,(BYTE *)&assembly_size,sizeof(assembly_size))||!pipe_write(pipe,assembly,assembly_size))goto done;
    signin_stage=L"account update";
    if(WaitForSingleObject(child.hProcess,INFINITE)!=WAIT_OBJECT_0||!GetExitCodeProcess(child.hProcess,&signin_error))goto done;
    result=signin_result(signin_error);
    /* The account that just signed in is the one the adapter must recall after
     * a restart; with several accounts on the PC it cannot be inferred later. */
    if(result==SIGNIN_UPDATED)remember_account(account);
done:
    if(result==SIGNIN_FAILED&&!signin_error)signin_error=GetLastError()?GetLastError():ERROR_GEN_FAILURE;
    if(connect_pending){
        DWORD ignored;CancelIoEx(pipe,&connect);GetOverlappedResult(pipe,&connect,&ignored,TRUE);
    }
    if(pipe!=INVALID_HANDLE_VALUE)CloseHandle(pipe);
    if(child_started){DWORD exit;if(GetExitCodeProcess(child.hProcess,&exit)&&exit==STILL_ACTIVE)TerminateProcess(child.hProcess,ERROR_CANCELLED);CloseHandle(child.hThread);CloseHandle(child.hProcess);}
    if(connect.hEvent)CloseHandle(connect.hEvent);if(environment)DestroyEnvironmentBlock(environment);if(security)LocalFree(security);if(token)CloseHandle(token);
    zero_bytes(argument,sizeof(argument));zero_bytes(script,sizeof(script));return result;
}
