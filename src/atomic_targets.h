/* Native-file replacement without rewriting other hard links (e.g. WinSxS).
 * Backups/journals remain independent. Only exact target-file ACLs are touched. */
static BOOL read_security_memory(const WCHAR *path,BYTE **bytes,DWORD *length){
    Redirection r;*bytes=NULL;*length=0;
    if(!enter_native(&r))return FALSE;GetFileSecurityW(path,SECURITY_PARTS,NULL,0,length);leave_native(&r);
    if(!*length||*length>65536)return FALSE;
    *bytes=(BYTE *)HeapAlloc(GetProcessHeap(),0,*length);if(!*bytes)return FALSE;
    if(!enter_native(&r)){HeapFree(GetProcessHeap(),0,*bytes);*bytes=NULL;return FALSE;}
    BOOL ok=GetFileSecurityW(path,SECURITY_PARTS,*bytes,*length,length);leave_native(&r);
    if(!ok){HeapFree(GetProcessHeap(),0,*bytes);*bytes=NULL;}return ok;
}
static BOOL security_from_memory_path(const WCHAR *path,const BYTE *bytes,DWORD attributes){
    Redirection r;if(!IsValidSecurityDescriptor((PSECURITY_DESCRIPTOR)bytes)||!enter_native(&r))return FALSE;
    BOOL ok=SetFileSecurityW(path,SECURITY_PARTS,(PSECURITY_DESCRIPTOR)bytes);leave_native(&r);
    return ok&&set_attributes(path,attributes);
}
static BOOL restore_shared_handle(HANDLE file,const BYTE *bytes,DWORD attributes){
    PSID owner=NULL,group=NULL;PACL acl=NULL;BOOL defaulted,present;SECURITY_DESCRIPTOR_CONTROL control;DWORD revision;
    if(!GetSecurityDescriptorOwner((PSECURITY_DESCRIPTOR)bytes,&owner,&defaulted)||!GetSecurityDescriptorGroup((PSECURITY_DESCRIPTOR)bytes,&group,&defaulted)||!GetSecurityDescriptorDacl((PSECURITY_DESCRIPTOR)bytes,&present,&acl,&defaulted)||!present||!GetSecurityDescriptorControl((PSECURITY_DESCRIPTOR)bytes,&control,&revision))return FALSE;
    SECURITY_INFORMATION parts=SECURITY_PARTS|((control&SE_DACL_PROTECTED)?PROTECTED_DACL_SECURITY_INFORMATION:UNPROTECTED_DACL_SECURITY_INFORMATION);
    DWORD error=SetSecurityInfo(file,SE_FILE_OBJECT,parts,owner,group,acl,NULL);if(error!=ERROR_SUCCESS){SetLastError(error);return FALSE;}
    FILE_BASIC_INFO basic;zero_bytes(&basic,sizeof(basic));basic.FileAttributes=attributes;
    return SetFileInformationByHandle(file,FileBasicInfo,&basic,sizeof(basic));
}
static BOOL sibling_path(const WCHAR *target,WCHAR out[MAX_PATH]){
    WCHAR id[33];DWORD length=(DWORD)lstrlenW(target);if(!random_id(id)||length+42>=MAX_PATH)return FALSE;
    lstrcpyW(out,target);lstrcatW(out,L".MSACC-");lstrcatW(out,id);return TRUE;
}
static BOOL replace_target(const WCHAR *source,const WCHAR *target,const BYTE expected[32],const WCHAR *desired_security,DWORD desired_security_bytes,DWORD desired_attributes){
    WCHAR sibling[MAX_PATH];BYTE *old_security=NULL;DWORD old_security_bytes=0,old_attributes=attributes_of(target),saved_error=0;
    DWORD absent_error=GetLastError();
    BOOL existed=old_attributes!=INVALID_FILE_ATTRIBUTES,granted=FALSE,replaced=FALSE,ok=FALSE;HANDLE old=INVALID_HANDLE_VALUE;BY_HANDLE_FILE_INFORMATION information;Redirection redirection;
    const WCHAR *step=L"Read file permissions",*leaf=target;
    for(const WCHAR *p=target;*p;p++)if(*p==L'\\')leaf=p+1;lstrcpynW(failure_target,leaf,64);
    zero_bytes(&information,sizeof(information));
    if(!no_reparse(target,TRUE)||!sibling_path(target,sibling)||!copy_file_verified(source,sibling,FALSE,TRUE,expected))return fail(L"Staging exact native-file replacement",GetLastError());
    if(existed){
        if(!read_security_memory(target,&old_security,&old_security_bytes))goto done;
        step=L"File access";granted=TRUE;if(!grant_exact_file(target))goto done;
        step=L"Open replacement target";
        old=open_native(target,READ_CONTROL|WRITE_DAC|WRITE_OWNER|FILE_WRITE_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,OPEN_EXISTING,NULL);
        if(old==INVALID_HANDLE_VALUE||!GetFileInformationByHandle(old,&information))goto done;
        if(!enter_native(&redirection))goto done;
        step=L"Replace file";
#ifdef MSACC_UNIT_TEST
        if(test_fail_config_replace&&!lstrcmpW(target,config_target)){test_fail_config_replace=FALSE;leave_native(&redirection);SetLastError(ERROR_ACCESS_DENIED);goto done;}
#endif
        replaced=ReplaceFileW(target,sibling,NULL,0,NULL,NULL);leave_native(&redirection);
    }else{
        if(absent_error!=ERROR_FILE_NOT_FOUND&&absent_error!=ERROR_PATH_NOT_FOUND)goto done;
        if(!enter_native(&redirection))goto done;
        step=L"Add file";replaced=MoveFileExW(sibling,target,MOVEFILE_WRITE_THROUGH);leave_native(&redirection);
    }
    if(!replaced)goto done;
    step=L"Restore linked-file permissions";
    if(old!=INVALID_HANDLE_VALUE&&information.nNumberOfLinks>1&&!restore_shared_handle(old,old_security,old_attributes))goto done;
    step=L"Restore file permissions";
    if(desired_security&&desired_security_bytes){if(!restore_security(target,desired_security,desired_security_bytes,desired_attributes))goto done;}
    else if(existed&&old_security){if(!security_from_memory_path(target,old_security,old_attributes))goto done;}
    step=L"Verify replacement";if(!file_matches(target,expected)){SetLastError(ERROR_CRC);goto done;}
    ok=TRUE;
done:
    saved_error=GetLastError();
    if(!replaced&&granted&&old_security)security_from_memory_path(target,old_security,old_attributes);
    if(old!=INVALID_HANDLE_VALUE){
        if(replaced&&information.nNumberOfLinks>1&&!ok)restore_shared_handle(old,old_security,old_attributes);
        CloseHandle(old);
    }
    if(old_security)HeapFree(GetProcessHeap(),0,old_security);
    if(!replaced)delete_file(sibling);
    if(!ok)return fail(step,saved_error);SetLastError(saved_error);return TRUE;
}
static BOOL remove_target_preserving_links(const WCHAR *target){
    BYTE *security=NULL;DWORD size=0,attributes=attributes_of(target),saved_error=0;HANDLE file=INVALID_HANDLE_VALUE;BY_HANDLE_FILE_INFORMATION info;BOOL removed=FALSE,ok=FALSE;
    if(attributes==INVALID_FILE_ATTRIBUTES)return GetLastError()==ERROR_FILE_NOT_FOUND;
    if(!no_reparse(target,FALSE)||!read_security_memory(target,&security,&size))return FALSE;
    if(!grant_exact_file(target))goto done;
    file=open_native(target,READ_CONTROL|WRITE_DAC|WRITE_OWNER|FILE_WRITE_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,OPEN_EXISTING,NULL);
    if(file==INVALID_HANDLE_VALUE||!GetFileInformationByHandle(file,&info))goto done;
    removed=delete_file(target);if(!removed)goto done;
    if(info.nNumberOfLinks>1&&!restore_shared_handle(file,security,attributes))goto done;
    ok=TRUE;
done:
    saved_error=GetLastError();if(!removed&&security)security_from_memory_path(target,security,attributes);
    if(file!=INVALID_HANDLE_VALUE)CloseHandle(file);if(security)HeapFree(GetProcessHeap(),0,security);SetLastError(saved_error);return ok;
}
