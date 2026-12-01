/* Resource-only PPCRL endpoint edits. No signature generation or trust bypass.
 * XML is validated with DTDs prohibited; byte-span edits preserve all other XML.
 * A separate journal leaves the version-1 core State layout unchanged. */
#define CONFIG_CAP (1024u*1024u)
static const IID config_reader_iid={0x7279fc81,0x709d,0x4095,{0xb6,0x3d,0x69,0xfe,0x4b,0x0d,0x90,0x30}};
static BOOL ascii_equal(const BYTE *a,DWORD n,const char *b){DWORD i=0;while(b[i])i++;return n==i&&equal_bytes(a,b,n);}
static BOOL config_field(const BYTE *group,DWORD gn,const BYTE *name,DWORD nn){
    static const char *settings[]={"ConfigServerURI","ConfigServerSslURI","ConfigServerCdnURI"};
    static const char *services[]={"PassportSecurityTokenService","MSNPassportSecurityTokenService","PassportSHA1Auth","URL_PasswordReset","URL_AccountServices","URL_PaneHelpFrame","PassportMetaConfig","WLIDSTS_WCF","MSNWLIDSTS_WCF","URL_DeviceTOU","DeviceChangeService","DeviceAddService","DeviceRemoveService","DeviceAssociateService","DeviceDisassociateService","DeviceQueryService","DeviceUpdateService","DeviceEnumerateService","ResolveUserService","RealmInfoService","RealmInfoService6_0","URL_Retention","URL_Registration","GetUserKeyDataService","OOBESignIn","OOBESignUp","OOBEIfExists","CPSignIn","CPSignUp","CPIfExists","CPChangePwd","CPAddUserSignIn","CPAddUserSignUp","CPAddUserIfExists","OOBESignInAuthUp","OOBESignUpAuthUp","OOBEIfExistsAuthUp","OOBEConnect","CPSignInAuthUp","CPSignUpAuthUp","CPIfExistsAuthUp","CPChangePwdAuthUp","CPChangePwdOnline","CPConnect","OOBEUpgradeSignIn","OOBEUpgradeSignUp","OOBEUpgradeConnect","CompleteAccountSignIn","CompleteAccountSignUp","CompleteAccountConnect","CXHSignInUpsell","NthUserSignIn","NthUserSignUp","NthUserConnect","CXHSignIn","CXHTransientSignIn","CXHReAuth","CXHNGCUpsell","URL_AccountSettings","InlineClientAuth","InlineClientAuthEnd","ManageApprover","ListSessions","ApproveSession","ManageLoginKeys"};
    if(ascii_equal(group,gn,"Settings")){for(DWORD i=0;i<sizeof(settings)/sizeof(settings[0]);i++)if(ascii_equal(name,nn,settings[i]))return TRUE;}
    else if(ascii_equal(group,gn,"ServiceURIs")||ascii_equal(group,gn,"ServiceURIs1")){for(DWORD i=0;i<sizeof(services)/sizeof(services[0]);i++)if(ascii_equal(name,nn,services[i]))return TRUE;}
    return FALSE;
}
static BOOL validate_config_xml(const BYTE *xml,DWORD size){
    IStream *stream=NULL;IXmlReader *reader=NULL;HGLOBAL memory=NULL;HRESULT hr;XmlNodeType node;BOOL ok=FALSE,in_config=FALSE;DWORD configurations=0,roots=0;
    memory=GlobalAlloc(GMEM_MOVEABLE,size);if(!memory)return FALSE;
    void *p=GlobalLock(memory);if(!p){GlobalFree(memory);return FALSE;}copy_bytes(p,xml,size);GlobalUnlock(memory);
    hr=CreateStreamOnHGlobal(memory,TRUE,&stream);if(FAILED(hr)){GlobalFree(memory);return fail(L"PPCRL XML memory stream",(DWORD)hr);}
    hr=CreateXmlReader(&config_reader_iid,(void **)&reader,NULL);if(FAILED(hr)){fail(L"PPCRL CreateXmlReader",(DWORD)hr);goto done;}
    hr=IXmlReader_SetProperty(reader,XmlReaderProperty_DtdProcessing,DtdProcessing_Prohibit);if(FAILED(hr)){fail(L"PPCRL prohibit XML DTDs",(DWORD)hr);goto done;}
    hr=IXmlReader_SetProperty(reader,XmlReaderProperty_XmlResolver,0);if(FAILED(hr)){fail(L"PPCRL disable external XML resolver",(DWORD)hr);goto done;}
    hr=IXmlReader_SetInput(reader,(IUnknown *)stream);if(FAILED(hr)){fail(L"PPCRL XML reader input",(DWORD)hr);goto done;}
    while((hr=IXmlReader_Read(reader,&node))==S_OK){
        UINT depth;const WCHAR *name,*ns;UINT n;
        if(FAILED(IXmlReader_GetDepth(reader,&depth))||depth>32)goto done;
        if(node==XmlNodeType_DocumentType)goto done;
        if(node==XmlNodeType_Element){
            if(FAILED(IXmlReader_GetLocalName(reader,&name,&n))||FAILED(IXmlReader_GetNamespaceUri(reader,&ns,&n)))goto done;
            if(depth==0){roots++;if(lstrcmpW(name,L"Signature")||lstrcmpW(ns,L"http://www.w3.org/2000/09/xmldsig#"))goto done;}
            if(depth==1){in_config=!lstrcmpW(name,L"Configuration");if(in_config)configurations++;}
            if(in_config&&depth>=1&&lstrcmpW(ns,L"http://schemas.microsoft.com/Passport/PPCRL"))goto done;
        }
        if(node==XmlNodeType_EndElement&&depth==1)in_config=FALSE;
    }
    ok=hr==S_FALSE&&roots==1&&configurations==1;
    if(!ok)fail(L"PPCRL XML parsing/structure",FAILED(hr)?(DWORD)hr:ERROR_INVALID_DATA);
done:if(reader)IXmlReader_Release(reader);if(stream)IStream_Release(stream);return ok;
}
static BOOL xml_space(BYTE c){return c==' '||c=='\r'||c=='\n'||c=='\t';}
typedef struct {DWORD name,length,text;BOOL child;} ConfigTag;
static BOOL rewrite_config_xml(const BYTE *xml,DWORD size,BYTE **result,DWORD *written,DWORD *changes){
    ConfigTag stack[32];DWORD depth=0,at=0,copied=0,out=0,recognized=0;BYTE *buffer=NULL;
    *result=NULL;*changes=0;
    if(!size||size>CONFIG_CAP)return fail(L"PPCRL XML size",ERROR_INVALID_DATA);
    if(!validate_config_xml(xml,size))return FALSE;
    buffer=(BYTE *)HeapAlloc(GetProcessHeap(),0,CONFIG_CAP);if(!buffer)return FALSE;
    while(at<size){
        if(xml[at]!='<'){at++;continue;}
        if(at+4<size&&equal_bytes(xml+at,"<!--",4)){
            at+=4;while(at+3<=size&&!equal_bytes(xml+at,"-->",3))at++;if(at+3>size)goto bad;at+=3;continue;
        }
        if(at+9<size&&equal_bytes(xml+at,"<![CDATA[",9)){
            if(depth)stack[depth-1].child=TRUE;
            at+=9;while(at+3<=size&&!equal_bytes(xml+at,"]]>",3))at++;if(at+3>size)goto bad;at+=3;continue;
        }
        if(at+2>=size)goto bad;
        if(xml[at+1]=='?'||xml[at+1]=='!'){
            /* XML declarations allowed. CDATA/other declarations fail closed. */
            if(xml[at+1]=='!')goto bad;
            while(at+2<size&&!equal_bytes(xml+at,"?>",2))at++;if(at+2>=size)goto bad;at+=2;continue;
        }
        BOOL closing=xml[at+1]=='/';DWORD start=at+(closing?2:1),end=start;
        while(end<size&&!xml_space(xml[end])&&xml[end]!='/'&&xml[end]!='>')end++;
        DWORD local=start;for(DWORD i=start;i<end;i++)if(xml[i]==':')local=i+1;
        DWORD finish=end;BYTE quote=0;
        while(finish<size){BYTE c=xml[finish];if(quote){if(c==quote)quote=0;}else if(c=='\''||c=='"')quote=c;else if(c=='>')break;finish++;}
        if(finish==size)goto bad;
        if(closing){
            if(!depth)goto bad;ConfigTag *tag=&stack[depth-1];
            if(depth==4&&ascii_equal(xml+stack[0].name,stack[0].length,"Signature")&&ascii_equal(xml+stack[1].name,stack[1].length,"Configuration")&&config_field(xml+stack[2].name,stack[2].length,xml+tag->name,tag->length)){
                if(tag->child)goto bad;
                DWORD begin=tag->text,stop=at;while(begin<stop&&xml_space(xml[begin]))begin++;while(stop>begin&&xml_space(xml[stop-1]))stop--;
                DWORD host=begin;if(stop-begin>=8&&equal_bytes(xml+begin,"https://",8))host+=8;else if(stop-begin>=7&&equal_bytes(xml+begin,"http://",7))host+=7;else goto bad;
                DWORD tail=host;while(tail<stop&&xml[tail]!='/'&&xml[tail]!='?'&&xml[tail]!='#')tail++;
                /* Stock configs use Microsoft redirect links for these two
                 * settings. Map to the real FireFive paths, not /fwlink/. */
                if(ascii_equal(xml+stack[2].name,stack[2].length,"Settings")&&ascii_equal(xml+host,tail-host,"go.microsoft.com")){
                    const char *direct=NULL;
                    if(ascii_equal(xml+tag->name,tag->length,"ConfigServerSslURI"))direct="https://firefive.hienob.ir/ppcrlconfig.srf";
                    else if(ascii_equal(xml+tag->name,tag->length,"ConfigServerCdnURI"))direct="https://firefive.hienob.ir/ppcrlconfig600.dll";
                    if(!direct)goto bad;
                    DWORD length=0;while(direct[length])length++;
                    if(out+begin-copied+length>=CONFIG_CAP)goto bad;
                    copy_bytes(buffer+out,xml+copied,begin-copied);out+=begin-copied;copy_bytes(buffer+out,direct,length);out+=length;copied=stop;
                    recognized++;(*changes)++;depth--;at=finish+1;continue;
                }
                /* Only known Microsoft auth/config hosts or our own host. Never arbitrary domains. */
                if(!(ascii_equal(xml+host,tail-host,"firefive.hienob.ir")||ascii_equal(xml+host,tail-host,"login.live.com")||ascii_equal(xml+host,tail-host,"login.microsoftonline.com")||ascii_equal(xml+host,tail-host,"account.live.com")||ascii_equal(xml+host,tail-host,"account.microsoft.com")||ascii_equal(xml+host,tail-host,"signup.live.com")||ascii_equal(xml+host,tail-host,"config.messenger.msn.com")||ascii_equal(xml+host,tail-host,"clientconfig.passport.net")||ascii_equal(xml+host,tail-host,"nexus.passport.com")||ascii_equal(xml+host,tail-host,"loginnet.passport.com")||ascii_equal(xml+host,tail-host,"login.passport.com")||ascii_equal(xml+host,tail-host,"login.msn.com")))goto bad;
                recognized++;
                static const char endpoint[]="https://firefive.hienob.ir";DWORD replacement=sizeof(endpoint)-1;
                if(!ascii_equal(xml+begin,tail-begin,endpoint)){
                    if(out+begin-copied+replacement>=CONFIG_CAP)goto bad;
                    copy_bytes(buffer+out,xml+copied,begin-copied);out+=begin-copied;copy_bytes(buffer+out,endpoint,replacement);out+=replacement;copied=tail;(*changes)++;
                }
            }
            depth--;
        }else{
            if(depth>=32)goto bad;if(depth)stack[depth-1].child=TRUE;
            stack[depth].name=local;stack[depth].length=end-local;stack[depth].text=finish+1;stack[depth].child=FALSE;
            if(xml[finish-1]!='/')depth++;
        }
        at=finish+1;
    }
    if(depth||!recognized||out+size-copied>CONFIG_CAP)goto bad;
    copy_bytes(buffer+out,xml+copied,size-copied);out+=size-copied;
    if(!validate_config_xml(buffer,out))goto bad;
    *result=buffer;*written=out;return TRUE;
bad:HeapFree(GetProcessHeap(),0,buffer);return fail(L"Unsupported PPCRL endpoint/XML structure; no live configuration changed",ERROR_INVALID_DATA);
}
static BOOL config_resource(const WCHAR *path,BYTE **xml,DWORD *size){
    HANDLE file=INVALID_HANDLE_VALUE;BYTE *header=NULL;DWORD got;HMODULE module=NULL;BOOL ok=FALSE;*xml=NULL;
    if(!no_reparse(path,FALSE))return FALSE;
    file=open_native(path,GENERIC_READ,FILE_SHARE_READ,OPEN_EXISTING,NULL);if(file==INVALID_HANDLE_VALUE)return FALSE;
    header=(BYTE *)HeapAlloc(GetProcessHeap(),0,4096);if(!header)goto done;
    if(!ReadFile(file,header,4096,&got,NULL)||got<sizeof(IMAGE_DOS_HEADER)+sizeof(IMAGE_NT_HEADERS32))goto done;
    IMAGE_DOS_HEADER *dos=(IMAGE_DOS_HEADER *)header;
    if(dos->e_magic!=IMAGE_DOS_SIGNATURE||dos->e_lfanew<0||(DWORD)dos->e_lfanew>got-sizeof(IMAGE_NT_HEADERS32))goto done;
    IMAGE_NT_HEADERS32 *nt=(IMAGE_NT_HEADERS32 *)(header+dos->e_lfanew);
    if(nt->Signature!=IMAGE_NT_SIGNATURE||nt->FileHeader.Machine!=IMAGE_FILE_MACHINE_I386||nt->OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR32_MAGIC||nt->OptionalHeader.SizeOfCode||nt->OptionalHeader.AddressOfEntryPoint||nt->FileHeader.NumberOfSections>16)goto done;
    DWORD offset=(DWORD)dos->e_lfanew+sizeof(DWORD)+sizeof(IMAGE_FILE_HEADER)+nt->FileHeader.SizeOfOptionalHeader;
    if(offset+nt->FileHeader.NumberOfSections*sizeof(IMAGE_SECTION_HEADER)>got)goto done;
    for(DWORD i=0;i<nt->FileHeader.NumberOfSections;i++)if(((IMAGE_SECTION_HEADER *)(header+offset))[i].Characteristics&IMAGE_SCN_MEM_EXECUTE)goto done;
    CloseHandle(file);file=INVALID_HANDLE_VALUE;
    module=LoadLibraryExW(path,NULL,LOAD_LIBRARY_AS_DATAFILE|LOAD_LIBRARY_AS_IMAGE_RESOURCE);if(!module)goto done;
    HRSRC resource=FindResourceExW(module,MAKEINTRESOURCEW(1000),MAKEINTRESOURCEW(100),1033);if(!resource)goto done;
    *size=SizeofResource(module,resource);if(!*size||*size>CONFIG_CAP)goto done;
    const BYTE *data=(const BYTE *)LockResource(LoadResource(module,resource));if(!data)goto done;
    *xml=(BYTE *)HeapAlloc(GetProcessHeap(),0,*size);if(!*xml)goto done;copy_bytes(*xml,data,*size);ok=TRUE;
done:if(file!=INVALID_HANDLE_VALUE)CloseHandle(file);if(module)FreeLibrary(module);if(header)HeapFree(GetProcessHeap(),0,header);return ok;
}
static BOOL build_config_candidate(const WCHAR *source,const WCHAR *candidate,BYTE sha[32]){
    BYTE before[32],*xml=NULL,*patched=NULL;DWORD size=0,written=0,changes=0;BOOL ok=FALSE;HANDLE update=NULL;
    if(!hash_file(source,before)){fail(L"PPCRL input hash/read",GetLastError());goto done;}
    /* Preserve the exact signed configuration used by the native service and
     * served by FireFive. Resource edits invalidate its Microsoft signature.
     * Endpoint translation belongs to the existing native transport hooks. */
    if(equal_bytes(before,native_signed_config_sha,32)){
        ok=copy_file_verified(source,candidate,TRUE,TRUE,before);
        if(ok)copy_bytes(sha,before,32);else fail(L"Preserving signed PPCRL configuration",GetLastError());
        goto done;
    }
    /* Repair the exact historical resource-edited configs with their genuine
     * signed original. Native transport hooks perform endpoint translation. */
    if(equal_bytes(before,config_fallback_source_sha,32)||equal_bytes(before,config_fallback.sha,32)){
        const BYTE *bytes;DWORD length;
        if(!resource_bytes(&config_signed,&bytes,&length)||!write_bytes(candidate,bytes,length,TRUE,TRUE)||!file_matches(candidate,config_signed.sha)){fail(L"Config fallback",GetLastError());goto done;}
        copy_bytes(sha,config_signed.sha,32);ok=TRUE;goto done;
    }
    if(equal_bytes(before,config_fallback.sha,32)){
        ok=copy_file_verified(source,candidate,TRUE,TRUE,before);if(ok)copy_bytes(sha,before,32);else fail(L"Config copy",GetLastError());goto done;
    }
    if(!config_resource(source,&xml,&size)){fail(L"PPCRL resource-only PE/type1000/name100/lang1033 read",GetLastError());goto done;}
    if(!rewrite_config_xml(xml,size,&patched,&written,&changes))goto done;
    if(!copy_file_verified(source,candidate,TRUE,TRUE,before)){fail(L"PPCRL create disposable candidate",GetLastError());goto done;}
    if(changes){
        update=BeginUpdateResourceW(candidate,FALSE);if(!update){fail(L"PPCRL BeginUpdateResource on candidate",GetLastError());goto done;}
        if(!UpdateResourceW(update,MAKEINTRESOURCEW(1000),MAKEINTRESOURCEW(100),1033,patched,written)){DWORD error=GetLastError();EndUpdateResourceW(update,TRUE);update=NULL;fail(L"PPCRL UpdateResource on candidate",error);goto done;}
        if(!EndUpdateResourceW(update,FALSE)){update=NULL;fail(L"PPCRL EndUpdateResource on candidate",GetLastError());goto done;}update=NULL;
        BYTE *verify=NULL;DWORD verify_size=0;
        BOOL same=config_resource(candidate,&verify,&verify_size)&&verify_size==written&&equal_bytes(verify,patched,written);
        if(verify)HeapFree(GetProcessHeap(),0,verify);if(!same){fail(L"PPCRL candidate resource verification",ERROR_INVALID_DATA);goto done;}
    }
    ok=hash_file(candidate,sha);if(!ok)fail(L"PPCRL candidate hash",GetLastError());
    if(ok&&equal_bytes(sha,config_fallback.sha,32)){
        const BYTE *bytes;DWORD length;
        ok=resource_bytes(&config_signed,&bytes,&length)&&write_bytes(candidate,bytes,length,FALSE,TRUE)&&file_matches(candidate,config_signed.sha);
        if(ok)copy_bytes(sha,config_signed.sha,32);else fail(L"Restore signed config candidate",GetLastError());
    }
done:if(xml)HeapFree(GetProcessHeap(),0,xml);if(patched)HeapFree(GetProcessHeap(),0,patched);
    return ok;
}
typedef struct {BYTE magic[8];FileMeta file;BYTE checksum[32];} ConfigSnapshot;
static BOOL config_paths(const WCHAR *directory,WCHAR binary[MAX_PATH],WCHAR security[MAX_PATH],WCHAR meta[MAX_PATH]){
    return join_path(binary,directory,L"config-before.dll")&&join_path(security,directory,L"config-before.sd")&&join_path(meta,directory,L"config.meta");
}
static int read_config_snapshot(const WCHAR *directory,ConfigSnapshot *snapshot){
    WCHAR binary[MAX_PATH],security[MAX_PATH],meta[MAX_PATH];BYTE hash[32];
    if(!config_paths(directory,binary,security,meta))return -1;
    if(attributes_of(meta)==INVALID_FILE_ATTRIBUTES&&GetLastError()==ERROR_FILE_NOT_FOUND)return 0;
    if(!small_read(meta,(BYTE *)snapshot,sizeof(*snapshot))||!equal_bytes(snapshot->magic,"MSACCFG1",8)||!hash_memory((BYTE *)snapshot,offsetof(ConfigSnapshot,checksum),hash)||!equal_bytes(hash,snapshot->checksum,32)||!snapshot->file.exists||!file_matches(binary,snapshot->file.sha))return -1;
    BYTE *sd=(BYTE *)HeapAlloc(GetProcessHeap(),0,snapshot->file.security_bytes);if(!sd||snapshot->file.security_bytes>65536){if(sd)HeapFree(GetProcessHeap(),0,sd);return -1;}
    BOOL ok=small_read(security,sd,snapshot->file.security_bytes)&&IsValidSecurityDescriptor(sd);HeapFree(GetProcessHeap(),0,sd);return ok?1:-1;
}
static BOOL capture_config(const WCHAR *directory,BOOL required){
    WCHAR binary[MAX_PATH],security[MAX_PATH],meta[MAX_PATH];ConfigSnapshot snapshot;zero_bytes(&snapshot,sizeof(snapshot));
    DWORD attrs=attributes_of(config_target);
    if(attrs==INVALID_FILE_ATTRIBUTES&&!required&&GetLastError()==ERROR_FILE_NOT_FOUND)return TRUE;
    if(attrs==INVALID_FILE_ATTRIBUTES||attrs&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))return fail(L"Required ProgramData PPCRL configuration is unavailable",ERROR_FILE_NOT_FOUND);
    if(!config_paths(directory,binary,security,meta))return FALSE;
    copy_bytes(snapshot.magic,"MSACCFG1",8);snapshot.file.exists=TRUE;snapshot.file.attributes=attrs;
    if(!copy_file_hashed(config_target,binary,TRUE,TRUE,NULL,snapshot.file.sha)||!save_security(config_target,security,&snapshot.file.security_bytes)||!hash_memory((BYTE *)&snapshot,offsetof(ConfigSnapshot,checksum),snapshot.checksum))return FALSE;
    return write_bytes(meta,(BYTE *)&snapshot,sizeof(snapshot),TRUE,TRUE);
}
static BOOL restore_config(const WCHAR *directory){
    ConfigSnapshot snapshot;WCHAR binary[MAX_PATH],security[MAX_PATH],meta[MAX_PATH];int found=read_config_snapshot(directory,&snapshot);
    if(found==0)return TRUE; /* Legacy core-only operation never touched config. */
    if(found<0||!config_paths(directory,binary,security,meta))return fail(L"PPCRL recovery backup is invalid",ERROR_INVALID_DATA);
    return replace_target(binary,config_target,snapshot.file.sha,security,snapshot.file.security_bytes,snapshot.file.attributes);
}
