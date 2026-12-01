#include "fiv_device_enroll.h"

BOOL FivExportDevicePublicKey(NCRYPT_KEY_HANDLE, BYTE [91]);
BOOL FivSignDeviceChallenge(NCRYPT_KEY_HANDLE,const BYTE *,DWORD,BYTE *,BYTE *);

static BOOL valid_id(const char *s){
    if(!s)return FALSE;
    for(unsigned i=0;i<43;++i){
        char c=s[i];
        if(!((c>='A'&&c<='Z')||(c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='-'||c=='_'))return FALSE;
    }
    return s[43]==0;
}

BOOL FivEnrollDeviceOnce(NCRYPT_KEY_HANDLE key,const char *ticket,
                         FIV_ENROLL_BEGIN begin,FIV_ENROLL_FINISH finish,void *context){
    static const char domain[]="FireFive device enrollment v1\n";
    BYTE publicKey[91]={0},signedKey[91]={0},proof[64]={0},message[1024]={0};
    char challenge[44]={0}; DWORD length=0; BOOL ok=FALSE;
    if(!key||!valid_id(ticket)||!begin||!finish||!FivExportDevicePublicKey(key,publicKey))goto done;
    if(!begin(context,ticket,publicKey,challenge,message,&length)||!valid_id(challenge)||
       length>(DWORD)sizeof(message)||length<sizeof(domain)-1+44)goto done;
    for(unsigned i=0;i<sizeof(domain)-1;++i)if(message[i]!=(BYTE)domain[i])goto done;
    if(message[length-44]!='\n')goto done;
    for(unsigned i=0;i<43;++i)if(message[length-43+i]!=(BYTE)challenge[i])goto done;
    if(!FivSignDeviceChallenge(key,message,length,signedKey,proof))goto done;
    for(unsigned i=0;i<sizeof(publicKey);++i)if(signedKey[i]!=publicKey[i])goto done;
    ok=finish(context,ticket,challenge,proof);
done:
    SecureZeroMemory(proof,sizeof(proof));
    SecureZeroMemory(message,sizeof(message));
    return ok;
}
