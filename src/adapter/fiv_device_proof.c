/* FireFive P-256 enrollment proof. The caller supplies a CNG signing key;
 * this routine neither creates an account session nor persists a key. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <ncrypt.h>

BOOL FivExportDevicePublicKey(NCRYPT_KEY_HANDLE key, BYTE spki[91]) {
    static const BYTE prefix[] = {0x30,0x59,0x30,0x13,0x06,0x07,0x2a,0x86,
        0x48,0xce,0x3d,0x02,0x01,0x06,0x08,0x2a,0x86,0x48,0xce,0x3d,
        0x03,0x01,0x07,0x03,0x42,0x00,0x04};
    struct { BCRYPT_ECCKEY_BLOB header; BYTE xy[64]; } blob;
    DWORD bytes=0;
    if(!spki)return FALSE;
    SecureZeroMemory(spki,91);
    if(!key||NCryptExportKey(key,0,BCRYPT_ECCPUBLIC_BLOB,NULL,(BYTE *)&blob,sizeof(blob),&bytes,0)!=ERROR_SUCCESS ||
       bytes!=sizeof(blob)||blob.header.dwMagic!=BCRYPT_ECDSA_PUBLIC_P256_MAGIC||blob.header.cbKey!=32)return FALSE;
    for(DWORD i=0;i<sizeof(prefix);++i)spki[i]=prefix[i];
    for(DWORD i=0;i<sizeof(blob.xy);++i)spki[sizeof(prefix)+i]=blob.xy[i];
    return TRUE;
}

BOOL FivHashEnrollmentBytes(const BYTE *message,DWORD length,BYTE digest[32]) {
    DWORD size=0, returned=0;
    BYTE *object=NULL;
    BCRYPT_ALG_HANDLE sha=NULL;
    BCRYPT_HASH_HANDLE hash=NULL;
    BOOL ok=FALSE;
    if(!digest||!message||!length||length>8192)return FALSE;
    if(BCryptOpenAlgorithmProvider(&sha,BCRYPT_SHA256_ALGORITHM,NULL,0)<0 ||
       BCryptGetProperty(sha,BCRYPT_OBJECT_LENGTH,(BYTE *)&size,sizeof(size),&returned,0)<0 ||
       returned!=sizeof(size)||!size||size>65536)goto done;
    object=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,size);
    if(!object||BCryptCreateHash(sha,&hash,object,size,NULL,0,0)<0||
       BCryptHashData(hash,(BYTE *)message,length,0)<0||BCryptFinishHash(hash,digest,32,0)<0)goto done;
    ok=TRUE;
done:
    if(hash)BCryptDestroyHash(hash);
    if(object){SecureZeroMemory(object,size);HeapFree(GetProcessHeap(),0,object);}
    if(sha)BCryptCloseAlgorithmProvider(sha,0);
    if(!ok)SecureZeroMemory(digest,32);
    return ok;
}

BOOL FivSignDeviceChallenge(NCRYPT_KEY_HANDLE key,const BYTE *message,DWORD length,BYTE spki[91],BYTE signature[64]) {
    BYTE digest[32]={0}; DWORD bytes=0;
    if(!spki||!signature)return FALSE;
    SecureZeroMemory(spki,91);SecureZeroMemory(signature,64);
    BOOL ok=key&&length<=1024&&FivExportDevicePublicKey(key,spki)&&FivHashEnrollmentBytes(message,length,digest)&&
        NCryptSignHash(key,NULL,digest,sizeof(digest),signature,64,&bytes,NCRYPT_SILENT_FLAG)==ERROR_SUCCESS&&bytes==64;
    SecureZeroMemory(digest,sizeof(digest));
    if(!ok){SecureZeroMemory(spki,91);SecureZeroMemory(signature,64);}
    return ok;
}
