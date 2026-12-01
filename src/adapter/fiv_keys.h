#ifndef FIV_KEYS_H
#define FIV_KEYS_H
#include <windows.h>
#define FIV_KEY_LIMIT 32
typedef struct FIV_KEY_RECORD {
    char purpose[257];
    char version[25];
    char material[8193];
} FIV_KEY_RECORD;
typedef struct FIV_KEY_DATA {
    DWORD count;
    FIV_KEY_RECORD records[FIV_KEY_LIMIT];
} FIV_KEY_DATA;
__declspec(dllexport) HRESULT WINAPI FivDecodeKeyDataResponse(const char *json,DWORD bytes,
    const char *request_id,const char *const *purposes,DWORD count,FIV_KEY_DATA *result);
__declspec(dllexport) HRESULT WINAPI FivMapKeyDataResponse(const char *json,DWORD bytes,
    const char *request_id,const char *const *purposes,DWORD count,char *xml,DWORD capacity,DWORD *written);
#endif
