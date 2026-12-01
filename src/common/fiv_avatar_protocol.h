#ifndef FIV_AVATAR_PROTOCOL_H
#define FIV_AVATAR_PROTOCOL_H
#include <windows.h>

/* Local, same-machine, little-endian protocol. No pointers, URLs, credentials or
 * handles cross the pipe. Parent is authenticated against spawned child PID;
 * child is authenticated against expected server PID and its own primary SID. */
#define FIV_AVATAR_MAGIC 0x41564946u
#define FIV_AVATAR_VERSION 1u
#define FIV_AVATAR_MAX_BYTES (1024u * 1024u)
#define FIV_AVATAR_MAX_SID 68u
#define FIV_AVATAR_TIMEOUT_MS 45000u
#define FIV_AVATAR_FLAG_PROBE_ONLY 1u

#pragma pack(push, 1)
typedef struct FivAvatarRequest {
    DWORD magic;
    DWORD version;
    DWORD requestId;
    DWORD flags;
    DWORD imageBytes;
    DWORD scale;
    DWORD sidBytes;
    BYTE sid[FIV_AVATAR_MAX_SID];
} FivAvatarRequest;

typedef struct FivAvatarResponse {
    DWORD magic;
    DWORD version;
    DWORD requestId;
    HRESULT identityHr;
    HRESULT processTokenHr;
    HRESULT comHr;
    HRESULT activationHr;
    HRESULT setterHr;
    HRESULT imageHr;
    DWORD applied;
} FivAvatarResponse;
#pragma pack(pop)

/* Copies all bytes and duplicates a freshly verified current-thread USER token
 * before returning. S_OK means queued, NEVER picture applied. No SYSTEM fallback.
 * The caller must already have passed authenticated profile/binding/image gates. */
HRESULT FivQueueUserAvatar(const BYTE *bytes, DWORD len, int scale,
                          LPCWSTR expectedSid, DWORD *requestId);
#endif
