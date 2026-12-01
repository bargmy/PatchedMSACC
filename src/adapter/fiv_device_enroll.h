#ifndef FIV_DEVICE_ENROLL_H
#define FIV_DEVICE_ENROLL_H
#include <windows.h>
#include <ncrypt.h>

/* Transport must authenticate to the configured FireFive HTTPS origin.
 * The ticket is borrowed for this call only and must never be logged. */
typedef BOOL (*FIV_ENROLL_BEGIN)(void *, const char *, const BYTE [91], char [44], BYTE [1024], DWORD *);
typedef BOOL (*FIV_ENROLL_FINISH)(void *, const char *, const char [44], const BYTE [64]);
BOOL FivEnrollDeviceOnce(NCRYPT_KEY_HANDLE key, const char *ticket,
                         FIV_ENROLL_BEGIN begin, FIV_ENROLL_FINISH finish, void *context);
#endif
