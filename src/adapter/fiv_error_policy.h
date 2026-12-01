#ifndef FIV_ERROR_POLICY_H
#define FIV_ERROR_POLICY_H
/* Lossless propagation for HRESULT_FROM_WIN32 failures from a native request
 * translator into a WinHTTP-style BOOL/GetLastError caller. Other COM
 * failures use a conservative Win32 category, never a fake success. */
static unsigned long fivWin32ErrorFromHresult(unsigned long hr) {
    if ((hr & 0xffff0000UL) == 0x80070000UL && (hr & 0xffffUL))
        return hr & 0xffffUL;
    if (hr == 0x80070057UL) return 87UL;  /* E_INVALIDARG */
    if (hr == 0x8007000eUL) return 8UL;   /* E_OUTOFMEMORY */
    if (hr == 0x80004001UL) return 50UL;  /* E_NOTIMPL */
    if (hr == 0x80070005UL) return 5UL;   /* E_ACCESSDENIED */
    return 13UL;                         /* ERROR_INVALID_DATA */
}
#endif
