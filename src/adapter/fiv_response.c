#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "fiv_response.h"
#include "fiv_keys.h"
#include "fiv_key_material.h"
#define CODE __attribute__((section(".fiv")))
void FivTraceResponseErrorCategory(DWORD category);

typedef struct Parser {
    const char *data;
    DWORD length, pos;
    FIV_TOKEN_RESULT *token;
    const char *exchangeAudience;
    char exchangeAudiences[8][257];
    char id[129], key[45], expiry[25], error[65];
    char subject[FIV_SUBJECT_CAPACITY];
    char nativePwid[17];
    BOOL nativeProfileAccess;
    char nativeXml[32769];
    char nativeSigninName[65];
    char avatarUrl[FIV_AVATAR_URL_CAPACITY];
    char firstName[65], lastName[65];
    BOOL hasAvatarUrl, hasFirstName, hasLastName;
    BOOL ok, retryable;
    DWORD managementOperation;
    FIV_KEY_DATA *keys;
} Parser;

static CODE BOOL equal(const char *a, const char *b) {
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}
static CODE HRESULT exchangeError(const char *code,HRESULT fallback){
    if(equal(code,"exchange_signature_load"))return (HRESULT)0x80040a00u;
    if(equal(code,"exchange_signature_hmac"))return (HRESULT)0x80040a10u;
    if(equal(code,"exchange_signature_auth_raw"))return (HRESULT)0x80040a20u;
    if(equal(code,"exchange_signature_auth_other"))return (HRESULT)0x80040a21u;
    if(equal(code,"exchange_signature_auth_fragment"))return (HRESULT)0x80040a22u;
    if(equal(code,"exchange_signature_auth_c14n"))return (HRESULT)0x80040a23u;
    if(equal(code,"exchange_signature_auth_context"))return (HRESULT)0x80040a24u;
    if(equal(code,"exchange_signature_duplicate_id"))return (HRESULT)0x80040a30u;
    if(equal(code,"exchange_signature_type_error"))return (HRESULT)0x80040a31u;
    if(equal(code,"exchange_signature_reference_error"))return (HRESULT)0x80040a32u;
    if(equal(code,"exchange_signature_auth_count"))return (HRESULT)0x80040a33u;
    if(equal(code,"exchange_signature_timestamp_ref"))return (HRESULT)0x80040a34u;
    if(equal(code,"exchange_signature_body_ref"))return (HRESULT)0x80040a35u;
    if(equal(code,"exchange_signature_unknown_ref"))return (HRESULT)0x80040a36u;
    if(equal(code,"exchange_session_expired"))return (HRESULT)0x80040b01u;
    if(equal(code,"exchange_session_missing_persisted"))return (HRESULT)0x80040b02u;
    if(equal(code,"exchange_session_missing_memory"))return (HRESULT)0x80040b03u;
    if(equal(code,"exchange_session_unseal_or_policy"))return (HRESULT)0x80040b04u;
    static const char sigPrefix[]="exchange_signature_ref_0";DWORD sn=0;while(sigPrefix[sn]&&code[sn]==sigPrefix[sn])sn++;
    if(!sigPrefix[sn]&&code[sn]>='1'&&code[sn]<='8'&&!code[sn+1])return (HRESULT)(0x80040a00u+(DWORD)(code[sn]-'0'));
    static const char prefix[]="exchange_structure_";DWORD n=0;while(prefix[n]&&code[n]==prefix[n])n++;
    if(!prefix[n] && code[n]>='0'&&code[n]<='1'&&code[n+1]>='0'&&code[n+1]<='9'&&!code[n+2]){DWORD value=(DWORD)(code[n]-'0')*10+(DWORD)(code[n+1]-'0');if(value>=1&&value<=11)return (HRESULT)(0x80040800u+value);}

    static const char *const stages[]={"exchange_structure","exchange_session","exchange_derivation","exchange_references","exchange_signature","exchange_claims","exchange_timestamp","exchange_targets","exchange_replay"};
    for(DWORD i=0;i<9;i++)if(equal(code,stages[i]))return (HRESULT)(0x80040710u+i);
    return fallback;
}
static CODE BOOL validSubject(const char *s) {
    static const char prefix[] = "urn:firefive:";
    DWORD i;
    for (i = 0; i < sizeof(prefix)-1; ++i) if (s[i] != prefix[i]) return FALSE;
    for (; i < FIV_SUBJECT_CAPACITY-1; ++i)
        if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f'))) return FALSE;
    return s[i] == 0;
}
static CODE BOOL validNativeSigninName(const char *s){
    DWORD n=0;const char *suffix="@firefive.hienob.ir";
    while(s[n]&&s[n]!='@'){char c=s[n];if(!((c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='_'||c=='.'||c=='-')||n>=32)return FALSE;n++;}
    if(n<3)return FALSE;
    for(DWORD i=0;;i++){if(s[n+i]!=suffix[i])return FALSE;if(!suffix[i])break;}
    return TRUE;
}
/* Bounded owned avatar URL: canonical HTTPS + fixed host + fixed path +
 * canonical userId/version digits. Fail closed on foreign hosts, injection,
 * fragments, userinfo, exponents, leading zeros and overlong values. */
static CODE BOOL validAvatarUrl(const char *s) {
    static const char prefix[] = "https://firefive.hienob.ir/api/firefive/avatar/";
    DWORD i = 0, digits;
    if (!s || !s[0]) return FALSE;
    for (; prefix[i]; ++i) if (s[i] != prefix[i]) return FALSE;
    if (s[i] == '0') return FALSE;
    digits = 0;
    while (s[i] >= '0' && s[i] <= '9') { ++i; ++digits; if (digits > 10) return FALSE; }
    if (!digits) return FALSE;
    if (s[i] != '?') return FALSE;
    ++i;
    if (s[i] != 'v' || s[i+1] != '=') return FALSE;
    i += 2;
    if (s[i] == '0') return FALSE;
    digits = 0;
    while (s[i] >= '0' && s[i] <= '9') { ++i; ++digits; if (digits > 10) return FALSE; }
    if (!digits || s[i]) return FALSE;
    /* Total is bounded by "129" buffer (len<128 enforced by string()). */
    return TRUE;
}
/* Display-name property: non-empty printable UTF-8 (no C0 controls; DEL/ C1
 * continuation already rejected by JSON string()'s <32 check + UTF-8 encoding).
 * XML escaping is applied at emission; raw injection characters are mapped,
 * never passed through verbatim. */
static CODE BOOL validDisplayName(const char *s, BOOL last) {
    DWORD i = 0;
    if (!s || (!last && !s[0])) return FALSE;
    while (s[i]) {
        BYTE c = (BYTE)s[i];
        if (c < 32 || c == 127) return FALSE;
        ++i;
        if (i > 64) return FALSE;
    }
    return s[i] == 0 && (last || i > 0);
}
static CODE void space(Parser *p) {
    while (p->pos < p->length) {
        char c = p->data[p->pos];
        if (c != ' ' && c != '\t' && c != '\r' && c != '\n') break;
        ++p->pos;
    }
}
static CODE BOOL take(Parser *p, char c) {
    space(p);
    if (p->pos >= p->length || p->data[p->pos] != c) return FALSE;
    ++p->pos;
    return TRUE;
}
static CODE int hex(char c) {
    if (c >= '0' && c <= '9') return c-'0';
    if (c >= 'a' && c <= 'f') return c-'a'+10;
    if (c >= 'A' && c <= 'F') return c-'A'+10;
    return -1;
}
static CODE BOOL unit(Parser *p, DWORD *value) {
    DWORD i, n = 0;
    for (i = 0; i < 4; ++i) {
        int digit;
        if (p->pos >= p->length || (digit = hex(p->data[p->pos++])) < 0) return FALSE;
        n = (n << 4) | (DWORD)digit;
    }
    *value = n;
    return TRUE;
}
static CODE BOOL push(char *out, DWORD cap, DWORD *n, BYTE c) {
    if (*n + 1 >= cap || !c) return FALSE;
    out[(*n)++] = (char)c;
    return TRUE;
}
static CODE BOOL string(Parser *p, char *out, DWORD cap) {
    DWORD n = 0;
    if (!take(p, '"')) return FALSE;
    while (p->pos < p->length) {
        BYTE c = (BYTE)p->data[p->pos++];
        if (c == '"') { out[n] = 0; return TRUE; }
        if (c < 32) return FALSE;
        if (c != '\\') { if (!push(out, cap, &n, c)) return FALSE; continue; }
        if (p->pos >= p->length) return FALSE;
        c = (BYTE)p->data[p->pos++];
        if (c == 'u') {
            DWORD cp, low;
            if (!unit(p, &cp)) return FALSE;
            if (cp >= 0xd800 && cp <= 0xdbff) {
                if (p->pos + 2 > p->length || p->data[p->pos++] != '\\' ||
                    p->data[p->pos++] != 'u' || !unit(p, &low) || low < 0xdc00 || low > 0xdfff) return FALSE;
                cp = 0x10000 + ((cp-0xd800) << 10) + low-0xdc00;
            } else if (cp >= 0xdc00 && cp <= 0xdfff) return FALSE;
            if (cp < 0x80) { if (!push(out, cap, &n, (BYTE)cp)) return FALSE; }
            else if (cp < 0x800) {
                if (!push(out, cap, &n, (BYTE)(0xc0 | (cp >> 6))) ||
                    !push(out, cap, &n, (BYTE)(0x80 | (cp & 63)))) return FALSE;
            } else if (cp < 0x10000) {
                if (!push(out, cap, &n, (BYTE)(0xe0 | (cp >> 12))) ||
                    !push(out, cap, &n, (BYTE)(0x80 | ((cp >> 6) & 63))) ||
                    !push(out, cap, &n, (BYTE)(0x80 | (cp & 63)))) return FALSE;
            } else {
                if (!push(out, cap, &n, (BYTE)(0xf0 | (cp >> 18))) ||
                    !push(out, cap, &n, (BYTE)(0x80 | ((cp >> 12) & 63))) ||
                    !push(out, cap, &n, (BYTE)(0x80 | ((cp >> 6) & 63))) ||
                    !push(out, cap, &n, (BYTE)(0x80 | (cp & 63)))) return FALSE;
            }
            continue;
        }
        switch (c) {
        case '"': case '\\': case '/': break;
        case 'b': c = '\b'; break;
        case 'f': c = '\f'; break;
        case 'n': c = '\n'; break;
        case 'r': c = '\r'; break;
        case 't': c = '\t'; break;
        default: return FALSE;
        }
        if (!push(out, cap, &n, c)) return FALSE;
    }
    return FALSE;
}
static CODE BOOL literal(Parser *p, const char *s) {
    space(p);
    while (*s) {
        if (p->pos >= p->length || p->data[p->pos++] != *s++) return FALSE;
    }
    return TRUE;
}
static CODE BOOL boolean(Parser *p, BOOL *out) {
    space(p);
    if (p->pos < p->length && p->data[p->pos] == 't') {
        *out = TRUE; return literal(p, "true");
    }
    *out = FALSE; return literal(p, "false");
}

/* Fixed-depth schema parser. Unknown and duplicate members fail closed.
 * kind: 0=envelope, 1=result, 2=token, 3=error. */
static CODE BOOL object(Parser *p, DWORD kind) {
    DWORD seen = 0, bit, index;
    char name[32], scratch[1025];
    static const char *const top[] = {"v", "ok", "request_id", "result", "error"};
    static const char *const token[] = {"audience", "ticket", "session_key", "type", "expires_at"};
    static const char *const errors[] = {"code", "message", "retryable"};
    static const char *const keyFields[] = {"purpose", "version", "material"};
    if (!take(p, '{')) return FALSE;
    if (kind == 1 && p->managementOperation) return take(p, '}');
    for (;;) {
        if (!string(p, name, sizeof(name)) || !take(p, ':')) return FALSE;
        if (kind == 0 || kind == 2 || kind == 3 || kind == 4) {
            const char *const *names = kind == 0 ? top : kind == 2 ? token : kind == 4 ? keyFields : errors;
            DWORD count = (kind == 3 || kind == 4) ? 3 : 5;
            for (index = 0; index < count && !equal(name, names[index]); ++index) {}
            if (index == count) return FALSE;
        } else {
            if (equal(name, p->keys ? "keys" : "tokens")) index = 0;
            else if (!p->keys && equal(name, "subject")) index = 1;
            else if (!p->keys && equal(name, "avatar_url")) index = 2;
            else if (!p->keys && equal(name, "first_name")) index = 3;
            else if (!p->keys && equal(name, "last_name")) index = 4;
            else if (!p->keys && equal(name, "native_pwid")) index = 5;
            else if (!p->keys && equal(name, "native_profile_access")) index = 6;
            else if (!p->keys && equal(name, "native_response")) index = 7;
            else if (!p->keys && equal(name, "native_signin_name")) index = 8;
            else return FALSE;
        }
        bit = 1u << index;
        if (seen & bit) return FALSE;
        seen |= bit;
        if (kind == 0) {
            switch (index) {
            case 0: if (!literal(p, "1")) return FALSE; break;
            case 1: if (!boolean(p, &p->ok)) return FALSE; break;
            case 2: if (!string(p, p->id, sizeof(p->id))) return FALSE; break;
            case 3: if (!object(p, 1)) return FALSE; break;
            case 4: if (!object(p, 3)) return FALSE; break;
            }
        } else if (kind == 1) {
            if (index == 1) {
                if (!string(p, p->subject, sizeof(p->subject)) || !validSubject(p->subject)) return FALSE;
            } else if (index == 2) {
                if (!string(p, p->avatarUrl, sizeof(p->avatarUrl)) || !validAvatarUrl(p->avatarUrl)) return FALSE;
                p->hasAvatarUrl = TRUE;
            } else if (index == 3) {
                if (!string(p, p->firstName, sizeof(p->firstName)) || !validDisplayName(p->firstName, FALSE)) return FALSE;
                p->hasFirstName = TRUE;
            } else if (index == 4) {
                if (!string(p, p->lastName, sizeof(p->lastName)) || !validDisplayName(p->lastName, TRUE)) return FALSE;
                p->hasLastName = TRUE;
            } else if (index == 5) {
                BOOL nonzero=FALSE;
                if(!string(p,p->nativePwid,sizeof(p->nativePwid)))return FALSE;
                for(DWORD i=0;i<16;i++){char c=p->nativePwid[i];if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return FALSE;if(c!='0')nonzero=TRUE;}
                if(p->nativePwid[16]||!nonzero)return FALSE;
            } else if (index == 6) {
                if(!boolean(p,&p->nativeProfileAccess))return FALSE;
            } else if (index == 7) {
                if(!string(p,p->nativeXml,sizeof(p->nativeXml)))return FALSE;
                DWORD n=0;const char *prefix="<S:Envelope ";
                for(;prefix[n];n++)if(p->nativeXml[n]!=prefix[n])return FALSE;
                for(n=0;p->nativeXml[n];n++){
                    BYTE c=(BYTE)p->nativeXml[n];
                    if(c<32||c>126)return FALSE;
                    if(c=='<'&&(p->nativeXml[n+1]=='!'||p->nativeXml[n+1]=='?'))return FALSE;
                }
            } else if(index==8){
                if(!string(p,p->nativeSigninName,sizeof(p->nativeSigninName))||!validNativeSigninName(p->nativeSigninName))return FALSE;
            } else if(p->keys) {
                if(!take(p,'['))return FALSE;
                for(;;) {
                    if(p->keys->count>=FIV_KEY_LIMIT)return FALSE;
                    ++p->keys->count;
                    if(!object(p,4))return FALSE;
                    if(take(p,']'))break;
                    if(!take(p,','))return FALSE;
                }
            } else if(p->exchangeAudience) {
                FIV_TOKEN_RESULT selected, current;char chosenKey[45],chosenExpiry[25];
                DWORD total=0,prior;BOOL found=FALSE;FIV_TOKEN_RESULT *destination=p->token;
                SecureZeroMemory(&selected,sizeof(selected));
                if(!take(p,'['))return FALSE;
                for(;;){
                    if(total>=8)return FALSE;
                    SecureZeroMemory(&current,sizeof(current));p->token=&current;
                    SecureZeroMemory(p->key,sizeof(p->key));SecureZeroMemory(p->expiry,sizeof(p->expiry));
                    if(!object(p,2)){p->token=destination;return FALSE;}
                    if(!equal(current.audience,"http://Passport.NET/tb")&&
                       !equal(current.audience,"ssl.live.com")&&
                       !equal(current.audience,"api:calendar")){p->token=destination;return FALSE;}
                    for(prior=0;prior<total;++prior)
                        if(equal(p->exchangeAudiences[prior],current.audience)){p->token=destination;return FALSE;}
                    CopyMemory(p->exchangeAudiences[total],current.audience,sizeof(current.audience));total++;
                    if(equal(current.audience,p->exchangeAudience)){
                        if(found){p->token=destination;return FALSE;}found=TRUE;
                        CopyMemory(&selected,&current,sizeof(current));CopyMemory(chosenKey,p->key,sizeof(chosenKey));CopyMemory(chosenExpiry,p->expiry,sizeof(chosenExpiry));
                    }
                    p->token=destination;
                    if(take(p,']'))break;
                    if(!take(p,','))return FALSE;
                }
                if(!found || !total)return FALSE;
                CopyMemory(destination,&selected,sizeof(selected));CopyMemory(p->key,chosenKey,sizeof(chosenKey));CopyMemory(p->expiry,chosenExpiry,sizeof(chosenExpiry));
                SecureZeroMemory(&selected,sizeof(selected));SecureZeroMemory(&current,sizeof(current));SecureZeroMemory(chosenKey,sizeof(chosenKey));SecureZeroMemory(chosenExpiry,sizeof(chosenExpiry));
            } else if (!take(p, '[') || !object(p, 2) || !take(p, ']')) return FALSE;
        } else if(kind==4) {
            FIV_KEY_RECORD *record=&p->keys->records[p->keys->count-1];
            if(index==0) {if(!string(p,record->purpose,sizeof(record->purpose)))return FALSE;}
            else if(index==1) {if(!string(p,record->version,sizeof(record->version)))return FALSE;}
            else if(!string(p,record->material,sizeof(record->material)))return FALSE;
        } else if (kind == 2) {
            switch (index) {
            case 0: if (!string(p, p->token->audience, sizeof(p->token->audience))) return FALSE; break;
            case 1: if (!string(p, p->token->ticket, sizeof(p->token->ticket))) return FALSE; break;
            case 2: if (!string(p, p->key, sizeof(p->key))) return FALSE; break;
            case 3: if (!string(p, scratch, sizeof(scratch)) || !equal(scratch, "fip")) return FALSE; break;
            case 4: if (!string(p, p->expiry, sizeof(p->expiry))) return FALSE; break;
            }
        } else {
            switch (index) {
            case 0: if (!string(p, p->error, sizeof(p->error)) || !p->error[0]) return FALSE; break;
            case 1: if (!string(p, scratch, sizeof(scratch))) return FALSE; break;
            case 2: if (!boolean(p, &p->retryable)) return FALSE; break;
            }
        }
        space(p);
        if (take(p, '}')) break;
        if (!take(p, ',')) return FALSE;
    }
    if (kind == 0) {
        if(seen != (p->ok ? 15u : 23u))return FALSE;
        if(!p->ok){
            static const char *const categories[]={"invalid_credentials","invalid_ticket","invalid_request","unsupported_operation","temporarily_unavailable","key_data_unavailable"};
            DWORD category=0;
            for(DWORD n=0;n<6;n++)if(equal(p->error,categories[n])){category=n+1;break;}
            FivTraceResponseErrorCategory(category);
        }
        return TRUE;
    }
    if (kind == 1) {
        if (p->keys) return seen == 1u;
        /* Optional avatar/names are additive. tokens (bit 1) is required.
         * Display names must be paired (both or neither) fail-closed. */
        if (!(seen & 1u)) return FALSE;
        if (seen & ~511u) return FALSE;
        if((seen&32u)&&!(seen&2u))return FALSE;
        if((seen&64u)&&(seen&34u)!=34u)return FALSE;
        if((seen&128u)&&(seen&98u)!=98u)return FALSE;
        if((seen&256u)&&(seen&34u)!=34u)return FALSE;
        if (p->hasFirstName != p->hasLastName) return FALSE;
        /* Names are cosmetic and already validated by validDisplayName(); a
         * different last name must not fail an otherwise good sign-in (that
         * leaves the account "unavailable"). */
        return TRUE;
    }
    return seen == (kind == 2 ? 31u : 7u);
}
static CODE int base64(char c) {
    if (c >= 'A' && c <= 'Z') return c-'A';
    if (c >= 'a' && c <= 'z') return c-'a'+26;
    if (c >= '0' && c <= '9') return c-'0'+52;
    return c == '+' ? 62 : c == '/' ? 63 : -1;
}
static CODE BOOL decodeKey(const char *s, BYTE *out) {
    DWORD i, n = 0;
    for (i = 0; i < 40; i += 4) {
        int a = base64(s[i]), b = base64(s[i+1]), c = base64(s[i+2]), d = base64(s[i+3]);
        if (a < 0 || b < 0 || c < 0 || d < 0) return FALSE;
        out[n++] = (BYTE)((a << 2) | (b >> 4));
        out[n++] = (BYTE)((b << 4) | (c >> 2));
        out[n++] = (BYTE)((c << 6) | d);
    }
    {
        int a = base64(s[40]), b = base64(s[41]), c = base64(s[42]);
        if (a < 0 || b < 0 || c < 0 || (c & 3) || s[43] != '=' || s[44]) return FALSE;
        out[30] = (BYTE)((a << 2) | (b >> 4));
        out[31] = (BYTE)((b << 4) | (c >> 2));
    }
    return TRUE;
}
static CODE BOOL digits(const char *s, DWORD count, WORD *value) {
    DWORD i, n = 0;
    for (i = 0; i < count; ++i) {
        if (s[i] < '0' || s[i] > '9') return FALSE;
        n = n*10 + s[i]-'0';
    }
    *value = (WORD)n;
    return TRUE;
}
static CODE BOOL timestamp(const char *s, FILETIME *out, WORD minimumYear, WORD maximumYear) {
    SYSTEMTIME st;
    SecureZeroMemory(&st, sizeof(st));
    if (s[4] != '-' || s[7] != '-' || s[10] != 'T' || s[13] != ':' ||
        s[16] != ':' || s[19] != '.' || s[23] != 'Z' || s[24]) return FALSE;
    if (!digits(s, 4, &st.wYear) || !digits(s+5, 2, &st.wMonth) ||
        !digits(s+8, 2, &st.wDay) || !digits(s+11, 2, &st.wHour) ||
        !digits(s+14, 2, &st.wMinute) || !digits(s+17, 2, &st.wSecond) ||
        !digits(s+20, 3, &st.wMilliseconds) || st.wYear < minimumYear ||
        st.wYear > maximumYear) return FALSE;
    return SystemTimeToFileTime(&st, out);
}

__declspec(dllexport) CODE HRESULT WINAPI FivDecodeResponseWithSubject(const char *json, DWORD bytes,
    const char *expected_id, const char *expected_audience, const FILETIME *now,
    FIV_TOKEN_RESULT *result, char *subject, DWORD subject_capacity) {
    Parser *p;
    DWORD i;
    ULARGE_INTEGER expiry, current;
    HRESULT hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    if (subject && subject_capacity) SecureZeroMemory(subject, subject_capacity);
    if (!result) return E_INVALIDARG;
    SecureZeroMemory(result, sizeof(*result));
    if (!subject || subject_capacity < FIV_SUBJECT_CAPACITY) return E_INVALIDARG;
    if (!json || !bytes || bytes > 131071 || !expected_id || !expected_audience || !now) return E_INVALIDARG;
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, json, (int)bytes, NULL, 0)) return hr;
    p = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*p));
    if (!p) return E_OUTOFMEMORY;
    p->data = json; p->length = bytes; p->token = result;
    if(expected_audience[0]=='e' && expected_audience[1]=='x' && expected_audience[2]=='c' && expected_audience[3]=='h' && expected_audience[4]=='a' && expected_audience[5]=='n' && expected_audience[6]=='g' && expected_audience[7]=='e' && expected_audience[8]==':'){expected_audience+=9;p->exchangeAudience=expected_audience;}
    if (!object(p, 0)) goto done;
    space(p);
    if (p->pos != bytes || !equal(p->id, expected_id)) goto done;
    if (!p->ok) {
        hr = exchangeError(p->error,p->retryable ? HRESULT_FROM_WIN32(ERROR_RETRY) : E_ACCESSDENIED);
        goto done;
    }
    if (!equal(result->audience, expected_audience)) goto done;
    /* Service currently generates a 32-byte base64url ticket (43 characters). */
    for (i = 0; i < 43; ++i) {
        char c = result->ticket[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_')) goto done;
    }
    if (result->ticket[43] || !decodeKey(p->key, result->session_key) ||
        !timestamp(p->expiry, &result->expires_at, 2020, 9999)) goto done;
    expiry.LowPart = result->expires_at.dwLowDateTime; expiry.HighPart = result->expires_at.dwHighDateTime;
    current.LowPart = now->dwLowDateTime; current.HighPart = now->dwHighDateTime;
    /* Allow up to120s issuer/client skew above the one-hour issuance bound.
     * Expired tickets remain rejected with no expiry grace period. */
    if (expiry.QuadPart <= current.QuadPart || expiry.QuadPart-current.QuadPart > 37200000000ULL) goto done;
    hr = S_OK;
    for (i = 0; i < FIV_SUBJECT_CAPACITY; ++i) subject[i] = p->subject[i];
done:
    SecureZeroMemory(p, sizeof(*p));
    HeapFree(GetProcessHeap(), 0, p);
    if (FAILED(hr)) SecureZeroMemory(result, sizeof(*result));
    return hr;
}

/* Preserve the original token structure and exported calling convention. */
__declspec(dllexport) CODE HRESULT WINAPI FivDecodeResponseWithAvatar(const char *json, DWORD bytes,
    const char *expected_id, const char *expected_audience, const FILETIME *now,
    FIV_TOKEN_RESULT *result, char *subject, DWORD subject_capacity,
    char *avatar_url, DWORD avatar_capacity) {
    Parser *p;
    DWORD i;
    ULARGE_INTEGER expiry, current;
    HRESULT hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    if (subject && subject_capacity) SecureZeroMemory(subject, subject_capacity);
    if (avatar_url && avatar_capacity) SecureZeroMemory(avatar_url, avatar_capacity);
    if (!result) return E_INVALIDARG;
    SecureZeroMemory(result, sizeof(*result));
    if (!subject || subject_capacity < FIV_SUBJECT_CAPACITY) return E_INVALIDARG;
    if (!avatar_url || avatar_capacity < FIV_AVATAR_URL_CAPACITY) return E_INVALIDARG;
    if (!json || !bytes || bytes > 131071 || !expected_id || !expected_audience || !now) return E_INVALIDARG;
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, json, (int)bytes, NULL, 0)) return hr;
    p = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*p));
    if (!p) return E_OUTOFMEMORY;
    p->data = json; p->length = bytes; p->token = result;
    if(expected_audience[0]=='e' && expected_audience[1]=='x' && expected_audience[2]=='c' && expected_audience[3]=='h' && expected_audience[4]=='a' && expected_audience[5]=='n' && expected_audience[6]=='g' && expected_audience[7]=='e' && expected_audience[8]==':'){expected_audience+=9;p->exchangeAudience=expected_audience;}
    if (!object(p, 0)) goto done;
    space(p);
    if (p->pos != bytes || !equal(p->id, expected_id)) goto done;
    if (!p->ok) {
        hr = exchangeError(p->error,p->retryable ? HRESULT_FROM_WIN32(ERROR_RETRY) : E_ACCESSDENIED);
        goto done;
    }
    if (!equal(result->audience, expected_audience)) goto done;
    for (i = 0; i < 43; ++i) {
        char c = result->ticket[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_')) goto done;
    }
    if (result->ticket[43] || !decodeKey(p->key, result->session_key) ||
        !timestamp(p->expiry, &result->expires_at, 2020, 9999)) goto done;
    expiry.LowPart = result->expires_at.dwLowDateTime; expiry.HighPart = result->expires_at.dwHighDateTime;
    current.LowPart = now->dwLowDateTime; current.HighPart = now->dwHighDateTime;
    /* Allow up to120s issuer/client skew above the one-hour issuance bound.
     * Expired tickets remain rejected with no expiry grace period. */
    if (expiry.QuadPart <= current.QuadPart || expiry.QuadPart-current.QuadPart > 37200000000ULL) goto done;
    hr = S_OK;
    for (i = 0; i < FIV_SUBJECT_CAPACITY; ++i) subject[i] = p->subject[i];
    if (p->hasAvatarUrl) for (i = 0; i < avatar_capacity; ++i) avatar_url[i] = p->avatarUrl[i];
done:
    SecureZeroMemory(p, sizeof(*p));
    HeapFree(GetProcessHeap(), 0, p);
    if (FAILED(hr)) {
        SecureZeroMemory(result, sizeof(*result));
        if (subject && subject_capacity) SecureZeroMemory(subject, subject_capacity);
        if (avatar_url && avatar_capacity) SecureZeroMemory(avatar_url, avatar_capacity);
    }
    return hr;
}

/* Preserve the original token structure and exported calling convention. */
__declspec(dllexport) CODE HRESULT WINAPI FivDecodeResponseWithIdentity(const char *json, DWORD bytes,
    const char *expected_id, const char *expected_audience, const FILETIME *now,
    FIV_TOKEN_RESULT *result, char *subject, DWORD subject_capacity,
    char *avatar_url, DWORD avatar_capacity,
    char *first_name, DWORD first_capacity,
    char *last_name, DWORD last_capacity, char *native_pwid, DWORD pwid_capacity, BOOL *profile_access,
    char *native_xml,DWORD xml_capacity,char *signin_name,DWORD signin_capacity) {
    Parser *p;
    DWORD i;
#ifdef FIV_RESPONSE_DIAGNOSTIC
    DWORD diagnostic=1;
    extern void FivTraceDecodeStep(DWORD,DWORD);
#define DECODE_STEP(n) diagnostic=(n)
#else
#define DECODE_STEP(n) ((void)0)
#endif
    ULARGE_INTEGER expiry, current;
    HRESULT hr = HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    if(profile_access)*profile_access=FALSE;
    if(native_xml&&xml_capacity)SecureZeroMemory(native_xml,xml_capacity);
    if(signin_name&&signin_capacity)SecureZeroMemory(signin_name,signin_capacity);
    if(signin_name&&signin_capacity<65)return E_INVALIDARG;
    if(native_pwid&&pwid_capacity)SecureZeroMemory(native_pwid,pwid_capacity);
    if(native_pwid&&pwid_capacity<17)return E_INVALIDARG;
    if (subject && subject_capacity) SecureZeroMemory(subject, subject_capacity);
    if (avatar_url && avatar_capacity) SecureZeroMemory(avatar_url, avatar_capacity);
    if (first_name && first_capacity) SecureZeroMemory(first_name, first_capacity);
    if (last_name && last_capacity) SecureZeroMemory(last_name, last_capacity);
    if (!result) return E_INVALIDARG;
    SecureZeroMemory(result, sizeof(*result));
    if (!subject || subject_capacity < FIV_SUBJECT_CAPACITY) return E_INVALIDARG;
    if (!avatar_url || avatar_capacity < FIV_AVATAR_URL_CAPACITY) return E_INVALIDARG;
    if (!first_name || first_capacity < FIV_NAME_MAX_BYTES+1) return E_INVALIDARG;
    if (!last_name || last_capacity < FIV_NAME_MAX_BYTES+1) return E_INVALIDARG;
    if (!json || !bytes || bytes > 131071 || !expected_id || !expected_audience || !now) return E_INVALIDARG;
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, json, (int)bytes, NULL, 0)) return hr;
    p = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*p));
    if (!p) return E_OUTOFMEMORY;
    p->data = json; p->length = bytes; p->token = result;
    if(expected_audience[0]=='e' && expected_audience[1]=='x' && expected_audience[2]=='c' && expected_audience[3]=='h' && expected_audience[4]=='a' && expected_audience[5]=='n' && expected_audience[6]=='g' && expected_audience[7]=='e' && expected_audience[8]==':'){expected_audience+=9;p->exchangeAudience=expected_audience;}
    if (!object(p, 0)) goto done;
    DECODE_STEP(2);
    space(p);
    if (p->pos != bytes || !equal(p->id, expected_id)) goto done;
    DECODE_STEP(3);
    if (!p->ok) {
        hr = exchangeError(p->error,p->retryable ? HRESULT_FROM_WIN32(ERROR_RETRY) : E_ACCESSDENIED);
        goto done;
    }
    if (!equal(result->audience, expected_audience)) goto done;
    DECODE_STEP(4);
    for (i = 0; i < 43; ++i) {
        char c = result->ticket[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_')) goto done;
    }
    if (result->ticket[43] || !decodeKey(p->key, result->session_key) ||
        !timestamp(p->expiry, &result->expires_at, 2020, 9999)) goto done;
    DECODE_STEP(5);
    expiry.LowPart = result->expires_at.dwLowDateTime; expiry.HighPart = result->expires_at.dwHighDateTime;
    current.LowPart = now->dwLowDateTime; current.HighPart = now->dwHighDateTime;
    /* Allow up to120s issuer/client skew above the one-hour issuance bound.
     * Expired tickets remain rejected with no expiry grace period. */
    if (expiry.QuadPart <= current.QuadPart || expiry.QuadPart-current.QuadPart > 37200000000ULL) goto done;
    DECODE_STEP(6);
    if(p->nativeXml[0]&&native_xml){
        DWORD length=0;while(p->nativeXml[length])length++;
        if(length>=xml_capacity)goto done;
        CopyMemory(native_xml,p->nativeXml,length+1);
    }
    hr = S_OK;
    DECODE_STEP(7);
    for (i = 0; i < FIV_SUBJECT_CAPACITY; ++i) subject[i] = p->subject[i];
    if (p->hasAvatarUrl) for (i = 0; i < avatar_capacity; ++i) avatar_url[i] = p->avatarUrl[i];
    if (p->hasFirstName) for (i = 0; i < first_capacity; ++i) first_name[i] = p->firstName[i];
    if (p->hasLastName) for (i = 0; i < last_capacity; ++i) last_name[i] = p->lastName[i];
    if(native_pwid)for(i=0;i<17;i++)native_pwid[i]=p->nativePwid[i];
    if(profile_access)*profile_access=p->nativeProfileAccess;
    if(signin_name)for(i=0;i<65;i++)signin_name[i]=p->nativeSigninName[i];
done:
#ifdef FIV_RESPONSE_DIAGNOSTIC
    FivTraceDecodeStep(diagnostic,p->pos);
#endif
#undef DECODE_STEP
    SecureZeroMemory(p, sizeof(*p));
    HeapFree(GetProcessHeap(), 0, p);
    if (FAILED(hr)) {
        SecureZeroMemory(result, sizeof(*result));
        if (subject && subject_capacity) SecureZeroMemory(subject, subject_capacity);
        if (avatar_url && avatar_capacity) SecureZeroMemory(avatar_url, avatar_capacity);
        if (first_name && first_capacity) SecureZeroMemory(first_name, first_capacity);
        if (last_name && last_capacity) SecureZeroMemory(last_name, last_capacity);
        if(native_pwid&&pwid_capacity)SecureZeroMemory(native_pwid,pwid_capacity);
    }
    return hr;
}

__declspec(dllexport) CODE HRESULT WINAPI FivDecodeResponseWithEnvelope(const char *json,DWORD bytes,
    const char *id,const char *audience,const FILETIME *now,FIV_TOKEN_RESULT *result,
    char *subject,DWORD subject_capacity,char *avatar,DWORD avatar_capacity,
    char *first,DWORD first_capacity,char *last,DWORD last_capacity,char *pwid,DWORD pwid_capacity,BOOL *access,char *xml,DWORD xml_capacity){
    return FivDecodeResponseWithIdentity(json,bytes,id,audience,now,result,subject,subject_capacity,
        avatar,avatar_capacity,first,first_capacity,last,last_capacity,pwid,pwid_capacity,access,xml,xml_capacity,NULL,0);
}

__declspec(dllexport) CODE HRESULT WINAPI FivDecodeResponseWithProfileAccess(const char *json,DWORD bytes,
    const char *id,const char *audience,const FILETIME *now,FIV_TOKEN_RESULT *result,
    char *subject,DWORD subject_capacity,char *avatar,DWORD avatar_capacity,
    char *first,DWORD first_capacity,char *last,DWORD last_capacity,char *pwid,DWORD pwid_capacity,BOOL *access){
    return FivDecodeResponseWithEnvelope(json,bytes,id,audience,now,result,subject,subject_capacity,
        avatar,avatar_capacity,first,first_capacity,last,last_capacity,pwid,pwid_capacity,access,NULL,0);
}

__declspec(dllexport) CODE HRESULT WINAPI FivDecodeResponseWithNativeProfile(const char *json,DWORD bytes,
    const char *id,const char *audience,const FILETIME *now,FIV_TOKEN_RESULT *result,
    char *subject,DWORD subject_capacity,char *avatar,DWORD avatar_capacity,
    char *first,DWORD first_capacity,char *last,DWORD last_capacity,char *pwid,DWORD pwid_capacity){
    return FivDecodeResponseWithProfileAccess(json,bytes,id,audience,now,result,subject,subject_capacity,
        avatar,avatar_capacity,first,first_capacity,last,last_capacity,pwid,pwid_capacity,NULL);
}

__declspec(dllexport) CODE HRESULT WINAPI FivDecodeResponseWithProfile(const char *json,DWORD bytes,
    const char *id,const char *audience,const FILETIME *now,FIV_TOKEN_RESULT *result,
    char *subject,DWORD subject_capacity,char *avatar,DWORD avatar_capacity,
    char *first,DWORD first_capacity,char *last,DWORD last_capacity){
    return FivDecodeResponseWithNativeProfile(json,bytes,id,audience,now,result,subject,subject_capacity,
        avatar,avatar_capacity,first,first_capacity,last,last_capacity,NULL,0);
}

/* Preserve the original token structure and exported calling convention. */
__declspec(dllexport) CODE HRESULT WINAPI FivDecodeResponse(const char *json, DWORD bytes,
    const char *expected_id, const char *expected_audience, const FILETIME *now,
    FIV_TOKEN_RESULT *result) {
    char subject[FIV_SUBJECT_CAPACITY];
    HRESULT hr = FivDecodeResponseWithSubject(json, bytes, expected_id, expected_audience,
        now, result, subject, sizeof(subject));
    SecureZeroMemory(subject, sizeof(subject));
    return hr;
}

__declspec(dllexport) CODE HRESULT WINAPI FivDecodeKeyDataResponse(const char *json,DWORD bytes,
    const char *expected_id,const char *const *purposes,DWORD count,FIV_KEY_DATA *result) {
    Parser *p;DWORD i,j,total=0;FILETIME parsed;
    HRESULT hr=HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    if(!result)return E_INVALIDARG;
    SecureZeroMemory(result,sizeof(*result));
    if(!json||!bytes||bytes>131071||!expected_id||!purposes||!count||count>FIV_KEY_LIMIT)return E_INVALIDARG;
    for(i=0;i<count;++i) {
        DWORD n=0;
        if(!purposes[i])return E_INVALIDARG;
        while(n<=256&&purposes[i][n]) {if((BYTE)purposes[i][n]<32||(BYTE)purposes[i][n]==127)return E_INVALIDARG;++n;}
        if(!n||n>256)return E_INVALIDARG;
        for(j=0;j<i;++j)if(equal(purposes[i],purposes[j]))return E_INVALIDARG;
    }
    if(!MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,json,(int)bytes,NULL,0))return hr;
    p=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,sizeof(*p));if(!p)return E_OUTOFMEMORY;
    p->data=json;p->length=bytes;p->keys=result;
    if(!object(p,0))goto done;
    space(p);if(p->pos!=bytes||!equal(p->id,expected_id))goto done;
    if(!p->ok){
        /* Sanitized diagnostic mapping (stage-04 ETW logs only this numeric
         * hr, never code text): all server errors previously collapsed to
         * E_ACCESSDENIED, so a live HTTP 400 could not be discriminated.
         * Distinct hrs preserve failure for native while identifying the
         * server error category in trace. Retryable behavior unchanged. */
        if(p->retryable)hr=HRESULT_FROM_WIN32(ERROR_RETRY);
        else if(equal(p->error,"invalid_request"))hr=HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        else if(equal(p->error,"key_data_unavailable"))hr=HRESULT_FROM_WIN32(ERROR_NOT_FOUND);
        else if(equal(p->error,"unsupported_operation"))hr=HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
        else hr=E_ACCESSDENIED; /* invalid_ticket and all others */
        goto done;
    }
    if(result->count!=count)goto done;
    for(i=0;i<count;++i) {
        FIV_KEY_RECORD *record=&result->records[i];
        DWORD n=0,matches=0;
        if(!record->purpose[0]||!record->material[0]||!timestamp(record->version,&parsed,1970,3000))goto done;
        /* The backend emits canonical Base64(32 bytes) for this one owned purpose.
         * Do not let an arbitrary printable value reach the native key consumer. */
        if(equal(record->purpose,"CredentialKey") &&
           !fiv_is_canonical_key_material(record->material))goto done;
        for(j=0;j<count;++j)if(equal(record->purpose,purposes[j]))++matches;
        if(matches!=1)goto done;
        for(j=0;j<i;++j)if(equal(record->purpose,result->records[j].purpose))goto done;
        while(record->material[n]) {if((BYTE)record->material[n]<32||(BYTE)record->material[n]==127)goto done;++n;}
        total+=n+128;
        n=0;while(record->purpose[n])++n;total+=n;
        if(total>32768)goto done;
    }
    hr=S_OK;
done:
    SecureZeroMemory(p,sizeof(*p));HeapFree(GetProcessHeap(),0,p);
    if(FAILED(hr))SecureZeroMemory(result,sizeof(*result));return hr;
}

/* Strict operation-bound management success mapping. This shares only JSON
 * syntax/envelope validation with auth: it never relaxes the auth token schema.
 * Paired tags are necessary: native ExtractSoapEnvelope searches an explicit
 * closing Device*Response marker, so a self-closing success element is unsafe.
 */
__declspec(dllexport) CODE HRESULT WINAPI FivMapManagementResponse(const char *json,DWORD bytes,
    const char *expected_id,DWORD operation,char *xml,DWORD capacity,DWORD *written) {
    Parser *p;
    const char *response;
    DWORD used=0,i;
    HRESULT hr=HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    if(written)*written=0;
    if(!xml||!capacity||!written)return E_INVALIDARG;
    SecureZeroMemory(xml,capacity);
    if(!json||!bytes||bytes>131071||!expected_id||operation<1||operation>3)return E_INVALIDARG;
    for(i=0;i<=128&&expected_id[i];++i)
        if(!((expected_id[i]>='a'&&expected_id[i]<='z')||(expected_id[i]>='A'&&expected_id[i]<='Z')||
             (expected_id[i]>='0'&&expected_id[i]<='9')||expected_id[i]=='-'||expected_id[i]=='_'))return E_INVALIDARG;
    if(!i||i>128)return E_INVALIDARG;
    if(!MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,json,(int)bytes,NULL,0))return hr;
    p=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,sizeof(*p));
    if(!p)return E_OUTOFMEMORY;
    p->data=json;p->length=bytes;p->managementOperation=operation;
    if(!object(p,0))goto done;
    space(p);
    if(p->pos!=bytes||!equal(p->id,expected_id))goto done;
    if(!p->ok){hr=p->retryable?HRESULT_FROM_WIN32(ERROR_RETRY):E_ACCESSDENIED;goto done;}
    response=operation==1?"<DeviceAddResponse Success=\"true\"></DeviceAddResponse>":
             operation==2?"<DeviceCloseResponse Success=\"true\"></DeviceCloseResponse>":
                          "<DeviceUpdateResponse Success=\"true\"></DeviceUpdateResponse>";
    while(*response) {
        if(used+1>=capacity){hr=HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);goto done;}
        xml[used++]=*response++;
    }
    xml[used]=0;*written=used;hr=S_OK;
done:
    SecureZeroMemory(p,sizeof(*p));HeapFree(GetProcessHeap(),0,p);
    if(FAILED(hr)){SecureZeroMemory(xml,capacity);*written=0;}return hr;
}
