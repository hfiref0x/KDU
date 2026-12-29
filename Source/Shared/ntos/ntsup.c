/*******************************************************************************
*
*  (C) COPYRIGHT AUTHORS, 2011 - 2026 UGN/HE
*
*  TITLE:       NTSUP.C
*
*  VERSION:     2.35
*
*  DATE:        14 Dec 2026
*
*  Native API support functions.
*
*  Only ntdll-bound import.
*
* THIS CODE AND INFORMATION IS PROVIDED "AS IS" WITHOUT WARRANTY OF
* ANY KIND, EITHER EXPRESSED OR IMPLIED, INCLUDING BUT NOT LIMITED
* TO THE IMPLIED WARRANTIES OF MERCHANTABILITY AND/OR FITNESS FOR A
* PARTICULAR PURPOSE.
*
*******************************************************************************/

#include "ntsup.h"

#pragma warning(push)
#pragma warning(disable: 26812) // Prefer 'enum class' over 'enum'
#pragma warning(disable: 6320)  // exception may mask

/*
* Ronova port start.
* SHA256 algo.
*/

#define NTSUP_ROTR32(v,b) _rotr(v,b)
#define NTSUP_CH(x,y,z)   (((x) & (y)) ^ ((~x) & (z)))
#define NTSUP_MAJ(x,y,z)  (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define NTSUP_BSIG0(x)    (NTSUP_ROTR32(x,2) ^ NTSUP_ROTR32(x,13) ^ NTSUP_ROTR32(x,22))
#define NTSUP_BSIG1(x)    (NTSUP_ROTR32(x,6) ^ NTSUP_ROTR32(x,11) ^ NTSUP_ROTR32(x,25))
#define NTSUP_SSIG0(x)    (NTSUP_ROTR32(x,7) ^ NTSUP_ROTR32(x,18) ^ ((x) >> 3))
#define NTSUP_SSIG1(x)    (NTSUP_ROTR32(x,17) ^ NTSUP_ROTR32(x,19) ^ ((x) >> 10))

static const ULONG ntsupSha256K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,
    0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,
    0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,
    0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,
    0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,
    0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,
    0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,
    0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,
    0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

VOID ntsupSha256Transform(
    _Inout_ PNTSUP_SHA256_CTX Ctx,
    _In_reads_bytes_(64) const UCHAR Block[64]
)
{
    ULONG W[64];
    ULONG a, b, c, d, e, f, g, h, t1, t2;
    ULONG i;

    for (i = 0; i < 16; i++) {
        W[i] = ((ULONG)Block[i * 4] << 24) |
            ((ULONG)Block[i * 4 + 1] << 16) |
            ((ULONG)Block[i * 4 + 2] << 8) |
            ((ULONG)Block[i * 4 + 3]);
    }

    for (i = 16; i < 64; i++) {
        W[i] = NTSUP_SSIG1(W[i - 2]) + W[i - 7] + NTSUP_SSIG0(W[i - 15]) + W[i - 16];
    }

    a = Ctx->State[0];
    b = Ctx->State[1];
    c = Ctx->State[2];
    d = Ctx->State[3];
    e = Ctx->State[4];
    f = Ctx->State[5];
    g = Ctx->State[6];
    h = Ctx->State[7];

    for (i = 0; i < 64; i++) {
        t1 = h + NTSUP_BSIG1(e) + NTSUP_CH(e, f, g) + ntsupSha256K[i] + W[i];
        t2 = NTSUP_BSIG0(a) + NTSUP_MAJ(a, b, c);
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    Ctx->State[0] += a;
    Ctx->State[1] += b;
    Ctx->State[2] += c;
    Ctx->State[3] += d;
    Ctx->State[4] += e;
    Ctx->State[5] += f;
    Ctx->State[6] += g;
    Ctx->State[7] += h;

    RtlSecureZeroMemory(W, sizeof(W));
}

VOID ntsupSha256Init(
    _Out_ PNTSUP_SHA256_CTX Ctx
)
{
    RtlSecureZeroMemory(Ctx, sizeof(NTSUP_SHA256_CTX));
    Ctx->State[0] = 0x6A09E667;
    Ctx->State[1] = 0xBB67AE85;
    Ctx->State[2] = 0x3C6EF372;
    Ctx->State[3] = 0xA54FF53A;
    Ctx->State[4] = 0x510E527F;
    Ctx->State[5] = 0x9B05688C;
    Ctx->State[6] = 0x1F83D9AB;
    Ctx->State[7] = 0x5BE0CD19;
}

VOID ntsupSha256Update(
    _Inout_ PNTSUP_SHA256_CTX Ctx,
    _In_reads_bytes_(Length) const UCHAR* Data,
    _In_ SIZE_T Length
)
{
    SIZE_T have, need;
    SIZE_T off;
    const UCHAR* p;

    if (Length == 0) return;

    have = (SIZE_T)((Ctx->BitCount >> 3) & 0x3F);
    need = 64 - have;
    Ctx->BitCount += (ULONG64)Length * 8;
    p = Data;
    off = 0;

    if (have && Length >= need) {
        RtlCopyMemory(Ctx->Buffer + have, p, need);
        ntsupSha256Transform(Ctx, Ctx->Buffer);
        off += need;
        have = 0;
    }

    while (off + 64 <= Length) {
#pragma warning(push)
#pragma warning(disable: 6385)
        ntsupSha256Transform(Ctx, p + off);
#pragma warning(pop)
        off += 64;
    }

    if (off < Length) {
        RtlCopyMemory(Ctx->Buffer + have, p + off, Length - off);
    }
}

VOID ntsupSha256Final(
    _Inout_ PNTSUP_SHA256_CTX Ctx,
    _Out_writes_bytes_all_(32) UCHAR Digest[32]
)
{
    UCHAR pad[64];
    UCHAR len[8];
    SIZE_T padLen;
    SIZE_T i;
    ULONG64 bitCount;

    bitCount = Ctx->BitCount;

    for (i = 0; i < 8; i++) {
        len[7 - i] = (UCHAR)(bitCount >> (i * 8));
    }

    pad[0] = 0x80;
    RtlSecureZeroMemory(pad + 1, 63);

    padLen = 64 - ((bitCount >> 3) & 0x3f);
    if (padLen < 9) padLen += 64;

    ntsupSha256Update(Ctx, pad, padLen - 8);
    ntsupSha256Update(Ctx, len, 8);

    for (i = 0; i < 8; i++) {
        Digest[i * 4 + 0] = (UCHAR)(Ctx->State[i] >> 24);
        Digest[i * 4 + 1] = (UCHAR)(Ctx->State[i] >> 16);
        Digest[i * 4 + 2] = (UCHAR)(Ctx->State[i] >> 8);
        Digest[i * 4 + 3] = (UCHAR)(Ctx->State[i]);
    }

    RtlSecureZeroMemory(Ctx, sizeof(NTSUP_SHA256_CTX));
    RtlSecureZeroMemory(pad, sizeof(pad));
    RtlSecureZeroMemory(len, sizeof(len));
}

/*
* ntsupIsAddressValid
*
* Purpose:
*
* Validates that a given virtual memory address range is accessible
* in the current process address space.
*
* The routine checks:
*
* - Address is not NULL.
* - Memory region can be queried using NtQueryVirtualMemory.
* - Memory state is committed (MEM_COMMIT).
* - Memory protection does not include PAGE_NOACCESS.
* - Memory protection does not include PAGE_GUARD.
* - Requested size fits completely inside the queried memory region.
*
*/
BOOLEAN NTAPI ntsupIsAddressValid(
    _In_ PVOID Address,
    _In_ SIZE_T Size
)
{
    MEMORY_BASIC_INFORMATION mbi;
    NTSTATUS status;

    if (Address == NULL)
        return FALSE;

    status = NtQueryVirtualMemory(
        NtCurrentProcess(),
        Address,
        MemoryBasicInformation,
        &mbi,
        sizeof(mbi),
        NULL);

    if (!NT_SUCCESS(status))
        return FALSE;

    if (mbi.State != MEM_COMMIT)
        return FALSE;

    if (mbi.Protect & PAGE_NOACCESS)
        return FALSE;

    if (mbi.Protect & PAGE_GUARD)
        return FALSE;

    if (Size != 0) {

        if ((ULONG_PTR)Address < (ULONG_PTR)mbi.BaseAddress)
            return FALSE;

        if (((ULONG_PTR)Address + Size) >
            ((ULONG_PTR)mbi.BaseAddress + mbi.RegionSize))
        {
            return FALSE;
        }
    }

    return TRUE;
}

/*
* Ronova port end.
*/

/*
* ntsupStrChrW
*
* Purpose:
*
* Returns a pointer to the first occurrence of Character in String
* (including the terminator if Character is 0), or NULL if not found.
*
*/
LPWSTR ntsupStrChrW(
    _In_z_ LPCWSTR String,
    _In_ WCHAR Character
)
{
    while (*String != UNICODE_NULL) {
        if (*String == Character)
            return (LPWSTR)String;
        String++;
    }

    if (Character == UNICODE_NULL)
        return (LPWSTR)String;

    return NULL;
}

/*
* ntsupStrChrA
*
* Purpose:
*
* Returns a pointer to the first occurrence of Character in String
* (including the terminator if Character is 0), or NULL if not found.
*
*/
LPSTR ntsupStrChrA(
    _In_z_ LPCSTR String,
    _In_ CHAR Character
)
{
    while (*String != ANSI_NULL) {
        if (*String == Character)
            return (LPSTR)String;
        String++;
    }

    if (Character == ANSI_NULL)
        return (LPSTR)String;

    return NULL;
}

/*
* ntsupStrLenA
*
* Purpose:
*
* Returns the length, in characters, of a null-terminated ANSI string, or 0 if the pointer is NULL.
*
*/
SIZE_T ntsupStrLenA(
    _In_opt_ LPCSTR String
)
{
    LPCSTR String0 = String;

    if (String == NULL)
        return 0;

    while (*String != ANSI_NULL)
        String++;

    return (SIZE_T)(String - String0);
}

/*
* ntsupStrLenW
*
* Purpose:
*
* Returns the length, in characters, of a null-terminated UTF-16 string, or 0 if the pointer is NULL.
*
*/
SIZE_T ntsupStrLenW(
    _In_opt_ LPCWSTR String
)
{
    LPCWSTR String0 = String;

    if (String == NULL)
        return 0;

    while (*String != UNICODE_NULL)
        String++;

    return (SIZE_T)(String - String0);
}

/*
* ntsupStrCmpA
*
* Purpose:
*
* Performs a case-sensitive comparison of two null-terminated ANSI strings.
*
*/
INT ntsupStrCmpA(
    _In_opt_ LPCSTR String1,
    _In_opt_ LPCSTR String2
)
{
    CHAR c1, c2;

    if (String1 == String2)
        return 0;

    if (String1 == NULL)
        return -1;

    if (String2 == NULL)
        return 1;

    do {
        c1 = *String1;
        c2 = *String2;
        String1++;
        String2++;
    } while ((c1 != ANSI_NULL) && (c1 == c2));

    return (INT)(c1 - c2);
}

/*
* ntsupStrCmpW
*
* Purpose:
*
* Performs a case-sensitive comparison of two null-terminated UTF-16 strings.
*
*/
INT ntsupStrCmpW(
    _In_opt_ LPCWSTR String1,
    _In_opt_ LPCWSTR String2
)
{
    WCHAR c1, c2;

    if (String1 == String2)
        return 0;

    if (String1 == NULL)
        return -1;

    if (String2 == NULL)
        return 1;

    do {
        c1 = *String1;
        c2 = *String2;
        String1++;
        String2++;
    } while ((c1 != UNICODE_NULL) && (c1 == c2));

    return (INT)(c1 - c2);
}

/*
* ntsupStrCmpIA
*
* Purpose:
*
* Performs a case-insensitive comparison of two null-terminated ANSI strings.
*
*/
INT ntsupStrCmpIA(
    _In_opt_ LPCSTR String1,
    _In_opt_ LPCSTR String2
)
{
    CHAR c1, c2;

    if (String1 == String2)
        return 0;

    if (String1 == NULL)
        return -1;

    if (String2 == NULL)
        return 1;

    do {
        c1 = ntsupLowerCharA(*String1);
        c2 = ntsupLowerCharA(*String2);
        String1++;
        String2++;
    } while ((c1 != ANSI_NULL) && (c1 == c2));

    return (INT)(c1 - c2);
}

/*
* ntsupStrCmpIW
*
* Purpose:
*
* Performs a case-insensitive comparison of two null-terminated UTF-16 strings.
*
*/
INT ntsupStrCmpIW(
    _In_opt_ LPCWSTR String1,
    _In_opt_ LPCWSTR String2
)
{
    WCHAR c1, c2;

    if (String1 == String2)
        return 0;

    if (String1 == NULL)
        return -1;

    if (String2 == NULL)
        return 1;

    do {
        c1 = ntsupLowerCharW(*String1);
        c2 = ntsupLowerCharW(*String2);
        String1++;
        String2++;
    } while ((c1 != UNICODE_NULL) && (c1 == c2));

    return (INT)(c1 - c2);
}

/*
* ntsupStrCopyA
*
* Purpose:
*
* Copies a null-terminated ANSI string from Source to Destination
* (unbounded, caller-guaranteed capacity).
*
*/
LPSTR ntsupStrCopyA(
    _Out_writes_z_(_String_length_(Source) + 1) LPSTR Destination,
    _In_z_ LPCSTR Source
)
{
    LPSTR p;

    if ((Destination == NULL) || (Source == NULL))
        return Destination;

    p = Destination;

    while (*Source != ANSI_NULL) {
        *p = *Source;
        p++;
        Source++;
    }

    *p = ANSI_NULL;

    return Destination;
}

/*
* ntsupStrCopyW
*
* Purpose:
*
* Copies a null-terminated wide-character (UTF-16) string from Source to Destination
* (unbounded, caller-guaranteed capacity)
*
*/
LPWSTR ntsupStrCopyW(
    _Out_writes_z_(_String_length_(Source) + 1) LPWSTR Destination,
    _In_z_ LPCWSTR Source
)
{
    LPWSTR p;

    if ((Destination == NULL) || (Source == NULL))
        return Destination;

    p = Destination;

    while (*Source != UNICODE_NULL) {
        *p = *Source;
        p++;
        Source++;
    }

    *p = UNICODE_NULL;

    return Destination;
}

/*
* ntsupStrNCopyA
*
* Purpose:
*
* Copies up to SourceCount characters from an ANSI source string
* into a fixed-size destination buffer, always null-terminating.
*
*/
LPSTR ntsupStrNCopyA(
    _Out_writes_z_(DestinationCount) LPSTR Destination,
    _In_ SIZE_T DestinationCount,
    _In_reads_(SourceCount) LPCSTR Source,
    _In_ SIZE_T SourceCount
)
{
    LPSTR p;

    if ((Destination == NULL) || (Source == NULL) || (DestinationCount == 0))
        return Destination;

    DestinationCount--;
    p = Destination;

    while ((*Source != ANSI_NULL) &&
        (DestinationCount > 0) &&
        (SourceCount > 0))
    {
        *p = *Source;
        p++;
        Source++;
        DestinationCount--;
        SourceCount--;
    }

    *p = ANSI_NULL;

    return Destination;
}

/*
* ntsupStrNCopyW
*
* Purpose:
*
* Copies up to SourceCount characters from a UTF-16 source string
* into a fixed-size destination buffer, always null-terminating.
*
*/
LPWSTR ntsupStrNCopyW(
    _Out_writes_z_(DestinationCount) LPWSTR Destination,
    _In_ SIZE_T DestinationCount,
    _In_reads_(SourceCount) LPCWSTR Source,
    _In_ SIZE_T SourceCount
)
{
    LPWSTR p;

    if ((Destination == NULL) || (Source == NULL) || (DestinationCount == 0))
        return Destination;

    DestinationCount--;
    p = Destination;

    while ((*Source != UNICODE_NULL) &&
        (DestinationCount > 0) &&
        (SourceCount > 0))
    {
        *p = *Source;
        p++;
        Source++;
        DestinationCount--;
        SourceCount--;
    }

    *p = UNICODE_NULL;

    return Destination;
}

INT ntsupStrNCmpA(
    _In_opt_ LPCSTR String1,
    _In_opt_ LPCSTR String2,
    _In_ SIZE_T Count
)
{
    CHAR c1, c2;

    if (String1 == String2)
        return 0;

    if (String1 == NULL)
        return -1;

    if (String2 == NULL)
        return 1;

    if (Count == 0)
        return 0;

    do {
        c1 = *String1;
        c2 = *String2;
        String1++;
        String2++;
        Count--;
    } while ((c1 != ANSI_NULL) &&
        (c1 == c2) &&
        (Count > 0));

    return (INT)(c1 - c2);
}

INT ntsupStrNCmpW(
    _In_opt_ LPCWSTR String1,
    _In_opt_ LPCWSTR String2,
    _In_ SIZE_T Count
)
{
    WCHAR c1, c2;

    if (String1 == String2)
        return 0;

    if (String1 == NULL)
        return -1;

    if (String2 == NULL)
        return 1;

    if (Count == 0)
        return 0;

    do {
        c1 = *String1;
        c2 = *String2;
        String1++;
        String2++;
        Count--;
    } while ((c1 != UNICODE_NULL) &&
        (c1 == c2) &&
        (Count > 0));

    return (INT)(c1 - c2);
}

/*
* ntsupStrStrIA
*
* Purpose:
*
* Case insensitive string search.
*
*/
LPCSTR ntsupStrStrIA(
    _In_ LPCSTR String,
    _In_ LPCSTR SubString
)
{
    CHAR c0, c1, c2;
    LPCSTR tmpString;
    LPCSTR tmpSubString;

    if (String == SubString)
        return String;

    if (String == NULL)
        return NULL;

    if (SubString == NULL)
        return NULL;

    //
    // Empty substring matches at beginning.
    //
    if (*SubString == 0)
        return String;

    c0 = ntsupLowerCharA(*SubString);

    while (c0 != 0) {

        while (*String != 0) {

            c2 = ntsupLowerCharA(*String);

            if (c2 == c0)
                break;

            String++;
        }

        if (*String == 0)
            return NULL;

        tmpString = String;
        tmpSubString = SubString;

        do {

            c1 = ntsupLowerCharA(*tmpString);
            c2 = ntsupLowerCharA(*tmpSubString);

            tmpString++;
            tmpSubString++;

        } while ((c1 == c2) && (c2 != 0));


        if (c2 == 0)
            return String;

        String++;
    }

    return NULL;
}

/*
* ntsupStrStrIW
*
* Purpose:
*
* Case insensitive string search.
*
*/
LPCWSTR ntsupStrStrIW(
    _In_ LPCWSTR String,
    _In_ LPCWSTR SubString
)
{
    WCHAR c0, c1, c2;
    LPCWSTR tmpString;
    LPCWSTR tmpSubString;

    if (String == SubString)
        return String;

    if (String == NULL)
        return NULL;

    if (SubString == NULL)
        return NULL;

    //
    // Empty substring matches at beginning.
    //
    if (*SubString == 0)
        return String;

    c0 = ntsupLowerCharW(*SubString);

    while (c0 != 0) {

        while (*String != 0) {

            c2 = ntsupLowerCharW(*String);

            if (c2 == c0)
                break;

            String++;
        }

        if (*String == 0)
            return NULL;

        tmpString = String;
        tmpSubString = SubString;

        do {

            c1 = ntsupLowerCharW(*tmpString);
            c2 = ntsupLowerCharW(*tmpSubString);

            tmpString++;
            tmpSubString++;

        } while ((c1 == c2) && (c2 != 0));


        if (c2 == 0)
            return String;

        String++;
    }

    return NULL;
}

/*
* ntsupStrStrA
*
* Purpose:
*
* Case sensitive string search.
*
*/
LPCSTR ntsupStrStrA(
    _In_ LPCSTR String,
    _In_ LPCSTR SubString
)
{
    CHAR c0, c1, c2;
    LPCSTR tmpString;
    LPCSTR tmpSubString;

    if (String == SubString)
        return String;

    if (String == NULL)
        return NULL;

    if (SubString == NULL)
        return NULL;

    //
    // Empty substring matches at beginning.
    //
    if (*SubString == 0)
        return String;

    c0 = *SubString;

    while (c0 != 0) {

        while (*String != 0) {

            c2 = *String;

            if (c2 == c0)
                break;

            String++;
        }

        if (*String == 0)
            return NULL;

        tmpString = String;
        tmpSubString = SubString;

        do {

            c1 = *tmpString;
            c2 = *tmpSubString;

            tmpString++;
            tmpSubString++;

        } while ((c1 == c2) && (c2 != 0));


        if (c2 == 0)
            return String;

        String++;
    }

    return NULL;
}

/*
* ntsupStrStrW
*
* Purpose:
*
* Case sensitive string search.
*
*/
LPCWSTR ntsupStrStrW(
    _In_ LPCWSTR String,
    _In_ LPCWSTR SubString
)
{
    WCHAR c0, c1, c2;
    LPCWSTR tmpString;
    LPCWSTR tmpSubString;

    if (String == SubString)
        return String;

    if (String == NULL)
        return NULL;

    if (SubString == NULL)
        return NULL;

    //
    // Empty substring matches at beginning.
    //
    if (*SubString == 0)
        return String;

    c0 = *SubString;

    while (c0 != 0) {

        while (*String != 0) {

            c2 = *String;

            if (c2 == c0)
                break;

            String++;
        }

        if (*String == 0)
            return NULL;

        tmpString = String;
        tmpSubString = SubString;

        do {

            c1 = *tmpString;
            c2 = *tmpSubString;

            tmpString++;
            tmpSubString++;

        } while ((c1 == c2) && (c2 != 0));


        if (c2 == 0)
            return String;

        String++;
    }

    return NULL;
}

/*
* ntsupStrCatA
*
* Purpose:
*
* Append source string to destination string.
*
*/
LPSTR ntsupStrCatA(
    _Inout_ LPSTR Destination,
    _In_ LPCSTR Source
)
{
    if ((Destination == NULL) || (Source == NULL))
        return Destination;

    while (*Destination != 0)
        Destination++;

    while (*Source != 0) {

        *Destination = *Source;

        Destination++;
        Source++;
    }

    *Destination = 0;

    return Destination;
}


/*
* ntsupStrCatW
*
* Purpose:
*
* Append source string to destination string.
*
*/
LPWSTR ntsupStrCatW(
    _Inout_ LPWSTR Destination,
    _In_ LPCWSTR Source
)
{
    if ((Destination == NULL) || (Source == NULL))
        return Destination;

    while (*Destination != 0)
        Destination++;

    while (*Source != 0) {

        *Destination = *Source;

        Destination++;
        Source++;
    }

    *Destination = 0;

    return Destination;
}

/*
* ntsupStrCatExA
*
* Purpose:
*
* Append source string to destination string.
*
* Destination buffer is always NULL terminated if size permits.
*
*/
LPSTR ntsupStrCatExA(
    _Inout_updates_z_(DestinationCount) LPSTR Destination,
    _In_ SIZE_T DestinationCount,
    _In_ LPCSTR Source
)
{
    LPSTR p;

    if ((Destination == NULL) ||
        (Source == NULL) ||
        (DestinationCount == 0))
    {
        return Destination;
    }

    p = Destination;
    while ((*p != 0) && (DestinationCount > 1)) {
        p++;
        DestinationCount--;
    }

    while ((*Source != 0) && (DestinationCount > 1)) {

        *p = *Source;

        p++;
        Source++;

        DestinationCount--;
    }

    *p = 0;
    return Destination;
}

/*
* ntsupStrCatExW
*
* Purpose:
*
* Append source string to destination string.
*
* Destination buffer is always NULL terminated if size permits.
*
*/
LPWSTR ntsupStrCatExW(
    _Inout_updates_z_(DestinationCount) LPWSTR Destination,
    _In_ SIZE_T DestinationCount,
    _In_ LPCWSTR Source
)
{
    LPWSTR p;

    if ((Destination == NULL) ||
        (Source == NULL) ||
        (DestinationCount == 0))
    {
        return Destination;
    }

    p = Destination;
    while ((*p != 0) && (DestinationCount > 1)) {
        p++;
        DestinationCount--;
    }

    while ((*Source != 0) && (DestinationCount > 1)) {

        *p = *Source;

        p++;
        Source++;

        DestinationCount--;
    }

    *p = 0;
    return Destination;
}

/*
* ntsupStrToUInt64A
*
* Purpose:
*
* Converts a decimal ANSI string to its ULONGLONG value.
*
*/
BOOL ntsupStrToUInt64A(
    _In_ LPCSTR String,
    _Out_ PULONGLONG Value
)
{
    ULONGLONG result = 0;
    ULONGLONG digit;

    *Value = 0;

    if (!String || !*String)
        return FALSE;

    while (*String) {

        if (!ntsupIsDigitA(*String))
            return FALSE;

        digit = (ULONGLONG)(*String - '0');

        if (result > (ULLONG_MAX - digit) / 10)
            return FALSE;

        result = result * 10 + digit;
        String++;
    }

    *Value = result;

    return TRUE;
}

/*
* ntsupStrToUInt64W
*
* Purpose:
*
* Converts a UTF-16 string to its ULONGLONG value.
*
*/
BOOL ntsupStrToUInt64W(
    _In_ LPCWSTR String,
    _Out_ PULONGLONG Value
)
{
    ULONGLONG result = 0;
    ULONGLONG digit;

    *Value = 0;

    if (!String || !*String)
        return FALSE;

    while (*String) {

        if (!ntsupIsDigitW(*String))
            return FALSE;

        digit = (ULONGLONG)(*String - L'0');

        if (result > (ULLONG_MAX - digit) / 10)
            return FALSE;

        result = result * 10 + digit;
        String++;
    }

    *Value = result;

    return TRUE;
}

/*
* ntsupUInt64ToStrW
*
* Purpose:
*
* Converts a ULONGLONG value to its UTF-16 string representation.
*
*/
SIZE_T ntsupUInt64ToStrW(
    _In_ ULONGLONG Value,
    _Out_writes_z_(BufferCount) LPWSTR Buffer,
    _In_ SIZE_T BufferCount
)
{
    WCHAR temp[21];
    SIZE_T length;
    SIZE_T i;

    if (!Buffer || BufferCount == 0)
        return 0;

    Buffer[0] = 0;

    if (Value == 0) {
        if (BufferCount < 2)
            return 0;

        Buffer[0] = L'0';
        Buffer[1] = 0;
        return 1;
    }

    length = 0;

    while (Value != 0 && length < RTL_NUMBER_OF(temp)) {
        temp[length++] = (WCHAR)(L'0' + (Value % 10));
        Value /= 10;
    }

    if (Value != 0) //msvc shut up
        return 0;

    if ((length + 1) > BufferCount)
        return 0;

    for (i = 0; i < length; i++)
        Buffer[i] = temp[length - i - 1];

    Buffer[length] = 0;

    return length;
}

/*
* ntsupUInt64ToStrA
*
* Purpose:
*
* Converts a ULONGLONG value to its ANSI string representation.
*
*/
SIZE_T ntsupUInt64ToStrA(
    _In_ ULONGLONG Value,
    _Out_writes_z_(BufferCount) LPSTR Buffer,
    _In_ SIZE_T BufferCount
)
{
    CHAR temp[21];
    SIZE_T length;
    SIZE_T i;

    if (!Buffer || BufferCount == 0)
        return 0;

    Buffer[0] = 0;

    if (Value == 0) {
        if (BufferCount < 2)
            return 0;

        Buffer[0] = '0';
        Buffer[1] = 0;

        return 1;
    }

    length = 0;

    while (Value != 0 && length < RTL_NUMBER_OF(temp)) {
        temp[length++] = (CHAR)('0' + (Value % 10));
        Value /= 10;
    }

    if (Value != 0) //msvc shut up
        return 0;

    if ((length + 1) > BufferCount)
        return 0;

    for (i = 0; i < length; i++)
        Buffer[i] = temp[length - i - 1];

    Buffer[length] = 0;

    return length;
}

/*
* ntsupHexToUInt64A
*
* Purpose:
*
* Converts a ANSI hexademical string to the ULONGLONG value.
*
*/
ULONGLONG ntsupHexToUInt64A(
    _In_opt_ LPCSTR String
)
{
    INT digit;
    ULONGLONG value = 0;

    if (!String)
        return 0;

    while (*String) {

        digit = ntsupHexDigitToInt((UCHAR)*String);
        if (digit < 0)
            break;

        value = (value << 4) | (ULONG)digit;
        String++;
    }

    return value;
}

/*
* ntsupHexToUInt64W
*
* Purpose:
*
* Converts a UTF-16 hexademical string to the ULONGLONG value.
*
*/
ULONGLONG ntsupHexToUInt64W(
    _In_opt_ LPCWSTR String
)
{
    INT digit;
    ULONGLONG value = 0;

    if (!String)
        return 0;

    while (*String) {

        digit = ntsupHexDigitToInt((WCHAR)*String);
        if (digit < 0)
            break;

        value = (value << 4) | (ULONG)digit;
        String++;
    }

    return value;
}

/*
* ntsupHeapAlloc
*
* Purpose:
*
* Wrapper for RtlAllocateHeap with process heap.
*
*/
PVOID NTAPI ntsupHeapAlloc(
    _In_ SIZE_T Size
)
{
    return RtlAllocateHeap(RtlProcessHeap(), HEAP_ZERO_MEMORY, Size);
}

/*
* ntsupHeapReAlloc
*
* Purpose:
*
* Wrapper for RtlReAllocateHeap with process heap.
*
*/
PVOID NTAPI ntsupHeapReAlloc(
    _In_ PVOID BaseAddress,
    _In_ SIZE_T Size
)
{
    if (BaseAddress == NULL)
        return ntsupHeapAlloc(Size);

    return RtlReAllocateHeap(RtlProcessHeap(), HEAP_ZERO_MEMORY, BaseAddress, Size);
}

/*
* ntsupHeapFree
*
* Purpose:
*
* Wrapper for RtlFreeHeap with process heap.
*
*/
BOOL NTAPI ntsupHeapFree(
    _In_ PVOID BaseAddress
)
{
    return RtlFreeHeap(RtlProcessHeap(), 0, BaseAddress);
}

/*
* ntsupHeapSize
*
* Purpose:
*
* Wrapper for RtlSizeHeap with process heap.
*
*/
SIZE_T NTAPI ntsupHeapSize(
    _In_ PVOID BaseAddress
)
{
    return RtlSizeHeap(RtlProcessHeap(), 0, BaseAddress);
}

/*
* ntsupHeapValidate
*
* Purpose:
*
* Wrapper for RtlValidateHeap with process heap.
*
*/
BOOL NTAPI ntsupHeapValidate(
    _In_ PVOID BaseAddress
)
{
    return RtlValidateHeap(RtlProcessHeap(), 0, BaseAddress);
}

/*
* ntsupHeapCompact
*
* Purpose:
*
* Wrapper for RtlCompactHeap with process heap.
*
*/
SIZE_T NTAPI ntsupHeapCompact(
    VOID
)
{
    return RtlCompactHeap(RtlProcessHeap(), 0);
}

/*
* ntsupHeapLock
*
* Purpose:
*
* Wrapper for RtlLockHeap with process heap.
*
*/
BOOL NTAPI ntsupHeapLock(
    VOID
)
{
    return RtlLockHeap(RtlProcessHeap());
}

/*
* ntsupHeapUnlock
*
* Purpose:
*
* Wrapper for RtlUnlockHeap with process heap.
*
*/
BOOL NTAPI ntsupHeapUnlock(
    VOID
)
{
    return RtlUnlockHeap(RtlProcessHeap());
}

/*
* ntsupVirtualAllocEx
*
* Purpose:
*
* Wrapper for ntsupVirtualAllocEx with standard parameters.
*
*/
PVOID NTAPI ntsupVirtualAllocEx(
    _In_ SIZE_T Size,
    _In_ ULONG AllocationType,
    _In_ ULONG Protect)
{
    NTSTATUS ntStatus;
    PVOID bufferPtr = NULL;
    SIZE_T bufferSize;

    bufferSize = Size;
    ntStatus = NtAllocateVirtualMemory(
        NtCurrentProcess(),
        &bufferPtr,
        0,
        &bufferSize,
        AllocationType,
        Protect);

    if (NT_SUCCESS(ntStatus)) {
        return bufferPtr;
    }

    RtlSetLastWin32Error(RtlNtStatusToDosError(ntStatus));
    return NULL;
}

/*
* ntsupVirtualAlloc
*
* Purpose:
*
* Wrapper for supVirtualAllocEx.
*
*/
PVOID NTAPI ntsupVirtualAlloc(
    _In_ SIZE_T Size)
{
    return ntsupVirtualAllocEx(Size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
}

/*
* ntsupVirtualLock
*
* Purpose:
*
* Wrapper for NtLockVirtualMemory.
*
*/
BOOL NTAPI ntsupVirtualLock(
    _In_ LPVOID lpAddress,
    _In_ SIZE_T dwSize
)
{
    return (NT_SUCCESS(NtLockVirtualMemory(NtCurrentProcess(),
        &lpAddress,
        &dwSize,
        MAP_PROCESS)));
}

/*
* ntsupVirtualUnlock
*
* Purpose:
*
* Wrapper for NtUnlockVirtualMemory.
*
*/
BOOL NTAPI ntsupVirtualUnlock(
    _In_ LPVOID lpAddress,
    _In_ SIZE_T dwSize
)
{
    return (NT_SUCCESS(NtUnlockVirtualMemory(NtCurrentProcess(),
        &lpAddress,
        &dwSize,
        MAP_PROCESS)));
}

/*
* ntsupVirtualFree
*
* Purpose:
*
* Wrapper for NtFreeVirtualMemory.
*
*/
BOOL NTAPI ntsupVirtualFree(
    _In_ PVOID Memory)
{
    NTSTATUS ntStatus = STATUS_UNSUCCESSFUL;
    SIZE_T sizeDummy = 0;

    if (Memory) {
        ntStatus = NtFreeVirtualMemory(
            NtCurrentProcess(),
            &Memory,
            &sizeDummy,
            MEM_RELEASE);
    }
    else {
        RtlSetLastWin32Error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    RtlSetLastWin32Error(RtlNtStatusToDosError(ntStatus));
    return NT_SUCCESS(ntStatus);
}

/*
* ntsupWriteBufferToFile
*
* Purpose:
*
* Create new file (or open existing) and write buffer to it.
*
*/
SIZE_T NTAPI ntsupWriteBufferToFile(
    _In_ PCWSTR FileName,
    _In_ PVOID Buffer,
    _In_ SIZE_T Size,
    _In_ BOOL Flush,
    _In_ BOOL Append,
    _Out_opt_ NTSTATUS* Result
)
{
    NTSTATUS           ntStatus = STATUS_UNSUCCESSFUL;
    ACCESS_MASK        desiredAccess = FILE_WRITE_DATA | SYNCHRONIZE;
    DWORD              dwFlag = FILE_OVERWRITE_IF;
    ULONG              blockSize, remainingSize;
    HANDLE             hFile = NULL;
    ULONG_PTR          nBlocks, blockIndex;
    SIZE_T             bytesWritten = 0;
    PBYTE              ptr = (PBYTE)Buffer;
    LARGE_INTEGER      filePosition;
    PLARGE_INTEGER     pPosition = NULL;
    OBJECT_ATTRIBUTES  attr;
    UNICODE_STRING     ntFileName;
    IO_STATUS_BLOCK    ioStatus;

    if (Result)
        *Result = STATUS_UNSUCCESSFUL;

    if (FileName == NULL) {
        if (Result)
            *Result = STATUS_INVALID_PARAMETER_1;
        return 0;
    }

    if (Buffer == NULL && Size != 0) {
        if (Result)
            *Result = STATUS_INVALID_PARAMETER_2;
        return 0;
    }

    if (RtlDosPathNameToNtPathName_U(FileName, &ntFileName, NULL, NULL) == FALSE) {
        if (Result)
            *Result = STATUS_INVALID_PARAMETER_1;
        return 0;
    }

    if (Append) {
        desiredAccess |= FILE_READ_DATA | FILE_APPEND_DATA;
        dwFlag = FILE_OPEN_IF;
    }

    InitializeObjectAttributes(&attr, &ntFileName, OBJ_CASE_INSENSITIVE, 0, NULL);

    __try {
        ntStatus = NtCreateFile(&hFile, desiredAccess, &attr,
            &ioStatus, NULL, FILE_ATTRIBUTE_NORMAL, 0, dwFlag,
            FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE, NULL, 0);

        if (!NT_SUCCESS(ntStatus))
            __leave;

        if (Append) {
            filePosition.LowPart = FILE_WRITE_TO_END_OF_FILE;
            filePosition.HighPart = -1;
            pPosition = &filePosition;
        }

        if (Size < 0x80000000) {
            blockSize = (ULONG)Size;
            ntStatus = NtWriteFile(hFile, 0, NULL, NULL, &ioStatus, ptr, blockSize, pPosition, NULL);
            if (!NT_SUCCESS(ntStatus))
                __leave;

            bytesWritten += ioStatus.Information;
            if (Append)
                pPosition = NULL;
        }
        else {
            blockSize = MAX_NTSUP_WRITE_CHUNK;
            nBlocks = (Size / blockSize);
            for (blockIndex = 0; blockIndex < nBlocks; blockIndex++) {

                ntStatus = NtWriteFile(hFile, 0, NULL, NULL, &ioStatus, ptr, blockSize, pPosition, NULL);
                if (!NT_SUCCESS(ntStatus))
                    __leave;

                ptr += blockSize;
                bytesWritten += ioStatus.Information;
                if (Append && blockIndex == 0)
                    pPosition = NULL;
            }
            remainingSize = (ULONG)(Size % blockSize);
            if (remainingSize) {
                ntStatus = NtWriteFile(hFile, 0, NULL, NULL, &ioStatus, ptr, remainingSize, pPosition, NULL);
                if (!NT_SUCCESS(ntStatus))
                    __leave;
                bytesWritten += ioStatus.Information;
            }
        }
    }
    __finally {
        if (hFile) {

            if (Flush)
                NtFlushBuffersFile(hFile, &ioStatus);

            NtClose(hFile);
        }
        RtlFreeUnicodeString(&ntFileName);
        if (Result)*Result = ntStatus;
    }
    return bytesWritten;
}

/*
* ntsupFindModuleEntryByName
*
* Purpose:
*
* Find Module entry for given name.
*
*/
PVOID NTAPI ntsupFindModuleEntryByName(
    _In_ PRTL_PROCESS_MODULES ModulesList,
    _In_ LPCSTR ModuleName
)
{
    ULONG i, modulesCount = ModulesList->NumberOfModules, fnameOffset;
    LPSTR entryName;
    PRTL_PROCESS_MODULE_INFORMATION moduleEntry;

    for (i = 0; i < modulesCount; i++) {

        moduleEntry = &ModulesList->Modules[i];
        fnameOffset = moduleEntry->OffsetToFileName;
        entryName = (LPSTR)&moduleEntry->FullPathName[fnameOffset];
        if (ntsupStrCmpIA(entryName, ModuleName) == 0)
            return moduleEntry;
    }

    return NULL;
}

/*
* ntsupFindModuleEntryByName_U
*
* Purpose:
*
* Find Module entry for given name.
*
*/
PVOID NTAPI ntsupFindModuleEntryByName_U(
    _In_ PRTL_PROCESS_MODULES ModulesList,
    _In_ LPCWSTR ModuleName
)
{
    ULONG i, modulesCount = ModulesList->NumberOfModules, fnameOffset;
    LPSTR entryName;
    PRTL_PROCESS_MODULE_INFORMATION moduleEntry, result = NULL;

    UNICODE_STRING usString;
    ANSI_STRING moduleName;

    if (NT_SUCCESS(RtlInitUnicodeStringEx(&usString, ModuleName))) {
        moduleName.Buffer = NULL;
        moduleName.Length = moduleName.MaximumLength = 0;
        if (NT_SUCCESS(RtlUnicodeStringToAnsiString(&moduleName, &usString, TRUE))) {

            for (i = 0; i < modulesCount; i++) {

                moduleEntry = &ModulesList->Modules[i];
                fnameOffset = moduleEntry->OffsetToFileName;
                entryName = (LPSTR)&moduleEntry->FullPathName[fnameOffset];
                if (ntsupStrCmpIA(entryName, moduleName.Buffer) == 0) {
                    result = moduleEntry;
                    break;
                }
            }

            RtlFreeAnsiString(&moduleName);
        }
    }
    return result;
}

/*
* ntsupFindModuleEntryByAddress
*
* Purpose:
*
* Find Module Name for given Address and copy it to the supplied buffer.
*
* Returns module entry if found, NULL otherwise.
*
*/
BOOL NTAPI ntsupFindModuleEntryByAddress(
    _In_ PRTL_PROCESS_MODULES ModulesList,
    _In_ PVOID Address,
    _Out_ PULONG ModuleIndex
)
{
    ULONG i, modulesCount = ModulesList->NumberOfModules;

    *ModuleIndex = 0;

    for (i = 0; i < modulesCount; i++) {
        if (IN_REGION(Address,
            ModulesList->Modules[i].ImageBase,
            ModulesList->Modules[i].ImageSize))
        {
            *ModuleIndex = i;
            return TRUE;
        }
    }
    return FALSE;
}

/*
* ntsupGetModuleEntryByAddress
*
* Purpose:
*
* Get Module Entry for given Address.
*
*/
PVOID NTAPI ntsupGetModuleEntryByAddress(
    _In_ PRTL_PROCESS_MODULES ModulesList,
    _In_ PVOID Address
)
{
    ULONG i, modulesCount = ModulesList->NumberOfModules;

    for (i = 0; i < modulesCount; i++) {
        if (IN_REGION(Address,
            ModulesList->Modules[i].ImageBase,
            ModulesList->Modules[i].ImageSize))
        {
            return &ModulesList->Modules[i];
        }
    }
    return NULL;
}

/*
* ntsupFindModuleNameByAddress
*
* Purpose:
*
* Find Module Name for given Address.
*
*/
PVOID NTAPI ntsupFindModuleNameByAddress(
    _In_ PRTL_PROCESS_MODULES ModulesList,
    _In_ PVOID Address,
    _Inout_ LPWSTR Buffer,
    _In_ DWORD ccBuffer //size of buffer in chars
)
{
    ULONG i, modulesCount;
    NTSTATUS ntStatus;
    SIZE_T copyLength;
    UNICODE_STRING usConvertedName;
    PRTL_PROCESS_MODULE_INFORMATION moduleEntry;

    if ((Buffer == NULL) || (ccBuffer == 0)) {
        return NULL;
    }

    modulesCount = ModulesList->NumberOfModules;

    for (i = 0; i < modulesCount; i++) {
        if (IN_REGION(Address,
            ModulesList->Modules[i].ImageBase,
            ModulesList->Modules[i].ImageSize))
        {
            moduleEntry = &ModulesList->Modules[i];

            RtlInitEmptyUnicodeString(&usConvertedName, NULL, 0);
            ntStatus = ntsupConvertToUnicode(
                (LPSTR)&moduleEntry->FullPathName[moduleEntry->OffsetToFileName],
                &usConvertedName);

            if (NT_SUCCESS(ntStatus) && (usConvertedName.Buffer != NULL)) {

                copyLength = usConvertedName.Length / sizeof(WCHAR);
                copyLength = MIN(copyLength, (SIZE_T)ccBuffer - 1);

                ntsupStrNCopy(
                    Buffer,
                    ccBuffer,
                    usConvertedName.Buffer,
                    copyLength);

                RtlFreeUnicodeString(&usConvertedName);

                return &ModulesList->Modules[i];
            }
            else {
                return NULL;
            }
        }
    }
    return NULL;
}

/*
* ntsupConvertToUnicode
*
* Purpose:
*
* Convert ANSI string to UNICODE string.
*
* N.B.
* If function succeeded - use RtlFreeUnicodeString to release allocated string.
*
*/
NTSTATUS NTAPI ntsupConvertToUnicode(
    _In_ LPCSTR AnsiString,
    _Inout_ PUNICODE_STRING UnicodeString)
{
    ANSI_STRING ansiString;

    RtlInitString(&ansiString, AnsiString);
    return RtlAnsiStringToUnicodeString(UnicodeString, &ansiString, TRUE);
}

/*
* ntsupConvertToAnsi
*
* Purpose:
*
* Convert UNICODE string to ANSI string.
*
* N.B.
* If function succeeded - use RtlFreeAnsiString to release allocated string.
*
*/
NTSTATUS NTAPI ntsupConvertToAnsi(
    _In_ LPCWSTR UnicodeString,
    _Inout_ PANSI_STRING AnsiString)
{
    UNICODE_STRING unicodeString;

    RtlInitUnicodeString(&unicodeString, UnicodeString);
    return RtlUnicodeStringToAnsiString(AnsiString, &unicodeString, TRUE);
}

/*
* ntsupSetPrivilege
*
* Purpose:
*
* Adjust privilege for the token.
*
*/
NTSTATUS NTAPI ntsupSetPrivilege(
    _In_ HANDLE TokenHandle,
    _In_ DWORD Privilege,
    _In_ BOOLEAN Enable,
    _Out_opt_ PTOKEN_PRIVILEGES PreviousState,
    _Out_opt_ PULONG ReturnLength
)
{
    NTSTATUS ntStatus;
    TOKEN_PRIVILEGES newState;
    ULONG returnLength;

    if (ReturnLength)
        *ReturnLength = 0;

    if (PreviousState) {
        RtlSecureZeroMemory(PreviousState, sizeof(TOKEN_PRIVILEGES));
    }

    newState.PrivilegeCount = 1;
    newState.Privileges[0].Luid = RtlConvertUlongToLuid(Privilege);
    newState.Privileges[0].Attributes = Enable ? SE_PRIVILEGE_ENABLED : 0;

    returnLength = 0;
    ntStatus = NtAdjustPrivilegesToken(
        TokenHandle,
        FALSE,
        &newState,
        PreviousState ? sizeof(TOKEN_PRIVILEGES) : 0,
        PreviousState,
        &returnLength);

    if (ReturnLength)
        *ReturnLength = returnLength;

    if (ntStatus == STATUS_NOT_ALL_ASSIGNED)
        return STATUS_PRIVILEGE_NOT_HELD;

    return ntStatus;
}

/*
* ntsupEnablePrivilege
*
* Purpose:
*
* Enable/Disable given privilege.
*
* Return FALSE on any error.
*
*/
BOOLEAN NTAPI ntsupEnablePrivilege(
    _In_ DWORD Privilege,
    _In_ BOOLEAN Enable
)
{
    ULONG returnLength;
    NTSTATUS ntStatus;
    HANDLE tokenHandle;

    ntStatus = NtOpenProcessToken(
        NtCurrentProcess(),
        TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
        &tokenHandle);

    if (NT_SUCCESS(ntStatus)) {

        returnLength = 0;
        ntStatus = ntsupSetPrivilege(
            tokenHandle,
            Privilege,
            Enable,
            NULL,
            &returnLength);

        NtClose(tokenHandle);

    }

    RtlSetLastWin32Error(RtlNtStatusToDosError(ntStatus));
    return NT_SUCCESS(ntStatus);
}

/*
* ntsupGetCurrentProcessToken
*
* Purpose:
*
* Return current process token value with TOKEN_QUERY access right.
*
*/
HANDLE NTAPI ntsupGetCurrentProcessToken(
    VOID)
{
    HANDLE tokenHandle = NULL;

    if (NT_SUCCESS(NtOpenProcessToken(
        NtCurrentProcess(),
        TOKEN_QUERY,
        &tokenHandle)))
    {
        return tokenHandle;
    }
    return NULL;
}

/*
* ntsupQuerySystemRangeStart
*
* Purpose:
*
* Return MmSystemRangeStart value.
*
*/
ULONG_PTR NTAPI ntsupQuerySystemRangeStart(
    VOID
)
{
    NTSTATUS  ntStatus;
    ULONG_PTR systemRangeStart = 0;
    ULONG     memIO = 0;

    ntStatus = NtQuerySystemInformation(
        SystemRangeStartInformation,
        (PVOID)&systemRangeStart,
        sizeof(ULONG_PTR),
        &memIO);

    if (!NT_SUCCESS(ntStatus)) {
        RtlSetLastWin32Error(RtlNtStatusToDosError(ntStatus));
    }
    return systemRangeStart;
}

/*
* ntsupQueryUserModeAccessibleRange
*
* Purpose:
*
* Return user mode applications accessible address range.
*
*/
BOOLEAN NTAPI ntsupQueryUserModeAccessibleRange(
    _Out_ PULONG_PTR MinimumUserModeAddress,
    _Out_ PULONG_PTR MaximumUserModeAddress
)
{
    NTSTATUS  ntStatus;
    ULONG     memIO = 0;
    SYSTEM_BASIC_INFORMATION sysBasicInfo;

    RtlSecureZeroMemory(&sysBasicInfo, sizeof(sysBasicInfo));

    ntStatus = NtQuerySystemInformation(
        SystemBasicInformation,
        (PVOID)&sysBasicInfo,
        sizeof(sysBasicInfo),
        &memIO);

    if (NT_SUCCESS(ntStatus)) {

        *MinimumUserModeAddress = sysBasicInfo.MinimumUserModeAddress;
        *MaximumUserModeAddress = sysBasicInfo.MaximumUserModeAddress;

        return TRUE;
    }
    else {

        *MinimumUserModeAddress = 0;
        *MaximumUserModeAddress = 0;

    }

    return FALSE;
}

/*
* ntsupIsKdEnabled
*
* Purpose:
*
* Perform check if the kernel debugger active.
*
*/
BOOLEAN NTAPI ntsupIsKdEnabled(
    _Out_opt_ PBOOLEAN DebuggerAllowed,
    _Out_opt_ PBOOLEAN DebuggerNotPresent
)
{
    BOOLEAN bResult = FALSE;
    NTSTATUS ntStatus;
    ULONG returnLength = 0;
    SYSTEM_KERNEL_DEBUGGER_INFORMATION kdInfo;
    SYSTEM_KERNEL_DEBUGGER_INFORMATION_EX kdInfoEx;

    if (DebuggerAllowed)
        *DebuggerAllowed = FALSE;
    if (DebuggerNotPresent)
        *DebuggerNotPresent = FALSE;

    RtlSecureZeroMemory(&kdInfo, sizeof(kdInfo));

    ntStatus = NtQuerySystemInformation(
        SystemKernelDebuggerInformation,
        &kdInfo,
        sizeof(kdInfo),
        &returnLength);

    if (NT_SUCCESS(ntStatus)) {

        if (DebuggerNotPresent)
            *DebuggerNotPresent = kdInfo.KernelDebuggerNotPresent;

        bResult = kdInfo.KernelDebuggerEnabled;
    }
    else {
        RtlSetLastWin32Error(RtlNtStatusToDosError(ntStatus));
        return FALSE;
    }

    if (DebuggerAllowed) {

        RtlSecureZeroMemory(&kdInfoEx, sizeof(kdInfoEx));

        ntStatus = NtQuerySystemInformation(
            SystemKernelDebuggerInformationEx,
            &kdInfoEx,
            sizeof(kdInfoEx),
            &returnLength);

        if (NT_SUCCESS(ntStatus)) {
            *DebuggerAllowed = kdInfoEx.DebuggerAllowed;
        }
        else {
            *DebuggerAllowed = FALSE;
            RtlSetLastWin32Error(RtlNtStatusToDosError(ntStatus));
        }

    }

    return bResult;
}

/*
* ntsupIsProcess32bit
*
* Purpose:
*
* Return TRUE if process is wow64.
*
*/
BOOL NTAPI ntsupIsProcess32bit(
    _In_ HANDLE hProcess
)
{
    ULONG                              returnLength;
    PROCESS_EXTENDED_BASIC_INFORMATION pebi;

    RtlSecureZeroMemory(&pebi, sizeof(pebi));
    pebi.Size = sizeof(PROCESS_EXTENDED_BASIC_INFORMATION);

    if (NT_SUCCESS(NtQueryInformationProcess(
        hProcess,
        ProcessBasicInformation,
        &pebi,
        sizeof(pebi),
        &returnLength)))
    {
        return (pebi.IsWow64Process == 1);
    }

    return FALSE;
}

/*
* ntsupGetLoadedModulesListEx
*
* Purpose:
*
* Read list of loaded kernel modules.
*
*/
PVOID NTAPI ntsupGetLoadedModulesListEx(
    _In_ BOOL ExtendedOutput,
    _Out_opt_ PULONG ReturnLength,
    _In_ PNTSUPMEMALLOC AllocMem,
    _In_ PNTSUPMEMFREE FreeMem
)
{
    NTSTATUS    ntStatus;
    PVOID       buffer;
    ULONG       bufferSize = PAGE_SIZE;

    PRTL_PROCESS_MODULES pvModules;
    SYSTEM_INFORMATION_CLASS infoClass;

    if (ReturnLength)
        *ReturnLength = 0;

    infoClass = ExtendedOutput ? SystemModuleInformationEx : SystemModuleInformation;

    buffer = AllocMem((SIZE_T)bufferSize);
    if (buffer == NULL)
        return NULL;

    ntStatus = NtQuerySystemInformation(
        infoClass,
        buffer,
        bufferSize,
        &bufferSize);

    if (ntStatus == STATUS_INFO_LENGTH_MISMATCH) {

        FreeMem(buffer);
        if (bufferSize == 0 || bufferSize > MAX_NTSUP_BUFFER_SIZE)
            return NULL;

        buffer = AllocMem((SIZE_T)bufferSize);
        if (buffer == NULL)
            return NULL;

        ntStatus = NtQuerySystemInformation(
            infoClass,
            buffer,
            bufferSize,
            &bufferSize);
    }

    if (ReturnLength)
        *ReturnLength = bufferSize;

    //
    // Handle special case:
    // If driver image path exceeds structure field size, 
    // RtlUnicodeStringToAnsiString will throw STATUS_BUFFER_OVERFLOW.
    // If this is the last driver in enumeration, service will return 
    // valid data but with STATUS_BUFFER_OVERFLOW result.
    //
    if (ntStatus == STATUS_BUFFER_OVERFLOW) {

        //
        // Force ignore this status if list is not empty.
        //
        pvModules = (PRTL_PROCESS_MODULES)buffer;
        if (pvModules->NumberOfModules != 0)
            return buffer;
    }

    if (NT_SUCCESS(ntStatus)) {
        return buffer;
    }

    FreeMem(buffer);
    return NULL;
}

/*
* ntsupGetLoadedModulesList
*
* Purpose:
*
* Read list of loaded kernel modules.
*
* Returned buffer must be freed with ntsupHeapFree after usage.
*
*/
PVOID NTAPI ntsupGetLoadedModulesList(
    _Out_opt_ PULONG ReturnLength
)
{
    return ntsupGetLoadedModulesListEx(
        FALSE,
        ReturnLength,
        (PNTSUPMEMALLOC)ntsupHeapAlloc,
        (PNTSUPMEMFREE)ntsupHeapFree);
}

/*
* ntsupGetLoadedModulesList2
*
* Purpose:
*
* Read list of loaded kernel modules.
*
* Returned buffer must be freed with ntsupHeapFree after usage.
*
*/
PVOID NTAPI ntsupGetLoadedModulesList2(
    _Out_opt_ PULONG ReturnLength
)
{
    return ntsupGetLoadedModulesListEx(
        TRUE,
        ReturnLength,
        (PNTSUPMEMALLOC)ntsupHeapAlloc,
        (PNTSUPMEMFREE)ntsupHeapFree);
}

/*
* ntsupGetSystemInfoEx
*
* Purpose:
*
* Returns buffer with system information by given SystemInformationClass.
*
* Returned buffer must be freed with FreeMem function after usage.
*
*/
PVOID NTAPI ntsupGetSystemInfoEx(
    _In_ SYSTEM_INFORMATION_CLASS SystemInformationClass,
    _Out_opt_ PULONG ReturnLength,
    _In_ PNTSUPMEMALLOC AllocMem,
    _In_ PNTSUPMEMFREE FreeMem
)
{
    PVOID       buffer = NULL;
    ULONG       bufferSize = PAGE_SIZE;
    NTSTATUS    ntStatus;
    ULONG       returnedLength = 0;

    if (ReturnLength)
        *ReturnLength = 0;

    buffer = AllocMem((SIZE_T)bufferSize);
    if (buffer == NULL)
        return NULL;

    while ((ntStatus = NtQuerySystemInformation(
        SystemInformationClass,
        buffer,
        bufferSize,
        &returnedLength)) == STATUS_INFO_LENGTH_MISMATCH)
    {
        FreeMem(buffer);
        bufferSize <<= 1;

        if (bufferSize > MAX_NTSUP_BUFFER_SIZE)
            return NULL;

        buffer = AllocMem((SIZE_T)bufferSize);
        if (buffer == NULL)
            return NULL;
    }

    if (ReturnLength)
        *ReturnLength = returnedLength;

    if (NT_SUCCESS(ntStatus)) {
        return buffer;
    }

    FreeMem(buffer);
    return NULL;
}

/*
* ntsupGetSystemInfo
*
* Purpose:
*
* Returns buffer with system information by given SystemInformationClass.
*
* Returned buffer must be freed with ntsupHeapFree after usage.
*
*/
PVOID NTAPI ntsupGetSystemInfo(
    _In_ SYSTEM_INFORMATION_CLASS SystemInformationClass,
    _Out_opt_ PULONG ReturnLength
)
{
    return ntsupGetSystemInfoEx(
        SystemInformationClass,
        ReturnLength,
        (PNTSUPMEMALLOC)ntsupHeapAlloc,
        (PNTSUPMEMFREE)ntsupHeapFree);
}

/*
* ntsupResolveSymbolicLink
*
* Purpose:
*
* Resolve symbolic link target and copy it to the supplied buffer.
*
* Return FALSE on any error.
*
*/
BOOL NTAPI ntsupResolveSymbolicLink(
    _In_opt_ HANDLE RootDirectoryHandle,
    _In_ PUNICODE_STRING LinkName,
    _Inout_ LPWSTR Buffer,
    _In_ DWORD cbBuffer //size of buffer in bytes
)
{
    BOOL                bResult = FALSE;
    HANDLE              linkHandle = NULL;
    DWORD               cLength = 0;
    NTSTATUS            ntStatus;
    UNICODE_STRING      infoUString;
    OBJECT_ATTRIBUTES   objectAttr;

    if ((cbBuffer == 0) || (Buffer == NULL)) {
        RtlSetLastWin32Error(ERROR_INVALID_PARAMETER);
        return bResult;
    }

    InitializeObjectAttributes(&objectAttr,
        LinkName, OBJ_CASE_INSENSITIVE, RootDirectoryHandle, NULL);

    ntStatus = NtOpenSymbolicLinkObject(&linkHandle,
        SYMBOLIC_LINK_QUERY,
        &objectAttr);

    if (!NT_SUCCESS(ntStatus) || (linkHandle == NULL)) {
        RtlSetLastWin32Error(RtlNtStatusToDosError(ntStatus));
        return bResult;
    }

    cLength = (DWORD)(cbBuffer - sizeof(UNICODE_NULL));
    if (cLength >= MAX_USTRING) {
        cLength = MAX_USTRING - sizeof(UNICODE_NULL);
    }

    infoUString.Buffer = Buffer;
    infoUString.Length = (USHORT)cLength;
    infoUString.MaximumLength = (USHORT)(cLength + sizeof(UNICODE_NULL));

    ntStatus = NtQuerySymbolicLinkObject(linkHandle,
        &infoUString,
        NULL);

    bResult = (NT_SUCCESS(ntStatus));
    if (!bResult) {
        RtlSetLastWin32Error(RtlNtStatusToDosError(ntStatus));
    }
    NtClose(linkHandle);
    return bResult;
}

/*
* ntsupQueryThreadWin32StartAddress
*
* Purpose:
*
* Lookups thread win32 start address.
*
*/
BOOL NTAPI ntsupQueryThreadWin32StartAddress(
    _In_ HANDLE ThreadHandle,
    _Out_opt_ PULONG_PTR Win32StartAddress
)
{
    ULONG returnLength;
    NTSTATUS ntStatus;
    ULONG_PTR win32StartAddress = 0;

    ntStatus = NtQueryInformationThread(
        ThreadHandle,
        ThreadQuerySetWin32StartAddress,
        &win32StartAddress,
        sizeof(ULONG_PTR),
        &returnLength);

    if (Win32StartAddress)
        *Win32StartAddress = win32StartAddress;

    return NT_SUCCESS(ntStatus);
}

/*
* ntsupOpenDirectoryEx
*
* Purpose:
*
* Open directory handle with DIRECTORY_QUERY access, with root directory support.
*
*/
_Success_(return)
NTSTATUS NTAPI ntsupOpenDirectoryEx(
    _Out_ PHANDLE DirectoryHandle,
    _In_opt_ HANDLE RootDirectoryHandle,
    _In_ PUNICODE_STRING DirectoryName,
    _In_ ACCESS_MASK DesiredAccess
)
{
    NTSTATUS          ntStatus;
    HANDLE            directoryHandle = NULL;
    OBJECT_ATTRIBUTES objectAttrbutes;

    InitializeObjectAttributes(&objectAttrbutes,
        DirectoryName, OBJ_CASE_INSENSITIVE, RootDirectoryHandle, NULL);

    ntStatus = NtOpenDirectoryObject(&directoryHandle,
        DesiredAccess,
        &objectAttrbutes);

    *DirectoryHandle = directoryHandle;

    return ntStatus;
}

/*
* ntsupOpenDirectory
*
* Purpose:
*
* Open directory handle with DIRECTORY_QUERY access, with root directory support.
*
*/
NTSTATUS NTAPI ntsupOpenDirectory(
    _Out_ PHANDLE DirectoryHandle,
    _In_opt_ HANDLE RootDirectoryHandle,
    _In_ LPCWSTR DirectoryName,
    _In_ ACCESS_MASK DesiredAccess
)
{
    UNICODE_STRING usName;

    RtlInitUnicodeString(&usName, DirectoryName);
    return ntsupOpenDirectoryEx(DirectoryHandle, RootDirectoryHandle, &usName, DesiredAccess);
}

/*
* ntsupQueryProcessName
*
* Purpose:
*
* Lookups process name by given process ID.
*
* If nothing found return FALSE.
*
*/
BOOL NTAPI ntsupQueryProcessName(
    _In_ ULONG_PTR dwProcessId,
    _In_ PVOID ProcessList,
    _Inout_ LPWSTR Buffer,
    _In_ DWORD ccBuffer //size of buffer in chars
)
{
    ULONG NextEntryDelta = 0, iteration = 0;

    union {
        PSYSTEM_PROCESS_INFORMATION Process;
        PBYTE ListRef;
    } List;

    List.ListRef = (PBYTE)ProcessList;

    do {

        List.ListRef += NextEntryDelta;

        if ((ULONG_PTR)List.Process->UniqueProcessId == dwProcessId) {

            ntsupStrNCopy(
                Buffer,
                ccBuffer,
                List.Process->ImageName.Buffer,
                List.Process->ImageName.Length / sizeof(WCHAR));

            return TRUE;
        }

        NextEntryDelta = List.Process->NextEntryDelta;
        if (++iteration > MAX_NTSUP_PROCESS_ENUM_ITER)
            break;

    } while (NextEntryDelta);

    return FALSE;
}

/*
* ntsupQueryProcessEntryById
*
* Purpose:
*
* Lookups process entry by given process id.
*
* If nothing found return FALSE.
*
*/
BOOL NTAPI ntsupQueryProcessEntryById(
    _In_ HANDLE UniqueProcessId,
    _In_ PVOID ProcessList,
    _Out_ PSYSTEM_PROCESS_INFORMATION * Entry
)
{
    ULONG NextEntryDelta = 0, iteration = 0;

    union {
        PSYSTEM_PROCESS_INFORMATION Process;
        PBYTE ListRef;
    } List;

    List.ListRef = (PBYTE)ProcessList;

    *Entry = NULL;

    do {

        List.ListRef += NextEntryDelta;

        if (List.Process->UniqueProcessId == UniqueProcessId) {
            *Entry = List.Process;
            return TRUE;
        }

        NextEntryDelta = List.Process->NextEntryDelta;
        if (++iteration > MAX_NTSUP_PROCESS_ENUM_ITER)
            break;

    } while (NextEntryDelta);

    return FALSE;
}

/*
* ntsupQueryProcessImageFileNameByProcessId
*
* Purpose:
*
* Query image path for given process id in NT format.
*
* Use FreeMem to release allocated buffer.
*
*/
NTSTATUS NTAPI ntsupQueryProcessImageFileNameByProcessId(
    _In_ HANDLE UniqueProcessId,
    _Out_ PUNICODE_STRING ProcessImageFileName,
    _In_ PNTSUPMEMALLOC AllocMem,
    _In_ PNTSUPMEMFREE FreeMem
)
{
    NTSTATUS ntStatus;
    SYSTEM_PROCESS_ID_INFORMATION processData;

    processData.ProcessId = UniqueProcessId;
    processData.ImageName.Length = 0;
    processData.ImageName.MaximumLength = 256;

    do {

        processData.ImageName.Buffer = (PWSTR)AllocMem(processData.ImageName.MaximumLength);
        if (processData.ImageName.Buffer == NULL)
            return STATUS_INSUFFICIENT_RESOURCES;

        ntStatus = NtQuerySystemInformation(SystemProcessIdInformation,
            (PVOID)&processData,
            sizeof(SYSTEM_PROCESS_ID_INFORMATION),
            NULL);

        if (!NT_SUCCESS(ntStatus)) {
            FreeMem(processData.ImageName.Buffer);

            if (ntStatus == STATUS_INFO_LENGTH_MISMATCH) {

                //
                // Kernel reports the required image name length (in bytes,
                // excluding terminator) in ImageName.Length. Grow the buffer,
                // bail out if there is no progress possible or the size is
                // not sane.
                //
                ULONG required = processData.ImageName.Length + sizeof(UNICODE_NULL);

                if (required <= processData.ImageName.MaximumLength ||
                    required > MAX_NTSUP_BUFFER_SIZE)
                {
                    return STATUS_NAME_TOO_LONG;
                }

                processData.ImageName.MaximumLength = (USHORT)required;

            }
        }

    } while (ntStatus == STATUS_INFO_LENGTH_MISMATCH);

    if (!NT_SUCCESS(ntStatus))
        return ntStatus;

    *ProcessImageFileName = processData.ImageName;

    return ntStatus;
}

/*
* ntsupQuerySystemObjectInformationVariableSize
*
* Purpose:
*
* Generic object information query routine.
*
* Use FreeMem to release allocated buffer.
*
*/
NTSTATUS NTAPI ntsupQuerySystemObjectInformationVariableSize(
    _In_ PFN_NTQUERYROUTINE QueryRoutine,
    _In_opt_ HANDLE ObjectHandle,
    _In_ DWORD InformationClass,
    _Out_ PVOID * Buffer,
    _Out_opt_ PULONG ReturnLength,
    _In_ PNTSUPMEMALLOC AllocMem,
    _In_ PNTSUPMEMFREE FreeMem
)
{
    NTSTATUS ntStatus;
    PVOID queryBuffer;
    ULONG returnLengthLocal = 0;

    *Buffer = NULL;
    if (ReturnLength)*ReturnLength = 0;

    ntStatus = QueryRoutine(ObjectHandle,
        InformationClass,
        NULL,
        0,
        &returnLengthLocal);

    //
    // Test all possible acceptable failures.
    //
    if (ntStatus != STATUS_BUFFER_OVERFLOW &&
        ntStatus != STATUS_BUFFER_TOO_SMALL &&
        ntStatus != STATUS_INFO_LENGTH_MISMATCH)
    {
        return ntStatus;
    }

    if (returnLengthLocal == 0 || returnLengthLocal > MAX_NTSUP_BUFFER_SIZE)
        return STATUS_INVALID_BUFFER_SIZE;

    queryBuffer = AllocMem(returnLengthLocal);
    if (queryBuffer == NULL)
        return STATUS_INSUFFICIENT_RESOURCES;

    ntStatus = QueryRoutine(ObjectHandle,
        InformationClass,
        queryBuffer,
        returnLengthLocal,
        &returnLengthLocal);

    if (NT_SUCCESS(ntStatus)) {
        *Buffer = queryBuffer;
        if (ReturnLength)*ReturnLength = returnLengthLocal;
    }
    else {
        FreeMem(queryBuffer);
    }

    return ntStatus;
}

/*
* ntsupQuerySystemObjectInformationVariableSizeEx
*
* Purpose:
*
* Generic object information query routine with automatic buffer growth.
*
* Use FreeMem to release allocated buffer.
*
*/
NTSTATUS NTAPI ntsupQuerySystemObjectInformationVariableSizeEx(
    _In_ PFN_NTQUERYROUTINE QueryRoutine,
    _In_opt_ HANDLE ObjectHandle,
    _In_ DWORD InformationClass,
    _Out_ PVOID * Buffer,
    _Out_opt_ PULONG ReturnLength,
    _In_ ULONG InitialBufferSize,
    _In_ PNTSUPMEMALLOC AllocMem,
    _In_ PNTSUPMEMFREE FreeMem
)
{
    NTSTATUS ntStatus;
    PVOID queryBuffer;
    ULONG bufferSize;
    ULONG returnLengthLocal = 0;

    if (Buffer == NULL)
        return STATUS_INVALID_PARAMETER;

    *Buffer = NULL;

    if (ReturnLength)
        *ReturnLength = 0;

    bufferSize = (InitialBufferSize != 0) ?
        InitialBufferSize : PAGE_SIZE;

    queryBuffer = AllocMem(bufferSize);
    if (queryBuffer == NULL)
        return STATUS_INSUFFICIENT_RESOURCES;

    while ((ntStatus = QueryRoutine(
        ObjectHandle,
        InformationClass,
        queryBuffer,
        bufferSize,
        &returnLengthLocal)) == STATUS_INFO_LENGTH_MISMATCH ||
        ntStatus == STATUS_BUFFER_TOO_SMALL ||
        ntStatus == STATUS_BUFFER_OVERFLOW)
    {
        FreeMem(queryBuffer);

        //
        // Prefer the returned size if available,
        // otherwise grow exponentially.
        //
        if (returnLengthLocal > bufferSize)
            bufferSize = returnLengthLocal;
        else
            bufferSize <<= 1;

        if (bufferSize == 0 ||
            bufferSize > MAX_NTSUP_BUFFER_SIZE)
        {
            return STATUS_INVALID_BUFFER_SIZE;
        }

        queryBuffer = AllocMem(bufferSize);
        if (queryBuffer == NULL)
            return STATUS_INSUFFICIENT_RESOURCES;
    }

    if (NT_SUCCESS(ntStatus)) {

        *Buffer = queryBuffer;

        if (ReturnLength)
            *ReturnLength = returnLengthLocal;

        return ntStatus;
    }

    FreeMem(queryBuffer);

    return ntStatus;
}

/*
* ntsupQueryVsmProtectionInformation
*
* Purpose:
*
* Query VSM protection information.
*
*/
BOOLEAN NTAPI ntsupQueryVsmProtectionInformation(
    _Out_ PBOOLEAN pbDmaProtectionsAvailable,
    _Out_ PBOOLEAN pbDmaProtectionsInUse,
    _Out_ PBOOLEAN pbHardwareMbecAvailable,
    _Out_ PBOOLEAN pbApicVirtualizationAvailable
)
{
    NTSTATUS ntStatus;
    ULONG returnLength;
    SYSTEM_VSM_PROTECTION_INFORMATION svpi;

    if (pbDmaProtectionsAvailable)*pbDmaProtectionsAvailable = FALSE;
    if (pbDmaProtectionsInUse)*pbDmaProtectionsInUse = FALSE;
    if (pbHardwareMbecAvailable)*pbHardwareMbecAvailable = FALSE;
    if (pbApicVirtualizationAvailable)*pbApicVirtualizationAvailable = FALSE;

    RtlSecureZeroMemory(&svpi, sizeof(SYSTEM_VSM_PROTECTION_INFORMATION));

    ntStatus = NtQuerySystemInformation(
        SystemVsmProtectionInformation,
        &svpi,
        sizeof(SYSTEM_VSM_PROTECTION_INFORMATION),
        &returnLength);

    if (NT_SUCCESS(ntStatus)) {
        if (pbDmaProtectionsAvailable)*pbDmaProtectionsAvailable = svpi.DmaProtectionsAvailable;
        if (pbDmaProtectionsInUse)*pbDmaProtectionsInUse = svpi.DmaProtectionsInUse;
        if (pbHardwareMbecAvailable)*pbHardwareMbecAvailable = svpi.HardwareMbecAvailable;
        if (pbApicVirtualizationAvailable)*pbApicVirtualizationAvailable = svpi.ApicVirtualizationAvailable;
        return TRUE;
    }
    else {
        RtlSetLastWin32Error(RtlNtStatusToDosError(ntStatus));
    }

    return FALSE;
}

/*
* ntsupQueryVBSState
*
* Purpose:
*
* Query VBS/HVCI state.
*
*/
BOOLEAN NTAPI ntsupQueryVBSState(
    _Out_ PBOOLEAN pbVBSRunning,
    _Out_ PBOOLEAN pbHVCIEnabled,
    _Out_ PBOOLEAN pbHVCIStrictMode
)
{
    ULONG returnLength;
    NTSTATUS ntStatus;
    SYSTEM_CODEINTEGRITY_INFORMATION ci;
    SYSTEM_ISOLATED_USER_MODE_INFORMATION iumi;

    if (pbVBSRunning)
        *pbVBSRunning = FALSE;

    if (pbHVCIEnabled)
        *pbHVCIEnabled = FALSE;

    if (pbHVCIStrictMode)
        *pbHVCIStrictMode = FALSE;

    //
    // Query Code Integrity configuration.
    //
    ci.Length = sizeof(ci);

    ntStatus = NtQuerySystemInformation(
        SystemCodeIntegrityInformation,
        &ci,
        sizeof(ci),
        &returnLength);

    if (!NT_SUCCESS(ntStatus)) {
        RtlSetLastWin32Error(RtlNtStatusToDosError(ntStatus));
        return FALSE;
    }

    if (pbHVCIEnabled) {
        *pbHVCIEnabled = ((ci.CodeIntegrityOptions & CODEINTEGRITY_OPTION_ENABLED) &&
            (ci.CodeIntegrityOptions & CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED));
    }

    if (pbHVCIStrictMode) {
        *pbHVCIStrictMode = ((ci.CodeIntegrityOptions & CODEINTEGRITY_OPTION_HVCI_KMCI_STRICTMODE_ENABLED) != 0);
    }

    //
    // Query VBS / Isolated User Mode state.
    //
    RtlSecureZeroMemory(&iumi, sizeof(iumi));

    ntStatus = NtQuerySystemInformation(
        SystemIsolatedUserModeInformation,
        &iumi,
        sizeof(iumi),
        &returnLength);

    if (!NT_SUCCESS(ntStatus)) {
        RtlSetLastWin32Error(RtlNtStatusToDosError(ntStatus));
        return FALSE;
    }

    if (pbVBSRunning)
        *pbVBSRunning = iumi.SecureKernelRunning;

    //
    // Prefer the isolated user mode information for HVCI state.
    // It reflects the actual VBS-backed HVCI status.
    //
    if (pbHVCIEnabled)*pbHVCIEnabled = iumi.HvciEnabled;

    if (pbHVCIStrictMode)*pbHVCIStrictMode = iumi.HvciStrictMode;

    return TRUE;
}

/*
* ntsupLookupImageSectionByNameEx
*
* Purpose:
*
* Lookup PE image section by name.
*
* If ImageSize is non-zero, the image is range-checked by
* RtlImageNtHeaderEx. Otherwise, range checking is disabled.
*
*/
PVOID NTAPI ntsupLookupImageSectionByNameEx(
    _In_ CHAR * SectionName,
    _In_ ULONG SectionNameLength,
    _In_ PVOID DllBase,
    _In_ SIZE_T ImageSize,
    _Out_opt_ PULONG SectionSize
)
{
    NTSTATUS ntStatus;
    ULONG i;
    SIZE_T cbSectionTable;
    ULONG ntHeaderFlags;
    PVOID Section;
    PIMAGE_NT_HEADERS NtHeaders;
    PIMAGE_SECTION_HEADER SectionTableEntry;

    //
    // Assume failure.
    //
    if (SectionSize)
        *SectionSize = 0;

    if (DllBase == NULL ||
        SectionName == NULL ||
        SectionNameLength == 0)
    {
        return NULL;
    }

    if (SectionNameLength > IMAGE_SIZEOF_SHORT_NAME)
        SectionNameLength = IMAGE_SIZEOF_SHORT_NAME;

    //
    // Determine whether image range checking is possible.
    //
    ntHeaderFlags = (ImageSize == 0) ? RTL_IMAGE_NT_HEADER_EX_FLAG_NO_RANGE_CHECK : 0;

    ntStatus = RtlImageNtHeaderEx(ntHeaderFlags, DllBase, ImageSize, &NtHeaders);
    if (!NT_SUCCESS(ntStatus))
        return NULL;

    if (NtHeaders->FileHeader.NumberOfSections == 0)
        return NULL;

    cbSectionTable = (SIZE_T)NtHeaders->FileHeader.NumberOfSections *
        sizeof(IMAGE_SECTION_HEADER);

    //
    // Overflow check.
    //
    if ((cbSectionTable / sizeof(IMAGE_SECTION_HEADER)) !=
        NtHeaders->FileHeader.NumberOfSections)
    {
        return NULL;
    }

    SectionTableEntry = IMAGE_FIRST_SECTION(NtHeaders);
    if (!ntsupIsAddressValid(SectionTableEntry, cbSectionTable))
        return NULL;

    //
    // Locate section.
    //
    for (i = 0; i < NtHeaders->FileHeader.NumberOfSections; i++, SectionTableEntry++) {

        if (ntsupStrNCmpA(
            (CHAR*)SectionTableEntry->Name,
            SectionName,
            SectionNameLength) == 0)
        {
            Section = RtlOffsetToPointer(
                DllBase,
                SectionTableEntry->VirtualAddress);

            if (SectionSize)
                *SectionSize = SectionTableEntry->Misc.VirtualSize;

            return Section;
        }
    }

    return NULL;
}

/*
* ntsupLookupImageSectionByName
*
* Purpose:
*
* Lookup PE image section by name.
*
*/
PVOID NTAPI ntsupLookupImageSectionByName(
    _In_ CHAR * SectionName,
    _In_ ULONG SectionNameLength,
    _In_ PVOID DllBase,
    _Out_ PULONG SectionSize
)
{
    return ntsupLookupImageSectionByNameEx(
        SectionName,
        SectionNameLength,
        DllBase,
        0,              // Unknown image size.
        SectionSize);
}

/*
* ntsupFindPattern
*
* Purpose:
*
* Lookup pattern in buffer.
*
*/
PVOID NTAPI ntsupFindPattern(
    _In_ CONST PBYTE Buffer,
    _In_ SIZE_T BufferSize,
    _In_ CONST PBYTE Pattern,
    _In_ SIZE_T PatternSize
)
{
    PBYTE p0 = Buffer, pnext;

    if (PatternSize == 0)
        return NULL;

    if (BufferSize < PatternSize)
        return NULL;

    do {
        pnext = (PBYTE)memchr(p0, Pattern[0], BufferSize);
        if (pnext == NULL)
            break;

        BufferSize -= (ULONG_PTR)(pnext - p0);

        if (BufferSize < PatternSize)
            return NULL;

        if (memcmp(pnext, Pattern, PatternSize) == 0)
            return pnext;

        p0 = pnext + 1;
        --BufferSize;
    } while (BufferSize > 0);

    return NULL;
}

/*
* ntsupFindPatternEx
*
* Purpose:
*
* Lookup pattern in buffer with specified mask.
*
*/
DWORD NTAPI ntsupFindPatternEx(
    _In_ PATTERN_SEARCH_PARAMS * SearchParams
)
{
    PBYTE   p;
    DWORD   c, i, n;
    BOOLEAN found;
    BYTE    low, high;

    DWORD   bufferSize;

    if (SearchParams == NULL)
        return 0;

    if ((SearchParams->PatternSize == 0) || (SearchParams->PatternSize > SearchParams->BufferSize))
        return 0;

    bufferSize = SearchParams->BufferSize - SearchParams->PatternSize;

    for (n = 0, p = SearchParams->Buffer, c = 0; c <= bufferSize; ++p, ++c)
    {
        found = 1;
        for (i = 0; i < SearchParams->PatternSize; ++i)
        {
            low = p[i] & 0x0f;
            high = p[i] & 0xf0;

            if (SearchParams->Mask[i] & 0xf0)
            {
                if (high != (SearchParams->Pattern[i] & 0xf0))
                {
                    found = 0;
                    break;
                }
            }

            if (SearchParams->Mask[i] & 0x0f)
            {
                if (low != (SearchParams->Pattern[i] & 0x0f))
                {
                    found = 0;
                    break;
                }
            }

        }

        if (found) {

            if (SearchParams->Callback(p,
                SearchParams->PatternSize,
                SearchParams->CallbackContext))
            {
                return n + 1;
            }

            n++;
        }
    }

    return n;
}

/*
* ntsupOpenProcess
*
* Purpose:
*
* NtOpenProcess wrapper.
*
*/
NTSTATUS NTAPI ntsupOpenProcess(
    _In_ HANDLE UniqueProcessId,
    _In_ ACCESS_MASK DesiredAccess,
    _Out_ PHANDLE ProcessHandle
)
{
    NTSTATUS ntStatus;
    HANDLE processHandle = NULL;
    OBJECT_ATTRIBUTES objectAttributes = RTL_INIT_OBJECT_ATTRIBUTES((PUNICODE_STRING)NULL, 0);
    CLIENT_ID ClientId;

    ClientId.UniqueProcess = UniqueProcessId;
    ClientId.UniqueThread = NULL;

    ntStatus = NtOpenProcess(
        &processHandle,
        DesiredAccess,
        &objectAttributes,
        &ClientId);

    *ProcessHandle = processHandle;
    return ntStatus;
}

/*
* ntsupOpenThreadEx
*
* Purpose:
*
* NtOpenThread wrapper.
*
*/
NTSTATUS NTAPI ntsupOpenThreadEx(
    _In_ PCLIENT_ID ClientId,
    _In_ ACCESS_MASK DesiredAccess,
    _In_ ULONG ObjectAttributes,
    _Out_ PHANDLE ThreadHandle
)
{
    NTSTATUS ntStatus;
    HANDLE threadHandle = NULL;
    OBJECT_ATTRIBUTES objectAttributes = RTL_INIT_OBJECT_ATTRIBUTES((PUNICODE_STRING)NULL, ObjectAttributes);

    ntStatus = NtOpenThread(
        &threadHandle,
        DesiredAccess,
        &objectAttributes,
        ClientId);

    *ThreadHandle = threadHandle;

    return ntStatus;
}

/*
* ntsupOpenThread
*
* Purpose:
*
* NtOpenThread wrapper.
*
*/
NTSTATUS NTAPI ntsupOpenThread(
    _In_ PCLIENT_ID ClientId,
    _In_ ACCESS_MASK DesiredAccess,
    _Out_ PHANDLE ThreadHandle
)
{
    return ntsupOpenThreadEx(ClientId,
        DesiredAccess,
        0,
        ThreadHandle);
}

/*
* ntsupCICustomKernelSignersAllowed
*
* Purpose:
*
* Return license state if present (EnterpriseG).
*
*/
NTSTATUS NTAPI ntsupCICustomKernelSignersAllowed(
    _Out_ PBOOLEAN bAllowed)
{
    NTSTATUS ntStatus;
    ULONG uLicense = 0, dataSize;
    UNICODE_STRING usLicenseValue = RTL_CONSTANT_STRING(L"CodeIntegrity-AllowConfigurablePolicy-CustomKernelSigners");

    *bAllowed = FALSE;

    ntStatus = NtQueryLicenseValue(
        &usLicenseValue,
        NULL,
        (PVOID)&uLicense,
        sizeof(DWORD),
        &dataSize);

    if (NT_SUCCESS(ntStatus)) {
        *bAllowed = (uLicense != 0);
    }
    return ntStatus;
}

/*
* ntsupPrivilegeEnabled
*
* Purpose:
*
* Tests if the given token has the given privilege enabled/enabled by default.
*
*/
NTSTATUS NTAPI ntsupPrivilegeEnabled(
    _In_ HANDLE ClientToken,
    _In_ ULONG Privilege,
    _Out_ LPBOOL pfResult
)
{
    NTSTATUS status;
    PRIVILEGE_SET Privs;
    BOOLEAN bResult = FALSE;

    Privs.Control = PRIVILEGE_SET_ALL_NECESSARY;
    Privs.PrivilegeCount = 1;
    Privs.Privilege[0].Luid.LowPart = Privilege;
    Privs.Privilege[0].Luid.HighPart = 0;
    Privs.Privilege[0].Attributes = SE_PRIVILEGE_ENABLED_BY_DEFAULT | SE_PRIVILEGE_ENABLED;

    status = NtPrivilegeCheck(ClientToken, &Privs, &bResult);

    *pfResult = bResult;

    return status;
}

/*
* ntsupSetEnvironmentVariable
*
* Purpose:
*
* Set environment variable.
*
*/
BOOLEAN NTAPI ntsupSetEnvironmentVariable(
    _In_ LPCWSTR Name,
    _In_opt_ LPCWSTR Value
)
{
    UNICODE_STRING usName;
    UNICODE_STRING usValue;
    NTSTATUS status;

    if (Name == NULL)
        return FALSE;

    RtlInitUnicodeString(
        &usName,
        Name);

    if (Value != NULL) {

        RtlInitUnicodeString(
            &usValue,
            Value);

        status = RtlSetEnvironmentVariable(
            NULL,
            &usName,
            &usValue);
    }
    else {

        status = RtlSetEnvironmentVariable(
            NULL,
            &usName,
            NULL);
    }

    return NT_SUCCESS(status);
}

/*
* ntsupQueryEnvironmentVariableOffset
*
* Purpose:
*
* Return offset to the given environment variable.
*
*/
LPWSTR NTAPI ntsupQueryEnvironmentVariableOffset(
    _In_ PUNICODE_STRING Value
)
{
    UNICODE_STRING   str1;
    PWCHAR           ptrEnvironment;
    ULONG            scanCount = 0;

    if (Value == NULL || Value->Buffer == NULL)
        return NULL;

    ptrEnvironment = (PWCHAR)RtlGetCurrentPeb()->ProcessParameters->Environment;

    do {
        if (*ptrEnvironment == 0 || scanCount++ > MAX_NTSUP_ENV_SCAN)
            return 0;

        RtlInitUnicodeString(&str1, ptrEnvironment);
        if (RtlPrefixUnicodeString(Value, &str1, TRUE))
            break;

        ptrEnvironment += ntsupStrLen(ptrEnvironment) + 1;

    } while (1);

    return (ptrEnvironment + Value->Length / sizeof(WCHAR));
}

/*
* ntsupExpandEnvironmentStrings
*
* Purpose:
*
* Reimplemented ExpandEnvironmentStrings.
*
*/
DWORD NTAPI ntsupExpandEnvironmentStrings(
    _In_ LPCWSTR lpSrc,
    _Out_writes_to_opt_(nSize, return) LPWSTR lpDst,
    _In_ DWORD nSize
)
{
    NTSTATUS ntStatus;
    SIZE_T srcLength = 0, returnLength = 0, dstLength = (SIZE_T)nSize;

    if (lpSrc) {
        srcLength = ntsupStrLen(lpSrc);
    }

    ntStatus = RtlExpandEnvironmentStrings(
        NULL,
        (PWSTR)lpSrc,
        srcLength,
        (PWSTR)lpDst,
        dstLength,
        &returnLength);

    if ((NT_SUCCESS(ntStatus)) || (ntStatus == STATUS_BUFFER_TOO_SMALL)) {

        if (returnLength <= MAXDWORD32)
            return (DWORD)returnLength;

        ntStatus = STATUS_UNSUCCESSFUL;
    }
    RtlSetLastWin32Error(RtlNtStatusToDosError(ntStatus));
    return 0;
}

/*
* ntsupIsUserHasInteractiveSid
*
* Purpose:
*
* pbInteractiveSid will be set to TRUE if current user has interactive sid, FALSE otherwise.
*
* Function return operation status code.
*
*/
NTSTATUS NTAPI ntsupIsUserHasInteractiveSid(
    _In_ HANDLE hToken,
    _Out_ PBOOL pbInteractiveSid)
{
    BOOL isInteractiveSid = FALSE;
    NTSTATUS ntStatus = STATUS_UNSUCCESSFUL;
    HANDLE heapHandle = NtCurrentPeb()->ProcessHeap;
    ULONG neededLength = 0;

    DWORD i;

    SID_IDENTIFIER_AUTHORITY SidAuth = SECURITY_NT_AUTHORITY;
    PSID pInteractiveSid = NULL;
    PTOKEN_GROUPS groupInfo = NULL;

    do {

        ntStatus = NtQueryInformationToken(
            hToken,
            TokenGroups,
            NULL,
            0,
            &neededLength);

        if (ntStatus != STATUS_BUFFER_TOO_SMALL)
            break;

        groupInfo = (PTOKEN_GROUPS)RtlAllocateHeap(
            heapHandle,
            HEAP_ZERO_MEMORY,
            neededLength);

        if (groupInfo == NULL)
            break;

        ntStatus = NtQueryInformationToken(
            hToken,
            TokenGroups,
            groupInfo,
            neededLength,
            &neededLength);

        if (!NT_SUCCESS(ntStatus))
            break;

        ntStatus = RtlAllocateAndInitializeSid(
            &SidAuth,
            1,
            SECURITY_INTERACTIVE_RID,
            0, 0, 0, 0, 0, 0, 0,
            &pInteractiveSid);

        if (!NT_SUCCESS(ntStatus))
            break;

        for (i = 0; i < groupInfo->GroupCount; i++) {

            if (RtlEqualSid(
                pInteractiveSid,
                groupInfo->Groups[i].Sid))
            {
                isInteractiveSid = TRUE;
                break;
            }
        }

    } while (FALSE);

    if (groupInfo != NULL)
        RtlFreeHeap(heapHandle, 0, groupInfo);

    if (pbInteractiveSid)
        *pbInteractiveSid = isInteractiveSid;

    if (pInteractiveSid)
        RtlFreeSid(pInteractiveSid);

    return ntStatus;
}

/*
* ntsupIsLocalSystem
*
* Purpose:
*
* pbResult will be set to TRUE if current account is run by system user, FALSE otherwise.
*
* Function return operation status code.
*
*/
NTSTATUS NTAPI ntsupIsLocalSystem(
    _Out_ PBOOL pbResult)
{
    BOOL                            bResult = FALSE;

    NTSTATUS                        ntStatus;
    HANDLE                          tokenHandle = NULL;
    HANDLE                          heapHandle = NtCurrentPeb()->ProcessHeap;

    ULONG                           neededLength = 0;

    PSID                            systemSid = NULL;
    PTOKEN_USER                     ptu = NULL;
    SID_IDENTIFIER_AUTHORITY        ntAuthority = SECURITY_NT_AUTHORITY;

    ntStatus = NtOpenProcessToken(
        NtCurrentProcess(),
        TOKEN_QUERY,
        &tokenHandle);

    if (NT_SUCCESS(ntStatus)) {

        ntStatus = NtQueryInformationToken(
            tokenHandle,
            TokenUser,
            NULL,
            0,
            &neededLength);

        if (ntStatus == STATUS_BUFFER_TOO_SMALL) {

            ptu = (PTOKEN_USER)RtlAllocateHeap(
                heapHandle,
                HEAP_ZERO_MEMORY,
                neededLength);

            if (ptu) {

                ntStatus = NtQueryInformationToken(
                    tokenHandle,
                    TokenUser,
                    ptu,
                    neededLength,
                    &neededLength);

                if (NT_SUCCESS(ntStatus)) {

                    ntStatus = RtlAllocateAndInitializeSid(
                        &ntAuthority,
                        1,
                        SECURITY_LOCAL_SYSTEM_RID,
                        0, 0, 0, 0, 0, 0, 0,
                        &systemSid);

                    if (NT_SUCCESS(ntStatus)) {

                        bResult = RtlEqualSid(
                            ptu->User.Sid,
                            systemSid);

                        RtlFreeSid(systemSid);
                    }

                }
                RtlFreeHeap(heapHandle, 0, ptu);
            }
            else {
                ntStatus = STATUS_INSUFFICIENT_RESOURCES;
            }
        } //STATUS_BUFFER_TOO_SMALL
        NtClose(tokenHandle);
    }

    if (pbResult)
        *pbResult = bResult;

    return ntStatus;
}

/*
* ntsupGetProcessElevationType
*
* Purpose:
*
* Returns process elevation type.
*
*/
BOOL NTAPI ntsupGetProcessElevationType(
    _In_opt_ HANDLE ProcessHandle,
    _Out_ TOKEN_ELEVATION_TYPE * lpType
)
{
    HANDLE tokenHandle = NULL, processHandle = ProcessHandle;
    NTSTATUS ntStatus;
    ULONG returnedLength = 0;
    TOKEN_ELEVATION_TYPE tokenType = TokenElevationTypeDefault;

    if (ProcessHandle == NULL) {
        processHandle = GetCurrentProcess();
    }

    ntStatus = NtOpenProcessToken(processHandle, TOKEN_QUERY, &tokenHandle);
    if (NT_SUCCESS(ntStatus)) {

        ntStatus = NtQueryInformationToken(
            tokenHandle,
            TokenElevationType,
            &tokenType,
            sizeof(TOKEN_ELEVATION_TYPE),
            &returnedLength);

        NtClose(tokenHandle);
    }

    if (lpType)
        *lpType = tokenType;

    return (NT_SUCCESS(ntStatus));
}

/*
* ntsupIsProcessElevated
*
* Purpose:
*
* Returns process elevation state.
*
*/
NTSTATUS NTAPI ntsupIsProcessElevated(
    _In_ ULONG ProcessId,
    _Out_ PBOOL Elevated)
{
    NTSTATUS ntStatus;
    ULONG returnedLength;
    HANDLE processHandle = NULL, tokenHandle = NULL;
    TOKEN_ELEVATION tokenInfo;

    if (Elevated)*Elevated = FALSE;

    ntStatus = ntsupOpenProcess(
        UlongToHandle(ProcessId),
        MAXIMUM_ALLOWED,
        &processHandle);

    if (NT_SUCCESS(ntStatus)) {

        ntStatus = NtOpenProcessToken(processHandle, TOKEN_QUERY, &tokenHandle);
        if (NT_SUCCESS(ntStatus)) {

            tokenInfo.TokenIsElevated = 0;
            ntStatus = NtQueryInformationToken(
                tokenHandle,
                TokenElevation,
                &tokenInfo,
                sizeof(TOKEN_ELEVATION),
                &returnedLength);

            if (NT_SUCCESS(ntStatus)) {

                if (Elevated)
                    *Elevated = (tokenInfo.TokenIsElevated > 0);

            }

            NtClose(tokenHandle);
        }
        NtClose(processHandle);
    }

    return ntStatus;
}

/*
* ntsupPurgeSystemCache
*
* Purpose:
*
* Flush file cache and memory standby list.
*
*/
VOID NTAPI ntsupPurgeSystemCache(
    VOID
)
{
    ULONG returnLength;
    NTSTATUS ntStatus;
    HANDLE tokenHandle;
    SYSTEM_FILECACHE_INFORMATION sfc;
    SYSTEM_MEMORY_LIST_COMMAND smlc;

    TOKEN_PRIVILEGES newState;
    TOKEN_PRIVILEGES oldStateIncreaseQuota;
    TOKEN_PRIVILEGES oldStateSingleProcess;

    BOOLEAN restoreIncreaseQuota = FALSE;
    BOOLEAN restoreSingleProcess = FALSE;

    ntStatus = NtOpenProcessToken(
        NtCurrentProcess(),
        TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
        &tokenHandle);

    if (!NT_SUCCESS(ntStatus))
        return;

    newState.PrivilegeCount = 1;
    newState.Privileges[0].Luid = RtlConvertUlongToLuid(SE_INCREASE_QUOTA_PRIVILEGE);
    newState.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    //
    // Adjust a new privilege SE_INCREASE_QUOTA_PRIVILEGE and remember previous state.
    //
    returnLength = 0;
    ntStatus = NtAdjustPrivilegesToken(
        tokenHandle,
        FALSE,
        &newState,
        sizeof(oldStateIncreaseQuota),
        &oldStateIncreaseQuota,
        &returnLength);

    if (NT_SUCCESS(ntStatus)) {
        restoreIncreaseQuota = TRUE;
        RtlSecureZeroMemory(&sfc, sizeof(SYSTEM_FILECACHE_INFORMATION));
        sfc.MaximumWorkingSet = (SIZE_T)-1;
        sfc.MinimumWorkingSet = (SIZE_T)-1;
        NtSetSystemInformation(SystemFileCacheInformation, (PVOID)&sfc, sizeof(sfc));
    }

    newState.Privileges[0].Luid = RtlConvertUlongToLuid(SE_PROF_SINGLE_PROCESS_PRIVILEGE);
    newState.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    //
    // Adjust a new privilege SE_PROF_SINGLE_PROCESS_PRIVILEGE and remember previous state.
    //
    returnLength = 0;
    ntStatus = NtAdjustPrivilegesToken(
        tokenHandle,
        FALSE,
        &newState,
        sizeof(oldStateSingleProcess),
        &oldStateSingleProcess,
        &returnLength);

    if (NT_SUCCESS(ntStatus)) {
        restoreSingleProcess = TRUE;
        smlc = MemoryPurgeStandbyList;
        NtSetSystemInformation(SystemMemoryListInformation, (PVOID)&smlc, sizeof(smlc));
    }

    //
    // Restore original state of privileges.
    //
    if (restoreSingleProcess) {
        NtAdjustPrivilegesToken(
            tokenHandle,
            FALSE,
            &oldStateSingleProcess,
            0,
            NULL,
            &returnLength);
    }

    if (restoreIncreaseQuota) {
        NtAdjustPrivilegesToken(
            tokenHandle,
            FALSE,
            &oldStateIncreaseQuota,
            0,
            NULL,
            &returnLength);
    }

    NtClose(tokenHandle);
}

/*
* ntsupGetSystemRoot
*
* Purpose:
*
* Return system root directory silo session aware.
*
*/
PWSTR NTAPI ntsupGetSystemRoot(
    VOID
)
{
    PEB* peb = NtCurrentPeb();

    if (peb->SharedData && peb->SharedData->ServiceSessionId)
        return peb->SharedData->NtSystemRoot;
    else
        return USER_SHARED_DATA->NtSystemRoot;
}

/*
* ntsupGetProcessDebugObject
*
* Purpose:
*
* Reference process debug object.
*
*/
NTSTATUS NTAPI ntsupGetProcessDebugObject(
    _In_ HANDLE ProcessHandle,
    _Out_ PHANDLE DebugObjectHandle
)
{
    return NtQueryInformationProcess(
        ProcessHandle,
        ProcessDebugObjectHandle,
        DebugObjectHandle,
        sizeof(HANDLE),
        NULL);
}

/*
* ntsupQueryResourceData
*
* Purpose:
*
* Load resource by given id (win32 FindResource, SizeofResource, LockResource).
*
*/
PBYTE NTAPI ntsupQueryResourceData(
    _In_ ULONG_PTR ResourceId,
    _In_ PVOID DllHandle,
    _In_ PULONG DataSize
)
{
    NTSTATUS                   ntStatus;
    ULONG_PTR                  idPath[3];
    IMAGE_RESOURCE_DATA_ENTRY* dataEntry;
    PBYTE                      dataPtr = NULL;
    ULONG                      dataSize = 0;

    if (DataSize) {
        *DataSize = 0;
    }

    if (DllHandle != NULL) {

        idPath[0] = (ULONG_PTR)RT_RCDATA; //type
        idPath[1] = ResourceId;           //id
        idPath[2] = 0;                    //lang

        ntStatus = LdrFindResource_U(DllHandle, (ULONG_PTR*)&idPath, 3, &dataEntry);
        if (NT_SUCCESS(ntStatus)) {
            ntStatus = LdrAccessResource(DllHandle, dataEntry, (PVOID*)&dataPtr, &dataSize);
            if (NT_SUCCESS(ntStatus)) {
                if (DataSize) {
                    *DataSize = dataSize;
                }
            }
        }
    }
    return dataPtr;
}

/*
* ntsupEnableWow64Redirection
*
* Purpose:
*
* Enable/Disable Wow64 redirection.
*
*/
NTSTATUS NTAPI ntsupEnableWow64Redirection(
    _In_ BOOLEAN bEnable
)
{
    PVOID OldValue = NULL, Value;

    Value = IntToPtr(bEnable);
    return RtlWow64EnableFsRedirectionEx(Value, &OldValue);
}

/*
* ntsupDetectObjectCallback
*
* Purpose:
*
* Comparer callback routine used in objects enumeration.
*
*/
NTSTATUS NTAPI ntsupDetectObjectCallback(
    _In_ POBJECT_DIRECTORY_INFORMATION Entry,
    _In_ PVOID CallbackParam
)
{
    POBJSCANPARAM Param = (POBJSCANPARAM)CallbackParam;

    if (Entry == NULL) {
        return STATUS_INVALID_PARAMETER_1;
    }

    if (CallbackParam == NULL) {
        return STATUS_INVALID_PARAMETER_2;
    }

    if (Param->Buffer == NULL || Param->BufferSize == 0) {
        return STATUS_MEMORY_NOT_ALLOCATED;
    }

    if (Entry->Name.Buffer) {
        if (ntsupStrCmpIW(Entry->Name.Buffer, Param->Buffer) == 0) {
            return STATUS_SUCCESS;
        }
    }
    return STATUS_UNSUCCESSFUL;
}

/*
* ntsupEnumSystemObjects
*
* Purpose:
*
* Lookup object by name in given directory.
*
*/
NTSTATUS NTAPI ntsupEnumSystemObjects(
    _In_opt_ LPCWSTR RootDirectory,
    _In_opt_ HANDLE RootDirectoryHandle,
    _In_ PENUMOBJECTSCALLBACK CallbackProc,
    _In_opt_ PVOID CallbackParam
)
{
    BOOLEAN             mustCloseDirectory = FALSE;
    ULONG               ctx, rlen;
    HANDLE              directoryHandle = NULL;
    NTSTATUS            status;
    NTSTATUS            callbackStatus;
    OBJECT_ATTRIBUTES   objectAttributes;
    UNICODE_STRING      usRootDirectory;

    POBJECT_DIRECTORY_INFORMATION    objinf;

    if (CallbackProc == NULL) {
        return STATUS_INVALID_PARAMETER_4;
    }

    status = STATUS_UNSUCCESSFUL;

    // We can use root directory.
    if (RootDirectory != NULL) {
        RtlInitEmptyUnicodeString(&usRootDirectory, NULL, 0);
        RtlInitUnicodeString(&usRootDirectory, RootDirectory);
        InitializeObjectAttributes(&objectAttributes, &usRootDirectory, OBJ_CASE_INSENSITIVE, NULL, NULL);
        status = NtOpenDirectoryObject(&directoryHandle, DIRECTORY_QUERY, &objectAttributes);
        if (!NT_SUCCESS(status)) {
            return status;
        }
        mustCloseDirectory = TRUE;
    }
    else {
        if (RootDirectoryHandle == NULL) {
            return STATUS_INVALID_PARAMETER_2;
        }
        directoryHandle = RootDirectoryHandle;
    }

    // Enumerate objects in directory.
    ctx = 0;
    do {

        rlen = 0;
        status = NtQueryDirectoryObject(directoryHandle, NULL, 0, TRUE, FALSE, &ctx, &rlen);
        if (status != STATUS_BUFFER_TOO_SMALL)
            break;

        objinf = (POBJECT_DIRECTORY_INFORMATION)ntsupHeapAlloc(rlen);
        if (objinf == NULL)
            break;

        status = NtQueryDirectoryObject(directoryHandle, objinf, rlen, TRUE, FALSE, &ctx, &rlen);
        if (!NT_SUCCESS(status)) {
            ntsupHeapFree(objinf);
            break;
        }

        callbackStatus = CallbackProc(objinf, CallbackParam);

        ntsupHeapFree(objinf);

        if (NT_SUCCESS(callbackStatus)) {
            status = STATUS_SUCCESS;
            break;
        }

    } while (TRUE);

    if (mustCloseDirectory && directoryHandle != NULL) {
        NtClose(directoryHandle);
    }

    return status;
}

/*
* ntsupIsObjectExists
*
* Purpose:
*
* Return TRUE if the given object exists, FALSE otherwise.
*
*/
BOOLEAN NTAPI ntsupIsObjectExists(
    _In_ LPCWSTR RootDirectory,
    _In_ LPCWSTR ObjectName
)
{
    OBJSCANPARAM Param;

    Param.Buffer = ObjectName;
    Param.BufferSize = (ULONG)ntsupStrLen(ObjectName);

    return NT_SUCCESS(ntsupEnumSystemObjects(RootDirectory, NULL, ntsupDetectObjectCallback, &Param));
}

/*
* ntsupUserIsFullAdmin
*
* Purpose:
*
* Tests if the current user is admin with full access token.
*
*/
BOOLEAN NTAPI ntsupUserIsFullAdmin(
    VOID
)
{
    BOOLEAN  bResult = FALSE;
    HANDLE   hToken = NULL;
    NTSTATUS status;
    DWORD    i, Attributes;
    ULONG    ReturnLength = 0;

    PTOKEN_GROUPS pTkGroups;

    SID_IDENTIFIER_AUTHORITY NtAuthority = SECURITY_NT_AUTHORITY;
    PSID AdministratorsGroup = NULL;

    hToken = ntsupGetCurrentProcessToken();
    if (hToken) {
        if (NT_SUCCESS(RtlAllocateAndInitializeSid(
            &NtAuthority,
            2,
            SECURITY_BUILTIN_DOMAIN_RID,
            DOMAIN_ALIAS_RID_ADMINS,
            0, 0, 0, 0, 0, 0,
            &AdministratorsGroup)))
        {
            status = ntsupQueryTokenInformation(hToken,
                TokenGroups,
                &pTkGroups,
                &ReturnLength,
                (PNTSUPMEMALLOC)ntsupHeapAlloc,
                (PNTSUPMEMFREE)ntsupHeapFree);

            if (NT_SUCCESS(status)) {

                for (i = 0; i < pTkGroups->GroupCount; i++) {

                    Attributes = pTkGroups->Groups[i].Attributes;

                    if (RtlEqualSid(AdministratorsGroup, pTkGroups->Groups[i].Sid))
                        if (
                            (Attributes & SE_GROUP_ENABLED) &&
                            (!(Attributes & SE_GROUP_USE_FOR_DENY_ONLY))
                            )
                        {
                            bResult = TRUE;
                            break;
                        }

                }

                ntsupHeapFree(pTkGroups);
            }
            RtlFreeSid(AdministratorsGroup);
        }

        NtClose(hToken);
    }
    return bResult;
}

/*
* ntsupDuplicateUnicodeString
*
* Purpose:
*
* Duplicates a given UNICODE_STRING.
*
* Allocated memory must be freed by called with supHeapFree.
*
*/
NTSTATUS NTAPI ntsupDuplicateUnicodeString(
    _In_ PCUNICODE_STRING SourceString,
    _Out_ PUNICODE_STRING DestinationString
)
{
    NTSTATUS ntStatus;
    PWSTR buffer;
    USHORT maximumLength;
    USHORT length;

    if (SourceString == NULL || DestinationString == NULL)
        return STATUS_INVALID_PARAMETER;

    DestinationString->Buffer = NULL;
    DestinationString->Length = 0;
    DestinationString->MaximumLength = 0;

    length = SourceString->Length;
    maximumLength = SourceString->MaximumLength;

    if (length > maximumLength)
        return STATUS_INVALID_PARAMETER;

    if (maximumLength == 0) {
        if (length != 0 || SourceString->Buffer != NULL)
            return STATUS_INVALID_PARAMETER;

        return STATUS_SUCCESS;
    }

    if (SourceString->Buffer == NULL)
        return STATUS_INVALID_PARAMETER;

    buffer = (PWSTR)ntsupHeapAlloc(maximumLength);
    if (buffer == NULL)
        return STATUS_INSUFFICIENT_RESOURCES;

    if (length != 0) {
        RtlCopyMemory(buffer, SourceString->Buffer, length);
    }

    DestinationString->Buffer = buffer;
    DestinationString->Length = length;
    DestinationString->MaximumLength = maximumLength;

    ntStatus = STATUS_SUCCESS;
    return ntStatus;
}

/*
* ntsupDuplicateAnsiString
*
* Purpose:
*
* Duplicates a given ANSI_STRING.
*
* Allocated memory must be freed by called with supHeapFree.
*
*/
NTSTATUS NTAPI ntsupDuplicateAnsiString(
    _In_ PCANSI_STRING SourceString,
    _Out_ PANSI_STRING DestinationString
)
{
    NTSTATUS ntStatus;
    PCHAR buffer;
    USHORT maximumLength;
    USHORT length;

    if (SourceString == NULL || DestinationString == NULL)
        return STATUS_INVALID_PARAMETER;

    DestinationString->Buffer = NULL;
    DestinationString->Length = 0;
    DestinationString->MaximumLength = 0;

    length = SourceString->Length;
    maximumLength = SourceString->MaximumLength;

    if (length > maximumLength)
        return STATUS_INVALID_PARAMETER;

    if (maximumLength == 0) {
        if (length != 0 || SourceString->Buffer != NULL)
            return STATUS_INVALID_PARAMETER;

        return STATUS_SUCCESS;
    }

    if (SourceString->Buffer == NULL)
        return STATUS_INVALID_PARAMETER;

    buffer = (PCHAR)ntsupHeapAlloc(maximumLength);
    if (buffer == NULL)
        return STATUS_INSUFFICIENT_RESOURCES;

    if (length != 0) {
        RtlCopyMemory(buffer, SourceString->Buffer, length);
    }

    DestinationString->Buffer = buffer;
    DestinationString->Length = length;
    DestinationString->MaximumLength = maximumLength;

    ntStatus = STATUS_SUCCESS;
    return ntStatus;
}

/*
* ntsupQueryProcessCommandLine
*
* Purpose:
*
* Reads command line from PEB of the target process.
*
* Allocated string must be freed by caller with RtlFreeUnicodeString.
*
*/
NTSTATUS NTAPI ntsupQueryProcessCommandLine(
    _In_ HANDLE ProcessHandle,
    _Out_ PUNICODE_STRING CommandLine,
    _In_ PNTSUPMEMALLOC AllocMem,
    _In_ PNTSUPMEMFREE FreeMem
)
{
    PVOID       buffer = NULL;
    ULONG       bufferSize = PAGE_SIZE;
    NTSTATUS    ntStatus;
    ULONG       returnedLength = 0;

    if (CommandLine == NULL || AllocMem == NULL || FreeMem == NULL)
        return STATUS_INVALID_PARAMETER;

    CommandLine->Buffer = NULL;
    CommandLine->Length = 0;
    CommandLine->MaximumLength = 0;

    buffer = AllocMem((SIZE_T)bufferSize);
    if (buffer == NULL)
        return STATUS_INSUFFICIENT_RESOURCES;

    while ((ntStatus = NtQueryInformationProcess(
        ProcessHandle,
        ProcessCommandLineInformation,
        buffer,
        bufferSize,
        &returnedLength)) == STATUS_INFO_LENGTH_MISMATCH)
    {
        FreeMem(buffer);
        buffer = NULL;

        if (returnedLength <= bufferSize || returnedLength > MAX_NTSUP_BUFFER_SIZE)
            return STATUS_UNSUCCESSFUL;

        bufferSize = returnedLength;

        buffer = AllocMem((SIZE_T)bufferSize);
        if (buffer == NULL)
            return STATUS_INSUFFICIENT_RESOURCES;
    }

    if (!NT_SUCCESS(ntStatus)) {
        if (buffer != NULL)
            FreeMem(buffer);
        return ntStatus;
    }

    if (((PUNICODE_STRING)buffer)->Length > ((PUNICODE_STRING)buffer)->MaximumLength ||
        ((PUNICODE_STRING)buffer)->Buffer == NULL)
    {
        FreeMem(buffer);
        return STATUS_INVALID_BUFFER_SIZE;
    }

    ntStatus = ntsupDuplicateUnicodeString((PUNICODE_STRING)buffer, CommandLine);

    FreeMem(buffer);

    return ntStatus;
}

/*
* ntsupHashImageSections
*
* Purpose:
*
* Produce a SHA-256 hash for a PE image mapping in memory (either a raw
* file mapping or a loaded module) by hashing the PE headers plus every
* executable section.
*
*/
NTSTATUS NTAPI ntsupHashImageSections(
    _In_ PVOID ImageBase,
    _In_ SIZE_T ImageSize,          // Size of image mapping
    _Out_writes_bytes_(HashBufferSize) PBYTE HashBuffer,
    _In_ SIZE_T HashBufferSize,
    _In_ NTSUP_IMAGE_TYPE ImageType
)
{
    BOOL anySectionHashed;
    PIMAGE_NT_HEADERS ntHeaders;
    PIMAGE_SECTION_HEADER sectionHeader;
    ULONG numberOfSections, i;
    ULONG_PTR baseAddress = (ULONG_PTR)ImageBase;
    NTSUP_SHA256_CTX ctx;
    ULONG_PTR sectionStart, headersEnd;
    SIZE_T toHash, sizeOfHeaders, maxVirtualSize, maxRawSize, maxSafeSize;

    //
    // Validate parameters.
    //
    if (ImageBase == NULL || HashBuffer == NULL)
        return STATUS_INVALID_PARAMETER;

    if (HashBufferSize < NTSUPHASH_SHA256_SIZE)
        return STATUS_BUFFER_TOO_SMALL;

    if (ImageSize == 0)
        return STATUS_INVALID_PARAMETER;

    //
    // Get NT headers with boundary check.
    //
    if (!NT_SUCCESS(RtlImageNtHeaderEx(0,
        ImageBase,
        ImageSize,
        (PIMAGE_NT_HEADERS*)&ntHeaders)) || ntHeaders == NULL)
    {
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    if (ntHeaders->OptionalHeader.SizeOfImage == 0)
        return STATUS_INVALID_IMAGE_FORMAT;

    //
    // Validate image size matches reported size.
    //
    if (ntHeaders->OptionalHeader.SizeOfImage > ImageSize &&
        ImageType == ImageTypeLoaded)
    {
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    numberOfSections = ntHeaders->FileHeader.NumberOfSections;

    //
    // Validate section headers are within image bounds.
    //
    if (numberOfSections == 0 ||
        numberOfSections > (MAXULONG_PTR / sizeof(IMAGE_SECTION_HEADER)))
    {
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    sectionHeader = IMAGE_FIRST_SECTION(ntHeaders);
    headersEnd = (ULONG_PTR)sectionHeader +
        (numberOfSections * sizeof(IMAGE_SECTION_HEADER));

    if (headersEnd < (ULONG_PTR)sectionHeader ||
        headersEnd > baseAddress + ImageSize)
    {
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    ntsupSha256Init(&ctx);

    //
    // Hash PE headers first.
    //
    sizeOfHeaders = min(ntHeaders->OptionalHeader.SizeOfHeaders, ImageSize);
    if (sizeOfHeaders) {
        ntsupSha256Update(&ctx, (PUCHAR)ImageBase, sizeOfHeaders);
    }

    anySectionHashed = FALSE;

    //
    // Process each section.
    //
    for (i = 0; i < numberOfSections; i++, sectionHeader++) {
        // Only hash executable sections
        if ((sectionHeader->Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0)
            continue;

        //
        // Determine section location based on image type.
        //
        if (ImageType == ImageTypeLoaded) {
            //
            // For loaded modules: use virtual addresses.
            //
            if (sectionHeader->VirtualAddress == 0 ||
                sectionHeader->Misc.VirtualSize == 0) {
                continue;
            }

            //
            // Skip sections outside loaded image.
            //
            if (sectionHeader->VirtualAddress >= ntHeaders->OptionalHeader.SizeOfImage) {
                continue;
            }

            maxVirtualSize = ntHeaders->OptionalHeader.SizeOfImage - sectionHeader->VirtualAddress;
            toHash = min(sectionHeader->Misc.VirtualSize, maxVirtualSize);
            sectionStart = baseAddress + sectionHeader->VirtualAddress;
        }
        else {
            //
            // For raw files: use file offsets.
            //
            if (sectionHeader->PointerToRawData == 0 ||
                sectionHeader->SizeOfRawData == 0) {
                continue;
            }

            //
            // Skip sections outside file.
            //
            if (sectionHeader->PointerToRawData >= ImageSize) {
                continue;
            }

            maxRawSize = ImageSize - sectionHeader->PointerToRawData;
            toHash = min(sectionHeader->SizeOfRawData, maxRawSize);
            sectionStart = baseAddress + sectionHeader->PointerToRawData;
        }

        if (sectionStart < baseAddress ||
            sectionStart >= baseAddress + ImageSize)
        {
            continue;
        }

        maxSafeSize = (baseAddress + ImageSize) - sectionStart;
        if (toHash > maxSafeSize) {
            toHash = maxSafeSize;
        }

        ntsupSha256Update(&ctx, (PUCHAR)sectionStart, toHash);
        anySectionHashed = TRUE;
    }

    //
    // Return header-only hash if no executable sections found.
    //
    ntsupSha256Final(&ctx, HashBuffer);
    if (!anySectionHashed)
        return STATUS_NOT_FOUND;

    return STATUS_SUCCESS;
}

/*
* ntsupQueryProcessDebugInformation
*
* Purpose:
*
* Allocate process debug information buffer.
*
*/
PRTL_DEBUG_INFORMATION NTAPI ntsupQueryProcessDebugInformation(
    _In_ HANDLE ProcessId,
    _In_ ULONG Flags
)
{
    PRTL_DEBUG_INFORMATION debugBuffer;
    NTSTATUS ntStatus;

    debugBuffer = RtlCreateQueryDebugBuffer(0, FALSE);
    if (debugBuffer == NULL)
        return NULL;

    ntStatus = RtlQueryProcessDebugInformation(
        ProcessId,
        Flags,
        debugBuffer);

    if (!NT_SUCCESS(ntStatus)) {
        RtlDestroyQueryDebugBuffer(debugBuffer);
        return NULL;
    }

    return debugBuffer;
}

/*
* ntsupFreeProcessDebugInformation
*
* Purpose:
*
* Free process debug information buffer.
*
*/
VOID NTAPI ntsupFreeProcessDebugInformation(
    _In_opt_ PRTL_DEBUG_INFORMATION DebugInformation
)
{
    if (DebugInformation != NULL)
        RtlDestroyQueryDebugBuffer(DebugInformation);
}

#pragma warning(pop)
