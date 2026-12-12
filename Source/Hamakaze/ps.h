/*******************************************************************************
*
*  (C) COPYRIGHT AUTHORS, 2018 - 2026
*
*  TITLE:       PS.H
*
*  VERSION:     1.51
*
*  DATE:        21 Nov 2026
*
*  Processes support prototypes and definitions.
*
* THIS CODE AND INFORMATION IS PROVIDED "AS IS" WITHOUT WARRANTY OF
* ANY KIND, EITHER EXPRESSED OR IMPLIED, INCLUDING BUT NOT LIMITED
* TO THE IMPLIED WARRANTIES OF MERCHANTABILITY AND/OR FITNESS FOR A
* PARTICULAR PURPOSE.
*
*******************************************************************************/

#pragma once

#define PsProtectionOffset_9600  0x67A
#define PsProtectionOffset_10240 0x6AA
#define PsProtectionOffset_10586 0x6B2
#define PsProtectionOffset_14393 0x6C2
#define PsProtectionOffset_15063 0x6CA //same for 16299, 17134, 17763
#define PsProtectionOffset_18362 0x6FA //same for 18363
#define PsProtectionOffset_19041 0x87A //same for 19042..19045
#define PsProtectionOffset_26100 0x5FA //same for 26100..26300 (24H2, 25H2, 26H2)

#define SectionSignatureLevelOffset_9600  0x679
#define SectionSignatureLevelOffset_10240 0x6A9
#define SectionSignatureLevelOffset_10586 0x6B1
#define SectionSignatureLevelOffset_14393 0x6C1
#define SectionSignatureLevelOffset_15063 0x6C9 //same for 16299, 17134, 17763
#define SectionSignatureLevelOffset_18362 0x6F9 //same for 18363
#define SectionSignatureLevelOffset_19041 0x879 //same for 19042..19045
#define SectionSignatureLevelOffset_26100 0x5F9 //same for 26100..26200 (24H2, 25H2)

//RS3..RS4
#define PsMitigationFlags1Offset_RS3   0x828
#define PsMitigationFlags2Offset_RS3   0x82c

#define PsMitigationFlags1Offset_RS5   0x820
#define PsMitigationFlags2Offset_RS5   0x824

// 1903..1909
#define PsMitigationFlags1Offset_18362 0x850
#define PsMitigationFlags2Offset_18362 0x854

// 2004..23H2
#define PsMitigationFlags1Offset_19041 0x9d0
#define PsMitigationFlags2Offset_19041 0x9d4

//24H2..25H2
#define PsMitigationFlags1Offset_26100 0x750
#define PsMitigationFlags2Offset_26100 0x754

#define PS_NO_MITIGATIONS    0x00000000
#define PS_MITIGATION_FLAGS1 0x00000001
#define PS_MITIGATION_FLAGS2 0x00000002

#define MAX_THREADS 0x400 // not opening and patching more than X threads

// credits to https://www.vergiliusproject.com/kernels/x64/windows-11/25h2/_EPROCESS
#define ObjectTableOffset_19041 0x570 // 2004, 20H2, ..., 23H2
#define ObjectTableOffset_26100 0x300 // 24H2, 25H2

// credits to https://www.vergiliusproject.com/kernels/x64/windows-11/25h2/_HANDLE_TABLE_ENTRY
#define HandleTableOffset_all 0x8 // XP..25H2

#define EPROCESS_TO_PROTECTION(Object, Offset) ((ULONG_PTR)(Object) + (Offset))
#define EPROCESS_TO_SECTION_SIGNATURE_LEVEL(Object, Offset) ((ULONG_PTR)(Object) + (Offset))
#define EPROCESS_TO_MITIGATIONFLAGS(Object, FlagsOffset) ((ULONG_PTR)(Object) + (FlagsOffset))

#define EPROCESS_TO_OBJECT_TABLE(Object, Offset) ((ULONG_PTR)(Object) + (Offset))
#define HANDLE_TABLE_OFFSET(Object, Offset) ((ULONG_PTR)(Object) + (Offset))

typedef struct _KDU_EPROCESS_OFFSETS {
    ULONG_PTR PsProtectionOffset;
    ULONG_PTR SectionSignatureLevel;
    ULONG_PTR MitigationFlags1Offset;
    ULONG_PTR MitigationFlags2Offset;
    ULONG_PTR ObjectTableOffset;
    ULONG_PTR HandleTableOffset;
} KDU_EPROCESS_OFFSETS, * PKDU_EPROCESS_OFFSETS;

BOOL KDUGetEprocessOffsets(
    _In_ ULONG NtBuildNumber,
    _Out_ PKDU_EPROCESS_OFFSETS Offsets);

BOOL KDUUnmitigateProcess(
    _In_ PKDU_CONTEXT Context,
    _In_ ULONG_PTR ProcessId,
    _In_ ULONG PsNewMitigation,
    _In_ INT TargetedFlags);

BOOL KDURunCommandPPL(
    _In_ PKDU_CONTEXT Context,
    _In_ LPWSTR CommandLine,
    _In_ BOOL HighestSigner);

BOOL KDUDumpProcessMemory(
    _In_ PKDU_CONTEXT Context,
    _In_ HANDLE ProcessId);

BOOL KDUControlProcessProtections(
    _In_ PKDU_CONTEXT Context,
    _In_ ULONG_PTR ProcessId,
    _In_ PROTECTION_INFO *ProtectionInfo);

BOOL KDUControlProcessMitigationFlags(
    _In_ PKDU_CONTEXT Context,
    _In_ ULONG_PTR ProcessId,
    _In_ ULONG PsMitigations,
    _In_ INT TargetedFlags);

BOOL KDURunCommandInheritee(
    _In_ PKDU_CONTEXT Context,
    _In_ LPWSTR CommandLine,
    _In_ ULONG_PTR TargetProcessId,
    _In_ BOOL OpenThreads,
    _In_ ULONG_PTR PPLLevel);
