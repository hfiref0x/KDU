/*******************************************************************************
*
*  (C) COPYRIGHT AUTHORS, 2026
*
*  TITLE:       VBOX.H
*
*  VERSION:     1.51
*
*  DATE:        20 Dec 2026
*
*  Oracle VirtualBox VBoxDrv driver (pre-3.2 SUPR0 loader interface) header.
*
*  Ported from TDL 2.0.0.
*
* THIS CODE AND INFORMATION IS PROVIDED "AS IS" WITHOUT WARRANTY OF
* ANY KIND, EITHER EXPRESSED OR IMPLIED, INCLUDING BUT NOT LIMITED
* TO THE IMPLIED WARRANTIES OF MERCHANTABILITY AND/OR FITNESS FOR A
* PARTICULAR PURPOSE.
*
*******************************************************************************/

#pragma once

BOOL VBoxStartVulnerableDriver(
    _In_ KDU_CONTEXT* Context);

void VBoxStopVulnerableDriver(
    _In_ KDU_CONTEXT* Context);

BOOL VBoxMapDriver(
    _In_ PKDU_CONTEXT Context,
    _In_ PVOID ImageBase);

BOOL VBoxControlDSE(
    _In_ PKDU_CONTEXT Context,
    _In_ ULONG DSEValue,
    _In_ ULONG_PTR Address);

_Success_(return != FALSE)
BOOL WINAPI VBoxReadKernelVM(
    _In_ HANDLE DeviceHandle,
    _In_ ULONG_PTR Address,
    _Out_writes_bytes_(NumberOfBytes) PVOID Buffer,
    _In_ ULONG NumberOfBytes);

BOOL WINAPI VBoxWriteKernelVM(
    _In_ HANDLE DeviceHandle,
    _In_ ULONG_PTR Address,
    _In_reads_bytes_(NumberOfBytes) PVOID Buffer,
    _In_ ULONG NumberOfBytes);
