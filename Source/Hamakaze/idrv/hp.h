/*******************************************************************************
*
*  (C) COPYRIGHT AUTHORS, 2023 - 2026
*
*  TITLE:       HP.H
*
*  VERSION:     1.50
*
*  DATE:        24 Sep 2026
*
*  Hewlett Packard drivers interface header.
*
* THIS CODE AND INFORMATION IS PROVIDED "AS IS" WITHOUT WARRANTY OF
* ANY KIND, EITHER EXPRESSED OR IMPLIED, INCLUDING BUT NOT LIMITED
* TO THE IMPLIED WARRANTIES OF MERCHANTABILITY AND/OR FITNESS FOR A
* PARTICULAR PURPOSE.
*
*******************************************************************************/

#pragma once

//
// Hewlett Packard interface for ETDi Service Driver.
//

#define HP_DEVICE_TYPE        (DWORD)0x8000

#define HP_READ_VMEM  (DWORD)0x80F
#define HP_WRITE_VMEM (DWORD)0x80E 

#define IOCTL_HP_READ_VMEM        \
    CTL_CODE(HP_DEVICE_TYPE, HP_READ_VMEM, METHOD_BUFFERED, FILE_READ_ACCESS) //0x8000603C

#define IOCTL_HP_WRITE_VMEM       \
    CTL_CODE(HP_DEVICE_TYPE, HP_WRITE_VMEM, METHOD_BUFFERED, FILE_WRITE_ACCESS) //0x80006038

typedef enum _HP_VALUE_GRANULARITY {
    HpByte = 1,
    HpWord = 2,
    HpDword = 4
} HP_VALUE_GRANULARITY;

typedef struct _HP_VMEM_REQUEST { //sizeof 32
    HP_VALUE_GRANULARITY Granularity;
    ULONG Spare0;
    ULONG_PTR Unused0;
    ULONG_PTR Source;
    union {
        union {
            BYTE vtByte;
            WORD vtWord;
            DWORD vtDword;
        } ValueByType;
        DWORD Value;
    } InputOutput;
    ULONG Spare1;
} HP_VMEM_REQUEST, * PHP_VMEM_REQUEST;

_Success_(return != FALSE)
BOOL WINAPI HpEtdReadVirtualMemory(
    _In_ HANDLE DeviceHandle,
    _In_ ULONG_PTR VirtualAddress,
    _Out_writes_bytes_(NumberOfBytes) PVOID Buffer,
    _In_ ULONG NumberOfBytes);

_Success_(return != FALSE)
BOOL WINAPI HpEtdWriteVirtualMemory(
    _In_ HANDLE DeviceHandle,
    _In_ ULONG_PTR VirtualAddress,
    _In_reads_bytes_(NumberOfBytes) PVOID Buffer,
    _In_ ULONG NumberOfBytes);

//
// Hewlett Packard interface for WKS tools driver.
//
#pragma pack(push, 1)
typedef struct _HPWKS_MAP_INPUT {
    PHYSICAL_ADDRESS PhysicalAddress;
    ULONG NumberOfBytes;
} HPWKS_MAP_INPUT, * PHPWKS_MAP_INPUT;      //sizeof 12, driver requires InputLength == 12
#pragma pack(pop)

typedef struct _HPWKS_MAP_OUTPUT {
    PVOID KernelAddress;    //MmMapIoSpace(MmNonCached) VA
    PVOID UserAddress;      //user-mode VA, MmMapLockedPagesSpecifyCache(UserMode)
    PVOID Mdl;              //MDL backing KernelAddress, opaque
    ULONG_PTR NumberOfBytes;
} HPWKS_MAP_OUTPUT, * PHPWKS_MAP_OUTPUT;    //sizeof 32

#define HP_WKS_DEVICE_TYPE      (DWORD)0x9C40

#define HP_WKS_READ_VMEM  (DWORD)0x843
#define HP_WKS_WRITE_VMEM (DWORD)0x844
#define HP_WKS_MAP_VMEM   (DWORD)0x841
#define HP_WKS_UNMAP_VMEM (DWORD)0x842

#define IOCTL_HP_WKS_READ_VMEM        \
    CTL_CODE(HP_WKS_DEVICE_TYPE, HP_WKS_READ_VMEM, METHOD_BUFFERED, FILE_READ_ACCESS) //0x9C40610C, do not use that buggy shit

#define IOCTL_HP_WKS_WRITE_VMEM       \
    CTL_CODE(HP_WKS_DEVICE_TYPE, HP_WKS_WRITE_VMEM, METHOD_BUFFERED, FILE_WRITE_ACCESS) //0x9C40A110, do not use that buggy shit

#define IOCTL_HP_WKS_MAP_VMEM         \
    CTL_CODE(HP_WKS_DEVICE_TYPE, HP_WKS_MAP_VMEM, METHOD_BUFFERED, FILE_READ_ACCESS) //0x9C406104

#define IOCTL_HP_WKS_UNMAP_VMEM       \
    CTL_CODE(HP_WKS_DEVICE_TYPE, HP_WKS_UNMAP_VMEM, METHOD_BUFFERED, FILE_WRITE_ACCESS) //0x9C40A108

_Success_(return != FALSE)
BOOL HpWksReadPhysicalMemory(
    _In_ HANDLE DeviceHandle,
    _In_ ULONG_PTR PhysicalAddress,
    _Out_writes_bytes_(NumberOfBytes) PVOID Buffer,
    _In_ ULONG NumberOfBytes);

_Success_(return != FALSE)
BOOL HpWksWritePhysicalMemory(
    _In_ HANDLE DeviceHandle,
    _In_ ULONG_PTR PhysicalAddress,
    _In_reads_bytes_(NumberOfBytes) PVOID Buffer,
    _In_ ULONG NumberOfBytes);

BOOL WINAPI HpWksVirtualToPhysical(
    _In_ HANDLE DeviceHandle,
    _In_ ULONG_PTR VirtualAddress,
    _Out_ ULONG_PTR * PhysicalAddress);

BOOL WINAPI HpWksReadKernelVirtualMemory(
    _In_ HANDLE DeviceHandle,
    _In_ ULONG_PTR Address,
    _In_ PVOID Buffer,
    _In_ ULONG NumberOfBytes);

BOOL WINAPI HpWksWriteKernelVirtualMemory(
    _In_ HANDLE DeviceHandle,
    _In_ ULONG_PTR Address,
    _In_ PVOID Buffer,
    _In_ ULONG NumberOfBytes);
