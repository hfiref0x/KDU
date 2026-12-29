/*******************************************************************************
*
*  (C) COPYRIGHT AUTHORS, 2022 - 2026
*
*  TITLE:       KDUIPC.H
*
*  VERSION:     1.20
*
*  DATE:        10 Feb 2022
*
*  Inter-process communication contract shared between Hamakaze (LPC server)
*  and Taigei (LPC client).
*
*  Depends on:    Windows.h
*                 NtStatus.h
*                 Shared/ntos/ntos.h (PORT_MESSAGE64)
*
* THIS CODE AND INFORMATION IS PROVIDED "AS IS" WITHOUT WARRANTY OF
* ANY KIND, EITHER EXPRESSED OR IMPLIED, INCLUDING BUT NOT LIMITED
* TO THE IMPLIED WARRANTIES OF MERCHANTABILITY AND/OR FITNESS FOR A
* PARTICULAR PURPOSE.
*
*******************************************************************************/

#pragma once

#include "ntos/ntos.h"

#define KDU_PORT_NAME L"\\KduPort"

typedef struct _KDU_LPC_MESSAGE {
    PORT_MESSAGE64 Header;
    BYTE Data[128];
} KDU_LPC_MESSAGE, * PKDU_LPC_MESSAGE;

typedef struct _KDU_MSG {
    ULONG Function;
    NTSTATUS Status;
    ULONG64 Data;
    ULONG64 ReturnedLength;
} KDU_MSG, * PKDU_MSG;

#define IPC_GET_HANDLE 0x1337
#define IPC_MAX_RETRY_COUNT 150
