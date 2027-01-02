#pragma once
#include "pch.h"
#include "NidhoggCommon.h"
#include "IrpHandlers.h"

constexpr wchar_t FILE_FILTER_ALTITUDE[] = L"403120";
constexpr WCHAR WDF_DRIVER_NAME[] = L"\\Driver\\WdFilter";
constexpr wchar_t FILE_FILTER_INSTANCE_NAME[] = L"Nidhogg Instance";

struct NidhoggPortConnection {
	PFLT_PORT Port;
	KMUTEX Lock;
	UCHAR* Payload;
	ULONG Capacity;
	ULONG TotalPayloadLength;
	ULONG TotalOutputCapacity;
	ULONG InputLength;
	ULONG OutputLength;
	ULONG CommandCode;
	ULONG TransferId;
	ULONG NextOffset;
	ULONG ResultLength;
	NTSTATUS ResultStatus;
	bool Executed;
};

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS InitializeNidhoggFilter(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath);

_IRQL_requires_(PASSIVE_LEVEL)
void StopNidhoggFilter();

_IRQL_requires_same_
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS NidhoggFilterUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags);

_IRQL_requires_same_
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS NidhoggInstanceSetup(_In_ PCFLT_RELATED_OBJECTS FltObjects,
	_In_ FLT_INSTANCE_SETUP_FLAGS Flags, _In_ DEVICE_TYPE VolumeDeviceType,
	_In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType);

_IRQL_requires_same_
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS SetFilterRegistryKey(_In_ PUNICODE_STRING RegistryPath);

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS StartNidhoggPort();

_IRQL_requires_(PASSIVE_LEVEL)
void StopNidhoggPort();

NTSTATUS NidhoggPortConnect(_In_ PFLT_PORT ClientPort, _In_opt_ PVOID ServerPortCookie,
	_In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext, _In_ ULONG SizeOfContext,
	_Outptr_ PVOID* ConnectionCookie);

void NidhoggPortDisconnect(_In_opt_ PVOID ConnectionCookie);

NTSTATUS NidhoggPortMessage(_In_opt_ PVOID PortCookie, _In_reads_bytes_opt_(InputBufferLength) PVOID InputBuffer,
	_In_ ULONG InputBufferLength, _Out_writes_bytes_to_opt_(OutputBufferLength, *ReturnOutputBufferLength) PVOID OutputBuffer,
	_In_ ULONG OutputBufferLength, _Out_ PULONG ReturnOutputBufferLength);

NTSTATUS NidhoggPortTransferMessage(NidhoggPortConnection* connection, const NidhoggPortRequest& request,
	PVOID inputBuffer, ULONG inputBufferLength, PVOID outputBuffer, ULONG outputBufferLength,
	PULONG returnOutputBufferLength);

