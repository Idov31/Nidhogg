#pragma once
#include "pch.h"
#include "IoctlShared.h"

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS ExecuteScript(_In_ PDEVICE_OBJECT deviceObject, _In_reads_bytes_(sourceLength) const CHAR* source,
	_In_ ULONG sourceLength, _Out_writes_bytes_(outputSize) IoctlScriptResponse* response,
	_In_ ULONG outputSize, _Out_ ULONG* bytesWritten);

_IRQL_requires_(PASSIVE_LEVEL)
bool ScriptDeadlineExceeded();
