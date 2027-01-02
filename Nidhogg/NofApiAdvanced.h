#pragma once
#include "NofApi.h"

#define NOF_ADVANCED_API_VERSION NIDHOGG_NOF_API_VERSION
#define NOF_ADVANCED_BINARY_LIMIT (64UL * 1024UL)

typedef NofApiHeader NofAdvancedHeader;
typedef struct _NofPatchModuleRequest {
	NofAdvancedHeader Header;
	ULONG Pid;
	WCHAR ModuleName[260];
	CHAR FunctionName[260];
	const UCHAR* Patch;
	ULONG PatchLength;
} NofPatchModuleRequest;
typedef struct _NofInjectShellcodeRequest {
	NofAdvancedHeader Header;
	ULONG Pid;
	ULONG Type;
	const UCHAR* Shellcode;
	ULONG ShellcodeLength;
} NofInjectShellcodeRequest;
typedef struct _NofInjectDllRequest {
	NofAdvancedHeader Header;
	ULONG Pid;
	ULONG Type;
	CHAR DllPath[260];
} NofInjectDllRequest;
typedef struct _NofHideRestoreModuleRequest {
	NofAdvancedHeader Header;
	ULONG Pid;
	ULONG Enabled;
	WCHAR ModuleName[260];
} NofHideRestoreModuleRequest;
typedef struct _NofHideUnhideDriverRequest {
	NofAdvancedHeader Header;
	ULONG Enabled;
	WCHAR DriverName[260];
} NofHideUnhideDriverRequest;
typedef struct _NofRemoveRestoreCallbackRequest {
	NofAdvancedHeader Header;
	ULONG Type;
	ULONG Remove;
	ULONG64 CallbackAddress;
} NofRemoveRestoreCallbackRequest;

#ifdef __cplusplus
extern "C" {
#endif
NIDHOGG_NOF_IMPORT NTSTATUS nidhogg$PatchModule(const NofPatchModuleRequest*);
NIDHOGG_NOF_IMPORT NTSTATUS nidhogg$InjectShellcode(const NofInjectShellcodeRequest*);
NIDHOGG_NOF_IMPORT NTSTATUS nidhogg$InjectDll(const NofInjectDllRequest*);
NIDHOGG_NOF_IMPORT NTSTATUS nidhogg$HideRestoreModule(const NofHideRestoreModuleRequest*);
NIDHOGG_NOF_IMPORT NTSTATUS nidhogg$HideUnhideDriver(const NofHideUnhideDriverRequest*);
NIDHOGG_NOF_IMPORT NTSTATUS nidhogg$RemoveRestoreCallback(const NofRemoveRestoreCallbackRequest*);
#ifdef __cplusplus
}
#endif

#ifndef NIDHOGG_NOF_PAYLOAD
NTSTATUS NofPatchModule(const NofPatchModuleRequest* source);
NTSTATUS NofInjectShellcode(const NofInjectShellcodeRequest* source);
NTSTATUS NofInjectDll(const NofInjectDllRequest* source);
NTSTATUS NofHideRestoreModule(const NofHideRestoreModuleRequest* source);
NTSTATUS NofHideUnhideDriver(const NofHideUnhideDriverRequest* source);
NTSTATUS NofRemoveRestoreCallback(const NofRemoveRestoreCallbackRequest* source);
PVOID ResolveNidhoggNofAdvancedImport(_In_z_ const CHAR* name);
#endif
