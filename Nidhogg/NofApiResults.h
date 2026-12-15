#pragma once
#include "NofApi.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct _NofApiIdList {
	NofApiHeader Header;
	ULONG Type;
	ULONG Capacity;
	ULONG Required;
	ULONG* Items;
} NofApiIdList;

typedef struct _NofApiFileEntry { WCHAR Path[260]; } NofApiFileEntry;
typedef struct _NofApiFileList {
	NofApiHeader Header;
	ULONG Type;
	ULONG Capacity;
	ULONG Required;
	NofApiFileEntry* Items;
} NofApiFileList;

typedef struct _NofApiRegistryEntry {
	ULONG Type;
	WCHAR KeyPath[255];
	WCHAR ValueName[260];
} NofApiRegistryEntry;
typedef struct _NofApiRegistryList {
	NofApiHeader Header;
	ULONG Type;
	ULONG Capacity;
	ULONG Required;
	NofApiRegistryEntry* Items;
} NofApiRegistryList;

typedef struct _NofApiObCallbackEntry {
	ULONGLONG PreOperation;
	ULONGLONG PostOperation;
	CHAR DriverName[256];
} NofApiObCallbackEntry;
typedef struct _NofApiPsRoutineEntry {
	ULONGLONG CallbackAddress;
	CHAR DriverName[256];
} NofApiPsRoutineEntry;
typedef struct _NofApiCmCallbackEntry {
	ULONGLONG CallbackAddress;
	ULONGLONG Context;
	CHAR DriverName[256];
} NofApiCmCallbackEntry;
typedef struct _NofApiObCallbackList {
	NofApiHeader Header;
	ULONG Type;
	ULONG Capacity;
	ULONG Required;
	NofApiObCallbackEntry* Items;
} NofApiObCallbackList;
typedef struct _NofApiPsRoutineList {
	NofApiHeader Header;
	ULONG Type;
	ULONG Capacity;
	ULONG Required;
	NofApiPsRoutineEntry* Items;
} NofApiPsRoutineList;
typedef struct _NofApiCmCallbackList {
	NofApiHeader Header;
	ULONG Type;
	ULONG Capacity;
	ULONG Required;
	NofApiCmCallbackEntry* Items;
} NofApiCmCallbackList;

typedef struct _NofApiPortEntry { USHORT Port; UCHAR Remote; } NofApiPortEntry;
typedef struct _NofApiPortList {
	NofApiHeader Header;
	ULONG Type;
	ULONG Capacity;
	ULONG Required;
	NofApiPortEntry* Items;
} NofApiPortList;

typedef struct _NofApiDisabledCallbackEntry { ULONG Type; ULONGLONG CallbackAddress; } NofApiDisabledCallbackEntry;
typedef struct _NofApiDisabledCallbackList {
	NofApiHeader Header;
	ULONG Capacity;
	ULONG Required;
	NofApiDisabledCallbackEntry* Items;
} NofApiDisabledCallbackList;

typedef struct _NofApiCredentialEntry {
	ULONG UsernameOffset;
	ULONG UsernameSize;
	ULONG DomainOffset;
	ULONG DomainSize;
	ULONG EncryptedHashOffset;
	ULONG EncryptedHashSize;
} NofApiCredentialEntry;
typedef struct _NofApiCredentialBlob {
	ULONG Version;
	ULONG Count;
	ULONG DesKeyOffset;
	ULONG DesKeySize;
	ULONG IvOffset;
	ULONG IvSize;
	NofApiCredentialEntry Credentials[1];
} NofApiCredentialBlob;
typedef struct _NofApiCredentialResult {
	NofApiHeader Header;
	ULONG Capacity;
	ULONG Required;
	UCHAR* Buffer;
} NofApiCredentialResult;

NIDHOGG_NOF_IMPORT NTSTATUS nidhogg$ListProcesses(NofApiIdList* request);
NIDHOGG_NOF_IMPORT NTSTATUS nidhogg$ListThreads(NofApiIdList* request);
NIDHOGG_NOF_IMPORT NTSTATUS nidhogg$ListFiles(NofApiFileList* request);
NIDHOGG_NOF_IMPORT NTSTATUS nidhogg$ListRegitems(NofApiRegistryList* request);
NIDHOGG_NOF_IMPORT NTSTATUS nidhogg$ListObcallbacks(NofApiObCallbackList* request);
NIDHOGG_NOF_IMPORT NTSTATUS nidhogg$ListPsroutines(NofApiPsRoutineList* request);
NIDHOGG_NOF_IMPORT NTSTATUS nidhogg$ListRegcallbacks(NofApiCmCallbackList* request);
NIDHOGG_NOF_IMPORT NTSTATUS nidhogg$ListHiddenPorts(NofApiPortList* request);
NIDHOGG_NOF_IMPORT NTSTATUS nidhogg$ListDisabledCallbacks(NofApiDisabledCallbackList* request);
NIDHOGG_NOF_IMPORT NTSTATUS nidhogg$DumpCredentials(NofApiCredentialResult* request);

#ifdef __cplusplus
}
#endif

#ifndef NIDHOGG_NOF_PAYLOAD
_IRQL_requires_(PASSIVE_LEVEL)
PVOID ResolveNidhoggNofResultImport(_In_z_ const CHAR* functionName);
#endif
