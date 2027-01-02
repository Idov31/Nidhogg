#include "pch.h"
#include "PortMarshalling.hpp"

/*
* Description: PreparePortPayload validates port fields and decodes inline pointers before dispatch.
* Parameters: code -- command; payload -- copied request; inputLength -- dispatch input size;
*             outputLength -- dispatch output size; payloadLength -- received bytes;
*             capacity -- request and reply buffer capacity.
* Returns: Validation status.
*/
NTSTATUS PreparePortPayload(ULONG code, PVOID payload, ULONG inputLength,
	ULONG outputLength, ULONG payloadLength, ULONG capacity) {
	if (!payload || payloadLength == 0 || payloadLength > capacity) return STATUS_INVALID_PARAMETER;
	UCHAR* base = static_cast<UCHAR*>(payload);
	NTSTATUS status = STATUS_SUCCESS;
	switch (code) {
	case IOCTL_PROTECT_HIDE_REGITEM:
	case IOCTL_UNPROTECT_UNHIDE_REGITEM: {
		if (inputLength != sizeof(IoctlRegItem) || payloadLength < sizeof(IoctlRegItem))
			return STATUS_INVALID_BUFFER_SIZE;
		auto item = static_cast<IoctlRegItem*>(payload);
		if (wcsnlen_s(item->KeyPath, REG_KEY_LEN) == REG_KEY_LEN)
			return STATUS_INVALID_PARAMETER;
		if ((item->Type == RegItemType::ProtectedValue || item->Type == RegItemType::HiddenValue) &&
			wcsnlen_s(item->ValueName, REG_VALUE_LEN) == REG_VALUE_LEN)
			return STATUS_INVALID_PARAMETER;
		return STATUS_SUCCESS;
	}
	case IOCTL_INJECT_DLL: {
		if (inputLength != sizeof(IoctlDllInfo) || payloadLength < sizeof(IoctlDllInfo))
			return STATUS_INVALID_BUFFER_SIZE;
		auto item = static_cast<IoctlDllInfo*>(payload);
		return strnlen_s(item->DllPath, MAX_PATH_COPY) == MAX_PATH_COPY ?
			STATUS_INVALID_PARAMETER : STATUS_SUCCESS;
	}
	case IOCTL_PROTECT_UNPROTECT_FILE: {
		if (inputLength != sizeof(IoctlFileItem) || payloadLength < sizeof(IoctlFileItem)) return STATUS_INVALID_BUFFER_SIZE;
		auto item = static_cast<IoctlFileItem*>(payload);
		return PortString(item->FilePath, base, sizeof(*item), payloadLength, MAX_PATH_COPY);
	}
	case IOCTL_PATCH_MODULE: {
		if (inputLength != sizeof(IoctlPatchedModule) || payloadLength < sizeof(IoctlPatchedModule)) return STATUS_INVALID_BUFFER_SIZE;
		auto item = static_cast<IoctlPatchedModule*>(payload);
		status = PortDecode(item->Patch, base, sizeof(*item), item->PatchLength, payloadLength);
		if (!NT_SUCCESS(status)) return status;
		status = PortString(item->FunctionName, base, sizeof(*item), payloadLength, MAX_PATH_COPY);
		return NT_SUCCESS(status) ? PortString(item->ModuleName, base, sizeof(*item), payloadLength, MAX_PATH_COPY) : status;
	}
	case IOCTL_HIDE_RESTORE_MODULE: {
		if (inputLength != sizeof(IoctlHiddenModuleInfo) || payloadLength < sizeof(IoctlHiddenModuleInfo)) return STATUS_INVALID_BUFFER_SIZE;
		auto item = static_cast<IoctlHiddenModuleInfo*>(payload);
		return PortString(item->ModuleName, base, sizeof(*item), payloadLength, MAX_PATH_COPY);
	}
	case IOCTL_HIDE_UNHIDE_DRIVER: {
		if (inputLength != sizeof(IoctlHiddenDriverInfo) || payloadLength < sizeof(IoctlHiddenDriverInfo)) return STATUS_INVALID_BUFFER_SIZE;
		auto item = static_cast<IoctlHiddenDriverInfo*>(payload);
		return PortString(item->DriverName, base, sizeof(*item), payloadLength, MAX_PATH_COPY);
	}
	case IOCTL_INJECT_SHELLCODE: {
		if (inputLength != sizeof(IoctlShellcodeInfo) || payloadLength < sizeof(IoctlShellcodeInfo)) return STATUS_INVALID_BUFFER_SIZE;
		auto item = static_cast<IoctlShellcodeInfo*>(payload);
		status = PortDecode(item->Shellcode, base, sizeof(*item), item->ShellcodeSize, payloadLength);
		if (!NT_SUCCESS(status)) return status;
		status = PortDecode(item->Parameter1, base, sizeof(*item), item->Parameter1Size, payloadLength);
		if (!NT_SUCCESS(status)) return status;
		status = PortDecode(item->Parameter2, base, sizeof(*item), item->Parameter2Size, payloadLength);
		return NT_SUCCESS(status) ? PortDecode(item->Parameter3, base, sizeof(*item), item->Parameter3Size, payloadLength) : status;
	}
	case IOCTL_EXEC_NOF: {
		if (inputLength != sizeof(IoctlCoff) || payloadLength < sizeof(IoctlCoff)) return STATUS_INVALID_BUFFER_SIZE;
		auto item = static_cast<IoctlCoff*>(payload);
		if (strnlen_s(item->EntryName, MAX_PATH_COPY) == MAX_PATH_COPY)
			return STATUS_INVALID_PARAMETER;
		status = PortDecode(item->Data, base, sizeof(*item), item->DataSize, payloadLength);
		return NT_SUCCESS(status) ? PortDecode(item->Parameter, base, sizeof(*item), item->ParameterSize, payloadLength) : status;
	}
	case IOCTL_LIST_PROCESSES: {
		if (outputLength != sizeof(IoctlProcessList) || payloadLength < sizeof(IoctlProcessList)) return STATUS_INVALID_BUFFER_SIZE;
		auto item = static_cast<IoctlProcessList*>(payload);
		return PortArray(item->Processes, base, sizeof(*item), item->Count, capacity);
	}
	case IOCTL_LIST_THREADS: {
		if (outputLength != sizeof(IoctlThreadList) || payloadLength < sizeof(IoctlThreadList)) return STATUS_INVALID_BUFFER_SIZE;
		auto item = static_cast<IoctlThreadList*>(payload);
		return PortArray(item->Threads, base, sizeof(*item), item->Count, capacity);
	}
	case IOCTL_LIST_FILES: {
		if (outputLength != sizeof(IoctlFileList) || payloadLength < sizeof(IoctlFileList)) return STATUS_INVALID_BUFFER_SIZE;
		auto item = static_cast<IoctlFileList*>(payload);
		if (!item->Count && item->Files) return STATUS_INVALID_PARAMETER;
		status = PortArray(item->Files, base, sizeof(*item), item->Count, payloadLength);
		if (!NT_SUCCESS(status) || !item->Files) return status;
		SIZE_T end = reinterpret_cast<UCHAR*>(item->Files) - base + item->Count * sizeof(WCHAR*);
		for (SIZE_T i = 0; i < item->Count; ++i) {
			status = PortArray(item->Files[i], base, sizeof(*item), MAX_PATH_COPY, capacity);
			if (!NT_SUCCESS(status)) return status;
			status = PortAdvanceRegion(item->Files[i], MAX_PATH_COPY * sizeof(WCHAR),
				base, capacity, &end);
			if (!NT_SUCCESS(status)) return status;
		}
		return STATUS_SUCCESS;
	}
	case IOCTL_LIST_REGITEMS: {
		if (outputLength != sizeof(IoctlRegistryList) || payloadLength < sizeof(IoctlRegistryList)) return STATUS_INVALID_BUFFER_SIZE;
		auto item = static_cast<IoctlRegistryList*>(payload);
		return PortArray(item->Items, base, sizeof(*item), item->Count, capacity);
	}
	case IOCTL_LIST_HIDDEN_PORTS: {
		if (outputLength != sizeof(IoctlHiddenPorts) || payloadLength < sizeof(IoctlHiddenPorts)) return STATUS_INVALID_BUFFER_SIZE;
		auto item = static_cast<IoctlHiddenPorts*>(payload);
		return PortArray(item->Ports, base, sizeof(*item), item->Count, capacity);
	}
	case IOCTL_LIST_OBCALLBACKS: {
		if (inputLength != sizeof(IoctlCallbackList<ObCallback>) || payloadLength < sizeof(IoctlCallbackList<ObCallback>)) return STATUS_INVALID_BUFFER_SIZE;
		auto item = static_cast<IoctlCallbackList<ObCallback>*>(payload);
		return PortArray(item->Callbacks, base, sizeof(*item), item->Count, capacity);
	}
	case IOCTL_LIST_PSROUTINES: {
		if (inputLength != sizeof(IoctlCallbackList<PsRoutine>) || payloadLength < sizeof(IoctlCallbackList<PsRoutine>)) return STATUS_INVALID_BUFFER_SIZE;
		auto item = static_cast<IoctlCallbackList<PsRoutine>*>(payload);
		return PortArray(item->Callbacks, base, sizeof(*item), item->Count, capacity);
	}
	case IOCTL_LIST_REGCALLBACKS: {
		if (inputLength != sizeof(IoctlCallbackList<CmCallback>) || payloadLength < sizeof(IoctlCallbackList<CmCallback>)) return STATUS_INVALID_BUFFER_SIZE;
		auto item = static_cast<IoctlCallbackList<CmCallback>*>(payload);
		return PortArray(item->Callbacks, base, sizeof(*item), item->Count, capacity);
	}
	case IOCTL_DUMP_CREDENTIALS: {
		if (outputLength == sizeof(IoctlCredentialsInfoSize)) return STATUS_SUCCESS;
		if (outputLength == sizeof(IoctlCredentialsSize)) {
			if (inputLength != sizeof(IoctlCredentialsSizeRequest) ||
				payloadLength < sizeof(IoctlCredentialsSizeRequest)) return STATUS_INVALID_BUFFER_SIZE;
			const SIZE_T count = *reinterpret_cast<SIZE_T*>(base + sizeof(PVOID));
			if (count == 0) return STATUS_INVALID_PARAMETER;
			return PortArray(*static_cast<IoctlCredentialsSize**>(payload), base,
				2 * sizeof(SIZE_T), count, capacity);
		}
		if (outputLength != sizeof(IoctlCredentialsInformation) ||
			payloadLength < sizeof(IoctlCredentialsInformation)) return STATUS_INVALID_BUFFER_SIZE;
		auto item = static_cast<IoctlCredentialsInformation*>(payload);
		status = PortArray(item->Creds, base, sizeof(*item), item->Count, payloadLength);
		if (!NT_SUCCESS(status)) return status;
		if (!item->Count || !item->Creds) return STATUS_INVALID_PARAMETER;
		SIZE_T end = reinterpret_cast<UCHAR*>(item->Creds) - base + item->Count * sizeof(IoctlCredentials);
		for (SIZE_T i = 0; i < item->Count; ++i) {
			auto& cred = item->Creds[i];
			status = PortDecode(cred.Username.Buffer, base, sizeof(*item), cred.Username.MaximumLength, capacity);
			if (!NT_SUCCESS(status)) return status;
			status = PortAdvanceRegion(cred.Username.Buffer, cred.Username.MaximumLength, base, capacity, &end);
			if (!NT_SUCCESS(status)) return status;
			status = PortDecode(cred.Domain.Buffer, base, sizeof(*item), cred.Domain.MaximumLength, capacity);
			if (!NT_SUCCESS(status)) return status;
			status = PortAdvanceRegion(cred.Domain.Buffer, cred.Domain.MaximumLength, base, capacity, &end);
			if (!NT_SUCCESS(status)) return status;
			status = PortDecode(cred.EncryptedHash.Buffer, base, sizeof(*item), cred.EncryptedHash.MaximumLength, capacity);
			if (!NT_SUCCESS(status)) return status;
			status = PortAdvanceRegion(cred.EncryptedHash.Buffer, cred.EncryptedHash.MaximumLength, base, capacity, &end);
			if (!NT_SUCCESS(status)) return status;
		}
		status = PortDecode(item->DesKey.Data, base, sizeof(*item), item->DesKey.Size, capacity);
		if (!NT_SUCCESS(status)) return status;
		status = PortAdvanceRegion(item->DesKey.Data, item->DesKey.Size, base, capacity, &end);
		if (!NT_SUCCESS(status)) return status;
		status = PortDecode(item->Iv.Data, base, sizeof(*item), item->Iv.Size, capacity);
		if (!NT_SUCCESS(status)) return status;
		status = PortAdvanceRegion(item->Iv.Data, item->Iv.Size, base, capacity, &end);
		if (!NT_SUCCESS(status)) return status;
		return STATUS_SUCCESS;
	}
	default: return STATUS_SUCCESS;
	}
}

/*
* Description: FinishPortPayload bounds response data and restores inline offsets after dispatch.
* Parameters: code -- command; payload -- response buffer; outputLength -- dispatch output size;
*             capacity -- response buffer capacity; wireBytes -- response extent.
* Returns: Validation status.
*/
NTSTATUS FinishPortPayload(ULONG code, PVOID payload, ULONG outputLength,
	ULONG capacity, SIZE_T* wireBytes) {
	if (!payload || !wireBytes || outputLength > capacity) return STATUS_INVALID_PARAMETER;
	UCHAR* base = static_cast<UCHAR*>(payload);
	if (*wireBytes > outputLength) *wireBytes = outputLength;
	switch (code) {
	case IOCTL_LIST_PROCESSES: {
		if (capacity < sizeof(IoctlProcessList)) return STATUS_INVALID_BUFFER_SIZE;
		auto item = static_cast<IoctlProcessList*>(payload);
		return PortFinishArray(item->Processes, item->Count, base, sizeof(*item), capacity, wireBytes);
	}
	case IOCTL_LIST_THREADS: {
		if (capacity < sizeof(IoctlThreadList)) return STATUS_INVALID_BUFFER_SIZE;
		auto item = static_cast<IoctlThreadList*>(payload);
		return PortFinishArray(item->Threads, item->Count, base, sizeof(*item), capacity, wireBytes);
	}
	case IOCTL_LIST_FILES: {
		if (capacity < sizeof(IoctlFileList)) return STATUS_INVALID_BUFFER_SIZE;
		auto item = static_cast<IoctlFileList*>(payload);
		if (!item->Files) { *wireBytes = sizeof(*item); return STATUS_SUCCESS; }
		const ULONG_PTR start = reinterpret_cast<ULONG_PTR>(base);
		const ULONG_PTR array = reinterpret_cast<ULONG_PTR>(item->Files);
		if (array < start || array - start < sizeof(*item) || array - start >= capacity ||
			item->Count > (capacity - (array - start)) / sizeof(WCHAR*)) return STATUS_INVALID_BUFFER_SIZE;
		if (!item->Count) return STATUS_INVALID_PARAMETER;
		const ULONG_PTR first = reinterpret_cast<ULONG_PTR>(item->Files[0]);
		if (first < array || first - array < item->Count * sizeof(WCHAR*))
			return STATUS_INVALID_BUFFER_SIZE;
		SIZE_T end = array - start + item->Count * sizeof(WCHAR*);
		for (SIZE_T i = 0; i < item->Count; ++i) {
			const ULONG_PTR ptr = reinterpret_cast<ULONG_PTR>(item->Files[i]);
			if (ptr < start || ptr - start < sizeof(*item) || ptr - start > capacity ||
				MAX_PATH_COPY > (capacity - (ptr - start)) / sizeof(WCHAR)) return STATUS_INVALID_BUFFER_SIZE;
			const SIZE_T itemEnd = ptr - start + MAX_PATH_COPY * sizeof(WCHAR);
			if (itemEnd > end) end = itemEnd;
			NTSTATUS status = PortEncode(item->Files[i], base, capacity);
			if (!NT_SUCCESS(status)) return status;
		}
		*wireBytes = end;
		return PortEncode(item->Files, base, capacity);
	}
	case IOCTL_LIST_REGITEMS: {
		if (capacity < sizeof(IoctlRegistryList)) return STATUS_INVALID_BUFFER_SIZE;
		auto item = static_cast<IoctlRegistryList*>(payload);
		return PortFinishArray(item->Items, item->Count, base, sizeof(*item), capacity, wireBytes);
	}
	case IOCTL_LIST_HIDDEN_PORTS: {
		if (capacity < sizeof(IoctlHiddenPorts)) return STATUS_INVALID_BUFFER_SIZE;
		auto item = static_cast<IoctlHiddenPorts*>(payload);
		return PortFinishArray(item->Ports, item->Count, base, sizeof(*item), capacity, wireBytes);
	}
	case IOCTL_LIST_OBCALLBACKS: {
		if (capacity < sizeof(IoctlCallbackList<ObCallback>)) return STATUS_INVALID_BUFFER_SIZE;
		auto item = static_cast<IoctlCallbackList<ObCallback>*>(payload);
		return PortFinishArray(item->Callbacks, item->Count, base, sizeof(*item), capacity, wireBytes);
	}
	case IOCTL_LIST_PSROUTINES: {
		if (capacity < sizeof(IoctlCallbackList<PsRoutine>)) return STATUS_INVALID_BUFFER_SIZE;
		auto item = static_cast<IoctlCallbackList<PsRoutine>*>(payload);
		return PortFinishArray(item->Callbacks, item->Count, base, sizeof(*item), capacity, wireBytes);
	}
	case IOCTL_LIST_REGCALLBACKS: {
		if (capacity < sizeof(IoctlCallbackList<CmCallback>)) return STATUS_INVALID_BUFFER_SIZE;
		auto item = static_cast<IoctlCallbackList<CmCallback>*>(payload);
		return PortFinishArray(item->Callbacks, item->Count, base, sizeof(*item), capacity, wireBytes);
	}
	case IOCTL_DUMP_CREDENTIALS: {
		if (outputLength == sizeof(IoctlCredentialsInfoSize)) return STATUS_SUCCESS;
		if (outputLength == sizeof(IoctlCredentialsSize)) {
			if (capacity < 2 * sizeof(SIZE_T)) return STATUS_INVALID_BUFFER_SIZE;
			const SIZE_T count = *reinterpret_cast<SIZE_T*>(base + sizeof(PVOID));
			return PortFinishArray(*static_cast<IoctlCredentialsSize**>(payload), count,
				base, 2 * sizeof(SIZE_T), capacity, wireBytes);
		}
		if (outputLength != sizeof(IoctlCredentialsInformation) ||
			capacity < sizeof(IoctlCredentialsInformation)) return STATUS_INVALID_BUFFER_SIZE;
		auto item = static_cast<IoctlCredentialsInformation*>(payload);
		SIZE_T end = sizeof(*item);
		const ULONG_PTR start = reinterpret_cast<ULONG_PTR>(base);
		const ULONG_PTR array = reinterpret_cast<ULONG_PTR>(item->Creds);
		if (array < start || array - start < sizeof(*item) || array - start > capacity ||
			item->Count > (capacity - (array - start)) / sizeof(IoctlCredentials))
			return STATUS_INVALID_BUFFER_SIZE;
		NTSTATUS status = PortFinishRegion(item->DesKey.Data, item->DesKey.Size, base,
			sizeof(*item), capacity, &end);
		if (!NT_SUCCESS(status)) return status;
		status = PortFinishRegion(item->Iv.Data, item->Iv.Size, base,
			sizeof(*item), capacity, &end);
		if (!NT_SUCCESS(status)) return status;
		for (SIZE_T i = 0; i < item->Count; ++i) {
			auto& cred = item->Creds[i];
			status = PortFinishRegion(cred.Username.Buffer, cred.Username.MaximumLength,
				base, sizeof(*item), capacity, &end);
			if (!NT_SUCCESS(status)) return status;
			status = PortFinishRegion(cred.Domain.Buffer, cred.Domain.MaximumLength,
				base, sizeof(*item), capacity, &end);
			if (!NT_SUCCESS(status)) return status;
			status = PortFinishRegion(cred.EncryptedHash.Buffer, cred.EncryptedHash.MaximumLength,
				base, sizeof(*item), capacity, &end);
			if (!NT_SUCCESS(status)) return status;
		}
		status = PortFinishRegion(item->Creds, item->Count * sizeof(IoctlCredentials),
			base, sizeof(*item), capacity, &end);
		if (NT_SUCCESS(status)) *wireBytes = end;
		return status;
	}
	default: return STATUS_SUCCESS;
	}
}
