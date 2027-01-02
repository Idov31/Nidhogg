#include "pch.h"
#include "ClientTransport.h"
#include "WindowsTypes.h"
#include "..\Nidhogg\IoctlShared.h"
#include <fltuser.h>
#include <mutex>
#include <cstring>
#include <climits>

#pragma comment(lib, "FltLib.lib")
#pragma comment(lib, "ntdll.lib")

extern "C" __declspec(dllimport) ULONG __stdcall RtlNtStatusToDosError(LONG status);

static std::mutex transportLock;
static std::shared_ptr<HANDLE> deviceHandle;
static HANDLE portHandle = INVALID_HANDLE_VALUE;
static bool portFailed = false;
static size_t credentialCount = 0;
static std::vector<IoctlCredentialsSize> credentialSizes;

/*
* Description: Valid checks whether a Windows handle is usable.
* Parameters: @handle -- The handle to check.
* Returns: Whether the handle is valid.
*/
static bool Valid(HANDLE handle) {
	return handle && handle != INVALID_HANDLE_VALUE;
}

/*
* Description: OpenDevice opens the IOCTL fallback device when needed.
* Parameters: There are no parameters.
* Returns: Whether a device handle is available.
*/
static bool OpenDevice() {
	if (!deviceHandle)
		return false;
	if (Valid(*deviceHandle))
		return true;
	*deviceHandle = CreateFileW(L"\\\\.\\Nidhogg", GENERIC_READ | GENERIC_WRITE,
		0, nullptr, OPEN_EXISTING, 0, nullptr);
	return Valid(*deviceHandle);
}

/*
* Description: ReserveData adds aligned, zeroed output space to a port payload.
* Parameters: @payload -- Destination; @length -- Byte count; @offset -- Resulting payload offset.
* Returns: Whether the space fit.
*/
static bool ReserveData(std::vector<UCHAR>& payload, size_t length, size_t& offset) {
	if (payload.size() > NIDHOGG_PORT_MAX_TRANSFER_SIZE ||
		length > NIDHOGG_PORT_MAX_TRANSFER_SIZE - payload.size()) return false;
	const size_t padding = (alignof(void*) - payload.size() % alignof(void*)) % alignof(void*);
	if (padding > NIDHOGG_PORT_MAX_TRANSFER_SIZE - payload.size() ||
		length > NIDHOGG_PORT_MAX_TRANSFER_SIZE - payload.size() - padding) return false;
	payload.resize(payload.size() + padding);
	offset = payload.size();
	payload.resize(payload.size() + length, 0);
	return true;
}

/*
* Description: AppendData adds bounded input data to a port payload.
* Parameters: @payload -- Destination; @data -- Source; @length -- Byte count; @offset -- Resulting payload offset.
* Returns: Whether the data fit and was copied.
*/
static bool AppendData(std::vector<UCHAR>& payload, const void* data, size_t length,
	size_t& offset) {
	if (!data || !length) {
		offset = 0;
		return !length;
	}
	if (!ReserveData(payload, length, offset))
		return false;
	std::memcpy(payload.data() + offset, data, length);
	return true;
}

/*
* Description: StoreOffset writes a payload offset into a pointer field for transport.
* Parameters: @field -- Pointer field; @offset -- Byte offset from the payload start.
* Returns: There is no return value.
*/
template<typename T>
static void StoreOffset(T*& field, size_t offset) {
	field = reinterpret_cast<T*>(offset);
}

/*
* Description: AppendWide adds a bounded, terminated wide string.
* Parameters: @payload -- Destination; @value -- Source string; @offset -- Resulting payload offset.
* Returns: Whether the string fit and was copied.
*/
static bool AppendWide(std::vector<UCHAR>& payload, const wchar_t* value, size_t& offset) {
	if (!value)
		return false;
	const size_t length = wcsnlen_s(value, 32768);
	if (length == 32768)
		return false;
	return AppendData(payload, value, (length + 1) * sizeof(wchar_t), offset);
}

/*
* Description: AppendNarrow adds a bounded, terminated narrow string.
* Parameters: @payload -- Destination; @value -- Source string; @offset -- Resulting payload offset.
* Returns: Whether the string fit and was copied.
*/
static bool AppendNarrow(std::vector<UCHAR>& payload, const char* value, size_t& offset) {
	if (!value)
		return false;
	const size_t length = strnlen_s(value, 32768);
	if (length == 32768)
		return false;
	return AppendData(payload, value, length + 1, offset);
}

/*
* Description: BuildList reserves inline space for a flat list result.
* Parameters: @payload -- Destination; @input and @inputSize -- Request; @output and @outputSize -- Result layout; @field -- List pointer member.
* Returns: Whether the list request was encoded.
*/
template<typename S, typename E>
static bool BuildList(std::vector<UCHAR>& payload, const void* input, DWORD inputSize,
	const void* output, DWORD outputSize, E* S::* field) {
	if ((inputSize && inputSize != sizeof(S)) || outputSize != sizeof(S) || !output)
		return false;
	S value = inputSize ? *static_cast<const S*>(input) : *static_cast<const S*>(output);
	if (payload.size() < sizeof(S)) payload.resize(sizeof(S));
	size_t offset = 0;
	if (value.Count && value.*field) {
		if (value.Count > NIDHOGG_PORT_MAX_TRANSFER_SIZE / sizeof(E)) return false;
		const size_t bytes = value.Count * sizeof(E);
		if (payload.size() > NIDHOGG_PORT_MAX_TRANSFER_SIZE - bytes) return false;
		offset = payload.size();
		payload.resize(payload.size() + bytes);
		std::memset(payload.data() + offset, 0, bytes);
	}
	StoreOffset(value.*field, offset);
	std::memcpy(payload.data(), &value, sizeof(value));
	return true;
}

/*
* Description: BuildFileList reserves an inline pointer array and path buffers.
* Parameters: @payload -- Destination; @input and @inputSize -- Request; @output and @outputSize -- Result layout.
* Returns: Whether the file list request was encoded.
*/
static bool BuildFileList(std::vector<UCHAR>& payload, const void* input,
	DWORD inputSize, const void* output, DWORD outputSize) {
	if ((inputSize && inputSize != sizeof(IoctlFileList)) ||
		outputSize != sizeof(IoctlFileList) || !output) return false;
	IoctlFileList value = inputSize ? *static_cast<const IoctlFileList*>(input) :
		*static_cast<const IoctlFileList*>(output);
	if (payload.size() < sizeof(value)) payload.resize(sizeof(value));
	if (!value.Count || !value.Files) {
		value.Files = nullptr;
		std::memcpy(payload.data(), &value, sizeof(value));
		return true;
	}
	if (value.Count > NIDHOGG_PORT_MAX_TRANSFER_SIZE /
		(MAX_PATH * sizeof(wchar_t) + sizeof(wchar_t*))) return false;
	size_t arrayOffset = 0;
	if (!ReserveData(payload, value.Count * sizeof(wchar_t*), arrayOffset)) return false;
	for (size_t i = 0; i < value.Count; ++i) {
		if (!value.Files[i]) return false;
		size_t textOffset = 0;
		if (!ReserveData(payload, MAX_PATH * sizeof(wchar_t), textOffset)) return false;
		wchar_t* encoded = reinterpret_cast<wchar_t*>(textOffset);
		std::memcpy(payload.data() + arrayOffset + i * sizeof(encoded),
			&encoded, sizeof(encoded));
	}
	StoreOffset(value.Files, arrayOffset);
	std::memcpy(payload.data(), &value, sizeof(value));
	return true;
}

/*
* Description: RestoreList copies an inline flat list into caller-owned storage.
* Parameters: @output and @outputSize -- Caller result; @payload and @length -- Port result; @field -- List pointer member.
* Returns: Whether the result was valid and copied.
*/
template<typename S, typename E>
static bool RestoreList(void* output, DWORD outputSize, const UCHAR* payload,
	size_t length, E* S::* field) {
	if (!output || outputSize != sizeof(S) || length < sizeof(S)) return false;
	auto* destination = static_cast<S*>(output);
	const E* original = destination->*field;
	const size_t capacity = destination->Count;
	S value{};
	std::memcpy(&value, payload, sizeof(value));
	const size_t offset = reinterpret_cast<size_t>(value.*field);
	if (value.Count > NIDHOGG_PORT_MAX_TRANSFER_SIZE / sizeof(E) ||
		(!original && offset)) return false;
	if (original && value.Count) {
		if (value.Count > capacity || value.Count > SIZE_MAX / sizeof(E) ||
			offset < sizeof(S) || offset > length ||
			value.Count * sizeof(E) > length - offset) return false;
		std::memcpy(const_cast<E*>(original), payload + offset,
			value.Count * sizeof(E));
	}
	value.*field = const_cast<E*>(original);
	std::memcpy(destination, &value, sizeof(value));
	return true;
}

/*
* Description: RestoreFileList copies inline paths into caller-owned buffers.
* Parameters: @output and @outputSize -- Caller result; @payload and @length -- Port result.
* Returns: Whether all paths were valid and copied.
*/
static bool RestoreFileList(void* output, DWORD outputSize, const UCHAR* payload,
	size_t length) {
	if (!output || outputSize != sizeof(IoctlFileList) ||
		length < sizeof(IoctlFileList)) return false;
	auto* destination = static_cast<IoctlFileList*>(output);
	const size_t capacity = destination->Count;
	wchar_t** original = destination->Files;
	IoctlFileList value{};
	std::memcpy(&value, payload, sizeof(value));
	const size_t arrayOffset = reinterpret_cast<size_t>(value.Files);
	if (value.Count > NIDHOGG_PORT_MAX_TRANSFER_SIZE /
		(MAX_PATH * sizeof(wchar_t) + sizeof(wchar_t*)) ||
		(!original && arrayOffset)) return false;
	if (original && value.Count) {
		if (value.Count > capacity || arrayOffset < sizeof(value) ||
			arrayOffset > length || value.Count > (length - arrayOffset) / sizeof(wchar_t*))
			return false;
		for (size_t i = 0; i < value.Count; ++i) {
			if (!original[i]) return false;
			wchar_t* encoded = nullptr;
			std::memcpy(&encoded, payload + arrayOffset + i * sizeof(encoded),
				sizeof(encoded));
			const size_t textOffset = reinterpret_cast<size_t>(encoded);
			if (textOffset < sizeof(value) || textOffset > length ||
				MAX_PATH * sizeof(wchar_t) > length - textOffset) return false;
			if (wcsnlen_s(reinterpret_cast<const wchar_t*>(payload + textOffset),
				MAX_PATH) == MAX_PATH) return false;
		}
		for (size_t i = 0; i < value.Count; ++i) {
			wchar_t* encoded = nullptr;
			std::memcpy(&encoded, payload + arrayOffset + i * sizeof(encoded),
				sizeof(encoded));
			std::memcpy(original[i], payload + reinterpret_cast<size_t>(encoded),
				MAX_PATH * sizeof(wchar_t));
		}
	}
	value.Files = original;
	std::memcpy(destination, &value, sizeof(value));
	return true;
}

/*
* Description: BuildCredentials encodes one of the credential query stages.
* Parameters: @payload -- Destination; @input and @inputSize -- Request; @outputSize -- Result size.
* Returns: Whether the stage was encoded within the transfer limit.
*/
static bool BuildCredentials(std::vector<UCHAR>& payload, const void* input,
	DWORD inputSize, DWORD outputSize) {
	if (!inputSize && outputSize == sizeof(IoctlCredentialsInfoSize)) {
		payload.assign(outputSize, 0);
		return true;
	}
	if (inputSize == sizeof(IoctlCredentialsSizeRequest) &&
		outputSize == sizeof(IoctlCredentialsSize)) {
		if (!input || !credentialCount ||
			credentialCount > NIDHOGG_PORT_MAX_TRANSFER_SIZE / sizeof(IoctlCredentialsSize))
			return false;
		const auto* request = static_cast<const IoctlCredentialsSizeRequest*>(input);
		if (!request->Items || request->Capacity != credentialCount)
			return false;
		payload.assign(2 * sizeof(size_t), 0);
		size_t offset = 0;
		if (!ReserveData(payload, credentialCount * sizeof(IoctlCredentialsSize), offset))
			return false;
		std::memcpy(payload.data(), &offset, sizeof(offset));
		std::memcpy(payload.data() + sizeof(size_t), &credentialCount, sizeof(credentialCount));
		return true;
	}
	if (inputSize != sizeof(IoctlCredentialsInformation) ||
		outputSize != sizeof(IoctlCredentialsInformation) || !input ||
		credentialSizes.size() != credentialCount) return false;
	IoctlCredentialsInformation value =
		*static_cast<const IoctlCredentialsInformation*>(input);
	if (!value.Creds || value.Count != credentialCount) return false;
	payload.assign(sizeof(value), 0);
	size_t arrayOffset = 0;
	if (!ReserveData(payload, credentialCount * sizeof(IoctlCredentials), arrayOffset))
		return false;
	for (size_t i = 0; i < credentialCount; ++i) {
		IoctlCredentials cred = value.Creds[i];
		const auto& sizes = credentialSizes[i];
		if (!cred.Username.Buffer || !cred.Domain.Buffer || !cred.EncryptedHash.Buffer ||
			sizes.UsernameAllocSize > USHRT_MAX || sizes.DomainAllocSize > USHRT_MAX ||
			sizes.EncryptedHashAllocSize > USHRT_MAX) return false;
		size_t offset = 0;
		if (!ReserveData(payload, sizes.UsernameAllocSize, offset)) return false;
		StoreOffset(cred.Username.Buffer, offset);
		cred.Username.MaximumLength = static_cast<USHORT>(sizes.UsernameAllocSize);
		cred.Username.Length = 0;
		if (!ReserveData(payload, sizes.DomainAllocSize, offset)) return false;
		StoreOffset(cred.Domain.Buffer, offset);
		cred.Domain.MaximumLength = static_cast<USHORT>(sizes.DomainAllocSize);
		cred.Domain.Length = 0;
		if (!ReserveData(payload, sizes.EncryptedHashAllocSize, offset)) return false;
		StoreOffset(cred.EncryptedHash.Buffer, offset);
		cred.EncryptedHash.MaximumLength = static_cast<USHORT>(sizes.EncryptedHashAllocSize);
		cred.EncryptedHash.Length = 0;
		std::memcpy(payload.data() + arrayOffset + i * sizeof(cred), &cred, sizeof(cred));
	}
	size_t offset = 0;
	if (!ReserveData(payload, value.DesKey.Size, offset)) return false;
	StoreOffset(value.DesKey.Data, offset);
	if (!ReserveData(payload, value.Iv.Size, offset)) return false;
	StoreOffset(value.Iv.Data, offset);
	StoreOffset(value.Creds, arrayOffset);
	std::memcpy(payload.data(), &value, sizeof(value));
	return true;
}

/*
* Description: BuildPortPayload encodes a command and its inline data.
* Parameters: @code -- Command; @input and @inputSize -- Request; @output and @outputSize -- Result layout; @payload -- Destination.
* Returns: Whether the command payload was encoded.
*/
static bool BuildPortPayload(DWORD code, const void* input, DWORD inputSize,
	const void* output, DWORD outputSize,
	std::vector<UCHAR>& payload) {
	if (inputSize > NIDHOGG_PORT_MAX_TRANSFER_SIZE)
		return false;
	if (code == IOCTL_DUMP_CREDENTIALS)
		return BuildCredentials(payload, input, inputSize, outputSize);
	payload.resize(inputSize);
	if (inputSize)
		std::memcpy(payload.data(), input, inputSize);
	else if (outputSize)
		payload.resize(outputSize, 0);
	size_t offset = 0;
	switch (code) {
	case IOCTL_PROTECT_UNPROTECT_FILE: {
		if (inputSize != sizeof(IoctlFileItem)) return false;
		auto item = *static_cast<const IoctlFileItem*>(input);
		if (!AppendWide(payload, item.FilePath, offset)) return false;
		StoreOffset(item.FilePath, offset);
		std::memcpy(payload.data(), &item, sizeof(item));
		return true;
	}
	case IOCTL_HIDE_RESTORE_MODULE: {
		if (inputSize != sizeof(IoctlHiddenModuleInfo)) return false;
		auto item = *static_cast<const IoctlHiddenModuleInfo*>(input);
		if (!AppendWide(payload, item.ModuleName, offset)) return false;
		StoreOffset(item.ModuleName, offset);
		std::memcpy(payload.data(), &item, sizeof(item));
		return true;
	}
	case IOCTL_HIDE_UNHIDE_DRIVER: {
		if (inputSize != sizeof(IoctlHiddenDriverInfo)) return false;
		auto item = *static_cast<const IoctlHiddenDriverInfo*>(input);
		if (!AppendWide(payload, item.DriverName, offset)) return false;
		StoreOffset(item.DriverName, offset);
		std::memcpy(payload.data(), &item, sizeof(item));
		return true;
	}
	case IOCTL_PATCH_MODULE: {
		if (inputSize != sizeof(IoctlPatchedModule)) return false;
		auto item = *static_cast<const IoctlPatchedModule*>(input);
		if (!AppendData(payload, item.Patch, item.PatchLength, offset)) return false;
		StoreOffset(item.Patch, offset);
		if (!AppendNarrow(payload, item.FunctionName, offset)) return false;
		StoreOffset(item.FunctionName, offset);
		if (!AppendWide(payload, item.ModuleName, offset)) return false;
		StoreOffset(item.ModuleName, offset);
		std::memcpy(payload.data(), &item, sizeof(item));
		return true;
	}
	case IOCTL_INJECT_SHELLCODE: {
		if (inputSize != sizeof(IoctlShellcodeInfo)) return false;
		auto item = *static_cast<const IoctlShellcodeInfo*>(input);
		if (!AppendData(payload, item.Shellcode, item.ShellcodeSize, offset)) return false;
		StoreOffset(item.Shellcode, offset);
		if (!AppendData(payload, item.Parameter1, item.Parameter1Size, offset)) return false;
		StoreOffset(item.Parameter1, offset);
		if (!AppendData(payload, item.Parameter2, item.Parameter2Size, offset)) return false;
		StoreOffset(item.Parameter2, offset);
		if (!AppendData(payload, item.Parameter3, item.Parameter3Size, offset)) return false;
		StoreOffset(item.Parameter3, offset);
		std::memcpy(payload.data(), &item, sizeof(item));
		return true;
	}
	case IOCTL_EXEC_NOF: {
		if (inputSize != sizeof(IoctlCoff)) return false;
		auto item = *static_cast<const IoctlCoff*>(input);
		if (!AppendData(payload, item.Data, item.DataSize, offset)) return false;
		StoreOffset(item.Data, offset);
		if (!AppendData(payload, item.Parameter, item.ParameterSize, offset)) return false;
		StoreOffset(item.Parameter, offset);
		std::memcpy(payload.data(), &item, sizeof(item));
		return true;
	}
	case IOCTL_LIST_PROCESSES:
		return BuildList<IoctlProcessList, unsigned long>(payload, input, inputSize,
			output, outputSize, &IoctlProcessList::Processes);
	case IOCTL_LIST_THREADS:
		return BuildList<IoctlThreadList, unsigned long>(payload, input, inputSize,
			output, outputSize, &IoctlThreadList::Threads);
	case IOCTL_LIST_FILES:
		return BuildFileList(payload, input, inputSize, output, outputSize);
	case IOCTL_LIST_REGITEMS:
		return BuildList<IoctlRegistryList, IoctlRegItem>(payload, input, inputSize,
			output, outputSize, &IoctlRegistryList::Items);
	case IOCTL_LIST_OBCALLBACKS:
		return BuildList<IoctlCallbackList<ObCallback>, ObCallback>(payload, input,
			inputSize, output, outputSize, &IoctlCallbackList<ObCallback>::Callbacks);
	case IOCTL_LIST_PSROUTINES:
		return BuildList<IoctlCallbackList<PsRoutine>, PsRoutine>(payload, input,
			inputSize, output, outputSize, &IoctlCallbackList<PsRoutine>::Callbacks);
	case IOCTL_LIST_REGCALLBACKS:
		return BuildList<IoctlCallbackList<CmCallback>, CmCallback>(payload, input,
			inputSize, output, outputSize, &IoctlCallbackList<CmCallback>::Callbacks);
	case IOCTL_LIST_HIDDEN_PORTS:
		return BuildList<IoctlHiddenPorts, IoctlHiddenPortEntry>(payload, input,
			inputSize, output, outputSize, &IoctlHiddenPorts::Ports);
	default:
		return true;
	}
}

/*
* Description: RestoreCredentials copies a credential query stage into caller-owned storage.
* Parameters: @output and @outputSize -- Caller result; @inputSize -- Stage selector; @payload and @length -- Port result.
* Returns: Whether the result was valid and copied.
*/
static bool RestoreCredentials(void* output, DWORD outputSize, DWORD inputSize,
	const UCHAR* payload, size_t length) {
	if (!output) return false;
	if (!inputSize && outputSize == sizeof(IoctlCredentialsInfoSize)) {
		if (length < sizeof(IoctlCredentialsInfoSize)) return false;
		std::memcpy(output, payload, sizeof(IoctlCredentialsInfoSize));
		credentialCount = static_cast<IoctlCredentialsInfoSize*>(output)->CredentialsCount;
		credentialSizes.clear();
		return true;
	}
	if (inputSize == sizeof(IoctlCredentialsSizeRequest) &&
		outputSize == sizeof(IoctlCredentialsSize)) {
		if (length < 2 * sizeof(size_t)) return false;
		size_t offset = 0, count = 0;
		std::memcpy(&offset, payload, sizeof(offset));
		std::memcpy(&count, payload + sizeof(size_t), sizeof(count));
		if (count != credentialCount || offset < 2 * sizeof(size_t) ||
			offset > length || count > (length - offset) / sizeof(IoctlCredentialsSize))
			return false;
		auto* destination = static_cast<IoctlCredentialsSizeRequest*>(output)->Items;
		if (!destination) return false;
		std::memcpy(destination, payload + offset, count * sizeof(*destination));
		credentialSizes.assign(destination, destination + count);
		return true;
	}
	if (outputSize != sizeof(IoctlCredentialsInformation) ||
		length < sizeof(IoctlCredentialsInformation)) return false;
	auto* destination = static_cast<IoctlCredentialsInformation*>(output);
	IoctlCredentialsInformation value{};
	std::memcpy(&value, payload, sizeof(value));
	const size_t count = destination->Count;
	const size_t arrayOffset = reinterpret_cast<size_t>(value.Creds);
	if (!destination->Creds || count != credentialCount || value.Count != count ||
		arrayOffset < sizeof(value) || arrayOffset > length ||
		value.Count > (length - arrayOffset) / sizeof(IoctlCredentials)) return false;
	const size_t keyOffset = reinterpret_cast<size_t>(value.DesKey.Data);
	const size_t ivOffset = reinterpret_cast<size_t>(value.Iv.Data);
	if (!destination->DesKey.Data || !destination->Iv.Data ||
		value.DesKey.Size > destination->DesKey.Size ||
		value.Iv.Size > destination->Iv.Size ||
		keyOffset < sizeof(value) || keyOffset > length ||
		value.DesKey.Size > length - keyOffset ||
		ivOffset < sizeof(value) || ivOffset > length ||
		value.Iv.Size > length - ivOffset) return false;
	for (size_t i = 0; i < value.Count; ++i) {
		IoctlCredentials source{};
		std::memcpy(&source, payload + arrayOffset + i * sizeof(source), sizeof(source));
		const IoctlCredentials& target = destination->Creds[i];
		const auto& sizes = credentialSizes[i];
		struct Field { const UNICODE_STRING* source; const UNICODE_STRING* target; size_t capacity; };
		Field fields[] = { { &source.Username, &target.Username, sizes.UsernameAllocSize },
			{ &source.Domain, &target.Domain, sizes.DomainAllocSize },
			{ &source.EncryptedHash, &target.EncryptedHash, sizes.EncryptedHashAllocSize } };
		for (const auto& field : fields) {
			const size_t offset = reinterpret_cast<size_t>(field.source->Buffer);
			if (!field.target->Buffer || field.source->Length > field.capacity ||
				offset < sizeof(value) || offset > length ||
				field.capacity > length - offset) return false;
		}
	}
	for (size_t i = 0; i < value.Count; ++i) {
		IoctlCredentials source{};
		std::memcpy(&source, payload + arrayOffset + i * sizeof(source), sizeof(source));
		IoctlCredentials& target = destination->Creds[i];
		const auto& sizes = credentialSizes[i];
		struct Field { UNICODE_STRING* source; UNICODE_STRING* target; size_t capacity; };
		Field fields[] = { { &source.Username, &target.Username, sizes.UsernameAllocSize },
			{ &source.Domain, &target.Domain, sizes.DomainAllocSize },
			{ &source.EncryptedHash, &target.EncryptedHash, sizes.EncryptedHashAllocSize } };
		for (auto& field : fields) {
			const size_t offset = reinterpret_cast<size_t>(field.source->Buffer);
			std::memcpy(field.target->Buffer, payload + offset, field.capacity);
			field.target->Length = field.source->Length;
			field.target->MaximumLength = static_cast<USHORT>(field.capacity);
		}
	}
	std::memcpy(destination->DesKey.Data, payload + keyOffset, value.DesKey.Size);
	std::memcpy(destination->Iv.Data, payload + ivOffset, value.Iv.Size);
	destination->Count = value.Count;
	return true;
}

/*
* Description: RestorePortOutput decodes a command result after transport.
* Parameters: @code -- Command; @output and @outputSize -- Caller result; @inputSize -- Request size; @payload and @length -- Port result.
* Returns: Whether the result was valid and copied.
*/
static bool RestorePortOutput(DWORD code, void* output, DWORD outputSize,
	DWORD inputSize,
	const UCHAR* payload, size_t length) {
	switch (code) {
	case IOCTL_DUMP_CREDENTIALS:
		return RestoreCredentials(output, outputSize, inputSize, payload, length);
	case IOCTL_LIST_PROCESSES:
		return RestoreList<IoctlProcessList, unsigned long>(output, outputSize,
			payload, length, &IoctlProcessList::Processes);
	case IOCTL_LIST_THREADS:
		return RestoreList<IoctlThreadList, unsigned long>(output, outputSize,
			payload, length, &IoctlThreadList::Threads);
	case IOCTL_LIST_FILES:
		return RestoreFileList(output, outputSize, payload, length);
	case IOCTL_LIST_REGITEMS:
		return RestoreList<IoctlRegistryList, IoctlRegItem>(output, outputSize,
			payload, length, &IoctlRegistryList::Items);
	case IOCTL_LIST_OBCALLBACKS:
		return RestoreList<IoctlCallbackList<ObCallback>, ObCallback>(output, outputSize,
			payload, length, &IoctlCallbackList<ObCallback>::Callbacks);
	case IOCTL_LIST_PSROUTINES:
		return RestoreList<IoctlCallbackList<PsRoutine>, PsRoutine>(output, outputSize,
			payload, length, &IoctlCallbackList<PsRoutine>::Callbacks);
	case IOCTL_LIST_REGCALLBACKS:
		return RestoreList<IoctlCallbackList<CmCallback>, CmCallback>(output, outputSize,
			payload, length, &IoctlCallbackList<CmCallback>::Callbacks);
	case IOCTL_LIST_HIDDEN_PORTS:
		return RestoreList<IoctlHiddenPorts, IoctlHiddenPortEntry>(output, outputSize,
			payload, length, &IoctlHiddenPorts::Ports);
	default:
		if (length > outputSize) return false;
		if (length) std::memcpy(output, payload, length);
		return true;
	}
}

/*
* Description: InitializeClientTransport connects to the filter port or opens the IOCTL fallback.
* Parameters: @handle -- Shared fallback device handle used by command handlers.
* Returns: Whether either transport is available.
*/
bool InitializeClientTransport(const std::shared_ptr<HANDLE>& handle) {
	std::lock_guard guard(transportLock);
	deviceHandle = handle;
	portFailed = false;
	if (SUCCEEDED(FilterConnectCommunicationPort(NIDHOGG_PORT_NAME, 0, nullptr, 0,
		nullptr, &portHandle)))
		return true;
	portFailed = true;
	portHandle = INVALID_HANDLE_VALUE;
	return OpenDevice();
}

/*
* Description: CloseClientTransport closes the port and fallback device.
* Parameters: There are no parameters.
* Returns: There is no return value.
*/
void CloseClientTransport() {
	std::lock_guard guard(transportLock);
	if (Valid(portHandle))
		CloseHandle(portHandle);
	portHandle = INVALID_HANDLE_VALUE;
	if (deviceHandle && Valid(*deviceHandle))
		CloseHandle(*deviceHandle);
	if (deviceHandle)
		*deviceHandle = INVALID_HANDLE_VALUE;
	deviceHandle.reset();
}

/*
* Description: NidhoggDeviceControl sends a command through the selected session transport.
* Parameters: @device -- Legacy handle argument; @code -- Command; @input and @inputSize -- Request; @output and @outputSize -- Result; @returned -- Bytes returned; @overlapped -- IOCTL completion.
* Returns: Whether the command succeeded. A failed port send affects later commands only.
*/
BOOL NidhoggDeviceControl(HANDLE, DWORD code, LPVOID input, DWORD inputSize,
	LPVOID output, DWORD outputSize, LPDWORD returned, LPOVERLAPPED overlapped) {
	std::lock_guard guard(transportLock);
	// A port failure applies to later commands; the current command is never retried.
	auto failPort = [&]() {
		portFailed = true;
		if (Valid(portHandle)) CloseHandle(portHandle);
		portHandle = INVALID_HANDLE_VALUE;
		};
	if (returned)
		*returned = 0;
	if (portFailed) {
		if (!OpenDevice())
			return FALSE;
		return DeviceIoControl(*deviceHandle, code, input, inputSize, output,
			outputSize, returned, overlapped);
	}
	if (overlapped || (inputSize && !input) || (outputSize && !output)) {
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	if (inputSize > NIDHOGG_PORT_MAX_TRANSFER_SIZE ||
		outputSize > NIDHOGG_PORT_MAX_TRANSFER_SIZE) {
		SetLastError(ERROR_INSUFFICIENT_BUFFER);
		return FALSE;
	}
	std::vector<UCHAR> payload;
	if (!BuildPortPayload(code, input, inputSize, output, outputSize, payload)) {
		SetLastError(ERROR_INVALID_DATA);
		return FALSE;
	}
	constexpr size_t requestHeaderSize = offsetof(NidhoggPortRequest, Payload);
	constexpr size_t responseHeaderSize = offsetof(NidhoggPortResponse, Payload);
	const size_t wireCapacity = std::max<size_t>(outputSize, payload.size());
	if (requestHeaderSize + payload.size() > NIDHOGG_PORT_MAX_TRANSFER_SIZE ||
		responseHeaderSize + wireCapacity > NIDHOGG_PORT_MAX_TRANSFER_SIZE) {
		SetLastError(ERROR_INSUFFICIENT_BUFFER);
		return FALSE;
	}
	if (requestHeaderSize + payload.size() > NIDHOGG_PORT_MAX_MESSAGE_SIZE ||
		responseHeaderSize + wireCapacity > NIDHOGG_PORT_MAX_MESSAGE_SIZE) {
		constexpr size_t transferHeaderSize = offsetof(NidhoggPortTransfer, Data);
		constexpr size_t writeChunk = NIDHOGG_PORT_MAX_MESSAGE_SIZE - requestHeaderSize - transferHeaderSize;
		constexpr size_t readChunk = NIDHOGG_PORT_MAX_MESSAGE_SIZE - responseHeaderSize;
		static ULONG nextTransferId = 0;
		const ULONG transferId = ++nextTransferId ? nextTransferId : ++nextTransferId;
		// Send one transfer step and validate its reply before advancing transaction state.
		auto sendStep = [&](NidhoggPortTransferOperation operation, size_t offset,
			const UCHAR* data, size_t dataSize, size_t requestedRead,
			ULONG& reportedLength, std::vector<UCHAR>& receivedData) {
				const size_t sentData = operation == NidhoggPortTransferOperation::Write ? dataSize : 0;
				std::vector<UCHAR> request(requestHeaderSize + transferHeaderSize + sentData);
				std::vector<UCHAR> response(responseHeaderSize + requestedRead);
				auto* header = reinterpret_cast<NidhoggPortRequest*>(request.data());
				header->Version = NIDHOGG_PORT_VERSION;
				header->IoctlCode = NIDHOGG_PORT_TRANSFER_CODE;
				header->InputLength = static_cast<ULONG>(transferHeaderSize + sentData);
				header->OutputLength = 0;
				auto* transfer = reinterpret_cast<NidhoggPortTransfer*>(header->Payload);
				transfer->Operation = operation;
				transfer->TransferId = transferId;
				transfer->CommandCode = code;
				transfer->InputLength = inputSize;
				transfer->OutputLength = outputSize;
				transfer->TotalPayloadLength = static_cast<ULONG>(payload.size());
				transfer->TotalOutputCapacity = static_cast<ULONG>(wireCapacity);
				transfer->Offset = static_cast<ULONG>(offset);
				transfer->DataLength = static_cast<ULONG>(operation == NidhoggPortTransferOperation::Read ?
					requestedRead : sentData);
				if (sentData) std::memcpy(transfer->Data, data, sentData);
				DWORD receivedSize = 0;
				const HRESULT hr = FilterSendMessage(portHandle, request.data(),
					static_cast<DWORD>(request.size()), response.data(),
					static_cast<DWORD>(response.size()), &receivedSize);
				if (FAILED(hr)) {
					failPort();
					SetLastError(HRESULT_CODE(hr));
					return false;
				}
				if (receivedSize < responseHeaderSize) {
					failPort();
					SetLastError(ERROR_INVALID_DATA);
					return false;
				}
				const auto* reply = reinterpret_cast<const NidhoggPortResponse*>(response.data());
				if (reply->Version != NIDHOGG_PORT_VERSION ||
					(operation != NidhoggPortTransferOperation::Execute &&
						(reply->OutputLength > requestedRead ||
							responseHeaderSize + reply->OutputLength > receivedSize))) {
					failPort();
					SetLastError(ERROR_INVALID_DATA);
					return false;
				}
				reportedLength = reply->OutputLength;
				if (reply->Status < 0) {
					SetLastError(RtlNtStatusToDosError(reply->Status));
					return false;
				}
				if (operation == NidhoggPortTransferOperation::Read)
					receivedData.assign(reply->Payload, reply->Payload + reply->OutputLength);
				return true;
			};
		ULONG length = 0;
		std::vector<UCHAR> chunk;
		if (!sendStep(NidhoggPortTransferOperation::Begin, 0, nullptr, 0, 0, length, chunk))
			return FALSE;
		// Preserve the original command error while releasing any staged transfer.
		auto abortAfterFailure = [&]() {
			const DWORD error = GetLastError();
			if (!portFailed) {
				ULONG ignored = 0;
				if (!sendStep(NidhoggPortTransferOperation::Abort, 0, nullptr, 0, 0,
					ignored, chunk)) failPort();
			}
			SetLastError(error);
			};
		for (size_t offset = 0; offset < payload.size();) {
			const size_t size = (std::min)(writeChunk, payload.size() - offset);
			if (!sendStep(NidhoggPortTransferOperation::Write, offset,
				payload.data() + offset, size, 0, length, chunk)) {
				abortAfterFailure();
				return FALSE;
			}
			offset += size;
		}
		if (!sendStep(NidhoggPortTransferOperation::Execute, 0, nullptr, 0, 0,
			length, chunk)) {
			abortAfterFailure();
			return FALSE;
		}
		const size_t total = length;
		std::vector<UCHAR> result;
		if (total > wireCapacity) {
			failPort();
			SetLastError(ERROR_INVALID_DATA);
			return FALSE;
		}
		result.reserve(total);
		for (size_t offset = 0; offset < total;) {
			const size_t size = (std::min)(readChunk, total - offset);
			if (!sendStep(NidhoggPortTransferOperation::Read, offset,
				nullptr, 0, size, length, chunk)) {
				abortAfterFailure();
				return FALSE;
			}
			if (!length || length > size) {
				failPort();
				SetLastError(ERROR_INVALID_DATA);
				return FALSE;
			}
			result.insert(result.end(), chunk.begin(), chunk.end());
			offset += length;
		}
		ULONG ignored = 0;
		if (!sendStep(NidhoggPortTransferOperation::Abort, 0, nullptr, 0, 0,
			ignored, chunk)) {
			failPort();
			return FALSE;
		}
		if (!RestorePortOutput(code, output, outputSize, inputSize,
			result.data(), result.size())) {
			failPort();
			SetLastError(ERROR_INVALID_DATA);
			return FALSE;
		}
		if (returned)
			*returned = (std::min)(outputSize, static_cast<DWORD>(result.size()));
		return TRUE;
	}
	std::vector<UCHAR> request(requestHeaderSize + payload.size());
	std::vector<UCHAR> response(responseHeaderSize + std::max<size_t>(outputSize, payload.size()));
	auto* requestHeader = reinterpret_cast<NidhoggPortRequest*>(request.data());
	requestHeader->Version = NIDHOGG_PORT_VERSION;
	requestHeader->IoctlCode = code;
	requestHeader->InputLength = inputSize;
	requestHeader->OutputLength = outputSize;
	if (!payload.empty())
		std::memcpy(requestHeader->Payload, payload.data(), payload.size());
	DWORD received = 0;
	HRESULT result = FilterSendMessage(portHandle, request.data(),
		static_cast<DWORD>(request.size()), response.data(),
		static_cast<DWORD>(response.size()), &received);
	if (FAILED(result)) {
		failPort();
		SetLastError(HRESULT_CODE(result));
		return FALSE;
	}
	if (received < responseHeaderSize) {
		failPort();
		SetLastError(ERROR_INVALID_DATA);
		return FALSE;
	}
	const auto* responseHeader = reinterpret_cast<const NidhoggPortResponse*>(response.data());
	if (responseHeader->Version != NIDHOGG_PORT_VERSION ||
		responseHeader->OutputLength > response.size() - responseHeaderSize ||
		responseHeaderSize + responseHeader->OutputLength > received) {
		failPort();
		SetLastError(ERROR_INVALID_DATA);
		return FALSE;
	}
	if (responseHeader->Status < 0) {
		SetLastError(RtlNtStatusToDosError(responseHeader->Status));
		return FALSE;
	}
	if (!RestorePortOutput(code, output, outputSize, inputSize, responseHeader->Payload,
		responseHeader->OutputLength)) {
		failPort();
		SetLastError(ERROR_INVALID_DATA);
		return FALSE;
	}
	if (returned)
		*returned = (std::min)(outputSize, responseHeader->OutputLength);
	return TRUE;
}
