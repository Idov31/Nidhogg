#include "pch.h"
#include "NofApi.h"
#include "NidhoggCommon.h"
#include "IoctlShared.h"
#include "NofApiResults.h"
#include "NofApiAdvanced.h"
#include "MemoryHelper.h"

extern PDRIVER_OBJECT NidhoggDriverObject;
extern LONG NidhoggTeardownStarted;


template <typename T>
static NTSTATUS CaptureNofRequest(const T* request, T& captured) {
	if (!request || KeGetCurrentIrql() != PASSIVE_LEVEL)
		return STATUS_INVALID_PARAMETER;
	NTSTATUS status = CopyKernelBuffer(&captured, sizeof(captured), request, sizeof(T));
	if (!NT_SUCCESS(status)) return status;
	return captured.Header.Size == sizeof(T) &&
		captured.Header.Version == NIDHOGG_NOF_API_VERSION ?
		STATUS_SUCCESS : STATUS_REVISION_MISMATCH;
}

static NTSTATUS DispatchNofCommand(ULONG code, void* input, ULONG size) {
	if (!NidhoggDriverObject || !NidhoggDriverObject->DeviceObject ||
		InterlockedCompareExchange(&NidhoggTeardownStarted, 0, 0) != 0)
		return STATUS_DEVICE_NOT_READY;
	return NofApiCallIoctl(NidhoggDriverObject->DeviceObject, code, input, size);
}

extern "C" NTSTATUS nidhogg$ProtectUnprotectProcess(const NofApiProcessState* request) {
	NofApiProcessState value{};
	NTSTATUS status = CaptureNofRequest(request, value);
	if (!NT_SUCCESS(status)) return status;
	if (!value.Pid || value.Enabled > 1) return STATUS_INVALID_PARAMETER;
	IoctlProcessEntry input{ value.Pid, value.Enabled != 0 };
	return DispatchNofCommand(IOCTL_PROTECT_UNPROTECT_PROCESS, &input, sizeof(input));
}

extern "C" NTSTATUS nidhogg$ClearProcesses(const NofApiTypeRequest* request) {
	NofApiTypeRequest value{};
	NTSTATUS status = CaptureNofRequest(request, value);
	if (!NT_SUCCESS(status)) return status;
	if (value.Type > static_cast<ULONG>(ProcessType::All)) return STATUS_INVALID_PARAMETER;
	auto input = static_cast<ProcessType>(value.Type);
	return DispatchNofCommand(IOCTL_CLEAR_PROCESSES, &input, sizeof(input));
}

extern "C" NTSTATUS nidhogg$HideUnhideProcess(const NofApiProcessState* request) {
	NofApiProcessState value{};
	NTSTATUS status = CaptureNofRequest(request, value);
	if (!NT_SUCCESS(status)) return status;
	if (!value.Pid || value.Enabled > 1) return STATUS_INVALID_PARAMETER;
	IoctlProcessEntry input{ value.Pid, value.Enabled != 0 };
	return DispatchNofCommand(IOCTL_HIDE_UNHIDE_PROCESS, &input, sizeof(input));
}

extern "C" NTSTATUS nidhogg$ElevateProcess(const NofApiProcessId* request) {
	NofApiProcessId value{};
	NTSTATUS status = CaptureNofRequest(request, value);
	if (!NT_SUCCESS(status)) return status;
	if (!value.Pid) return STATUS_INVALID_PARAMETER;
	return DispatchNofCommand(IOCTL_ELEVATE_PROCESS, &value.Pid, sizeof(value.Pid));
}

extern "C" NTSTATUS nidhogg$SetProcessSignatureLevel(const NofApiProcessSignature* request) {
	NofApiProcessSignature value{};
	NTSTATUS status = CaptureNofRequest(request, value);
	if (!NT_SUCCESS(status)) return status;
	if (!value.Pid) return STATUS_INVALID_PARAMETER;
	IoctlProcessSignature input{ value.Pid, value.SignerType, value.SignatureSigner };
	return DispatchNofCommand(IOCTL_SET_PROCESS_SIGNATURE_LEVEL, &input, sizeof(input));
}

extern "C" NTSTATUS nidhogg$ProtectUnprotectThread(const NofApiThreadState* request) {
	NofApiThreadState value{};
	NTSTATUS status = CaptureNofRequest(request, value);
	if (!NT_SUCCESS(status)) return status;
	if (!value.Tid || value.Enabled > 1) return STATUS_INVALID_PARAMETER;
	IoctlThreadEntry input{ value.Tid, value.Enabled != 0 };
	return DispatchNofCommand(IOCTL_PROTECT_UNPROTECT_THREAD, &input, sizeof(input));
}

extern "C" NTSTATUS nidhogg$ClearThreads(const NofApiTypeRequest* request) {
	NofApiTypeRequest value{};
	NTSTATUS status = CaptureNofRequest(request, value);
	if (!NT_SUCCESS(status)) return status;
	if (value.Type > static_cast<ULONG>(ThreadType::All)) return STATUS_INVALID_PARAMETER;
	auto input = static_cast<ThreadType>(value.Type);
	return DispatchNofCommand(IOCTL_CLEAR_THREADS, &input, sizeof(input));
}

extern "C" NTSTATUS nidhogg$HideUnhideThread(const NofApiThreadState* request) {
	NofApiThreadState value{};
	NTSTATUS status = CaptureNofRequest(request, value);
	if (!NT_SUCCESS(status)) return status;
	if (!value.Tid || value.Enabled > 1) return STATUS_INVALID_PARAMETER;
	IoctlThreadEntry input{ value.Tid, value.Enabled != 0 };
	return DispatchNofCommand(IOCTL_HIDE_UNHIDE_THREAD, &input, sizeof(input));
}

extern "C" NTSTATUS nidhogg$ProtectUnprotectFile(const NofApiFileState* request) {
	NofApiFileState value{};
	NTSTATUS status = CaptureNofRequest(request, value);
	if (!NT_SUCCESS(status)) return status;
	if (value.Enabled > 1 || !value.Path[0] ||
		wcsnlen_s(value.Path, RTL_NUMBER_OF(value.Path)) == RTL_NUMBER_OF(value.Path))
		return STATUS_INVALID_PARAMETER;
	IoctlFileItem input{ value.Path, value.Enabled != 0 };
	return DispatchNofCommand(IOCTL_PROTECT_UNPROTECT_FILE, &input, sizeof(input));
}

extern "C" NTSTATUS nidhogg$ClearProtectedFiles(const NofApiTypeRequest* request) {
	NofApiTypeRequest value{};
	NTSTATUS status = CaptureNofRequest(request, value);
	if (!NT_SUCCESS(status)) return status;
	if (value.Type > static_cast<ULONG>(FileType::All)) return STATUS_INVALID_PARAMETER;
	auto input = static_cast<FileType>(value.Type);
	return DispatchNofCommand(IOCTL_CLEAR_PROTECTED_FILES, &input, sizeof(input));
}

static NTSTATUS DispatchRegistryItem(const NofApiRegistryItem* request, ULONG code) {
	NofApiRegistryItem value{};
	NTSTATUS status = CaptureNofRequest(request, value);
	if (!NT_SUCCESS(status)) return status;
	if (value.Type > static_cast<ULONG>(RegItemType::HiddenValue) || !value.KeyPath[0] ||
		wcsnlen_s(value.KeyPath, RTL_NUMBER_OF(value.KeyPath)) == RTL_NUMBER_OF(value.KeyPath) ||
		wcsnlen_s(value.ValueName, RTL_NUMBER_OF(value.ValueName)) == RTL_NUMBER_OF(value.ValueName) ||
		((value.Type == static_cast<ULONG>(RegItemType::ProtectedValue) ||
			value.Type == static_cast<ULONG>(RegItemType::HiddenValue)) && !value.ValueName[0]))
		return STATUS_INVALID_PARAMETER;
	IoctlRegItem input{};
	input.Type = static_cast<RegItemType>(value.Type);
	status = CopyKernelBuffer(input.KeyPath, sizeof(input.KeyPath), value.KeyPath, sizeof(value.KeyPath));
	if (!NT_SUCCESS(status)) return status;
	status = CopyKernelBuffer(input.ValueName, sizeof(input.ValueName), value.ValueName, sizeof(value.ValueName));
	if (!NT_SUCCESS(status)) return status;
	return DispatchNofCommand(code, &input, sizeof(input));
}

extern "C" NTSTATUS nidhogg$ProtectHideRegitem(const NofApiRegistryItem* request) {
	return DispatchRegistryItem(request, IOCTL_PROTECT_HIDE_REGITEM);
}

extern "C" NTSTATUS nidhogg$UnprotectUnhideRegitem(const NofApiRegistryItem* request) {
	return DispatchRegistryItem(request, IOCTL_UNPROTECT_UNHIDE_REGITEM);
}

extern "C" NTSTATUS nidhogg$ClearRegitems(const NofApiTypeRequest* request) {
	NofApiTypeRequest value{};
	NTSTATUS status = CaptureNofRequest(request, value);
	if (!NT_SUCCESS(status)) return status;
	if (value.Type > static_cast<ULONG>(RegItemType::HiddenValue)) return STATUS_INVALID_PARAMETER;
	auto input = static_cast<RegItemType>(value.Type);
	return DispatchNofCommand(IOCTL_CLEAR_REGITEMS, &input, sizeof(input));
}

extern "C" NTSTATUS nidhogg$EnableDisableEtwti(const NofApiBooleanRequest* request) {
	NofApiBooleanRequest value{};
	NTSTATUS status = CaptureNofRequest(request, value);
	if (!NT_SUCCESS(status)) return status;
	if (value.Enabled > 1) return STATUS_INVALID_PARAMETER;
	bool input = value.Enabled != 0;
	return DispatchNofCommand(IOCTL_ENABLE_DISABLE_ETWTI, &input, sizeof(input));
}

extern "C" NTSTATUS nidhogg$HideUnhidePort(const NofApiPortState* request) {
	NofApiPortState value{};
	NTSTATUS status = CaptureNofRequest(request, value);
	if (!NT_SUCCESS(status)) return status;
	if (value.Type > static_cast<ULONG>(PortType::UDP) || !value.Port ||
		value.Remote > 1 || value.Enabled > 1) return STATUS_INVALID_PARAMETER;
	IoctlHiddenPort input{};
	input.Type = static_cast<PortType>(value.Type);
	input.Port = value.Port;
	input.Remote = value.Remote != 0;
	input.Hide = value.Enabled != 0;
	return DispatchNofCommand(IOCTL_HIDE_UNHIDE_PORT, &input, sizeof(input));
}

extern "C" NTSTATUS nidhogg$ClearHiddenPorts(const NofApiTypeRequest* request) {
	NofApiTypeRequest value{};
	NTSTATUS status = CaptureNofRequest(request, value);
	if (!NT_SUCCESS(status)) return status;
	if (value.Type > static_cast<ULONG>(PortType::All)) return STATUS_INVALID_PARAMETER;
	auto input = static_cast<PortType>(value.Type);
	return DispatchNofCommand(IOCTL_CLEAR_HIDDEN_PORTS, &input, sizeof(input));
}

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS NofApiCallIoctl(_In_ PDEVICE_OBJECT device, _In_ ULONG code,
	_In_reads_bytes_opt_(inputLength) void* input, _In_ ULONG inputLength,
	_Out_writes_bytes_opt_(outputLength) void* output, _In_ ULONG outputLength) {
	if (!device || (inputLength && !input) || (outputLength && !output))
		return STATUS_INVALID_PARAMETER;
	KEVENT event{};
	IO_STATUS_BLOCK ioStatus{};
	KeInitializeEvent(&event, NotificationEvent, FALSE);
	PIRP irp = IoBuildDeviceIoControlRequest(code, device, input, inputLength,
		output, outputLength, FALSE, &event, &ioStatus);
	if (!irp)
		return STATUS_INSUFFICIENT_RESOURCES;
	NTSTATUS status = IoCallDriver(device, irp);
	if (status == STATUS_PENDING) {
		KeWaitForSingleObject(&event, Executive, KernelMode, FALSE, nullptr);
		status = ioStatus.Status;
	}
	return NT_SUCCESS(status) ? ioStatus.Status : status;
}

_IRQL_requires_(PASSIVE_LEVEL)
PVOID ResolveNidhoggNofImport(_In_z_ const CHAR* functionName) {
	if (!functionName)
		return nullptr;
	struct ImportEntry { const CHAR* Name; PVOID Address; };
	const ImportEntry commands[] = {
		{ "ProtectUnprotectProcess", reinterpret_cast<PVOID>(&nidhogg$ProtectUnprotectProcess) },
		{ "ClearProcesses", reinterpret_cast<PVOID>(&nidhogg$ClearProcesses) },
		{ "HideUnhideProcess", reinterpret_cast<PVOID>(&nidhogg$HideUnhideProcess) },
		{ "ElevateProcess", reinterpret_cast<PVOID>(&nidhogg$ElevateProcess) },
		{ "SetProcessSignatureLevel", reinterpret_cast<PVOID>(&nidhogg$SetProcessSignatureLevel) },
		{ "ProtectUnprotectThread", reinterpret_cast<PVOID>(&nidhogg$ProtectUnprotectThread) },
		{ "ClearThreads", reinterpret_cast<PVOID>(&nidhogg$ClearThreads) },
		{ "HideUnhideThread", reinterpret_cast<PVOID>(&nidhogg$HideUnhideThread) },
		{ "ProtectUnprotectFile", reinterpret_cast<PVOID>(&nidhogg$ProtectUnprotectFile) },
		{ "ClearProtectedFiles", reinterpret_cast<PVOID>(&nidhogg$ClearProtectedFiles) },
		{ "ProtectHideRegitem", reinterpret_cast<PVOID>(&nidhogg$ProtectHideRegitem) },
		{ "UnprotectUnhideRegitem", reinterpret_cast<PVOID>(&nidhogg$UnprotectUnhideRegitem) },
		{ "ClearRegitems", reinterpret_cast<PVOID>(&nidhogg$ClearRegitems) },
		{ "EnableDisableEtwti", reinterpret_cast<PVOID>(&nidhogg$EnableDisableEtwti) },
		{ "HideUnhidePort", reinterpret_cast<PVOID>(&nidhogg$HideUnhidePort) },
		{ "ClearHiddenPorts", reinterpret_cast<PVOID>(&nidhogg$ClearHiddenPorts) }
	};
	static_assert(RTL_NUMBER_OF(commands) == 16);
	for (const auto& command : commands) {
		if (strcmp(command.Name, functionName) == 0)
			return command.Address;
	}
	PVOID result = ResolveNidhoggNofResultImport(functionName);
	return result ? result : ResolveNidhoggNofAdvancedImport(functionName);
}
