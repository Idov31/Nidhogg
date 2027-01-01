#include "pch.h"
#include "NidhoggFlt.h"
#include "Nidhogg.h"
#include "MemoryHelper.h"
#include "MemoryAllocator.hpp"
#include "PortMarshalling.hpp"

static PFLT_PORT NidhoggServerPort = nullptr;

static const FLT_OPERATION_REGISTRATION NidhoggOperations[] = {
	{ IRP_MJ_CREATE, 0, NidhoggPreCreate, nullptr },
	{ IRP_MJ_OPERATION_END }
};

// Callback restoration must be able to refuse an unload.
static const FLT_REGISTRATION NidhoggFilterRegistration = {
	sizeof(FLT_REGISTRATION), FLT_REGISTRATION_VERSION,
	FLTFL_REGISTRATION_DO_NOT_SUPPORT_SERVICE_STOP, nullptr,
	NidhoggOperations, NidhoggFilterUnload, NidhoggInstanceSetup
};

/*
* Description:
* StopNidhoggFilter closes the port and unregisters the filter.
*
* Parameters:
* There are no parameters.
*
* Returns:
* There is no return value.
*/
_IRQL_requires_(PASSIVE_LEVEL)
void StopNidhoggFilter() {
	StopNidhoggPort();
	if (NidhoggFilter) {
		FltUnregisterFilter(NidhoggFilter);
		NidhoggFilter = nullptr;
	}
}

/*
* Description:
* InitializeNidhoggFilter registers and starts the minifilter or enables the fallback.
*
* Parameters:
* @DriverObject -- Driver object used for filter registration.
* @RegistryPath -- Service registry path for the filter instance.
*
* Returns:
* NTSTATUS -- Initialization status.
*/
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS InitializeNidhoggFilter(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath) {
	NTSTATUS status = STATUS_SUCCESS;
	NidhoggFilter = nullptr;
	NidhoggServerPort = nullptr;
	if (Features.FltEnabled) {
		PDRIVER_OBJECT driverObject = nullptr;

		if (!Features.DriverReflectivelyLoaded) {
			status = SetFilterRegistryKey(RegistryPath);
			driverObject = DriverObject;
		}
		else {
			UNICODE_STRING driverName = RTL_CONSTANT_STRING(WDF_DRIVER_NAME);

			status = ObReferenceObjectByName(&driverName,
				OBJ_CASE_INSENSITIVE,
				NULL,
				0,
				*IoDriverObjectType,
				KernelMode,
				NULL,
				reinterpret_cast<PVOID*>(&driverObject));

		}

		if (NT_SUCCESS(status)) {
			status = FltRegisterFilter(driverObject, &NidhoggFilterRegistration, &NidhoggFilter);

			if (NT_SUCCESS(status)) {
				NTSTATUS portStatus = StartNidhoggPort();
				if (!NT_SUCCESS(portStatus))
					NidhoggLogger.Warning(DRIVER_PREFIX "Communication port startup failed (0x%08X); IOCTL remains available.\n", portStatus);
				status = FltStartFiltering(NidhoggFilter);

				if (!NT_SUCCESS(status)) {
					StopNidhoggPort();
					FltUnregisterFilter(NidhoggFilter);
					NidhoggFilter = nullptr;
				}
			}
		}
		if (Features.DriverReflectivelyLoaded && driverObject)
			ObDereferenceObject(driverObject);

		if (!NT_SUCCESS(status)) {
			NidhoggLogger.Warning(DRIVER_PREFIX "Filter Manager startup failed (0x%08X); using NTFS hook fallback.\n", status);
			Features.FltEnabled = false;
			if (!reinterpret_cast<PULONG>(ObReferenceObjectByName))
				Features.FileProtection = false;
			status = STATUS_SUCCESS;
		}
	}
	return status;
}

/*
* Description:
* NidhoggFilterUnload releases filter and driver resources when Filter Manager unloads the minifilter.
*
* Parameters:
* @Flags [FLT_FILTER_UNLOAD_FLAGS] -- Flags supplied by Filter Manager.
*
* Returns:
* @status [NTSTATUS] -- STATUS_SUCCESS after cleanup.
*/
_IRQL_requires_same_
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS NidhoggFilterUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags) {
	UNREFERENCED_PARAMETER(Flags);
	if (NidhoggAntiAnalysisHandler) {
		NTSTATUS status = NidhoggAntiAnalysisHandler->PrepareCallbackUnload();
		if (!NT_SUCCESS(status))
			return status;
	}
	NidhoggUnload(NidhoggDriverObject);
	return STATUS_SUCCESS;
}

/*
* Description:
* NidhoggInstanceSetup limits file protection to NTFS volumes.
*
* Parameters:
* @FltObjects           [PCFLT_RELATED_OBJECTS] -- Related filter objects, unused.
* @Flags                [FLT_INSTANCE_SETUP_FLAGS] -- Instance setup flags, unused.
* @VolumeDeviceType     [DEVICE_TYPE] -- Volume device type, unused.
* @VolumeFilesystemType [FLT_FILESYSTEM_TYPE] -- File system type of the volume.
*
* Returns:
* @status [NTSTATUS] -- Whether Filter Manager should attach to the volume.
*/
_IRQL_requires_same_
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS NidhoggInstanceSetup(_In_ PCFLT_RELATED_OBJECTS FltObjects,
	_In_ FLT_INSTANCE_SETUP_FLAGS Flags, _In_ DEVICE_TYPE VolumeDeviceType,
	_In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType) {
	UNREFERENCED_PARAMETER(FltObjects);
	UNREFERENCED_PARAMETER(Flags);
	UNREFERENCED_PARAMETER(VolumeDeviceType);
	return VolumeFilesystemType == FLT_FSTYPE_NTFS ? STATUS_SUCCESS : STATUS_FLT_DO_NOT_ATTACH;
}

/*
* Description:
* SetFilterRegistryKey registers the default minifilter instance without an INF.
*
* Parameters:
* @RegistryPath [PUNICODE_STRING] -- The driver's service registry path.
*
* Returns:
* @status [NTSTATUS] -- Whether all instance values were written.
*/
_IRQL_requires_same_
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS SetFilterRegistryKey(_In_ PUNICODE_STRING RegistryPath) {
	if (!RegistryPath || !RegistryPath->Buffer)
		return STATUS_INVALID_PARAMETER;

	HANDLE serviceKey = nullptr;
	HANDLE parametersKey = nullptr;
	HANDLE instancesKey = nullptr;
	HANDLE instanceKey = nullptr;
	OBJECT_ATTRIBUTES attributes = {};
	UNICODE_STRING parametersName = RTL_CONSTANT_STRING(L"Parameters");
	UNICODE_STRING instancesName = RTL_CONSTANT_STRING(L"Instances");
	UNICODE_STRING instanceName = RTL_CONSTANT_STRING(FILE_FILTER_INSTANCE_NAME);
	UNICODE_STRING defaultValue = RTL_CONSTANT_STRING(L"DefaultInstance");
	UNICODE_STRING altitudeValue = RTL_CONSTANT_STRING(L"Altitude");
	UNICODE_STRING flagsValue = RTL_CONSTANT_STRING(L"Flags");
	ULONG flags = 0;
	NTSTATUS status = STATUS_SUCCESS;

	InitializeObjectAttributes(&attributes, RegistryPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, nullptr, nullptr);
	status = ZwOpenKey(&serviceKey, KEY_CREATE_SUB_KEY | KEY_SET_VALUE, &attributes);

	if (!NT_SUCCESS(status))
		return status;

	HANDLE parentKey = serviceKey;
	if (WindowsBuildNumber >= WIN_11_24H2) {
		InitializeObjectAttributes(&attributes, &parametersName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
			serviceKey, nullptr);
		status = ZwCreateKey(&parametersKey, KEY_CREATE_SUB_KEY | KEY_SET_VALUE, &attributes,
			0, nullptr, REG_OPTION_NON_VOLATILE, nullptr);
		if (!NT_SUCCESS(status))
			goto Cleanup;
		parentKey = parametersKey;
	}

	InitializeObjectAttributes(&attributes, &instancesName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
		parentKey, nullptr);
	status = ZwCreateKey(&instancesKey, KEY_CREATE_SUB_KEY | KEY_SET_VALUE, &attributes,
		0, nullptr, REG_OPTION_NON_VOLATILE, nullptr);
	if (!NT_SUCCESS(status))
		goto Cleanup;

	status = ZwSetValueKey(instancesKey, &defaultValue, 0, REG_SZ,
		const_cast<WCHAR*>(FILE_FILTER_INSTANCE_NAME), sizeof(FILE_FILTER_INSTANCE_NAME));
	if (!NT_SUCCESS(status))
		goto Cleanup;

	InitializeObjectAttributes(&attributes, &instanceName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
		instancesKey, nullptr);
	status = ZwCreateKey(&instanceKey, KEY_SET_VALUE, &attributes,
		0, nullptr, REG_OPTION_NON_VOLATILE, nullptr);
	if (!NT_SUCCESS(status))
		goto Cleanup;

	status = ZwSetValueKey(instanceKey, &altitudeValue, 0, REG_SZ,
		const_cast<WCHAR*>(FILE_FILTER_ALTITUDE), sizeof(FILE_FILTER_ALTITUDE));
	if (NT_SUCCESS(status))
		status = ZwSetValueKey(instanceKey, &flagsValue, 0, REG_DWORD, &flags, sizeof(flags));

Cleanup:
	if (instanceKey)
		ZwClose(instanceKey);
	if (instancesKey)
		ZwClose(instancesKey);
	if (parametersKey)
		ZwClose(parametersKey);
	ZwClose(serviceKey);
	return status;
}

/*
* Description:
* StartNidhoggPort creates the secured communication port for the registered filter.
*
* Parameters:
* None.
*
* Returns:
* NTSTATUS -- Port creation status.
*/
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS StartNidhoggPort() {
	PSECURITY_DESCRIPTOR securityDescriptor = nullptr;
	NTSTATUS status = FltBuildDefaultSecurityDescriptor(&securityDescriptor, FLT_PORT_ALL_ACCESS);
	if (!NT_SUCCESS(status))
		return status;

	UNICODE_STRING portName = RTL_CONSTANT_STRING(NIDHOGG_PORT_NAME);
	OBJECT_ATTRIBUTES attributes;
	InitializeObjectAttributes(&attributes, &portName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
		nullptr, securityDescriptor);
	status = FltCreateCommunicationPort(NidhoggFilter, &NidhoggServerPort, &attributes,
		nullptr, NidhoggPortConnect, NidhoggPortDisconnect, NidhoggPortMessage, 16);
	FltFreeSecurityDescriptor(securityDescriptor);
	return status;
}

/*
* Description:
* StopNidhoggPort closes the server port so new clients cannot connect.
*
* Parameters:
* None.
*
* Returns:
* None.
*/
_IRQL_requires_(PASSIVE_LEVEL)
void StopNidhoggPort() {
	if (NidhoggServerPort) {
		FltCloseCommunicationPort(NidhoggServerPort);
		NidhoggServerPort = nullptr;
	}
}

/*
* Description:
* NidhoggPortConnect allocates the state for one accepted client connection.
*
* Parameters:
* @ClientPort -- Filter Manager client port.
* @ServerPortCookie -- Unused server context.
* @ConnectionContext -- Unused client context.
* @SizeOfContext -- Must be zero.
* @ConnectionCookie -- Receives the owned connection state.
*
* Returns:
* NTSTATUS -- Connection acceptance status.
*/
NTSTATUS NidhoggPortConnect(_In_ PFLT_PORT ClientPort, _In_opt_ PVOID ServerPortCookie,
	_In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext, _In_ ULONG SizeOfContext,
	_Outptr_ PVOID* ConnectionCookie) {
	UNREFERENCED_PARAMETER(ServerPortCookie);
	UNREFERENCED_PARAMETER(ConnectionContext);
	if (!ConnectionCookie || SizeOfContext != 0 || NidhoggTeardownStarted)
		return STATUS_INVALID_PARAMETER;
	auto connection = AllocateMemory<NidhoggPortConnection*>(sizeof(NidhoggPortConnection));
	if (!connection)
		return STATUS_INSUFFICIENT_RESOURCES;
	connection->Port = ClientPort;
	KeInitializeMutex(&connection->Lock, 0);
	*ConnectionCookie = connection;
	return STATUS_SUCCESS;
}

/*
* Description:
* NidhoggPortDisconnect closes a client port and releases its staged transfer.
*
* Parameters:
* @ConnectionCookie -- Connection state allocated by NidhoggPortConnect.
*
* Returns:
* None.
*/
void NidhoggPortDisconnect(_In_opt_ PVOID ConnectionCookie) {
	auto connection = static_cast<NidhoggPortConnection*>(ConnectionCookie);
	if (!connection)
		return;
	if (NidhoggFilter)
		FltCloseClientPort(NidhoggFilter, &connection->Port);
	KeWaitForSingleObject(&connection->Lock, Executive, KernelMode, FALSE, nullptr);
	if (connection->Payload)
		FreeVirtualMemory(connection->Payload);
	KeReleaseMutex(&connection->Lock, FALSE);
	FreeVirtualMemory(connection);
}

/*
* Description:
* DispatchPortPayload applies the shared port marshalling and command path once.
*
* Parameters:
* @code -- Existing command identifier.
* @payload -- Captured kernel request and response storage.
* @inputLength -- Logical command input size.
* @outputLength -- Logical command output size.
* @payloadLength -- Bytes received from the client.
* @capacity -- Allocated storage capacity.
* @wireBytes -- Receives the encoded result size.
*
* Returns:
* NTSTATUS -- Command or marshalling status.
*/
static NTSTATUS DispatchPortPayload(ULONG code, UCHAR* payload, ULONG inputLength,
	ULONG outputLength, ULONG payloadLength, ULONG capacity, SIZE_T* wireBytes) {
	if (!wireBytes)
		return STATUS_INVALID_PARAMETER;
	*wireBytes = 0;
	NTSTATUS status = PreparePortPayload(code, payload, inputLength, outputLength,
		payloadLength, capacity);
	if (!NT_SUCCESS(status))
		return status;
	status = NidhoggDispatchCommand(NidhoggDriverObject->DeviceObject, code, payload,
		inputLength, outputLength, capacity, KernelMode, wireBytes);
	if (!NT_SUCCESS(status)) {
		*wireBytes = 0;
		return status;
	}
	status = FinishPortPayload(code, payload, outputLength, capacity, wireBytes);
	if (!NT_SUCCESS(status))
		*wireBytes = 0;
	return status;
}

/*
* Description:
* NidhoggPortMessage captures and validates a client message, dispatches it once, and returns its result.
*
* Parameters:
* @PortCookie -- Connection state.
* @InputBuffer -- Unlocked user request in the calling process.
* @InputBufferLength -- Request capacity in bytes.
* @OutputBuffer -- Unlocked user reply in the calling process.
* @OutputBufferLength -- Reply capacity in bytes.
* @ReturnOutputBufferLength -- Receives the number of reply bytes.
*
* Returns:
* NTSTATUS -- Transport status; command status is carried in the reply.
*/
NTSTATUS NidhoggPortMessage(_In_opt_ PVOID PortCookie, _In_reads_bytes_opt_(InputBufferLength) PVOID InputBuffer,
	_In_ ULONG InputBufferLength, _Out_writes_bytes_to_opt_(OutputBufferLength, *ReturnOutputBufferLength) PVOID OutputBuffer,
	_In_ ULONG OutputBufferLength, _Out_ PULONG ReturnOutputBufferLength) {
	const ULONG requestHeader = FIELD_OFFSET(NidhoggPortRequest, Payload);
	const ULONG responseHeader = FIELD_OFFSET(NidhoggPortResponse, Payload);
	if (!ReturnOutputBufferLength)
		return STATUS_INVALID_PARAMETER;
	*ReturnOutputBufferLength = 0;
	if (!PortCookie || !InputBuffer || !OutputBuffer || InputBufferLength < requestHeader ||
		OutputBufferLength < responseHeader || InputBufferLength > NIDHOGG_PORT_MAX_MESSAGE_SIZE ||
		OutputBufferLength > NIDHOGG_PORT_MAX_MESSAGE_SIZE || NidhoggTeardownStarted)
		return STATUS_INVALID_BUFFER_SIZE;

	NidhoggPortRequest request{};
	NTSTATUS status = WriteProcessMemory(InputBuffer, PsGetCurrentProcess(),
		&request, requestHeader, UserMode, false, false);
	if (!NT_SUCCESS(status))
		return status;
	ULONG payloadLength = InputBufferLength - requestHeader;
	ULONG outputCapacity = OutputBufferLength - responseHeader;
	if (request.Version != NIDHOGG_PORT_VERSION || request.InputLength > payloadLength ||
		request.OutputLength > outputCapacity)
		return STATUS_INVALID_PARAMETER;
	if (request.IoctlCode == NIDHOGG_PORT_TRANSFER_CODE)
		return NidhoggPortTransferMessage(static_cast<NidhoggPortConnection*>(PortCookie), request,
			InputBuffer, InputBufferLength, OutputBuffer, OutputBufferLength, ReturnOutputBufferLength);

	ULONG capacity = payloadLength > outputCapacity ? payloadLength : outputCapacity;
	if (capacity == 0)
		capacity = 1;
	MemoryAllocator<UCHAR*> data(capacity);
	if (!data.IsValid())
		return STATUS_INSUFFICIENT_RESOURCES;
	status = WriteProcessMemory(static_cast<UCHAR*>(InputBuffer) + requestHeader, PsGetCurrentProcess(),
		data.Get(), payloadLength, UserMode, false, false);
	if (!NT_SUCCESS(status))
		return status;

	SIZE_T wireBytes = 0;
	status = DispatchPortPayload(request.IoctlCode, data.Get(), request.InputLength,
		request.OutputLength, payloadLength, capacity, &wireBytes);
	if (wireBytes > outputCapacity || wireBytes > MAXULONG) {
		status = STATUS_BUFFER_TOO_SMALL;
		wireBytes = 0;
	}
	NidhoggPortResponse response{ NIDHOGG_PORT_VERSION, status, static_cast<ULONG>(wireBytes) };
	NTSTATUS copyStatus = WriteProcessMemory(&response, PsGetCurrentProcess(),
		OutputBuffer, responseHeader, KernelMode, false, false);
	if (!NT_SUCCESS(copyStatus))
		return copyStatus;
	if (wireBytes) {
		copyStatus = WriteProcessMemory(data.Get(), PsGetCurrentProcess(),
			static_cast<UCHAR*>(OutputBuffer) + responseHeader, wireBytes, KernelMode, false, false);
		if (!NT_SUCCESS(copyStatus))
			return copyStatus;
	}
	*ReturnOutputBufferLength = responseHeader + static_cast<ULONG>(wireBytes);
	return STATUS_SUCCESS;
}

/*
* Description:
* NidhoggPortTransferMessage processes one bounded transfer step under the connection mutex.
*
* Parameters:
* @connection -- Owns the staged request and result.
* @request -- Captured outer request header.
* @inputBuffer -- User request containing the transfer step.
* @inputBufferLength -- Request capacity in bytes.
* @outputBuffer -- User reply buffer.
* @outputBufferLength -- Reply capacity in bytes.
* @returnOutputBufferLength -- Receives the number of reply bytes.
*
* Returns:
* NTSTATUS -- Transport status; each step executes at PASSIVE_LEVEL.
*/
NTSTATUS NidhoggPortTransferMessage(NidhoggPortConnection* connection, const NidhoggPortRequest& request,
	PVOID inputBuffer, ULONG inputBufferLength, PVOID outputBuffer, ULONG outputBufferLength,
	PULONG returnOutputBufferLength) {
	const ULONG requestHeader = FIELD_OFFSET(NidhoggPortRequest, Payload);
	const ULONG transferHeader = FIELD_OFFSET(NidhoggPortTransfer, Data);
	const ULONG responseHeader = FIELD_OFFSET(NidhoggPortResponse, Payload);
	ULONG payloadLength = inputBufferLength - requestHeader;
	if (!connection || payloadLength < transferHeader || request.InputLength != payloadLength)
		return STATUS_INVALID_BUFFER_SIZE;
	NidhoggPortTransfer transfer{};
	NTSTATUS status = WriteProcessMemory(static_cast<UCHAR*>(inputBuffer) + requestHeader, PsGetCurrentProcess(),
		&transfer, transferHeader, UserMode, false, false);
	if (!NT_SUCCESS(status))
		return status;
	if (!transfer.TransferId ||
		(transfer.Operation == NidhoggPortTransferOperation::Read ?
			payloadLength != transferHeader : transfer.DataLength != payloadLength - transferHeader))
		return STATUS_INVALID_BUFFER_SIZE;

	ULONG outputCapacity = outputBufferLength - responseHeader;
	ULONG returned = 0;
	NTSTATUS commandStatus = STATUS_SUCCESS;
	KeWaitForSingleObject(&connection->Lock, Executive, KernelMode, FALSE, nullptr);
	switch (transfer.Operation) {
	case NidhoggPortTransferOperation::Begin: {
		if (connection->Payload || transfer.DataLength ||
			(!transfer.TotalPayloadLength && !transfer.TotalOutputCapacity) ||
			transfer.TotalPayloadLength > NIDHOGG_PORT_MAX_TRANSFER_SIZE ||
			transfer.TotalOutputCapacity > NIDHOGG_PORT_MAX_TRANSFER_SIZE ||
			transfer.InputLength > transfer.TotalPayloadLength ||
			transfer.OutputLength > transfer.TotalOutputCapacity ||
			transfer.CommandCode == NIDHOGG_PORT_TRANSFER_CODE) {
			commandStatus = STATUS_INVALID_PARAMETER;
			break;
		}
		ULONG capacity = transfer.TotalPayloadLength > transfer.TotalOutputCapacity ?
			transfer.TotalPayloadLength : transfer.TotalOutputCapacity;
		connection->Payload = AllocateMemory<UCHAR*>(capacity);
		if (!connection->Payload) {
			commandStatus = STATUS_INSUFFICIENT_RESOURCES;
			break;
		}
		connection->Capacity = capacity;
		connection->TotalPayloadLength = transfer.TotalPayloadLength;
		connection->TotalOutputCapacity = transfer.TotalOutputCapacity;
		connection->InputLength = transfer.InputLength;
		connection->OutputLength = transfer.OutputLength;
		connection->CommandCode = transfer.CommandCode;
		connection->TransferId = transfer.TransferId;
		connection->NextOffset = 0;
		connection->ResultLength = 0;
		connection->Executed = false;
		break;
	}
	case NidhoggPortTransferOperation::Write:
		if (!connection->Payload || connection->TransferId != transfer.TransferId ||
			connection->Executed || transfer.Offset != connection->NextOffset ||
			transfer.DataLength > connection->TotalPayloadLength - connection->NextOffset) {
			commandStatus = STATUS_INVALID_PARAMETER;
			break;
		}
		commandStatus = WriteProcessMemory(static_cast<UCHAR*>(inputBuffer) + requestHeader + transferHeader, PsGetCurrentProcess(),
			connection->Payload + transfer.Offset, transfer.DataLength, UserMode, false, false);
		if (NT_SUCCESS(commandStatus))
			connection->NextOffset += transfer.DataLength;
		break;
	case NidhoggPortTransferOperation::Execute: {
		if (!connection->Payload || connection->TransferId != transfer.TransferId ||
			connection->Executed || transfer.DataLength ||
			connection->NextOffset != connection->TotalPayloadLength) {
			commandStatus = STATUS_INVALID_PARAMETER;
			break;
		}
		connection->Executed = true;
		SIZE_T wireBytes = 0;
		commandStatus = DispatchPortPayload(connection->CommandCode, connection->Payload,
			connection->InputLength, connection->OutputLength, connection->TotalPayloadLength,
			connection->Capacity, &wireBytes);
		if (NT_SUCCESS(commandStatus) && wireBytes <= connection->TotalOutputCapacity)
			connection->ResultLength = static_cast<ULONG>(wireBytes);
		else if (NT_SUCCESS(commandStatus))
			commandStatus = STATUS_BUFFER_TOO_SMALL;
		connection->ResultStatus = commandStatus;
		returned = connection->ResultLength;
		break;
	}
	case NidhoggPortTransferOperation::Read:
		if (!connection->Payload || connection->TransferId != transfer.TransferId ||
			!connection->Executed || !NT_SUCCESS(connection->ResultStatus) ||
			transfer.Offset > connection->ResultLength) {
			commandStatus = STATUS_INVALID_PARAMETER;
			break;
		}
		returned = connection->ResultLength - transfer.Offset;
		if (returned > transfer.DataLength)
			returned = transfer.DataLength;
		if (returned > outputCapacity)
			returned = outputCapacity;
		if (returned > 0) {
			status = WriteProcessMemory(connection->Payload + transfer.Offset, PsGetCurrentProcess(),
				static_cast<UCHAR*>(outputBuffer) + responseHeader, returned, KernelMode, false, false);
			if (!NT_SUCCESS(status))
				commandStatus = status;
		}
		break;
	case NidhoggPortTransferOperation::Abort:
		if (!connection->Payload || connection->TransferId != transfer.TransferId || transfer.DataLength) {
			commandStatus = STATUS_INVALID_PARAMETER;
			break;
		}
		FreeVirtualMemory(connection->Payload);
		connection->Capacity = 0;
		connection->TransferId = 0;
		connection->Executed = false;
		break;
	default:
		commandStatus = STATUS_INVALID_PARAMETER;
		break;
	}
	NidhoggPortResponse response{ NIDHOGG_PORT_VERSION, commandStatus, returned };
	status = WriteProcessMemory(&response, PsGetCurrentProcess(),
		outputBuffer, responseHeader, KernelMode, false, false);
	KeReleaseMutex(&connection->Lock, FALSE);
	if (!NT_SUCCESS(status))
		return status;
	*returnOutputBufferLength = responseHeader +
		(transfer.Operation == NidhoggPortTransferOperation::Read && NT_SUCCESS(commandStatus) ? returned : 0);
	return STATUS_SUCCESS;
}
