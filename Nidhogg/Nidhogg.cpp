#include "pch.h"
#include "Nidhogg.h"
#include "MemoryHelper.h"
#include "MemoryAllocator.hpp"
#include "PortMarshalling.hpp"
#ifdef NIDHOGG_SCRIPT_ENABLED
#include "ScriptEngine.h"
#include <InitialOperationsGenerated.h>
#endif
/*
* Description:
* DriverEntry starts the driver directly or creates it for reflective loading.
*
* Parameters:
* @DriverObject [PDRIVER_OBJECT]  -- The driver object supplied by the I/O manager.
* @RegistryPath [PUNICODE_STRING] -- The driver's service registry path.
*
* Returns:
* @status [NTSTATUS] -- Whether driver initialization succeeded.
*/
extern "C"
_Function_class_(DRIVER_INITIALIZE)
_IRQL_requires_same_
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
#ifdef DRIVER_REFLECTIVELY_LOADED
	UNREFERENCED_PARAMETER(DriverObject);
	UNREFERENCED_PARAMETER(RegistryPath);
	Features.DriverReflectivelyLoaded = true;
	Features.ProcessProtection = false;
	Features.ThreadProtection = false;
	Features.RegistryFeatures = false;
	Features.AutoModuleUnload = false;
	NidhoggLogger.Info(DRIVER_PREFIX "Driver is being reflectively loaded...\n");

	UNICODE_STRING driverName = RTL_CONSTANT_STRING(DRIVER_NAME);
	UNICODE_STRING routineName = RTL_CONSTANT_STRING(L"IoCreateDriver");
	tIoCreateDriver IoCreateDriver = (tIoCreateDriver)MmGetSystemRoutineAddress(&routineName);

	if (!IoCreateDriver)
		return STATUS_INCOMPATIBLE_DRIVER_BLOCKED;

	NTSTATUS status = IoCreateDriver(&driverName, &NidhoggEntry);

	if (!NT_SUCCESS(status))
		NidhoggLogger.Error(DRIVER_PREFIX "Failed to create driver: (0x%08X)\n", status);
	return status;
#endif

	return NidhoggEntry(DriverObject, RegistryPath);
}

/*
* Description:
* NidhoggEntry is responsible for handling the driver loading process.
*
* Parameters:
* @DriverObject [PDRIVER_OBJECT]  -- The driver object contains a lot of important driver configuration such as DeviceObject, MajorFunctions and more.
* @RegistryPath [PUNICODE_STRING] -- The driver's associated registry path used for filter setup.
*
* Returns:
* @status		[NTSTATUS]		  -- Whether the driver is loaded successfuly or not.
*/
_Function_class_(DRIVER_INITIALIZE)
_IRQL_requires_same_
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS NidhoggEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
	NTSTATUS status = STATUS_SUCCESS;
	NidhoggDriverObject = DriverObject;
	NidhoggFilter = nullptr;
	NidhoggServerPort = nullptr;
	NidhoggTeardownStarted = 0;

	if (!InitializeFeatures()) {
		ClearAll();
		return STATUS_INCOMPATIBLE_DRIVER_BLOCKED;
	}

	// Setting up the device object.
	UNICODE_STRING deviceName = RTL_CONSTANT_STRING(DRIVER_DEVICE_NAME);
	UNICODE_STRING symbolicLink = RTL_CONSTANT_STRING(DRIVER_SYMBOLIC_LINK);
	UNICODE_STRING altitude = RTL_CONSTANT_STRING(OB_CALLBACKS_ALTITUDE);
	UNICODE_STRING regAltitude = RTL_CONSTANT_STRING(REG_CALLBACK_ALTITUDE);
	PDEVICE_OBJECT DeviceObject = nullptr;

	// Creating device and symbolic link.
	status = IoCreateDevice(DriverObject, 0, &deviceName, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, FALSE, &DeviceObject);

	if (!NT_SUCCESS(status)) {
		NidhoggLogger.Error(DRIVER_PREFIX "Failed to create device: (0x%08X)\n", status);
		ClearAll();
		return status;
	}

	status = IoCreateSymbolicLink(&symbolicLink, &deviceName);

	if (!NT_SUCCESS(status)) {
		NidhoggLogger.Error(DRIVER_PREFIX "Failed to create symbolic link: (0x%08X)\n", status);
		IoDeleteDevice(DeviceObject);
		ClearAll();
		return status;
	}
	DeviceObject->Flags |= DO_BUFFERED_IO;
	DriverObject->MajorFunction[IRP_MJ_CREATE] = DriverObject->MajorFunction[IRP_MJ_CLOSE] = NidhoggCreateClose;
	DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = NidhoggDeviceControl;

	// Registering the process callback function only if the driver isn't reflectively loaded (to avoid BSOD).
	if (!Features.DriverReflectivelyLoaded) {
		OB_OPERATION_REGISTRATION operations[] = {
		{
			PsProcessType,
			OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE,
			OnPreOpenProcess, nullptr
		},
		{
			PsThreadType,
			OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE,
			OnPreOpenThread, nullptr
		}
		};
		OB_CALLBACK_REGISTRATION registrationCallbacks = {
			OB_FLT_REGISTRATION_VERSION,
			REGISTERED_OB_CALLBACKS,
			RTL_CONSTANT_STRING(OB_CALLBACKS_ALTITUDE),
			nullptr,
			operations
		};

		status = ObRegisterCallbacks(&registrationCallbacks, &RegistrationHandle);

		if (!NT_SUCCESS(status)) {
			NidhoggLogger.Error(DRIVER_PREFIX "Failed to register process callback: (0x%08X)\n", status);
			status = STATUS_SUCCESS;
			Features.ProcessProtection = false;
			Features.ThreadProtection = false;
		}

		status = CmRegisterCallbackEx(OnRegistryNotify, &regAltitude, DriverObject, nullptr, &NidhoggRegistryHandler->regCookie, nullptr);

		if (!NT_SUCCESS(status)) {
			NidhoggLogger.Error(DRIVER_PREFIX "Failed to register registry callback: (0x%08X)\n", status);
			status = STATUS_SUCCESS;
			Features.RegistryFeatures = false;
		}

		status = PsSetCreateProcessNotifyRoutine(OnProcessCreationExit, FALSE);

		if (!NT_SUCCESS(status)) {
			NidhoggLogger.Error(DRIVER_PREFIX "Failed to register process creation callback: (0x%08X)\n", status);
			status = STATUS_SUCCESS;
			Features.AutoModuleUnload = false;
		}
	}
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
	if (!Features.FltEnabled)
		DriverObject->DriverUnload = NidhoggUnload;
#ifdef NIDHOGG_SCRIPT_ENABLED
	ExecuteInitialOperations(DeviceObject);
#endif
	DeviceObject->Flags &= ~DO_DEVICE_INITIALIZING;

	NidhoggLogger.Info(DRIVER_PREFIX "Initialization finished.\n");
	return status;
}

/*
* Description:
* NidhoggUnload is responsible for handling the driver unloading process which includes: Removing all hooks, deleting the symbolic link and the deviceobject.
*
* Parameters:
* @DriverObject [PDRIVER_OBJECT] -- The driver object contains a lot of important driver configuration such as DeviceObject, MajorFunctions and more.
*
* Returns:
* There is no return value.
*/
_Function_class_(DRIVER_UNLOAD)
_IRQL_requires_(PASSIVE_LEVEL)
_IRQL_requires_same_
void NidhoggUnload(PDRIVER_OBJECT DriverObject) {
	UNREFERENCED_PARAMETER(DriverObject);

	if (InterlockedCompareExchange(&NidhoggTeardownStarted, 1, 0) != 0)
		return;

	NidhoggLogger.Info(DRIVER_PREFIX "Unloading...\n");
	StopNidhoggPort();
	if (NidhoggFilter) {
		FltUnregisterFilter(NidhoggFilter);
		NidhoggFilter = nullptr;
	}

	if (NidhoggRegistryHandler && NidhoggRegistryHandler->regCookie.QuadPart != 0) {
		NTSTATUS status = CmUnRegisterCallback(NidhoggRegistryHandler->regCookie);

		if (!NT_SUCCESS(status)) {
			NidhoggLogger.Error(DRIVER_PREFIX "Failed to unregister registry callbacks: (0x%08X)\n", status);
		}
	}

	if (Features.AutoModuleUnload) {
		NTSTATUS status = PsSetCreateProcessNotifyRoutine(OnProcessCreationExit, TRUE);

		if (!NT_SUCCESS(status)) {
			NidhoggLogger.Error(DRIVER_PREFIX "Failed to unregister process creation callback: (0x%08X)\n", status);
		}
	}

	if (RegistrationHandle) {
		ObUnRegisterCallbacks(RegistrationHandle);
		RegistrationHandle = NULL;
	}
	ClearAll();

	UNICODE_STRING symbolicLink = RTL_CONSTANT_STRING(DRIVER_SYMBOLIC_LINK);
	IoDeleteSymbolicLink(&symbolicLink);

	if (DriverObject->DeviceObject) {
		IoDeleteDevice(DriverObject->DeviceObject);
	}
}

/*
* Description:
* ClearAll is responsible for freeing all allocated memory and cleaning all the globals.
*
* Parameters:
* There are no parameters.
*
* Returns:
* There is no return value.
*/
_IRQL_requires_same_
_IRQL_requires_(PASSIVE_LEVEL)
void ClearAll() {
	if (NidhoggNetworkHandler) {
		NidhoggLogger.Debug(DRIVER_PREFIX "Deleting NetworkHandler...\n");
		delete NidhoggNetworkHandler;
		NidhoggNetworkHandler = nullptr;
	}
	
	if (NidhoggRegistryHandler) {
		NidhoggLogger.Debug(DRIVER_PREFIX "Deleting RegistryHandler...\n");
		delete NidhoggRegistryHandler;
		NidhoggRegistryHandler = nullptr;
	}
	
	if (NidhoggAntiAnalysisHandler) {
		NidhoggLogger.Debug(DRIVER_PREFIX "Deleting AntiAnalysisHandler...\n");
		delete NidhoggAntiAnalysisHandler;
		NidhoggAntiAnalysisHandler = nullptr;
	}
	
	if (NidhoggMemoryHandler) {
		NidhoggLogger.Debug(DRIVER_PREFIX "Deleting MemoryHandler...\n");
		delete NidhoggMemoryHandler;
		NidhoggMemoryHandler = nullptr;
	}
	
	if (NidhoggFileHandler) {
		NidhoggLogger.Debug(DRIVER_PREFIX "Deleting FileHandler...\n");
		delete NidhoggFileHandler;
		NidhoggFileHandler = nullptr;
	}
	
	if (NidhoggThreadHandler) {
		NidhoggLogger.Debug(DRIVER_PREFIX "Deleting ThreadHandler...\n");
		delete NidhoggThreadHandler;
		NidhoggThreadHandler = nullptr;
	}
	
	if (NidhoggProcessHandler) {
		NidhoggLogger.Debug(DRIVER_PREFIX "Deleting ProcessHandler...\n");
		delete NidhoggProcessHandler;
		NidhoggProcessHandler = nullptr;
	}
	
	NidhoggLogger.Info(DRIVER_PREFIX "All handlers cleared successfully\n");
}

/*
* Description:
* InitializeFeatures is responsible for initializing the features and the globals.
*
* Parameters:
* There are no parameters.
*
* Returns:
* There is no return value.
*/
_IRQL_requires_max_(APC_LEVEL)
bool InitializeFeatures() {
	NidhoggProcessHandler = nullptr;
	NidhoggThreadHandler = nullptr;
	NidhoggFileHandler = nullptr;
	NidhoggMemoryHandler = nullptr;
	NidhoggAntiAnalysisHandler = nullptr;
	NidhoggRegistryHandler = nullptr;
	NidhoggNetworkHandler = nullptr;
	
	// Get windows version.
	RTL_OSVERSIONINFOW osVersion = { sizeof(osVersion) };
	NTSTATUS result = RtlGetVersion(&osVersion);

	if (!NT_SUCCESS(result))
		return false;

	WindowsBuildNumber = osVersion.dwBuildNumber;

	if (WindowsBuildNumber < WIN_1507)
		return false;

	UNICODE_STRING routineName = RTL_CONSTANT_STRING(L"ExAllocatePool2");
	AllocatePool2 = reinterpret_cast<decltype(ExAllocatePool2)*>(MmGetSystemRoutineAddress(&routineName));

	// Initialize utils.
	__try {
		NidhoggProcessHandler = new ProcessHandler();

		if (!NidhoggProcessHandler)
			return false;

		NidhoggThreadHandler = new ThreadHandler();

		if (!NidhoggThreadHandler)
			return false;

		NidhoggFileHandler = new FileHandler();

		if (!NidhoggFileHandler)
			return false;

		NidhoggMemoryHandler = new MemoryHandler();

		if (!NidhoggMemoryHandler)
			return false;

		NidhoggAntiAnalysisHandler = new AntiAnalysisHandler();

		if (!NidhoggAntiAnalysisHandler)
			return false;

		NidhoggRegistryHandler = new RegistryHandler();

		if (!NidhoggRegistryHandler)
			return false;

		NidhoggNetworkHandler = new NetworkHandler();

		if (!NidhoggNetworkHandler)
			return false;
	}
	__except (EXCEPTION_EXECUTE_HANDLER) {
		ClearAll();
		return false;
	}

	// Initialize functions.
	if (!reinterpret_cast<PULONG>(MmCopyVirtualMemory))
		Features.ReadData = false;

	if (!reinterpret_cast<PULONG>(ZwProtectVirtualMemory) || !Features.ReadData)
		Features.WriteData = false;

	if (!Features.WriteData || !reinterpret_cast<PULONG>(PsGetProcessPeb))
		Features.FunctionPatching = false;

	if (!reinterpret_cast<PULONG>(PsGetProcessPeb) || !reinterpret_cast<PULONG>(PsLoadedModuleList) || 
		!&PsLoadedModuleResource)
		Features.ModuleHiding = false;

	if (!Features.FltEnabled && !reinterpret_cast<PULONG>(ObReferenceObjectByName))
		Features.FileProtection = false;

	if (!reinterpret_cast<PULONG>(KeInsertQueueApc))
		Features.EtwTiTamper = false;

	if (!reinterpret_cast<PULONG>(KeInitializeApc) || !reinterpret_cast<PULONG>(KeInsertQueueApc) || 
		!reinterpret_cast<PULONG>(KeTestAlertThread) || !reinterpret_cast<PULONG>(ZwQuerySystemInformation))
		Features.ApcInjection = false;
	return true;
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

#ifdef NIDHOGG_SCRIPT_ENABLED
/*
* Description:
* ExecuteInitialOperations runs the embedded JavaScript after driver setup.
*
* Parameters:
* @deviceObject [PDEVICE_OBJECT] -- The initialized Nidhogg device.
*
* Returns:
* There is no return value.
*/
_IRQL_requires_(PASSIVE_LEVEL)
void ExecuteInitialOperations(_In_ PDEVICE_OBJECT deviceObject) {
	if (InitialOperationsSize == 0)
		return;

	constexpr ULONG outputSize = FIELD_OFFSET(IoctlScriptResponse, Text) + SCRIPT_MAX_RESULT_SIZE;
	MemoryAllocator<PUCHAR> output;
	if (!output.Alloc(outputSize + 1)) {
		NidhoggLogger.Error(DRIVER_PREFIX "Failed to allocate initial operations response.\n");
		return;
	}

	ULONG written = 0;
	auto response = reinterpret_cast<IoctlScriptResponse*>(output.Get());
	NTSTATUS status = ExecuteScript(deviceObject,
		reinterpret_cast<const CHAR*>(InitialOperations), InitialOperationsSize,
		response, outputSize, &written);
	if (!NT_SUCCESS(status)) {
		NidhoggLogger.Error(DRIVER_PREFIX "Initial operations failed (0x%08X).\n", status);
		return;
	}
	if (written < FIELD_OFFSET(IoctlScriptResponse, Text) ||
		response->Version != SCRIPT_ABI_VERSION ||
		response->Outcome > SCRIPT_OUTCOME_EXCEPTION ||
		response->TextLength > SCRIPT_MAX_RESULT_SIZE ||
		response->TextLength > written - FIELD_OFFSET(IoctlScriptResponse, Text)) {
		NidhoggLogger.Error(DRIVER_PREFIX "Initial operations returned an invalid response.\n");
		return;
	}
	if (response->Outcome == SCRIPT_OUTCOME_EXCEPTION) {
		CHAR message[257]{};
		ULONG length = response->TextLength < static_cast<ULONG>(sizeof(message) - 1) ?
			response->TextLength : static_cast<ULONG>(sizeof(message) - 1);
		if (!NT_SUCCESS(CopyKernelBuffer(message, sizeof(message), response->Text, length))) {
			NidhoggLogger.Error(DRIVER_PREFIX "Initial operations response copy failed.\n");
			return;
		}
		NidhoggLogger.Error(DRIVER_PREFIX "Initial operations threw: %s\n", message);
		return;
	}
	NidhoggLogger.Info(DRIVER_PREFIX "Executed initial operations successfully.\n");
}
#endif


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
