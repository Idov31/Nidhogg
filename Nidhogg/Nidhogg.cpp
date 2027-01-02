#include "pch.h"
#include "Nidhogg.h"
#include "MemoryHelper.h"
#include "MemoryAllocator.hpp"
#include "NidhoggFlt.h"
#ifdef NIDHOGG_SCRIPT_ENABLED
#include "ScriptEngine.h"
#include <InitialOperationsGenerated.h>
#endif

extern "C" {
	ULONG WindowsBuildNumber = 0;
	decltype(ExAllocatePool2)* AllocatePool2 = nullptr;
}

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
	if (Features.FltEnabled)
		status = InitializeNidhoggFilter(DriverObject, RegistryPath);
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
	if (InterlockedCompareExchange(&NidhoggTeardownStarted, 1, 0) != 0)
		return;
	// Retain the image and handlers if any callback or hook cannot be detached.
	ObReferenceObject(DriverObject);

	NidhoggLogger.Info(DRIVER_PREFIX "Unloading...\n");
	StopNidhoggFilter();

	if (NidhoggRegistryHandler && NidhoggRegistryHandler->regCookie.QuadPart != 0) {
		NTSTATUS status = CmUnRegisterCallback(NidhoggRegistryHandler->regCookie);

		if (!NT_SUCCESS(status)) {
			NidhoggLogger.Error(DRIVER_PREFIX "Failed to unregister registry callbacks: (0x%08X)\n", status);
			return;
		}
	}

	if (Features.AutoModuleUnload) {
		NTSTATUS status = PsSetCreateProcessNotifyRoutine(OnProcessCreationExit, TRUE);

		if (!NT_SUCCESS(status)) {
			NidhoggLogger.Error(DRIVER_PREFIX "Failed to unregister process creation callback: (0x%08X)\n", status);
			return;
		}
	}
	if (NidhoggFileHandler) {
		NTSTATUS status = NidhoggFileHandler->StopHooks();
		if (!NT_SUCCESS(status)) {
			NidhoggLogger.Error(DRIVER_PREFIX "Failed to remove NTFS hook: (0x%08X)\n", status);
			return;
		}
	}
	if (NidhoggNetworkHandler) {
		NTSTATUS status = NidhoggNetworkHandler->StopHook();
		if (!NT_SUCCESS(status)) {
			NidhoggLogger.Error(DRIVER_PREFIX "Failed to remove NSI hook: (0x%08X)\n", status);
			return;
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
	ObDereferenceObject(DriverObject);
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
