#include "pch.h"
#include "ThreadHandler.h"

_IRQL_requires_max_(APC_LEVEL)
ThreadHandler::ThreadHandler() {
	if (!InitializeList(&protectedThreads))
		ExRaiseStatus(STATUS_INSUFFICIENT_RESOURCES);

	if (!InitializeList(&hiddenThreads)) {
		FreeVirtualMemory(this->protectedThreads.Items);
		ExRaiseStatus(STATUS_INSUFFICIENT_RESOURCES);
	}
}

_IRQL_requires_same_
_IRQL_requires_(PASSIVE_LEVEL)
ThreadHandler::~ThreadHandler() {
	ClearThreadList(ThreadType::All);
	FreeVirtualMemory(this->protectedThreads.Items);
	FreeVirtualMemory(this->hiddenThreads.Items);
}

/*
* Description:
* OnPreOpenThread is responsible for handling thread access operations and remove certain permissions from protected threads.
*
* Parameters:
* @RegistrationContext [PVOID]						   -- Unused.
* @Info				   [POB_PRE_OPERATION_INFORMATION] -- Contains important information such as thread name, handle to the thread, thread type, etc.
*
* Returns:
* @status			   [NTSTATUS]					   -- Always OB_PREOP_SUCCESS.
*/
OB_PREOP_CALLBACK_STATUS OnPreOpenThread(PVOID RegistrationContext, POB_PRE_OPERATION_INFORMATION Info) {
	UNREFERENCED_PARAMETER(RegistrationContext);

	if (Info->KernelHandle)
		return OB_PREOP_SUCCESS;

	PETHREAD thread = static_cast<PETHREAD>(Info->Object);
	ULONG tid = HandleToULong(PsGetThreadId(thread));
	ULONG ownerPid = HandleToULong(PsGetThreadProcessId(thread));
	ULONG callerPid = HandleToULong(PsGetCurrentProcessId());

	// To avoid a situation when a process dies and the thread needs to be closed but it isn't closed, if the killer is its owning process, let it be killed.
	if (callerPid == ownerPid || callerPid == SYSTEM_PROCESS_PID)
		return OB_PREOP_SUCCESS;

	// If the process was found on the list, remove permissions for terminating / setting context / suspending the thread.
	if (NidhoggThreadHandler->FindThread(tid, ThreadType::Protected)) {
		Info->Parameters->CreateHandleInformation.DesiredAccess &= ~THREAD_TERMINATE;
		Info->Parameters->CreateHandleInformation.DesiredAccess &= ~THREAD_SUSPEND_RESUME;
		Info->Parameters->CreateHandleInformation.DesiredAccess &= ~THREAD_SET_CONTEXT;
	}

	return OB_PREOP_SUCCESS;
}

/*
* Description:
* HideThread is responsible for hiding a thread by modifying the entry thread list.
*
* Parameters:
* @tid	  [_In_ ULONG] -- TID to hide.
*
* Returns:
* @status [NTSTATUS]   -- Whether successfully hidden or not.
*/
_IRQL_requires_max_(APC_LEVEL)
NTSTATUS ThreadHandler::HideThread(_In_ ULONG tid) {
	PETHREAD targetThread;
	NTSTATUS status = STATUS_SUCCESS;
	ULONG threadListEntryOffset = GetThreadListEntryOffset();
	ULONG lockOffset = GetThreadLockOffset();

	if (threadListEntryOffset == 0 || lockOffset == 0)
		return STATUS_UNSUCCESSFUL;

	status = PsLookupThreadByThreadId(UlongToHandle(tid), &targetThread);

	if (!NT_SUCCESS(status))
		return status;

	PEPROCESS owningProcess = IoThreadToProcess(targetThread);

	if (!owningProcess) {
		ObDereferenceObject(targetThread);
		return STATUS_NOT_FOUND;
	}

	HANDLE owningPid = PsGetProcessId(owningProcess);

	if (owningPid == 0) {
		ObDereferenceObject(targetThread);
		return STATUS_NOT_FOUND;
	}
	HiddenThreadEntry* trackedThread = AllocateMemory<HiddenThreadEntry*>(sizeof(HiddenThreadEntry));
	if (!trackedThread) {
		ObDereferenceObject(targetThread);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	trackedThread->Tid = tid;
	trackedThread->Pid = HandleToULong(owningPid);
	trackedThread->ThreadObject = targetThread;

	// Using the ThreadListEntry lock to avoid accessing problems.
	PLIST_ENTRY threadListEntry = reinterpret_cast<PLIST_ENTRY>(reinterpret_cast<ULONG_PTR>(targetThread) + threadListEntryOffset);
	PEX_PUSH_LOCK listLock = reinterpret_cast<PEX_PUSH_LOCK>(reinterpret_cast<ULONG_PTR>(targetThread) + lockOffset);

	ExAcquirePushLockExclusive(listLock);
	if (FindThread(tid, ThreadType::Hidden)) {
		status = STATUS_OBJECT_NAME_COLLISION;
	}
	else {
		__try {
			RemoveEntryList(threadListEntry);
		}
		__except (EXCEPTION_EXECUTE_HANDLER) {
			status = GetExceptionCode();
		}
		if (NT_SUCCESS(status)) {
			trackedThread->OriginalEntry = threadListEntry;
			AddEntry<ThreadList, HiddenThreadEntry>(&hiddenThreads, trackedThread);
		}
	}
	ExReleasePushLockExclusive(listLock);
	if (!NT_SUCCESS(status)) {
		ObDereferenceObject(targetThread);
		FreeVirtualMemory(trackedThread);
	}
	return status;
}

/*
* Description:
* UnhideThread is responsible for restoring a thread by modifying the thread head list.
*
* Parameters:
* @tid	  [_In_ ULONG] -- TID to restore.
*
* Returns:
* @status [NTSTATUS]   -- Whether successfully restored or not.
*/
_IRQL_requires_max_(APC_LEVEL)
NTSTATUS ThreadHandler::UnhideThread(_In_ ULONG tid) {
	NTSTATUS status = STATUS_SUCCESS;
	PEPROCESS owningProcess = NULL;
	auto finder = [](const HiddenThreadEntry* item, ULONG tid) {
		return item->Tid == tid;
	};

	if (tid == 0)
		return STATUS_INVALID_PARAMETER;
	HiddenThreadEntry* thread = ExtractListEntry<ThreadList, HiddenThreadEntry, ULONG>(&hiddenThreads, tid, finder);

	if (!thread)
		return STATUS_NOT_FOUND;
	auto restoreEntry = [&]() { AddEntry<ThreadList, HiddenThreadEntry>(&hiddenThreads, thread); };
	PETHREAD targetThread = thread->ThreadObject;
	ULONG threadListEntryOffset = GetThreadListEntryOffset();
	if (!targetThread || !threadListEntryOffset || PsIsThreadTerminating(targetThread) ||
		thread->OriginalEntry != reinterpret_cast<PLIST_ENTRY>(
			reinterpret_cast<ULONG_PTR>(targetThread) + threadListEntryOffset)) {
		if (targetThread)
			ObDereferenceObject(targetThread);
		FreeVirtualMemory(thread);
		return STATUS_NOT_FOUND;
	}

	ULONG lockOffset = GetProcessLockOffset();
	ULONG threadListHeadOffset = GetThreadListHeadOffset();

	if (threadListHeadOffset == 0 || lockOffset == 0) {
		restoreEntry();
		return STATUS_NOT_FOUND;
	}

	status = PsLookupProcessByProcessId(UlongToHandle(thread->Pid), &owningProcess);

	if (!NT_SUCCESS(status)) {
		restoreEntry();
		return status;
	}
	if (IoThreadToProcess(targetThread) != owningProcess) {
		ObDereferenceObject(owningProcess);
		ObDereferenceObject(targetThread);
		FreeVirtualMemory(thread);
		return STATUS_NOT_FOUND;
	}

	PEX_PUSH_LOCK listLock = reinterpret_cast<PEX_PUSH_LOCK>(reinterpret_cast<ULONG_PTR>(owningProcess) + lockOffset);
	ExAcquirePushLockExclusive(listLock);
	PLIST_ENTRY threadListHead = reinterpret_cast<PLIST_ENTRY>(reinterpret_cast<ULONG_PTR>(owningProcess) + threadListHeadOffset);

	if (PsIsThreadTerminating(targetThread))
		status = STATUS_THREAD_IS_TERMINATING;
	else {
		__try {
			InsertTailList(threadListHead, thread->OriginalEntry);
		}
		__except (EXCEPTION_EXECUTE_HANDLER) {
			status = STATUS_UNSUCCESSFUL;
		}
	}

	ExReleasePushLockExclusive(listLock);
	ObDereferenceObject(owningProcess);

	if (!NT_SUCCESS(status)) {
		if (status == STATUS_THREAD_IS_TERMINATING) {
			ObDereferenceObject(targetThread);
			FreeVirtualMemory(thread);
		}
		else
			restoreEntry();
		return status;
	}
	ObDereferenceObject(targetThread);
	FreeVirtualMemory(thread);
	return STATUS_SUCCESS;
}

/*
* Description:
* FindThread is responsible for searching if a thread exists in the list of protected threads.
*
* Parameters:
* @tid	  [_In_ ULONG]		-- TID to search.
* @type   [_In_ ThreadType] -- Type of thread to search for (Protected or Hidden).
*
* Returns:
* @bool						-- Whether found or not.
*/
_IRQL_requires_max_(DISPATCH_LEVEL)
bool ThreadHandler::FindThread(_In_ ULONG tid, _In_ ThreadType type) const {
	if (tid == 0)
		return false;

	switch (type) {
	case ThreadType::Protected: {
		auto finder = [](_In_ const ProtectedThreadEntry* entry, _In_ ULONG tid) -> bool {
			return entry->Tid == tid;
		};

		return FindListEntry<ThreadList, ProtectedThreadEntry, ULONG>(
			this->protectedThreads, tid, finder
		);
		break;
	}
	case ThreadType::Hidden: {
		auto finder = [](_In_ const HiddenThreadEntry* entry, _In_ ULONG tid) -> bool {
			return entry->Tid == tid;
		};

		return FindListEntry<ThreadList, HiddenThreadEntry, ULONG>(
			this->hiddenThreads, tid, finder
		);
		break;
	}
	default:
		return false;
	}
}

/*
* Description:
* RemoveThread is responsible for remove a thread from the list of protected threads.
*
* Parameters:
* @tid	  [_In_ ULONG]		-- TID to remove.
* @type   [_In_ ThreadType] -- Type of thread to remove (Protected or Hidden).
*
* Returns:
* @bool						-- Whether successfully removed or not.
*/
_IRQL_requires_max_(APC_LEVEL)
bool ThreadHandler::RemoveThread(_In_ ULONG tid, _In_ ThreadType type) {
	if (tid == 0)
		return false;

	switch (type) {
	case ThreadType::Protected: {
		auto finder = [](_In_ const ProtectedThreadEntry* item, _In_ ULONG tid) {
			return item->Tid == tid;
			};
		ProtectedThreadEntry* entry = FindListEntry<ThreadList, ProtectedThreadEntry, ULONG>(protectedThreads, tid, finder);

		if (!entry)
			return false;
		return RemoveListEntry<ThreadList, ProtectedThreadEntry>(&protectedThreads, entry);
	}

	case ThreadType::Hidden: {
		auto finder = [](_In_ const HiddenThreadEntry* item, _In_ ULONG tid) {
			return item->Tid == tid;
			};
		HiddenThreadEntry* entry = ExtractListEntry<ThreadList, HiddenThreadEntry, ULONG>(&hiddenThreads, tid, finder);

		if (!entry)
			return false;
		ObDereferenceObject(entry->ThreadObject);
		FreeVirtualMemory(entry);
		return true;
	}
	default:
		return false;
	}
}

/*
* Description:
* ProtectThread is responsible for adding a thread to the list of protected threads.
*
* Parameters:
* @tid	  [_In_ ULONG] -- TID to add.
*
* Returns:
* @bool				   -- Whether successfully added or not.
*/
_IRQL_requires_max_(APC_LEVEL)
bool ThreadHandler::ProtectThread(_In_ ULONG tid) {
	if (tid == 0)
		return false;

	if (FindThread(tid, ThreadType::Protected))
		return false;
	ProtectedThreadEntry* newEntry = AllocateMemory<ProtectedThreadEntry*>(sizeof(ProtectedThreadEntry));

	if (!newEntry)
		return false;
	newEntry->Tid = tid;
	AddEntry<ThreadList, ProtectedThreadEntry>(&protectedThreads, newEntry);
	return true;
}

/*
* Description:
* ListProtectedThreads is responsible for listing the protected threads.
* 
* Parameters:
* @threadList [_Inout_ IoctlThreadList*] -- Output structure to write the TIDs of protected threads.
* 
* Returns:
* @bool									 -- Whether the operation was successful or not.
*/
_IRQL_requires_max_(APC_LEVEL)
bool ThreadHandler::ListProtectedThreads(_Inout_ IoctlThreadList* threadList, _In_ KPROCESSOR_MODE outputMode) {
	PLIST_ENTRY currentEntry = nullptr;
	SIZE_T count = 0;

	if (!threadList)
		return false;
	AutoLock locker(protectedThreads.Lock);

	if (protectedThreads.Count == 0) {
		threadList->Count = 0;
		return true;
	}
	if (threadList->Count != protectedThreads.Count) {
		threadList->Count = protectedThreads.Count;
		return true;
	}
	MemoryGuard guard(threadList->Threads, static_cast<ULONG>(sizeof(ULONG) * protectedThreads.Count), outputMode);

	if (!guard.IsValid())
		return false;

	currentEntry = protectedThreads.Items;

	while (currentEntry->Flink != protectedThreads.Items && count < protectedThreads.Count) {
		currentEntry = currentEntry->Flink;
		ProtectedThreadEntry* item = CONTAINING_RECORD(currentEntry, ProtectedThreadEntry, Entry);

		if (item && !NT_SUCCESS(WriteProcessMemory(&item->Tid, PsGetCurrentProcess(),
			&threadList->Threads[count], sizeof(item->Tid), KernelMode, false, false)))
			return false;
		count++;
	}
	threadList->Count = count;
	return true;
}

/*
* Description:
* ListHiddenThreads is responsible for listing the hidden threads.
* 
* Parameters:
* @threadList [_Inout_ IoctlThreadList*] -- Output structure to write the TIDs of hidden threads.
* 
* Returns:
* @bool									 -- Whether the operation was successful or not.
*/
_IRQL_requires_max_(APC_LEVEL)
bool ThreadHandler::ListHiddenThreads(_Inout_ IoctlThreadList* threadList, _In_ KPROCESSOR_MODE outputMode) {
	PLIST_ENTRY currentEntry = nullptr;
	SIZE_T count = 0;

	if (!threadList)
		return false;
	AutoLock locker(hiddenThreads.Lock);

	if (hiddenThreads.Count == 0) {
		threadList->Count = 0;
		return true;
	}
	if (threadList->Count != hiddenThreads.Count) {
		threadList->Count = hiddenThreads.Count;
		return true;
	}
	MemoryGuard guard(threadList->Threads, static_cast<ULONG>(sizeof(ULONG) * hiddenThreads.Count), outputMode);

	if (!guard.IsValid())
		return false;
	currentEntry = hiddenThreads.Items;

	while (currentEntry->Flink != hiddenThreads.Items && count < hiddenThreads.Count) {
		currentEntry = currentEntry->Flink;
		HiddenThreadEntry* item = CONTAINING_RECORD(currentEntry, HiddenThreadEntry, Entry);

		if (item && !NT_SUCCESS(WriteProcessMemory(&item->Tid, PsGetCurrentProcess(),
			&threadList->Threads[count], sizeof(item->Tid), KernelMode, false, false)))
			return false;
		count++;
	}
	threadList->Count = count;
	return true;
}

/*
* Description:
* ClearThreadList is responsible for clearing the list of threads.
* 
* Parameters:
* @type [_In_ ThreadType] -- Type of thread to clear (Protected or Hidden).
* 
* Returns:
* There is no return value.
*/
_IRQL_requires_max_(APC_LEVEL)
void ThreadHandler::ClearThreadList(_In_ ThreadType type) {
	auto clearHiddenThreads = [&]() {
		LIST_ENTRY detached;
		InitializeListHead(&detached);
		{
			AutoLock locker(hiddenThreads.Lock);
			while (!IsListEmpty(hiddenThreads.Items))
				InsertTailList(&detached, RemoveHeadList(hiddenThreads.Items));
			hiddenThreads.Count = 0;
		}
		while (!IsListEmpty(&detached)) {
			PLIST_ENTRY link = RemoveHeadList(&detached);
			HiddenThreadEntry* entry = CONTAINING_RECORD(link, HiddenThreadEntry, Entry);
			ObDereferenceObject(entry->ThreadObject);
			FreeVirtualMemory(entry);
		}
	};
	switch (type) {
	case ThreadType::Protected:
		ClearList<ThreadList, ProtectedThreadEntry>(&this->protectedThreads);
		break;
	case ThreadType::Hidden:
		clearHiddenThreads();
		break;
	case ThreadType::All:
		ClearList<ThreadList, ProtectedThreadEntry>(&this->protectedThreads);
		clearHiddenThreads();
		break;
	}
}

/*
* Description:
* GetThreadListEntryOffset is responsible for getting the thread list entry offset depends on the windows version.
*
* Parameters:
* There are no parameters.
*
* Returns:
* @threadListEntry [ULONG] -- Offset of thread list entry.
*/
_IRQL_requires_max_(APC_LEVEL)
ULONG ThreadHandler::GetThreadListEntryOffset() const {
	ULONG threadListEntry = 0;

	if (WindowsBuildNumber > LATEST_VERSION)
		return threadListEntry;

	switch (WindowsBuildNumber) {
	case WIN_1507:
	case WIN_1511:
		threadListEntry = 0x690;
		break;
	case WIN_1607:
		threadListEntry = 0x698;
		break;
	case WIN_1703:
		threadListEntry = 0x6a0;
		break;
	case WIN_1709:
	case WIN_1803:
	case WIN_1809:
		threadListEntry = 0x6a8;
		break;
	case WIN_1903:
	case WIN_1909:
		threadListEntry = 0x6b8;
		break;
	case WIN_2004:
	case WIN_20H2:
	case WIN_21H1:
	case WIN_21H2:
	case WIN_22H2:
		threadListEntry = 0x4e8;
		break;
	case WIN_11_24H2:
	case WIN_11_25H2:
	case WIN_11_26H2:
		threadListEntry = 0x578;
		break;
	default:
		threadListEntry = 0x538;
		break;
	}

	return threadListEntry;
}

/*
* Description:
* GetThreadListHeadOffset is responsible for getting the thread list head offset depends on the windows version (ThreadListHead field in _EPROCESS structure).
*
* Parameters:
* There are no parameters.
*
* Returns:
* @threadListHead [ULONG] -- Offset of thread list head.
*/
_IRQL_requires_max_(APC_LEVEL)
ULONG ThreadHandler::GetThreadListHeadOffset() const {
	ULONG threadListHead = 0;
	
	if (WindowsBuildNumber > LATEST_VERSION)
		return threadListHead;

	switch (WindowsBuildNumber) {
	case WIN_1507:
		threadListHead = 0x480;
		break;
	case WIN_1511:
	case WIN_1607:
	case WIN_1703:
	case WIN_1709:
	case WIN_1803:
	case WIN_1809:
	case WIN_1903:
	case WIN_1909:
		threadListHead = 0x488;
		break;
	case WIN_11_24H2:
	case WIN_11_25H2:
	case WIN_11_26H2:
		threadListHead = 0x370;
		break;
	default:
		threadListHead = 0x5e0;
		break;
	}

	return threadListHead;
}

/*
* Description:
* GetThreadLockOffset is responsible for getting the ThreadLock offset depends on the windows version.
*
* Parameters:
* There are no parameters.
*
* Returns:
* @threadLockOffset [ULONG] -- Offset of ThreadLock.
*/
_IRQL_requires_max_(APC_LEVEL)
ULONG ThreadHandler::GetThreadLockOffset() const {
	ULONG threadLockOffset = 0;

	if (WindowsBuildNumber > LATEST_VERSION)
		return threadLockOffset;

	switch (WindowsBuildNumber) {
	case WIN_1507:
	case WIN_1511:
		threadLockOffset = 0x6a8;
		break;
	case WIN_1607:
		threadLockOffset = 0x6b0;
		break;
	case WIN_1703:
		threadLockOffset = 0x6b8;
		break;
	case WIN_1709:
	case WIN_1803:
	case WIN_1809:
		threadLockOffset = 0x6c0;
		break;
	case WIN_1903:
	case WIN_1909:
		threadLockOffset = 0x6d0;
		break;
	case WIN_2004:
	case WIN_20H2:
	case WIN_21H1:
	case WIN_21H2:
	case WIN_22H2:
		threadLockOffset = 0x500;
		break;
	case WIN_11_24H2:
	case WIN_11_25H2:
	case WIN_11_26H2:
		threadLockOffset = 0x590;
		break;
	default:
		threadLockOffset = 0x550;
		break;
	}

	return threadLockOffset;
}
