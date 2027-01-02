#include "pch.h"
#include "ProcessHelper.h"

/*
* Description:
* FindPidByName is responsible for finding process's PID by name.
*
* Parameters:
* @processName [WCHAR*]	  -- Process name to find.
* There are no output parameters.
*
* Returns:
* @pid	   [ULONG] -- Found PID; failure raises an NTSTATUS exception.
*/
_IRQL_requires_max_(APC_LEVEL)
ULONG FindPidByName(_In_ const wchar_t* processName) {
	NTSTATUS status = STATUS_SUCCESS;
	ULONG pid = 0;
	auto infoAllocator = MemoryAllocator<PSYSTEM_PROCESS_INFO>();
	PSYSTEM_PROCESS_INFO info = NULL;
	ULONG infoSize = 0;
	UNICODE_STRING targetName{};

	if (!processName || wcslen(processName) == 0)
		ExRaiseStatus(STATUS_INVALID_PARAMETER);
	RtlInitUnicodeString(&targetName, processName);

	status = ZwQuerySystemInformation(SystemProcessInformation, NULL, 0, &infoSize);

	while (status == STATUS_INFO_LENGTH_MISMATCH) {
		if (!infoAllocator.Realloc(infoSize))
			break;
		status = ZwQuerySystemInformation(SystemProcessInformation, infoAllocator.Get(), infoSize, &infoSize);
	}

	if (!NT_SUCCESS(status) || !infoAllocator.IsValid()) {
		if (!infoAllocator.Get())
			status = STATUS_INSUFFICIENT_RESOURCES;
		infoAllocator.Free();
		ExRaiseStatus(status);
	}

	// Using another info variable to avoid BSOD on freeing.
	info = infoAllocator.Get();

	// Iterating the processes information until our pid is found.
	for (;;) {
		if (info->ImageName.Buffer && info->ImageName.Length > 0) {
			if (RtlEqualUnicodeString(&info->ImageName, &targetName, TRUE)) {
				pid = HandleToULong(info->UniqueProcessId);
				break;
			}
		}
		if (!info->NextEntryOffset)
			break;
		info = reinterpret_cast<PSYSTEM_PROCESS_INFO>(reinterpret_cast<PUCHAR>(info) + info->NextEntryOffset);
	}

	if (!pid) {
		infoAllocator.Free();
		ExRaiseStatus(STATUS_NOT_FOUND);
	}
	return pid;
}

/*
* Description:
* GetProcessLockOffset is responsible for getting the ProcessLock offset depends on the windows version.
*
* Parameters:
* There are no parameters.
*
* Returns:
* @processLockOffset [ULONG] -- Offset of ProcessLock.
*/
_IRQL_requires_max_(APC_LEVEL)
ULONG GetProcessLockOffset() {
	ULONG processLockOffset = 0;

	if (WindowsBuildNumber > LATEST_VERSION)
		return processLockOffset;

	switch (WindowsBuildNumber) {
	case WIN_1507:
	case WIN_1511:
	case WIN_1607:
	case WIN_1703:
	case WIN_1709:
	case WIN_1803:
	case WIN_1809:
		processLockOffset = 0x2d8;
		break;
	case WIN_1903:
	case WIN_1909:
		processLockOffset = 0x2e0;
		break;
	case WIN_11_24H2:
	case WIN_11_25H2:
	case WIN_11_26H2:
		processLockOffset = 0x1c8;
		break;
	default:
		processLockOffset = 0x438;
		break;
	}

	return processLockOffset;
}
