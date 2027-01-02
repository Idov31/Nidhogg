#define NIDHOGG_NOF_PAYLOAD
#include "../Nidhogg/NofApiResults.h"
#include "../Nidhogg/NofApiAdvanced.h"

void go(void* parameter, SIZE_T parameterSize) {
	NofApiIdList processes = { {sizeof(processes), NIDHOGG_NOF_API_VERSION}, 0 };
	ULONG ids[32] = {0};
	NTSTATUS status;

	UNREFERENCED_PARAMETER(parameter);
	UNREFERENCED_PARAMETER(parameterSize);
	status = nidhogg$ListProcesses(&processes);
	if (status == STATUS_BUFFER_TOO_SMALL && processes.Required <= RTL_NUMBER_OF(ids)) {
		processes.Capacity = RTL_NUMBER_OF(ids);
		processes.Items = ids;
		status = nidhogg$ListProcesses(&processes);
	}
	UNREFERENCED_PARAMETER(status);
}
