#include "pch.h"
#include "ScriptEngine.h"
#include "ScriptBindings.h"
#include "MemoryAllocator.hpp"
#include "NidhoggCommon.h"
#include "..\mquickjs\windows\kernel\mquickjs_kernel.h"

namespace {
	constexpr SIZE_T SCRIPT_ARENA_SIZE = 256 * 1024;
	constexpr ULONGLONG SCRIPT_TIMEOUT_TICKS = 2 * 1000 * 1000 * 10;
	volatile LONG ScriptActive = 0;
	ULONGLONG ScriptDeadline = 0;

	int ScriptInterrupt(_In_ JSContext*, _In_opt_ void*) {
		return ScriptDeadlineExceeded();
	}

}

_IRQL_requires_(PASSIVE_LEVEL)
bool ScriptDeadlineExceeded() {
	return KeQueryInterruptTime() >= ScriptDeadline;
}

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS ExecuteScript(_In_ PDEVICE_OBJECT deviceObject, _In_reads_bytes_(sourceLength) const CHAR* source,
	_In_ ULONG sourceLength, _Out_writes_bytes_(outputSize) IoctlScriptResponse* response,
	_In_ ULONG outputSize, _Out_ ULONG* bytesWritten) {
	if (!bytesWritten)
		return STATUS_INVALID_PARAMETER;
	*bytesWritten = 0;
	if (!deviceObject || !source || !response || sourceLength == 0 ||
		sourceLength > SCRIPT_MAX_SOURCE_SIZE ||
		outputSize < FIELD_OFFSET(IoctlScriptResponse, Text) + 1)
		return STATUS_INVALID_PARAMETER;
	if (InterlockedCompareExchange(&ScriptActive, 1, 0) != 0)
		return STATUS_DEVICE_BUSY;

	NTSTATUS status = STATUS_SUCCESS;
	MemoryAllocator<PVOID> arena;
	JSContext* context = nullptr;
	MquickjsKernelHost host{ ScriptBindingsDispatch, deviceObject };

	do {
		if (!arena.Alloc(SCRIPT_ARENA_SIZE, false)) {
			status = STATUS_INSUFFICIENT_RESOURCES;
			break;
		}
		context = JS_NewContext(arena.Get(), SCRIPT_ARENA_SIZE, &mquickjs_kernel_stdlib);
		if (!context) {
			status = STATUS_INSUFFICIENT_RESOURCES;
			break;
		}

		JS_SetContextOpaque(context, &host);
		ScriptDeadline = KeQueryInterruptTime() + SCRIPT_TIMEOUT_TICKS;
		JS_SetInterruptHandler(context, ScriptInterrupt);
		JSValue value = JS_Eval(context, source, sourceLength, "nidhogg.js", JS_EVAL_RETVAL);
		JS_SetInterruptHandler(context, nullptr);

		ULONG outcome = SCRIPT_OUTCOME_VALUE;
		if (ScriptDeadlineExceeded()) {
			value = JS_NewString(context, "Script execution timed out");
			outcome = SCRIPT_OUTCOME_EXCEPTION;
		}
		else if (JS_IsException(value)) {
			value = JS_GetException(context);
			outcome = SCRIPT_OUTCOME_EXCEPTION;
		}
		value = JS_ToString(context, value);
		if (JS_IsException(value)) {
			value = JS_NewString(context, "Unable to format script result");
			outcome = SCRIPT_OUTCOME_EXCEPTION;
		}
		JSCStringBuf stringBuffer{};
		size_t textLength = 0;
		const CHAR* text = JS_ToCStringLen(context, &textLength, value, &stringBuffer);
		if (!text) {
			status = STATUS_UNSUCCESSFUL;
			break;
		}
		const ULONG headerSize = FIELD_OFFSET(IoctlScriptResponse, Text);
		if (textLength > SCRIPT_MAX_RESULT_SIZE || textLength > outputSize - headerSize) {
			status = STATUS_BUFFER_OVERFLOW;
			break;
		}
		RtlMoveMemory(response->Text, text, textLength);
		response->Version = SCRIPT_ABI_VERSION;
		response->Outcome = outcome;
		response->TextLength = static_cast<ULONG>(textLength);
		*bytesWritten = headerSize + static_cast<ULONG>(textLength);
	} while (false);

	if (context)
		JS_FreeContext(context);
	InterlockedExchange(&ScriptActive, 0);
	return status;
}
