#include "pch.h"
#include "ScriptBindings.h"
#include "ScriptEngine.h"
#include "IoctlShared.h"
#include "ProcessHandler.h"
#include "ThreadHandler.h"
#include "FileHandler.h"
#include "RegistryHandler.h"
#include "NetworkHandler.h"
#include "AntiAnalysisHandler.h"
#include "ScriptBindingsExtended.h"
#include "NofApi.h"
#include "NofApiResults.h"
#include "NidhoggConfig.h"
#include "MemoryAllocator.hpp"
#include "MemoryHelper.h"

namespace {
	constexpr SIZE_T MaxListItems = 128;

	class RootedValue {
		JSContext* context;
		JSGCRef reference{};
	public:
		RootedValue(JSContext* ctx, JSValue value) : context(ctx) {
			*JS_AddGCRef(ctx, &reference) = value;
		}
		~RootedValue() { JS_DeleteGCRef(context, &reference); }
		RootedValue(const RootedValue&) = delete;
		RootedValue& operator=(const RootedValue&) = delete;
		JSValue Get() const { return reference.val; }
		/*
		 * Description: Returns the GC-updated argument slot for another binding.
		 * Parameters: None.
		 * Returns: A pointer to the rooted JavaScript value.
		 */
		const JSValue* Address() const { return &reference.val; }
	};

	/*
	 * Description: Sets a property using the object's current GC-updated value.
	 * Parameters: ctx - JavaScript context; object - rooted destination; name - property name;
	 *             value - property value.
	 * Returns: Whether the value was set without a JavaScript exception.
	 */
	bool SetProperty(JSContext* ctx, const RootedValue& object, const char* name, JSValue value) {
		return !JS_IsException(value) && !JS_IsException(JS_SetPropertyStr(ctx, object.Get(), name, value));
	}

	/*
	 * Description: Sets an array item using the array's current GC-updated value.
	 * Parameters: ctx - JavaScript context; array - rooted destination; index - item index;
	 *             value - item value.
	 * Returns: Whether the value was set without a JavaScript exception.
	 */
	bool SetItem(JSContext* ctx, const RootedValue& array, SIZE_T index, JSValue value) {
		return !JS_IsException(value) && !JS_IsException(JS_SetPropertyUint32(ctx, array.Get(),
			static_cast<uint32_t>(index), value));
	}

	JSValue NewWideString(JSContext* ctx, const WCHAR* source, SIZE_T capacity) {
		SIZE_T length = wcsnlen_s(source, capacity);
		if (length >= capacity)
			return JS_ThrowInternalError(ctx, "unterminated Nidhogg string");
		CHAR text[REG_VALUE_LEN * 3]{};
		ULONG written = 0;
		if (!NT_SUCCESS(RtlUnicodeToUTF8N(text, sizeof(text), &written, source,
			static_cast<ULONG>(length * sizeof(WCHAR)))))
			return JS_ThrowInternalError(ctx, "Nidhogg string conversion failed");
		return JS_NewStringLen(ctx, text, written);
	}

	JSValue NewAddress(JSContext* ctx, ULONG_PTR address) {
		CHAR text[19] = "0x0000000000000000";
		constexpr CHAR digits[] = "0123456789abcdef";
		for (int index = 17; index >= 2; --index) {
			text[index] = digits[address & 0xf];
			address >>= 4;
		}
		return JS_NewStringLen(ctx, text, sizeof(text) - 1);
	}

	JSValue NewDriverName(JSContext* ctx, const CHAR* name) {
		SIZE_T length = strnlen_s(name, MAX_DRIVER_PATH);
		return length == MAX_DRIVER_PATH ?
			JS_ThrowInternalError(ctx, "unterminated driver name") :
			JS_NewStringLen(ctx, name, length);
	}

	JSValue ListCallbacks(JSContext* ctx, MquickjsNidhoggMethod method, ULONG type) {
		if (ScriptDeadlineExceeded())
			return JS_ThrowInternalError(ctx, "script deadline exceeded");
		NofApiObCallbackList ob{ {sizeof(NofApiObCallbackList), NIDHOGG_NOF_API_VERSION}, type };
		NofApiPsRoutineList ps{ {sizeof(NofApiPsRoutineList), NIDHOGG_NOF_API_VERSION}, type };
		NofApiCmCallbackList cm{ {sizeof(NofApiCmCallbackList), NIDHOGG_NOF_API_VERSION} };
		NTSTATUS status = method == MQUICKJS_NIDHOGG_LIST_OBCALLBACKS ? nidhogg$ListObcallbacks(&ob) :
			method == MQUICKJS_NIDHOGG_LIST_PSROUTINES ? nidhogg$ListPsroutines(&ps) :
			nidhogg$ListRegcallbacks(&cm);
		if (status != STATUS_BUFFER_TOO_SMALL && !NT_SUCCESS(status))
			return JS_ThrowInternalError(ctx, "callback listing failed: 0x%08X", status);
		ULONG count = method == MQUICKJS_NIDHOGG_LIST_OBCALLBACKS ? ob.Required :
			method == MQUICKJS_NIDHOGG_LIST_PSROUTINES ? ps.Required : cm.Required;
		SIZE_T itemSize = method == MQUICKJS_NIDHOGG_LIST_OBCALLBACKS ? sizeof(NofApiObCallbackEntry) :
			method == MQUICKJS_NIDHOGG_LIST_PSROUTINES ? sizeof(NofApiPsRoutineEntry) : sizeof(NofApiCmCallbackEntry);
		MemoryAllocator<PUCHAR> storage;
		if (count && !storage.Alloc(count * itemSize))
			return JS_ThrowOutOfMemory(ctx);
		if (method == MQUICKJS_NIDHOGG_LIST_OBCALLBACKS) {
			ob.Items = reinterpret_cast<NofApiObCallbackEntry*>(storage.Get());
			ob.Capacity = count;
			status = nidhogg$ListObcallbacks(&ob);
		} else if (method == MQUICKJS_NIDHOGG_LIST_PSROUTINES) {
			ps.Items = reinterpret_cast<NofApiPsRoutineEntry*>(storage.Get());
			ps.Capacity = count;
			status = nidhogg$ListPsroutines(&ps);
		} else {
			cm.Items = reinterpret_cast<NofApiCmCallbackEntry*>(storage.Get());
			cm.Capacity = count;
			status = nidhogg$ListRegcallbacks(&cm);
		}
		if (!NT_SUCCESS(status))
			return JS_ThrowInternalError(ctx, "callback list changed during read: 0x%08X", status);
		RootedValue result(ctx, JS_NewArray(ctx, static_cast<int>(count)));
		bool failed = JS_IsException(result.Get());
		for (ULONG i = 0; i < count && !failed; ++i) {
			RootedValue entry(ctx, JS_NewObject(ctx));
			failed = JS_IsException(entry.Get());
			if (failed) break;
			if (method == MQUICKJS_NIDHOGG_LIST_OBCALLBACKS) {
				const auto& item = ob.Items[i];
				failed = !SetProperty(ctx, entry, "preOperation", NewAddress(ctx, item.PreOperation)) ||
					!SetProperty(ctx, entry, "postOperation", NewAddress(ctx, item.PostOperation)) ||
					!SetProperty(ctx, entry, "driverName", NewDriverName(ctx, item.DriverName));
			} else if (method == MQUICKJS_NIDHOGG_LIST_PSROUTINES) {
				const auto& item = ps.Items[i];
				failed = !SetProperty(ctx, entry, "callbackAddress", NewAddress(ctx, item.CallbackAddress)) ||
					!SetProperty(ctx, entry, "driverName", NewDriverName(ctx, item.DriverName));
			} else {
				const auto& item = cm.Items[i];
				failed = !SetProperty(ctx, entry, "callbackAddress", NewAddress(ctx, item.CallbackAddress)) ||
					!SetProperty(ctx, entry, "context", NewAddress(ctx, item.Context)) ||
					!SetProperty(ctx, entry, "driverName", NewDriverName(ctx, item.DriverName));
			}
			if (!failed) failed = !SetItem(ctx, result, i, entry.Get());
		}
		if (failed) return JS_EXCEPTION;
		return ScriptDeadlineExceeded() ? JS_ThrowInternalError(ctx, "script deadline exceeded") : result.Get();
	}

	JSValue ListDisabledCallbacks(JSContext* ctx) {
		if (ScriptDeadlineExceeded())
			return JS_ThrowInternalError(ctx, "script deadline exceeded");
		NofApiDisabledCallbackEntry items[MaxListItems]{};
		NofApiDisabledCallbackList list{ {sizeof(NofApiDisabledCallbackList), NIDHOGG_NOF_API_VERSION},
			static_cast<ULONG>(MaxListItems), 0, items };
		NTSTATUS status = nidhogg$ListDisabledCallbacks(&list);
		if (!NT_SUCCESS(status))
			return JS_ThrowInternalError(ctx, "Nidhogg disabled callback list failed: 0x%08X", status);
		RootedValue result(ctx, JS_NewArray(ctx, static_cast<int>(list.Required)));
		bool failed = JS_IsException(result.Get());
		for (ULONG i = 0; i < list.Required && !failed; ++i) {
			RootedValue entry(ctx, JS_NewObject(ctx));
			failed = JS_IsException(entry.Get()) ||
				!SetProperty(ctx, entry, "type", JS_NewUint32(ctx, items[i].Type)) ||
				!SetProperty(ctx, entry, "callbackAddress", NewAddress(ctx, items[i].CallbackAddress)) ||
				!SetItem(ctx, result, i, entry.Get());
		}
		if (failed) return JS_EXCEPTION;
		return ScriptDeadlineExceeded() ? JS_ThrowInternalError(ctx, "script deadline exceeded") : result.Get();
	}

	JSValue ListFiles(JSContext* ctx) {
		if (ScriptDeadlineExceeded())
			return JS_ThrowInternalError(ctx, "script deadline exceeded");
		NofApiFileList list{ {sizeof(NofApiFileList), NIDHOGG_NOF_API_VERSION},
			static_cast<ULONG>(FileType::Protected) };
		NTSTATUS status = nidhogg$ListFiles(&list);
		if (status != STATUS_BUFFER_TOO_SMALL && !NT_SUCCESS(status))
			return JS_ThrowInternalError(ctx, "Nidhogg file list failed: 0x%08X", status);
		MemoryAllocator<NofApiFileEntry*> files;
		if (list.Required && !files.Alloc(list.Required * sizeof(NofApiFileEntry)))
			return JS_ThrowOutOfMemory(ctx);
		list.Items = files.Get();
		list.Capacity = list.Required;
		status = nidhogg$ListFiles(&list);
		if (!NT_SUCCESS(status))
			return JS_ThrowInternalError(ctx, "Nidhogg file list changed during read: 0x%08X", status);
		RootedValue result(ctx, JS_NewArray(ctx, static_cast<int>(list.Required)));
		bool failed = JS_IsException(result.Get());
		for (ULONG i = 0; i < list.Required && !failed; ++i) {
			JSValue value = NewWideString(ctx, files.Get()[i].Path, MAX_PATH);
			failed = !SetItem(ctx, result, i, value);
		}
		if (failed) return JS_EXCEPTION;
		return ScriptDeadlineExceeded() ? JS_ThrowInternalError(ctx, "script deadline exceeded") : result.Get();
	}

	JSValue ListRegistry(JSContext* ctx, ULONG type) {
		if (ScriptDeadlineExceeded())
			return JS_ThrowInternalError(ctx, "script deadline exceeded");
		NofApiRegistryList list{ {sizeof(NofApiRegistryList), NIDHOGG_NOF_API_VERSION}, type };
		NTSTATUS status = nidhogg$ListRegitems(&list);
		if (status != STATUS_BUFFER_TOO_SMALL && !NT_SUCCESS(status))
			return JS_ThrowInternalError(ctx, "Nidhogg registry list failed: 0x%08X", status);
		MemoryAllocator<NofApiRegistryEntry*> items;
		if (list.Required && !items.Alloc(list.Required * sizeof(NofApiRegistryEntry)))
			return JS_ThrowOutOfMemory(ctx);
		list.Items = items.Get();
		list.Capacity = list.Required;
		status = nidhogg$ListRegitems(&list);
		if (!NT_SUCCESS(status))
			return JS_ThrowInternalError(ctx, "Nidhogg registry list changed during read: 0x%08X", status);
		RootedValue result(ctx, JS_NewArray(ctx, static_cast<int>(list.Required)));
		bool failed = JS_IsException(result.Get());
		for (ULONG i = 0; i < list.Required && !failed; ++i) {
			RootedValue entry(ctx, JS_NewObject(ctx));
			failed = JS_IsException(entry.Get()) ||
				!SetProperty(ctx, entry, "type", JS_NewUint32(ctx, items.Get()[i].Type)) ||
				!SetProperty(ctx, entry, "keyPath", NewWideString(ctx, items.Get()[i].KeyPath, REG_KEY_LEN));
			if (!failed && (items.Get()[i].Type == static_cast<ULONG>(RegItemType::ProtectedValue) ||
				items.Get()[i].Type == static_cast<ULONG>(RegItemType::HiddenValue)))
				failed = !SetProperty(ctx, entry, "valueName", NewWideString(ctx, items.Get()[i].ValueName, REG_VALUE_LEN));
			if (!failed) failed = !SetItem(ctx, result, i, entry.Get());
		}
		if (failed) return JS_EXCEPTION;
		return ScriptDeadlineExceeded() ? JS_ThrowInternalError(ctx, "script deadline exceeded") : result.Get();
	}

	JSValue ListPorts(JSContext* ctx, ULONG type) {
		if (ScriptDeadlineExceeded())
			return JS_ThrowInternalError(ctx, "script deadline exceeded");
		NofApiPortList list{ {sizeof(NofApiPortList), NIDHOGG_NOF_API_VERSION}, type };
		NTSTATUS status = nidhogg$ListHiddenPorts(&list);
		if (status != STATUS_BUFFER_TOO_SMALL && !NT_SUCCESS(status))
			return JS_ThrowInternalError(ctx, "Nidhogg port list failed: 0x%08X", status);
		MemoryAllocator<NofApiPortEntry*> ports;
		if (list.Required && !ports.Alloc(list.Required * sizeof(NofApiPortEntry)))
			return JS_ThrowOutOfMemory(ctx);
		list.Items = ports.Get();
		list.Capacity = list.Required;
		status = nidhogg$ListHiddenPorts(&list);
		if (!NT_SUCCESS(status))
			return JS_ThrowInternalError(ctx, "Nidhogg port list changed during read: 0x%08X", status);
		RootedValue result(ctx, JS_NewArray(ctx, static_cast<int>(list.Required)));
		bool failed = JS_IsException(result.Get());
		for (ULONG i = 0; i < list.Required && !failed; ++i) {
			RootedValue entry(ctx, JS_NewObject(ctx));
			failed = JS_IsException(entry.Get()) ||
				!SetProperty(ctx, entry, "port", JS_NewUint32(ctx, ports.Get()[i].Port)) ||
				!SetProperty(ctx, entry, "remote", JS_NewBool(ports.Get()[i].Remote != 0)) ||
				!SetItem(ctx, result, i, entry.Get());
		}
		if (failed) return JS_EXCEPTION;
		return ScriptDeadlineExceeded() ? JS_ThrowInternalError(ctx, "script deadline exceeded") : result.Get();
	}

	JSValue InvalidArgs(JSContext* ctx) {
		return JS_ThrowTypeError(ctx, "invalid Nidhogg method arguments");
	}

	bool GetUint32(JSContext* ctx, JSValue object, const char* name, ULONG& result) {
		JSValue value = JS_GetPropertyStr(ctx, object, name);
		if (JS_IsException(value) || !JS_IsNumber(ctx, value))
			return false;
		double number = 0;
		if (JS_ToNumber(ctx, &number, value) || !(number >= 0.0 && number <= 4294967295.0))
			return false;
		ULONG converted = static_cast<ULONG>(number);
		if (static_cast<double>(converted) != number)
			return false;
		result = converted;
		return true;
	}

	bool GetBool(JSContext* ctx, JSValue object, const char* name, bool& result) {
		JSValue value = JS_GetPropertyStr(ctx, object, name);
		if (JS_IsException(value) || !JS_IsBool(value))
			return false;
		result = value == JS_TRUE;
		return true;
	}

	bool GetAnsi(JSContext* ctx, JSValue object, const char* name, CHAR* result, SIZE_T capacity) {
		JSValue value = JS_GetPropertyStr(ctx, object, name);
		if (JS_IsException(value) || !JS_IsString(ctx, value))
			return false;
		JSCStringBuf buffer{};
		size_t length = 0;
		const char* string = JS_ToCStringLen(ctx, &length, value, &buffer);
		if (!string || length == 0 || length >= capacity || memchr(string, 0, length))
			return false;
		if (!NT_SUCCESS(CopyKernelBuffer(result, capacity, string, length)))
			return false;
		result[length] = 0;
		return true;
	}

	bool GetWide(JSContext* ctx, JSValue object, const char* name, WCHAR* result, SIZE_T capacity) {
		JSValue value = JS_GetPropertyStr(ctx, object, name);
		if (JS_IsException(value) || !JS_IsString(ctx, value))
			return false;
		JSCStringBuf buffer{};
		size_t length = 0;
		const char* string = JS_ToCStringLen(ctx, &length, value, &buffer);
		if (!string || length == 0 || length > MAXUSHORT || memchr(string, 0, length))
			return false;
		ULONG written = 0;
		if (!NT_SUCCESS(RtlUTF8ToUnicodeN(result, static_cast<ULONG>((capacity - 1) * sizeof(WCHAR)),
			&written, string, static_cast<ULONG>(length))) || written == 0)
			return false;
		result[written / sizeof(WCHAR)] = 0;
		return true;
	}

	JSValue CallStatus(JSContext* ctx, PDEVICE_OBJECT device, ULONG code, void* input, ULONG size) {
		if (ScriptDeadlineExceeded())
			return JS_ThrowInternalError(ctx, "script deadline exceeded");
		NTSTATUS status = STATUS_INVALID_PARAMETER;
		switch (code) {
		case IOCTL_PROTECT_UNPROTECT_PROCESS:
		case IOCTL_HIDE_UNHIDE_PROCESS: {
			const auto& value = *static_cast<IoctlProcessEntry*>(input);
			NofApiProcessState request{ {sizeof(request), NIDHOGG_NOF_API_VERSION}, value.Pid,
				static_cast<UCHAR>(value.Protect) };
			status = code == IOCTL_PROTECT_UNPROTECT_PROCESS ?
				nidhogg$ProtectUnprotectProcess(&request) : nidhogg$HideUnhideProcess(&request);
			break;
		}
		case IOCTL_ELEVATE_PROCESS: {
			NofApiProcessId request{ {sizeof(request), NIDHOGG_NOF_API_VERSION},
				*static_cast<ULONG*>(input) };
			status = nidhogg$ElevateProcess(&request);
			break;
		}
		case IOCTL_CLEAR_PROCESSES:
		case IOCTL_CLEAR_THREADS:
		case IOCTL_CLEAR_PROTECTED_FILES:
		case IOCTL_CLEAR_REGITEMS:
		case IOCTL_CLEAR_HIDDEN_PORTS: {
			NofApiTypeRequest request{ {sizeof(request), NIDHOGG_NOF_API_VERSION},
				*static_cast<ULONG*>(input) };
			if (code == IOCTL_CLEAR_PROCESSES) status = nidhogg$ClearProcesses(&request);
			else if (code == IOCTL_CLEAR_THREADS) status = nidhogg$ClearThreads(&request);
			else if (code == IOCTL_CLEAR_PROTECTED_FILES) status = nidhogg$ClearProtectedFiles(&request);
			else if (code == IOCTL_CLEAR_REGITEMS) status = nidhogg$ClearRegitems(&request);
			else status = nidhogg$ClearHiddenPorts(&request);
			break;
		}
		case IOCTL_SET_PROCESS_SIGNATURE_LEVEL: {
			const auto& value = *static_cast<IoctlProcessSignature*>(input);
			NofApiProcessSignature request{ {sizeof(request), NIDHOGG_NOF_API_VERSION},
				value.Pid, value.SignerType, value.SignatureSigner };
			status = nidhogg$SetProcessSignatureLevel(&request);
			break;
		}
		case IOCTL_PROTECT_UNPROTECT_THREAD:
		case IOCTL_HIDE_UNHIDE_THREAD: {
			const auto& value = *static_cast<IoctlThreadEntry*>(input);
			NofApiThreadState request{ {sizeof(request), NIDHOGG_NOF_API_VERSION}, value.Tid,
				static_cast<UCHAR>(value.Protect) };
			status = code == IOCTL_PROTECT_UNPROTECT_THREAD ?
				nidhogg$ProtectUnprotectThread(&request) : nidhogg$HideUnhideThread(&request);
			break;
		}
		case IOCTL_PROTECT_UNPROTECT_FILE: {
			const auto& value = *static_cast<IoctlFileItem*>(input);
			NofApiFileState request{ {sizeof(request), NIDHOGG_NOF_API_VERSION} };
			SIZE_T pathBytes = (wcsnlen_s(value.FilePath, RTL_NUMBER_OF(request.Path)) + 1) * sizeof(WCHAR);
			status = CopyKernelBuffer(request.Path, sizeof(request.Path), value.FilePath, pathBytes);
			if (!NT_SUCCESS(status)) break;
			request.Enabled = static_cast<UCHAR>(value.Protect);
			status = nidhogg$ProtectUnprotectFile(&request);
			break;
		}
		case IOCTL_PROTECT_HIDE_REGITEM:
		case IOCTL_UNPROTECT_UNHIDE_REGITEM: {
			const auto& value = *static_cast<IoctlRegItem*>(input);
			NofApiRegistryItem request{ {sizeof(request), NIDHOGG_NOF_API_VERSION},
				static_cast<ULONG>(value.Type) };
			status = CopyKernelBuffer(request.KeyPath, sizeof(request.KeyPath),
				value.KeyPath, sizeof(value.KeyPath));
			if (!NT_SUCCESS(status)) break;
			status = CopyKernelBuffer(request.ValueName, sizeof(request.ValueName),
				value.ValueName, sizeof(value.ValueName));
			if (!NT_SUCCESS(status)) break;
			status = code == IOCTL_PROTECT_HIDE_REGITEM ?
				nidhogg$ProtectHideRegitem(&request) : nidhogg$UnprotectUnhideRegitem(&request);
			break;
		}
		case IOCTL_ENABLE_DISABLE_ETWTI: {
			NofApiBooleanRequest request{ {sizeof(request), NIDHOGG_NOF_API_VERSION},
				static_cast<UCHAR>(*static_cast<bool*>(input)) };
			status = nidhogg$EnableDisableEtwti(&request);
			break;
		}
		case IOCTL_HIDE_UNHIDE_PORT: {
			const auto& value = *static_cast<IoctlHiddenPort*>(input);
			NofApiPortState request{ {sizeof(request), NIDHOGG_NOF_API_VERSION},
				static_cast<ULONG>(value.Type), value.Port, static_cast<UCHAR>(value.Remote),
				static_cast<UCHAR>(value.Hide) };
			status = nidhogg$HideUnhidePort(&request);
			break;
		}
		default:
			status = NofApiCallIoctl(device, code, input, size);
			break;
		}
		if (ScriptDeadlineExceeded())
			return JS_ThrowInternalError(ctx, "script deadline exceeded");
		if (!NT_SUCCESS(status))
			return JS_ThrowInternalError(ctx, "Nidhogg operation failed: 0x%08X", status);
		return JS_TRUE;
	}

	/*
	 * Description: Builds a rooted JavaScript array of process or thread IDs.
	 * Parameters: ctx - JavaScript context; type - list type; threads - select thread IDs.
	 * Returns: The ID array or a JavaScript exception.
	 */
	JSValue ListIds(JSContext* ctx, ULONG type, bool threads) {
		if (ScriptDeadlineExceeded())
			return JS_ThrowInternalError(ctx, "script deadline exceeded");
		NofApiIdList list{ {sizeof(NofApiIdList), NIDHOGG_NOF_API_VERSION}, type };
		NTSTATUS status = threads ? nidhogg$ListThreads(&list) : nidhogg$ListProcesses(&list);
		if (status != STATUS_BUFFER_TOO_SMALL && !NT_SUCCESS(status))
			return JS_ThrowInternalError(ctx, "Nidhogg list failed: 0x%08X", status);
		MemoryAllocator<ULONG*> ids;
		if (list.Required && !ids.Alloc(list.Required * sizeof(ULONG)))
			return JS_ThrowOutOfMemory(ctx);
		list.Items = ids.Get();
		list.Capacity = list.Required;
		status = threads ? nidhogg$ListThreads(&list) : nidhogg$ListProcesses(&list);
		if (!NT_SUCCESS(status))
			return JS_ThrowInternalError(ctx, "Nidhogg list changed during read: 0x%08X", status);
		RootedValue result(ctx, JS_NewArray(ctx, static_cast<int>(list.Required)));
		if (JS_IsException(result.Get())) return JS_EXCEPTION;
		for (ULONG i = 0; i < list.Required; ++i) {
			if (!SetItem(ctx, result, i, JS_NewUint32(ctx, ids.Get()[i])))
				return JS_EXCEPTION;
		}
		return ScriptDeadlineExceeded() ? JS_ThrowInternalError(ctx, "script deadline exceeded") : result.Get();
	}
}

/*
 * Description: Validates and dispatches a JavaScript Nidhogg method while rooting its argument.
 * Parameters: ctx - JavaScript context; opaque - device object; method - requested method;
 *             argc and argv - JavaScript arguments.
 * Returns: The method result or a JavaScript exception.
 */
JSValue ScriptBindingsDispatch(JSContext* ctx, void* opaque, MquickjsNidhoggMethod method,
	int argc, JSValue* argv) {
	const bool noArgument = method == MQUICKJS_NIDHOGG_DUMP_CREDENTIALS ||
		method == MQUICKJS_NIDHOGG_LIST_REGCALLBACKS ||
		method == MQUICKJS_NIDHOGG_LIST_DISABLED_CALLBACKS;
	if (!opaque || argc != (noArgument ? 0 : 1) || (argc && JS_IsException(argv[0])))
		return InvalidArgs(ctx);
	PDEVICE_OBJECT device = static_cast<PDEVICE_OBJECT>(opaque);
	RootedValue argument(ctx, argc ? argv[0] : JS_UNDEFINED);
	ULONG type = 0;
	bool enabled = false;
	IoctlProcessEntry process{};
	IoctlThreadEntry thread{};
	switch (method) {
	case MQUICKJS_NIDHOGG_PROTECT_UNPROTECT_PROCESS:
	case MQUICKJS_NIDHOGG_HIDE_UNHIDE_PROCESS:
		if (!GetUint32(ctx, argument.Get(), "pid", process.Pid) || process.Pid == 0 ||
			!GetBool(ctx, argument.Get(), "enabled", process.Protect))
			return InvalidArgs(ctx);
		return CallStatus(ctx, device, method == MQUICKJS_NIDHOGG_PROTECT_UNPROTECT_PROCESS ?
			IOCTL_PROTECT_UNPROTECT_PROCESS : IOCTL_HIDE_UNHIDE_PROCESS, &process, sizeof(process));
	case MQUICKJS_NIDHOGG_ELEVATE_PROCESS:
		if (!GetUint32(ctx, argument.Get(), "pid", process.Pid) || process.Pid == 0)
			return InvalidArgs(ctx);
		return CallStatus(ctx, device, IOCTL_ELEVATE_PROCESS, &process.Pid, sizeof(process.Pid));
	case MQUICKJS_NIDHOGG_CLEAR_PROCESSES:
	case MQUICKJS_NIDHOGG_LIST_PROCESSES:
		if (!GetUint32(ctx, argument.Get(), "type", type) || type > static_cast<ULONG>(ProcessType::All))
			return InvalidArgs(ctx);
		if (method == MQUICKJS_NIDHOGG_LIST_PROCESSES) {
			if (type == static_cast<ULONG>(ProcessType::All)) return InvalidArgs(ctx);
			return ListIds(ctx, type, false);
		}
		return CallStatus(ctx, device, IOCTL_CLEAR_PROCESSES, &type, sizeof(type));
	case MQUICKJS_NIDHOGG_SET_PROCESS_SIGNATURE_LEVEL: {
		IoctlProcessSignature signature{};
		ULONG signer = 0, level = 0;
		if (!GetUint32(ctx, argument.Get(), "pid", signature.Pid) || signature.Pid == 0 ||
			!GetUint32(ctx, argument.Get(), "signerType", level) || level > MAXUCHAR ||
			!GetUint32(ctx, argument.Get(), "signatureSigner", signer) || signer > MAXUCHAR)
			return InvalidArgs(ctx);
		signature.SignerType = static_cast<UCHAR>(level);
		signature.SignatureSigner = static_cast<UCHAR>(signer);
		return CallStatus(ctx, device, IOCTL_SET_PROCESS_SIGNATURE_LEVEL, &signature, sizeof(signature));
	}
	case MQUICKJS_NIDHOGG_PROTECT_UNPROTECT_THREAD:
	case MQUICKJS_NIDHOGG_HIDE_UNHIDE_THREAD:
		if (!GetUint32(ctx, argument.Get(), "tid", thread.Tid) || thread.Tid == 0 ||
			!GetBool(ctx, argument.Get(), "enabled", thread.Protect))
			return InvalidArgs(ctx);
		return CallStatus(ctx, device, method == MQUICKJS_NIDHOGG_PROTECT_UNPROTECT_THREAD ?
			IOCTL_PROTECT_UNPROTECT_THREAD : IOCTL_HIDE_UNHIDE_THREAD, &thread, sizeof(thread));
	case MQUICKJS_NIDHOGG_CLEAR_THREADS:
	case MQUICKJS_NIDHOGG_LIST_THREADS:
		if (!GetUint32(ctx, argument.Get(), "type", type) || type > static_cast<ULONG>(ThreadType::All))
			return InvalidArgs(ctx);
		if (method == MQUICKJS_NIDHOGG_LIST_THREADS) {
			if (type == static_cast<ULONG>(ThreadType::All)) return InvalidArgs(ctx);
			return ListIds(ctx, type, true);
		}
		return CallStatus(ctx, device, IOCTL_CLEAR_THREADS, &type, sizeof(type));
	case MQUICKJS_NIDHOGG_PROTECT_UNPROTECT_FILE: {
		WCHAR path[MAX_PATH]{};
		IoctlFileItem item{};
		if (!GetWide(ctx, argument.Get(), "path", path, MAX_PATH) ||
			!GetBool(ctx, argument.Get(), "enabled", item.Protect))
			return InvalidArgs(ctx);
		item.FilePath = path;
		return CallStatus(ctx, device, IOCTL_PROTECT_UNPROTECT_FILE, &item, sizeof(item));
	}
	case MQUICKJS_NIDHOGG_CLEAR_PROTECTED_FILES:
		if (!GetUint32(ctx, argument.Get(), "type", type) || type > static_cast<ULONG>(FileType::All))
			return InvalidArgs(ctx);
		return CallStatus(ctx, device, IOCTL_CLEAR_PROTECTED_FILES, &type, sizeof(type));
	case MQUICKJS_NIDHOGG_LIST_FILES:
		if (!GetUint32(ctx, argument.Get(), "type", type) || type != static_cast<ULONG>(FileType::Protected))
			return InvalidArgs(ctx);
		return ListFiles(ctx);
	case MQUICKJS_NIDHOGG_PROTECT_HIDE_REGITEM:
	case MQUICKJS_NIDHOGG_UNPROTECT_UNHIDE_REGITEM: {
		IoctlRegItem item{};
		if (!GetUint32(ctx, argument.Get(), "type", type) || type > static_cast<ULONG>(RegItemType::HiddenValue) ||
			!GetWide(ctx, argument.Get(), "keyPath", item.KeyPath, REG_KEY_LEN))
			return InvalidArgs(ctx);
		item.Type = static_cast<RegItemType>(type);
		if ((item.Type == RegItemType::ProtectedValue || item.Type == RegItemType::HiddenValue) &&
			!GetWide(ctx, argument.Get(), "valueName", item.ValueName, REG_VALUE_LEN))
			return InvalidArgs(ctx);
		return CallStatus(ctx, device, method == MQUICKJS_NIDHOGG_PROTECT_HIDE_REGITEM ?
			IOCTL_PROTECT_HIDE_REGITEM : IOCTL_UNPROTECT_UNHIDE_REGITEM, &item, sizeof(item));
	}
	case MQUICKJS_NIDHOGG_CLEAR_REGITEMS:
		if (!GetUint32(ctx, argument.Get(), "type", type) || type > static_cast<ULONG>(RegItemType::HiddenValue))
			return InvalidArgs(ctx);
		return CallStatus(ctx, device, IOCTL_CLEAR_REGITEMS, &type, sizeof(type));
	case MQUICKJS_NIDHOGG_LIST_REGITEMS:
		if (!GetUint32(ctx, argument.Get(), "type", type) || type > static_cast<ULONG>(RegItemType::HiddenValue))
			return InvalidArgs(ctx);
		return ListRegistry(ctx, type);
	case MQUICKJS_NIDHOGG_ENABLE_DISABLE_ETWTI:
		if (!GetBool(ctx, argument.Get(), "enabled", enabled)) return InvalidArgs(ctx);
		return CallStatus(ctx, device, IOCTL_ENABLE_DISABLE_ETWTI, &enabled, sizeof(enabled));
	case MQUICKJS_NIDHOGG_HIDE_UNHIDE_PORT: {
		IoctlHiddenPort port{};
		if (!GetUint32(ctx, argument.Get(), "type", type) || type > static_cast<ULONG>(PortType::UDP) ||
			!GetBool(ctx, argument.Get(), "enabled", port.Hide) ||
			!GetBool(ctx, argument.Get(), "remote", port.Remote))
			return InvalidArgs(ctx);
		ULONG number = 0;
		if (!GetUint32(ctx, argument.Get(), "port", number) || number == 0 || number > MAXUSHORT)
			return InvalidArgs(ctx);
		port.Type = static_cast<PortType>(type);
		port.Port = static_cast<USHORT>(number);
		return CallStatus(ctx, device, IOCTL_HIDE_UNHIDE_PORT, &port, sizeof(port));
	}
	case MQUICKJS_NIDHOGG_CLEAR_HIDDEN_PORTS:
		if (!GetUint32(ctx, argument.Get(), "type", type) || type > static_cast<ULONG>(PortType::All))
			return InvalidArgs(ctx);
		return CallStatus(ctx, device, IOCTL_CLEAR_HIDDEN_PORTS, &type, sizeof(type));
	case MQUICKJS_NIDHOGG_LIST_HIDDEN_PORTS:
		if (!GetUint32(ctx, argument.Get(), "type", type) || type > static_cast<ULONG>(PortType::UDP))
			return InvalidArgs(ctx);
		return ListPorts(ctx, type);
	case MQUICKJS_NIDHOGG_LIST_OBCALLBACKS:
		if (!GetUint32(ctx, argument.Get(), "type", type) || type > ObThreadType)
			return InvalidArgs(ctx);
		return ListCallbacks(ctx, method, type);
	case MQUICKJS_NIDHOGG_LIST_PSROUTINES:
		if (!GetUint32(ctx, argument.Get(), "type", type) || type < PsCreateProcessTypeEx || type > PsImageLoadType)
			return InvalidArgs(ctx);
		return ListCallbacks(ctx, method, type);
	case MQUICKJS_NIDHOGG_LIST_REGCALLBACKS:
		return ListCallbacks(ctx, method, CmRegistryType);
	case MQUICKJS_NIDHOGG_LIST_DISABLED_CALLBACKS:
		return ListDisabledCallbacks(ctx);
	default:
		{
			JSValue result = ScriptBindingsExtended(ctx, device, method, argument.Address());
			return JS_IsUndefined(result) ?
				JS_ThrowInternalError(ctx, "Nidhogg method is unavailable") : result;
		}
	}
}
