#pragma once
#include "pch.h"
#include "..\mquickjs\windows\kernel\mquickjs_kernel.h"

JSValue ScriptBindingsDispatch(JSContext* ctx, void* opaque, MquickjsNidhoggMethod method,
	int argc, JSValue* argv);
