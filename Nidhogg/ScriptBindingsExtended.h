#pragma once
#include "pch.h"
#include "..\mquickjs\windows\kernel\mquickjs_kernel.h"

JSValue ScriptBindingsExtended(JSContext* ctx, PDEVICE_OBJECT device,
	MquickjsNidhoggMethod method, const JSValue* argument);
