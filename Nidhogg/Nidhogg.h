#pragma once
#include "pch.h"

extern "C" {
	#include "WindowsTypes.h"
}
#include "NidhoggCommon.h"
#include "ProcessHandler.h"
#include "ThreadHandler.h"
#include "MemoryHandler.h"
#include "FileHandler.h"
#include "RegistryHandler.h"
#include "AntiAnalysisHandler.h"
#include "NetworkHandler.h"
#include "IrpHandlers.h"

// Definitions.
constexpr SIZE_T REGISTERED_OB_CALLBACKS = 2;
constexpr wchar_t DRIVER_NAME[] = L"\\Driver\\Nidhogg";
constexpr wchar_t DRIVER_DEVICE_NAME[] = L"\\Device\\Nidhogg";
constexpr wchar_t DRIVER_SYMBOLIC_LINK[] = L"\\??\\Nidhogg";
constexpr wchar_t OB_CALLBACKS_ALTITUDE[] = L"31105.6171";
constexpr wchar_t REG_CALLBACK_ALTITUDE[] = L"31122.6172";
inline PDRIVER_OBJECT NidhoggDriverObject = nullptr;
inline LONG NidhoggTeardownStarted = 0;

extern "C" {
    ULONG WindowsBuildNumber = 0;
    decltype(ExAllocatePool2)* AllocatePool2 = nullptr;
}

// Prototypes.
DRIVER_INITIALIZE NidhoggEntry;
DRIVER_UNLOAD NidhoggUnload;

_IRQL_requires_same_
_IRQL_requires_(PASSIVE_LEVEL)
void ClearAll();

_IRQL_requires_max_(APC_LEVEL)
bool InitializeFeatures();

#ifdef NIDHOGG_SCRIPT_ENABLED
_IRQL_requires_(PASSIVE_LEVEL)
void ExecuteInitialOperations(_In_ PDEVICE_OBJECT deviceObject);
#endif
