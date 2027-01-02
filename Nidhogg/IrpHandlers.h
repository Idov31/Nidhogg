#pragma once
#include "pch.h"
#include "IoctlShared.h"
#include "MemoryHelper.h"
#include "MemoryAllocator.hpp"
#include "ProcessHandler.h"
#include "ThreadHandler.h"
#include "MemoryHandler.h"
#include "FileHandler.h"
#include "RegistryHandler.h"
#include "AntiAnalysisHandler.h"
#include "NetworkHandler.h"
#include "NofLoader.h"

DRIVER_DISPATCH NidhoggCreateClose;
DRIVER_DISPATCH NidhoggDeviceControl;
NTSTATUS NidhoggDispatchCommand(PDEVICE_OBJECT deviceObject, ULONG code, PVOID buffer, ULONG inputSize,
	ULONG outputSize, ULONG capacity, KPROCESSOR_MODE outputMode, SIZE_T* information);
