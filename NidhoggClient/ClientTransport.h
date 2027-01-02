#pragma once

#include "pch.h"

bool InitializeClientTransport(const std::shared_ptr<HANDLE>& deviceHandle);
void CloseClientTransport();
BOOL NidhoggDeviceControl(HANDLE device, DWORD code, LPVOID input, DWORD inputSize,
	LPVOID output, DWORD outputSize, LPDWORD returned, LPOVERLAPPED overlapped);
