#include "pch.h"
#include "NofLoader.h"
#include "NofApi.h"

static bool NofRangeValid(SIZE_T offset, SIZE_T length, SIZE_T total) {
	return offset <= total && length <= total - offset;
}

_IRQL_requires_max_(APC_LEVEL)
NofLoader::NofLoader(_In_ IoctlCoff& coffData) {
	if (!coffData.Data ||
		coffData.DataSize == 0 || coffData.DataSize > MAX_NOF_FILE_SIZE ||
		!coffData.EntryName || 
		(coffData.ParameterSize == 0 && coffData.Parameter) ||
		(coffData.ParameterSize > 0 && !coffData.Parameter)) {
		ExRaiseStatus(STATUS_INVALID_PARAMETER);
	}
	entryNameSize = strnlen_s(coffData.EntryName, MAX_PATH);

	if (entryNameSize == 0 || entryNameSize >= MAX_PATH) {
		ExRaiseStatus(STATUS_INVALID_PARAMETER);
	}
	__try {
		ssdt = GetSSDTAddress();
	}
	__except (EXCEPTION_EXECUTE_HANDLER) {
		ExRaiseStatus(GetExceptionCode());
	}
	entryName = &coffData.EntryName[0];
	parameter = nullptr;
	parameterSize = coffData.ParameterSize;

	if (parameterSize > 0)
		parameter = coffData.Parameter;

	coff.Data = coffData.Data;
	coff.DataSize = coffData.DataSize;
	if (!NofRangeValid(0, sizeof(COFF_FILE_HEADER), coff.DataSize))
		ExRaiseStatus(STATUS_INVALID_IMAGE_FORMAT);
	coff.Header = static_cast<PCOFF_FILE_HEADER>(coff.Data);
	if (coff.Header->Machine != COFF_MACHINE_AMD64 ||
		coff.Header->NumberOfSections == 0 || coff.Header->NumberOfSections > 96 ||
		coff.Header->SizeOfOptionalHeader != 0 ||
		!NofRangeValid(sizeof(COFF_FILE_HEADER),
			static_cast<SIZE_T>(coff.Header->NumberOfSections) * sizeof(COFF_SECTION), coff.DataSize) ||
		coff.Header->NumberOfSymbols == 0 || coff.Header->NumberOfSymbols > 4096 ||
		!NofRangeValid(coff.Header->PointerToSymbolTable,
			static_cast<SIZE_T>(coff.Header->NumberOfSymbols) * sizeof(COFF_SYMBOL) + sizeof(ULONG), coff.DataSize))
		ExRaiseStatus(STATUS_INVALID_IMAGE_FORMAT);

	coff.Symbol = reinterpret_cast<PCOFF_SYMBOL>(static_cast<PUCHAR>(coff.Data) + coff.Header->PointerToSymbolTable);
	auto stringTable = reinterpret_cast<const UCHAR*>(coff.Symbol + coff.Header->NumberOfSymbols);
	ULONG stringTableSize = 0;
	NTSTATUS copyStatus = CopyKernelBuffer(&stringTableSize, sizeof(stringTableSize),
		stringTable, sizeof(stringTableSize));
	if (!NT_SUCCESS(copyStatus)) ExRaiseStatus(copyStatus);
	if (stringTableSize < sizeof(ULONG) ||
		!NofRangeValid(coff.Header->PointerToSymbolTable +
			static_cast<SIZE_T>(coff.Header->NumberOfSymbols) * sizeof(COFF_SYMBOL),
			stringTableSize, coff.DataSize))
		ExRaiseStatus(STATUS_INVALID_IMAGE_FORMAT);
	for (UINT16 sectionIndex = 0; sectionIndex < coff.Header->NumberOfSections; ++sectionIndex) {
		auto section = reinterpret_cast<PCOFF_SECTION>(static_cast<PUCHAR>(coff.Data) +
			sizeof(COFF_FILE_HEADER) + static_cast<SIZE_T>(sectionIndex) * sizeof(COFF_SECTION));
		if ((section->SizeOfRawData && (!section->PointerToRawData ||
			!NofRangeValid(section->PointerToRawData, section->SizeOfRawData, coff.DataSize))) ||
			(section->NumberOfRelocations && (!section->PointerToRelocations ||
				!NofRangeValid(section->PointerToRelocations,
				static_cast<SIZE_T>(section->NumberOfRelocations) * sizeof(COFF_RELOC), coff.DataSize))) ||
			section->SizeOfRawData > MAX_NOF_SECTION_SIZE || section->VirtualSize > MAX_NOF_SECTION_SIZE)
			ExRaiseStatus(STATUS_INVALID_IMAGE_FORMAT);
	}
	coff.SecMap = AllocateMemory<PSECTION_MAP>(coff.Header->NumberOfSections * sizeof(SECTION_MAP), false);

	if (!coff.SecMap)
		ExRaiseStatus(STATUS_INVALID_PARAMETER);
	coff.FunMap = AllocateMemory<PCHAR>(COFF_FUNMAP_SIZE, false);

	if (!coff.FunMap) {
		FreeVirtualMemory(coff.SecMap);
		ExRaiseStatus(STATUS_INVALID_PARAMETER);
	}
}

_IRQL_requires_same_
_IRQL_requires_(PASSIVE_LEVEL)
NofLoader::~NofLoader() {
	FreeVirtualMemory(coff.FunMap);

	for (UINT16 i = 0; i < coff.Header->NumberOfSections; i++)
		FreeVirtualMemory(coff.SecMap[i].Ptr);
	FreeVirtualMemory(coff.SecMap);
}

/*
* Description:
* Load is responsible for loading the COFF file by processing its sections and applying the necessary relocations.
*
* Parameters:
* There are no parameters.
*
* Returns:
* @status		[NTSTATUS] -- Whether the loading process succeeded or not.
*/
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS NofLoader::Load() {
	NTSTATUS status = STATUS_SUCCESS;
	errno_t err = 0;
	UINT16 i = 0;

	for (i = 0; i < coff.Header->NumberOfSections; i++) {
		coff.Section = reinterpret_cast<PCOFF_SECTION>(static_cast<PUCHAR>(coff.Data) + 
			sizeof(COFF_FILE_HEADER) + 
			sizeof(COFF_SECTION) * i);

		// Handle BSS sections (uninitialized data)
		if (coff.Section->SizeOfRawData == 0) {
			if (coff.Section->VirtualSize > 0) {
				coff.SecMap[i].Ptr = AllocateMemory<PCHAR>(coff.Section->VirtualSize, false);
				
				if (!coff.SecMap[i].Ptr) {
					status = STATUS_INSUFFICIENT_RESOURCES;
					break;
				}
				coff.SecMap[i].Size = coff.Section->VirtualSize;
			}
			else {
				coff.SecMap[i].Ptr = nullptr;
				coff.SecMap[i].Size = 0;
			}
			continue;
		}

		if (!coff.Section->PointerToRawData) {
			coff.SecMap[i].Ptr = nullptr;
			coff.SecMap[i].Size = 0;
			continue;
		}
		bool isExecutable = (coff.Section->Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
		coff.SecMap[i].Ptr = AllocateMemory<PCHAR>(coff.Section->SizeOfRawData, false, false, isExecutable);

		if (!coff.SecMap[i].Ptr) {
			status = STATUS_INSUFFICIENT_RESOURCES;
			break;
		}
		coff.SecMap[i].Size = coff.Section->SizeOfRawData;
		err = memcpy_s(coff.SecMap[i].Ptr, 
			coff.Section->SizeOfRawData, 
			static_cast<PUCHAR>(coff.Data) + coff.Section->PointerToRawData, 
			coff.Section->SizeOfRawData);

		if (err != 0) {
			status = STATUS_INVALID_PARAMETER;
			FreeVirtualMemory(coff.SecMap[i].Ptr);
			break;
		}
	}

	if (!NT_SUCCESS(status)) {
		for (UINT16 j = 0; j < i; j++) {
			FreeVirtualMemory(coff.SecMap[j].Ptr);
		}
		return status;
	}
	status = ProcessSections();

	if (!NT_SUCCESS(status)) {
		for (UINT16 j = 0; j < coff.Header->NumberOfSections; j++) {
			FreeVirtualMemory(coff.SecMap[j].Ptr);
		}
	}
	return status;
}

/*
* Description:
* Execute is responsible for executing the loaded COFF file by calling its entry point with the provided data.
* 
* Parameters:
* There are no parameters.
* 
* Returns:
* @status		[NTSTATUS] -- Whether the execution process succeeded or not.
*/
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS NofLoader::Execute() const {
	NTSTATUS status = STATUS_NOT_FOUND;
	tMainFunction Main = nullptr;

	for (UINT32 index = 0; index < coff.Header->NumberOfSymbols; index++) {
		const auto& symbol = coff.Symbol[index];
		if (symbol.SectionNumber == 0 || symbol.SectionNumber > coff.Header->NumberOfSections ||
			!coff.SecMap[symbol.SectionNumber - 1].Ptr ||
			symbol.Value >= coff.SecMap[symbol.SectionNumber - 1].Size)
			continue;
		const CHAR* name = symbol.First.Name;
		SIZE_T nameLength = sizeof(symbol.First.Name);
		if (symbol.First.Value[0] == 0) {
			auto stringTable = reinterpret_cast<const UCHAR*>(coff.Symbol + coff.Header->NumberOfSymbols);
			ULONG stringTableSize = 0;
			if (!NT_SUCCESS(CopyKernelBuffer(&stringTableSize, sizeof(stringTableSize),
				stringTable, sizeof(stringTableSize))))
				continue;
			ULONG nameOffset = symbol.First.Value[1];
			if (nameOffset < sizeof(ULONG) || nameOffset >= stringTableSize)
				continue;
			name = reinterpret_cast<const CHAR*>(stringTable + nameOffset);
			nameLength = strnlen_s(name, stringTableSize - nameOffset);
		} else {
			nameLength = strnlen_s(name, sizeof(symbol.First.Name));
		}
		if (nameLength == entryNameSize && RtlCompareMemory(name, entryName, entryNameSize) == entryNameSize) {
			status = STATUS_SUCCESS;
			Main = reinterpret_cast<tMainFunction>(coff.SecMap[symbol.SectionNumber - 1].Ptr + symbol.Value);
			Main(parameter, parameterSize);
			break;
		}
	}

	return status;
}

/*
* Description:
* ProcessSymbol is responsible for getting a function address by its name. This function can be either from ntdll or ntoskrnl.
*
* Parameters:
* @symbolName      [_In_ LPSTR] -- Symbol's name (library$function format).
*
* Returns:
* @functionAddress [PCHAR]		-- Function address if found, else null.
*/
_IRQL_requires_(PASSIVE_LEVEL)
PCHAR NofLoader::ProcessSymbol(_In_ LPSTR symbolName) const noexcept {
	UNICODE_STRING uFunctionName = { 0 };
	PCHAR functionAddress = NULL;
	constexpr SIZE_T prefixLength = sizeof(IMPORT_FUNCTION_PREFIX) - 1;
	if (strncmp(symbolName, IMPORT_FUNCTION_PREFIX, prefixLength) != 0)
		return nullptr;
	PCHAR trimmedSymbolName = symbolName + prefixLength;
	PCHAR delimiter = strchr(trimmedSymbolName, '$');
	if (!delimiter || delimiter == trimmedSymbolName || !delimiter[1] || strchr(delimiter + 1, '$'))
		return nullptr;
	PCHAR functionName = delimiter + 1;
	SIZE_T libraryLength = delimiter - trimmedSymbolName;
	if (libraryLength == sizeof(NIDHOGG_SYMBOL) - 1 &&
		strncmp(trimmedSymbolName, NIDHOGG_SYMBOL, libraryLength) == 0)
		return static_cast<PCHAR>(ResolveNidhoggNofImport(functionName));
	if (!((libraryLength == sizeof(NTOSKRNL_SYMBOL) - 1 &&
		strncmp(trimmedSymbolName, NTOSKRNL_SYMBOL, libraryLength) == 0) ||
		(libraryLength == sizeof(NTDLL_SYMBOL) - 1 &&
		strncmp(trimmedSymbolName, NTDLL_SYMBOL, libraryLength) == 0)))
		return nullptr;
	NTSTATUS status = ConvertAnsiToUnicode(functionName, &uFunctionName);

	if (!NT_SUCCESS(status)) {
		return nullptr;
	}

	if (libraryLength == sizeof(NTOSKRNL_SYMBOL) - 1)
		functionAddress = static_cast<PCHAR>(MmGetSystemRoutineAddress(&uFunctionName));
	else
		functionAddress = static_cast<PCHAR>(GetSSDTFunctionAddress(ssdt, functionName));

	if (uFunctionName.Length != 0) {
		RtlFreeUnicodeString(&uFunctionName);
	}
	return functionAddress;
}

/*
* Description:
* ProcessSections is responsible for processing the COFF's sections and creating a valid section map.
*
* Parameters:
* There are no parameters.
*
* Returns:
* @status [NTSTATUS] -- STATUS_SUCCESS if processed correctly, else error.
*/
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS NofLoader::ProcessSections() {
	NTSTATUS status = STATUS_SUCCESS;
	UINT32 symbol = 0;
	PCHAR symbolName = NULL;
	PCHAR pFunction = NULL;
	UINT16 functionIndex = 0;
	UINT64 offsetLong = 0;
	UINT32 offset = 0;
	errno_t err = 0;
	PCOFF_SYMBOL relocSymbol = nullptr;
	PCHAR targetAddress = nullptr;

	// Recalculate the symbol pointer to ensure it points to valid memory
	coff.Symbol = reinterpret_cast<PCOFF_SYMBOL>(static_cast<PUCHAR>(coff.Data) + coff.Header->PointerToSymbolTable);

	for (UINT16 sectionIndex = 0; sectionIndex < coff.Header->NumberOfSections; sectionIndex++) {
		coff.Section = reinterpret_cast<PCOFF_SECTION>(static_cast<PUCHAR>(coff.Data) + 
			sizeof(COFF_FILE_HEADER) + 
			(sizeof(COFF_SECTION) * sectionIndex));

		if (coff.Section->NumberOfRelocations == 0)
			continue;

		if (!coff.SecMap[sectionIndex].Ptr ||
			!NofRangeValid(coff.Section->PointerToRelocations,
				static_cast<SIZE_T>(coff.Section->NumberOfRelocations) * sizeof(COFF_RELOC), coff.DataSize)) {
			status = STATUS_INVALID_PARAMETER;
			break;
		}

		coff.Reloc = reinterpret_cast<PCOFF_RELOC>(static_cast<PUCHAR>(coff.Data) + 
			coff.Section->PointerToRelocations);

		for (UINT16 relocIndex = 0; relocIndex < coff.Section->NumberOfRelocations; relocIndex++) {
			SIZE_T width = coff.Reloc->Type == IMAGE_REL_AMD64_ADDR64 ? sizeof(UINT64) : sizeof(UINT32);
			if ((coff.Reloc->Type != IMAGE_REL_AMD64_ADDR64 &&
				coff.Reloc->Type != IMAGE_REL_AMD64_ADDR32NB &&
				(coff.Reloc->Type < IMAGE_REL_AMD64_REL32 || coff.Reloc->Type > IMAGE_REL_AMD64_REL32_5)) ||
				!NofRangeValid(coff.Reloc->VirtualAddress, width, coff.SecMap[sectionIndex].Size)) {
				status = STATUS_INVALID_IMAGE_FORMAT;
				break;
			}
			if (coff.Reloc->SymbolTableIndex >= coff.Header->NumberOfSymbols) {
				status = STATUS_INVALID_IMAGE_FORMAT;
				break;
			}

			relocSymbol = &coff.Symbol[coff.Reloc->SymbolTableIndex];
			
			if (relocSymbol->First.Name[0] == 0) {
				symbol = relocSymbol->First.Value[1];
				auto stringTable = reinterpret_cast<PUCHAR>(coff.Symbol + coff.Header->NumberOfSymbols);
				ULONG stringTableSize = 0;
				status = CopyKernelBuffer(&stringTableSize, sizeof(stringTableSize),
					stringTable, sizeof(stringTableSize));
				if (!NT_SUCCESS(status)) break;
				if (symbol < sizeof(ULONG) || symbol >= stringTableSize ||
					!memchr(stringTable + symbol, 0, stringTableSize - symbol)) {
					status = STATUS_INVALID_IMAGE_FORMAT;
					break;
				}
				symbolName = reinterpret_cast<PCHAR>(stringTable + symbol);
				pFunction = ProcessSymbol(symbolName);

				if (!pFunction) {
					status = STATUS_INVALID_PARAMETER;
					break;
				}

				if (coff.Reloc->Type == IMAGE_REL_AMD64_ADDR64) {
					err = memcpy_s(&offsetLong, 
						sizeof(UINT64), 
						coff.SecMap[sectionIndex].Ptr + coff.Reloc->VirtualAddress, 
						sizeof(UINT64));
					
					if (err != 0) {
						status = STATUS_ABANDONED;
						break;
					}
					offsetLong = reinterpret_cast<UINT64>(pFunction) + offsetLong;
					err = memcpy_s(coff.SecMap[sectionIndex].Ptr + coff.Reloc->VirtualAddress,
						sizeof(UINT64),
						&offsetLong,
						sizeof(UINT64));

					if (err != 0) {
						status = STATUS_ABANDONED;
						break;
					}
				}
				else if (coff.Reloc->Type == IMAGE_REL_AMD64_REL32) {
					if (functionIndex >= COFF_FUNMAP_SIZE / sizeof(UINT64)) {
						status = STATUS_INVALID_IMAGE_FORMAT;
						break;
					}
					LONGLONG displacement = reinterpret_cast<LONGLONG>(coff.FunMap + functionIndex * sizeof(UINT64)) -
						reinterpret_cast<LONGLONG>(coff.SecMap[sectionIndex].Ptr +
							coff.Reloc->VirtualAddress + sizeof(UINT32));
					if (displacement < -2147483648LL || displacement > 2147483647LL) {
						status = STATUS_ABANDONED;
						break;
					}
					err = memcpy_s((coff.FunMap + (functionIndex * 8)),
						sizeof(UINT64),
						&pFunction,
						sizeof(UINT64));

					if (err != 0) {
						status = STATUS_ABANDONED;
						break;
					}

					offset = static_cast<UINT32>(static_cast<LONG>(displacement));
					err = memcpy_s(coff.SecMap[sectionIndex].Ptr + coff.Reloc->VirtualAddress,
						sizeof(UINT32), 
						&offset, 
						sizeof(UINT32));

					if (err != 0) {
						status = STATUS_ABANDONED;
						break;
					}
					functionIndex++;
				}
				else if (coff.Reloc->Type == IMAGE_REL_AMD64_ADDR32NB) {
					err = memcpy_s(&offset,
						sizeof(UINT32),
						coff.SecMap[sectionIndex].Ptr + coff.Reloc->VirtualAddress,
						sizeof(UINT32));

					if (err != 0) {
						status = STATUS_ABANDONED;
						break;
					}

					offset = static_cast<UINT32>(
						static_cast<PCHAR>(pFunction + offset) - 
						static_cast<PCHAR>(coff.SecMap[sectionIndex].Ptr + coff.Reloc->VirtualAddress + 4));

					if (offset > MAX_OFFSET) {
						status = STATUS_ABANDONED;
						break;
					}
					err = memcpy_s(coff.SecMap[sectionIndex].Ptr + coff.Reloc->VirtualAddress,
						sizeof(UINT32), 
						&offset, 
						sizeof(UINT32));
					if (err != 0) {
						status = STATUS_ABANDONED;
						break;
					}
				}
				else {
					status = STATUS_INVALID_IMAGE_FORMAT;
					break;
				}
			}
			else {
				if (relocSymbol->SectionNumber > 0 && relocSymbol->SectionNumber <= coff.Header->NumberOfSections) {
					if (!coff.SecMap[relocSymbol->SectionNumber - 1].Ptr ||
						relocSymbol->Value >= coff.SecMap[relocSymbol->SectionNumber - 1].Size) {
						status = STATUS_INVALID_IMAGE_FORMAT;
						break;
					}
					targetAddress = coff.SecMap[relocSymbol->SectionNumber - 1].Ptr + relocSymbol->Value;

					if (coff.Reloc->Type == IMAGE_REL_AMD64_ADDR64) {
						err = memcpy_s(&offsetLong, 
							sizeof(UINT64), 
							coff.SecMap[sectionIndex].Ptr + coff.Reloc->VirtualAddress, 
							sizeof(UINT64));

						if (err != 0) {
							status = STATUS_ABANDONED;
							break;
						}

						offsetLong = reinterpret_cast<UINT64>(targetAddress + offsetLong);
						err = memcpy_s(coff.SecMap[sectionIndex].Ptr + coff.Reloc->VirtualAddress,
							sizeof(UINT64), 
							&offsetLong,
							sizeof(UINT64));

						if (err != 0) {
							status = STATUS_ABANDONED;
							break;
						}
					}
					else if (coff.Reloc->Type == IMAGE_REL_AMD64_ADDR32NB) {
						err = memcpy_s(&offset,
							sizeof(UINT32), 
							coff.SecMap[sectionIndex].Ptr + coff.Reloc->VirtualAddress,
							sizeof(UINT32));
						
						if (err != 0) {
							status = STATUS_ABANDONED;
							break;
						}

						offset = static_cast<UINT32>(
							static_cast<PCHAR>(targetAddress + offset) - 
							static_cast<PCHAR>(coff.SecMap[sectionIndex].Ptr + coff.Reloc->VirtualAddress + 4));

						if (offset > MAX_OFFSET) {
							status = STATUS_ABANDONED;
							break;
						}
						
						err = memcpy_s(coff.SecMap[sectionIndex].Ptr + coff.Reloc->VirtualAddress,
							sizeof(UINT32),
							&offset, 
							sizeof(UINT32));

						if (err != 0) {
							status = STATUS_ABANDONED;
							break;
						}
					}
					else if (coff.Reloc->Type <= IMAGE_REL_AMD64_REL32_5 && coff.Reloc->Type >= IMAGE_REL_AMD64_REL32) {
						err = memcpy_s(&offset, 
							sizeof(UINT32), 
							coff.SecMap[sectionIndex].Ptr + coff.Reloc->VirtualAddress, 
							sizeof(UINT32));

						if (err != 0) {
							status = STATUS_ABANDONED;
							break;
						}
						
						LONGLONG displacement = reinterpret_cast<LONGLONG>(targetAddress) -
							reinterpret_cast<LONGLONG>(coff.SecMap[sectionIndex].Ptr +
								coff.Reloc->VirtualAddress + sizeof(UINT32)) -
							(coff.Reloc->Type - IMAGE_REL_AMD64_REL32) + static_cast<LONG>(offset);
						if (displacement < -2147483648LL || displacement > 2147483647LL) {
							status = STATUS_ABANDONED;
							break;
						}

						offset = static_cast<UINT32>(static_cast<LONG>(displacement));

						err = memcpy_s(coff.SecMap[sectionIndex].Ptr + coff.Reloc->VirtualAddress,
							sizeof(UINT32), 
							&offset, 
							sizeof(UINT32));

						if (err != 0) {
							status = STATUS_ABANDONED;
							break;
						}
					}
				}
				else {
					status = STATUS_INVALID_IMAGE_FORMAT;
					break;
				}
			}
			coff.Reloc = reinterpret_cast<PCOFF_RELOC>(reinterpret_cast<PUCHAR>(coff.Reloc) + sizeof(COFF_RELOC));
		}

		if (!NT_SUCCESS(status)) {
			if (status != STATUS_NO_DATA_DETECTED) {
				break;
			}
		}
	}
	return status;
}
