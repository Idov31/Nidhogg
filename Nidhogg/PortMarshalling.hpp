#pragma once
#include "pch.h"
#include "IoctlShared.h"

// Port pointer fields contain offsets from the start of Payload. Zero is null.
// The caller owns a bounded, nonpaged Payload buffer for the entire dispatch.
template<typename T> struct PortAlignment { static constexpr SIZE_T Value = alignof(T); };
template<> struct PortAlignment<void> { static constexpr SIZE_T Value = 1; };

/*
* Description: PortDecode validates an inline offset and replaces it with a pointer into the payload.
* Parameters: value -- encoded pointer; base -- payload start; fixedSize -- reserved header bytes;
*             bytes -- required range; capacity -- available bytes.
* Returns: Validation status.
*/
template<typename T>
NTSTATUS PortDecode(T*& value, UCHAR* base, SIZE_T fixedSize, SIZE_T bytes, SIZE_T capacity) {
	const ULONG_PTR offset = reinterpret_cast<ULONG_PTR>(value);
	if (!offset) return bytes == 0 ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
	if (offset < fixedSize || offset > capacity || bytes > capacity - offset || offset % PortAlignment<T>::Value)
		return STATUS_INVALID_BUFFER_SIZE;
	value = reinterpret_cast<T*>(base + offset);
	return STATUS_SUCCESS;
}

/*
* Description: PortArray validates and decodes an inline array offset.
* Parameters: value -- encoded array pointer; base -- payload start; fixedSize -- reserved bytes;
*             count -- element count; capacity -- available bytes.
* Returns: Validation status.
*/
template<typename T>
NTSTATUS PortArray(T*& value, UCHAR* base, SIZE_T fixedSize, SIZE_T count, SIZE_T capacity) {
	if (count > capacity / sizeof(T)) return STATUS_INVALID_BUFFER_SIZE;
	return PortDecode(value, base, fixedSize, count * sizeof(T), capacity);
}

/*
* Description: PortString validates a bounded, terminated string and decodes its offset.
* Parameters: value -- encoded string pointer; base -- payload start; fixedSize -- reserved bytes;
*             capacity -- available bytes; maxChars -- maximum string length including terminator.
* Returns: Validation status.
*/
template<typename T>
NTSTATUS PortString(T*& value, UCHAR* base, SIZE_T fixedSize, SIZE_T capacity, SIZE_T maxChars) {
	NTSTATUS status = PortDecode(value, base, fixedSize, sizeof(T), capacity);
	if (!NT_SUCCESS(status)) return status;
	const SIZE_T offset = reinterpret_cast<UCHAR*>(value) - base;
	const SIZE_T available = (capacity - offset) / sizeof(T);
	const SIZE_T limit = available < maxChars ? available : maxChars;
	for (SIZE_T i = 0; i < limit; ++i)
		if (value[i] == 0) return STATUS_SUCCESS;
	return STATUS_INVALID_PARAMETER;
}

/*
* Description: PortEncode replaces a payload pointer with its inline offset.
* Parameters: value -- payload pointer; base -- payload start; capacity -- available bytes.
* Returns: Validation status.
*/
template<typename T>
NTSTATUS PortEncode(T*& value, UCHAR* base, SIZE_T capacity) {
	if (!value) return STATUS_SUCCESS;
	const ULONG_PTR ptr = reinterpret_cast<ULONG_PTR>(value);
	const ULONG_PTR start = reinterpret_cast<ULONG_PTR>(base);
	if (ptr < start || ptr - start >= capacity) return STATUS_INVALID_ADDRESS;
	value = reinterpret_cast<T*>(ptr - start);
	return STATUS_SUCCESS;
}

/*
* Description: PortAdvanceRegion requires an output range to follow prior writable ranges.
* Parameters: value -- output pointer; bytes -- range size; base -- payload start;
*             capacity -- available bytes; end -- end of the prior range, updated on success.
* Returns: Validation status.
*/
template<typename T>
NTSTATUS PortAdvanceRegion(T* value, SIZE_T bytes, UCHAR* base,
	SIZE_T capacity, SIZE_T* end) {
	if (!value && bytes == 0) return STATUS_SUCCESS;
	const ULONG_PTR ptr = reinterpret_cast<ULONG_PTR>(value);
	const ULONG_PTR start = reinterpret_cast<ULONG_PTR>(base);
	if (ptr < start || ptr - start < *end || ptr - start > capacity ||
		bytes > capacity - (ptr - start)) return STATUS_INVALID_BUFFER_SIZE;
	*end = ptr - start + bytes;
	return STATUS_SUCCESS;
}

/*
* Description: PortFinishArray bounds an output array and restores its inline offset.
* Parameters: value -- output pointer; count -- element count; base -- payload start;
*             fixedSize -- reserved bytes; capacity -- available bytes; wireBytes -- response extent.
* Returns: Validation status.
*/
template<typename T>
NTSTATUS PortFinishArray(T*& value, SIZE_T count, UCHAR* base, SIZE_T fixedSize,
	SIZE_T capacity, SIZE_T* wireBytes) {
	if (!value) { *wireBytes = fixedSize; return STATUS_SUCCESS; }
	const ULONG_PTR ptr = reinterpret_cast<ULONG_PTR>(value);
	const ULONG_PTR start = reinterpret_cast<ULONG_PTR>(base);
	if (ptr < start || ptr - start < fixedSize || ptr - start >= capacity ||
		count > (capacity - (ptr - start)) / sizeof(T)) return STATUS_INVALID_BUFFER_SIZE;
	*wireBytes = ptr - start + count * sizeof(T);
	return PortEncode(value, base, capacity);
}

/*
* Description: PortFinishRegion bounds an output region and restores its inline offset.
* Parameters: value -- output pointer; bytes -- range size; base -- payload start;
*             fixedSize -- reserved bytes; capacity -- available bytes; end -- response extent.
* Returns: Validation status.
*/
template<typename T>
NTSTATUS PortFinishRegion(T*& value, SIZE_T bytes, UCHAR* base, SIZE_T fixedSize,
	SIZE_T capacity, SIZE_T* end) {
	if (!value) return bytes == 0 ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
	const ULONG_PTR ptr = reinterpret_cast<ULONG_PTR>(value);
	const ULONG_PTR start = reinterpret_cast<ULONG_PTR>(base);
	if (ptr < start || ptr - start < fixedSize || ptr - start > capacity ||
		bytes > capacity - (ptr - start)) return STATUS_INVALID_BUFFER_SIZE;
	const SIZE_T regionEnd = ptr - start + bytes;
	if (regionEnd > *end) *end = regionEnd;
	return PortEncode(value, base, capacity);
}

_IRQL_requires_max_(APC_LEVEL)
NTSTATUS PreparePortPayload(ULONG code, PVOID payload, ULONG inputLength,
	ULONG outputLength, ULONG payloadLength, ULONG capacity);

_IRQL_requires_max_(APC_LEVEL)
NTSTATUS FinishPortPayload(ULONG code, PVOID payload, ULONG outputLength,
	ULONG capacity, SIZE_T* wireBytes);
