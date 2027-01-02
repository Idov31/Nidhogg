#pragma once
#include "pch.h"

class RundownProtection {
private:
	EX_RUNDOWN_REF rundown;
	UCHAR isCompleted;

	/*
	* Description:
	* IsCompleted reads the rundown state without changing it.
	*
	* Parameters:
	* There are no parameters.
	*
	* Returns:
	* bool -- Whether rundown has been completed.
	*/
	_IRQL_requires_max_(DISPATCH_LEVEL)
	bool IsCompleted() {
		return InterlockedCompareExchange8(reinterpret_cast<volatile CHAR*>(&isCompleted), FALSE, FALSE) != FALSE;
	}

public:
	/*
	* Description:
	* RundownProtection starts in the completed state until a hook is installed.
	*
	* Parameters:
	* There are no parameters.
	*
	* Returns:
	* There is no return value.
	*/
	_IRQL_requires_max_(APC_LEVEL)
	RundownProtection() noexcept {
		rundown = { 0 };
		isCompleted = FALSE;
		ExInitializeRundownProtection(&rundown);
		Complete();
	}

	_IRQL_requires_max_(APC_LEVEL)
	~RundownProtection() {
		Complete();
	}

	/*
	* Description:
	* Complete stops new acquisitions and waits for existing users.
	*
	* Parameters:
	* There are no parameters.
	*
	* Returns:
	* There is no return value.
	*/
	_IRQL_requires_max_(APC_LEVEL)
	void Complete() {
		if (InterlockedCompareExchange8(reinterpret_cast<volatile CHAR*>(&isCompleted), TRUE, FALSE) == FALSE)
			ExWaitForRundownProtectionRelease(&rundown);
	}

	/*
	* Description:
	* Reinit enables acquisitions after the previous rundown completed.
	*
	* Parameters:
	* There are no parameters.
	*
	* Returns:
	* There is no return value.
	*/
	_IRQL_requires_max_(APC_LEVEL)
	void Reinit() {
		ExReInitializeRundownProtection(&rundown);
		InterlockedExchange8(reinterpret_cast<volatile CHAR*>(&isCompleted), FALSE);
	}

	_IRQL_requires_max_(DISPATCH_LEVEL)
	void Release() {
		ExReleaseRundownProtection(&rundown);
	}

	/*
	* Description:
	* Acquire takes a rundown reference while the hook is active.
	*
	* Parameters:
	* There are no parameters.
	*
	* Returns:
	* bool -- Whether a reference was acquired.
	*/
	_IRQL_requires_max_(DISPATCH_LEVEL)
	bool Acquire() {
		if (IsCompleted())
			return false;
		return ExAcquireRundownProtection(&rundown) != FALSE;
	}
};

