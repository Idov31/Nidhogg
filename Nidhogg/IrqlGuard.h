#pragma once
#include "pch.h"

class IrqlGuard {
private:
	KIRQL originalIrql;
	bool set;
public:
	/*
	* Description: Capture the caller's current IRQL without changing it.
	* Parameters: There are no parameters.
	* Returns: There is no return value.
	*/
	_IRQL_requires_max_(HIGH_LEVEL)
	IrqlGuard() {
		set = false;
		originalIrql = KeGetCurrentIrql();
	}

	/*
	* Description: Raise IRQL for the guard's lifetime when requested.
	* Parameters: @newIrql -- Requested IRQL, no lower than the caller's IRQL.
	* Returns: There is no return value.
	*/
	_IRQL_requires_max_(HIGH_LEVEL)
	IrqlGuard(_In_ KIRQL newIrql) {
		set = false;
		originalIrql = KeGetCurrentIrql();

		if (originalIrql != newIrql) {
			if (newIrql > originalIrql)
				KeRaiseIrql(newIrql, &originalIrql);
			else
				return;
			set = true;
		}
	}

	/*
	* Description: Change a raised guard's IRQL without dropping below its entry IRQL.
	* Parameters: @newIrql -- Requested IRQL; @force -- Reapply the current level.
	* Returns: There is no return value.
	*/
	_IRQL_requires_max_(HIGH_LEVEL)
	void SetIrql(_In_ KIRQL newIrql, _In_ bool force = false) {
		if (KeGetCurrentIrql() != newIrql || force) {
			KIRQL currentIrql = KeGetCurrentIrql();
			if (newIrql > currentIrql)
				KeRaiseIrql(newIrql, &currentIrql);
			else if (newIrql >= originalIrql && newIrql < currentIrql)
				KeLowerIrql(newIrql);
			else if (newIrql != currentIrql)
				return;
			set = true;
		}
	}

	_IRQL_requires_max_(HIGH_LEVEL)
	KIRQL GetOriginalIrql() const {
		return originalIrql;
	}

	_IRQL_requires_max_(HIGH_LEVEL)
	void SetExitIrql(_In_ KIRQL newIrql) {
		originalIrql = newIrql;
		set = true;
	}

	/*
	* Description: Restore the IRQL captured when the guard was created.
	* Parameters: There are no parameters.
	* Returns: There is no return value.
	*/
	_IRQL_requires_max_(HIGH_LEVEL)
	void UnsetIrql() {
		if (set) {
			set = false;
			if (KeGetCurrentIrql() > originalIrql)
				KeLowerIrql(originalIrql);
		}
	}

	/*
	* Description: Restore the caller's IRQL when leaving scope.
	* Parameters: There are no parameters.
	* Returns: There is no return value.
	*/
	_IRQL_requires_max_(HIGH_LEVEL)
	~IrqlGuard() {
		UnsetIrql();
	}
};
