#pragma once
#include "pch.h"
#include "PushLock.h"
#include "AutoLock.h"
#include "MemoryHelper.h"

template<typename List>
concept ListType = requires(List list) {
	list.Count;
	list.Lock;
	list.Items;
		requires sizeof(list.Count) == sizeof(SIZE_T);
		requires sizeof(list.Lock) == sizeof(PushLock);
		requires sizeof(list.Items) == sizeof(PLIST_ENTRY);
};

template<typename ListItem>
concept ListItemType = requires(ListItem item) {
	item.Entry;
		requires sizeof(item.Entry) == sizeof(LIST_ENTRY);
};

template<ListItemType ListItem, typename Searchable>
using MatcherFunction = bool(*)(_In_ const ListItem* item, _In_ Searchable searchable);

template<ListItemType ListItem>
using CleanupFunction = void(*)(_In_ ListItem* item);

/*
* Description:
* InitializeList is responsible for initializing a list structure.
* 
* Parameters:
* @list [_Inout_ List] -- List to initialize.
* 
* Returns:
* @bool				   -- Whether successfully initialized or not.
*/
_IRQL_requires_max_(APC_LEVEL)
template<ListType List>
inline bool InitializeList(_Inout_ List* list) {
	if (!list)
		return false;
	list->Count = 0;
	list->Items = AllocateMemory<PLIST_ENTRY>(sizeof(LIST_ENTRY));

	if (!list->Items)
		return false;

	InitializeListHead(list->Items);
	list->Lock.Init();
	return true;
}

/*
* Description:
* AddEntry is responsible for adding an entry to a list.
*
* Parameters:
* @entry	  [_In_ EntryType]		 -- Entry to add.
*
* Returns:
* @bool								 -- Whether successfully added or not.
*/
_IRQL_requires_max_(APC_LEVEL)
template<ListType List, ListItemType ListItem>
inline void AddEntry(_Inout_ List* list, _In_ ListItem* entryToAdd) {
	if (!list || !entryToAdd)
		return;
	InitializeListHead(&entryToAdd->Entry);

	AutoLock locker(list->Lock);
	list->Count++;
	InsertTailList(list->Items, &entryToAdd->Entry);
}

/*
* Description:
* FindListEntry is responsible for finding a list entry based on a matcher function.
*
* Parameters:
* @list			[_In_ List]			   -- List to search in.
* @searchable	[_In_ Searchable]	   -- Searchable item to match against.
* @function		[_In_ MatcherFunction] -- Function to match the entry against the searchable item.
*
* Returns:
* @ListItem*						   -- Pointer to the found list item, or NULL if not found.
*/
_IRQL_requires_max_(APC_LEVEL)
template<ListType List, ListItemType ListItem, typename Searchable>
inline ListItem* FindListEntry(_In_ const List& list, _In_ Searchable searchable, 
	_In_ MatcherFunction<ListItem, Searchable> function) noexcept {
	ListItem* currentItem = nullptr;

	if (!function)
		return NULL;
	AutoLock locker(const_cast<PushLock&>(list.Lock));

	if (list.Count == 0)
		return NULL;
	PLIST_ENTRY currentEntry = list.Items;

	while (currentEntry->Flink != list.Items) {
		currentEntry = currentEntry->Flink;
		currentItem = CONTAINING_RECORD(currentEntry, ListItem, Entry);

		if (function(currentItem, searchable))
			return currentItem;
	}
	return nullptr;
}

/*
* Description:
* ExtractListEntry finds and detaches an entry while holding the list lock.
*
* Parameters:
* @list       [_Inout_ List*] -- List to search.
* @searchable [_In_ Searchable] -- Value to match.
* @function   [_In_ MatcherFunction] -- Entry matcher.
*
* Returns:
* @ListItem* -- Owned detached entry, or nullptr when not found.
*/
_IRQL_requires_max_(APC_LEVEL)
template<ListType List, ListItemType ListItem, typename Searchable>
inline ListItem* ExtractListEntry(_Inout_ List* list, _In_ Searchable searchable,
	_In_ MatcherFunction<ListItem, Searchable> function) {
	if (!list || !function)
		return nullptr;
	AutoLock locker(list->Lock);
	if (!list->Items)
		return nullptr;
	for (PLIST_ENTRY current = list->Items->Flink; current != list->Items; current = current->Flink) {
		ListItem* item = CONTAINING_RECORD(current, ListItem, Entry);
		if (function(item, searchable)) {
			RemoveEntryList(current);
			list->Count--;
			InitializeListHead(current);
			return item;
		}
	}
	return nullptr;
}

/*
* Description:
* RemoveListEntry is responsible for remove an entry from a list.
*
* Parameters:
* @list		[_Inout_ List]		 -- List to remove from.
* @entry	[_In_ ListItem*]	 -- Entry to remove.
*
* Returns:
* @bool							 -- Whether successfully removed or not.
*/
_IRQL_requires_max_(APC_LEVEL)
template<ListType List, ListItemType ListItem>
inline bool RemoveListEntry(_Inout_ List* list, _In_ ListItem* entry) {
	if (!list || !entry)
		return false;

	AutoLock locker(list->Lock);
	if (!list->Items)
		return false;
	for (PLIST_ENTRY current = list->Items->Flink; current != list->Items; current = current->Flink) {
		if (CONTAINING_RECORD(current, ListItem, Entry) == entry) {
			RemoveEntryList(current);
			list->Count--;
			FreeVirtualMemory(entry);
			return true;
		}
	}
	return false;
}

/*
* Description:
* ClearList is responsible for clearing a list.
*
* Parameters:
* @list [_Inout_ List] -- List to clear.
*
* Returns:
* There is no return value.
*/
_IRQL_requires_max_(APC_LEVEL)
template<ListType List, ListItemType ListItem>
inline void ClearList(_Inout_ List* list) {
	if (!list)
		return;
	AutoLock locker(list->Lock);

	if (!list->Items)
		return;
	while (!IsListEmpty(list->Items)) {
		PLIST_ENTRY current = RemoveHeadList(list->Items);
		ListItem* entry = CONTAINING_RECORD(current, ListItem, Entry);
		FreeVirtualMemory(entry);
	}

	list->Count = 0;
	InitializeListHead(list->Items);
}

/*
* Description:
* ClearList is responsible for clearing a list.
*
* Parameters:
* @list [_Inout_ List] -- List to clear.
* @function [_In_ CleanupFunction<ListItem>] -- Cleanup to run for each entry.
*
* Returns:
* There is no return value.
*/
_IRQL_requires_max_(APC_LEVEL)
template<ListType List, ListItemType ListItem>
inline void ClearList(_Inout_ List* list, _In_ CleanupFunction<ListItem> function) {
	if (!list || !function)
		return;
	list->Lock.Lock();

	if (!list->Items) {
		list->Lock.Unlock();
		return;
	}
	while (!IsListEmpty(list->Items)) {
		PLIST_ENTRY current = list->Items->Flink;
		ListItem* entry = CONTAINING_RECORD(current, ListItem, Entry);
		list->Lock.Unlock();
		function(entry);
		list->Lock.Lock();
		if (list->Items->Flink == current) {
			RemoveHeadList(list->Items);
			if (list->Count)
				list->Count--;
			FreeVirtualMemory(entry);
		}
	}

	list->Count = 0;
	InitializeListHead(list->Items);
	list->Lock.Unlock();
}

/*
* Description:
* IsValidListEntryUnsafe is responsible for checking whether the entry is null or valid (meaning not empty and has flink or blink).
*
* Parameters:
* @entry [_In_ PLIST_ENTRY] -- Entry to check
*
* Returns:
* @bool						-- True if invalid, else false
*/
_IRQL_requires_max_(DISPATCH_LEVEL)
inline bool IsValidListEntryUnsafe(_In_ PLIST_ENTRY entry) {
	return entry && (entry->Blink != NULL && entry->Flink != NULL) && !IsListEmpty(entry);
}

/*
* Description:
* IsValidListEntry is responsible for checking whether the entry is null or valid (meaning not empty and has flink or blink).
* 
* Parameters:
* @entry [_In_ PLIST_ENTRY] -- Entry to check
* 
* Returns:
* @bool						-- True if invalid, else false
*/
_IRQL_requires_max_(APC_LEVEL)
inline bool IsValidListEntry(_In_ PLIST_ENTRY entry) {
	bool invalid = false;

	__try {
		invalid = IsValidListEntryUnsafe(entry);
	}
	__except (EXCEPTION_EXECUTE_HANDLER) {
		invalid = true;
	}
	return invalid;
}
