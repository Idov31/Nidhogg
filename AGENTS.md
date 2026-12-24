# Agent Instructions

## Project Context

Nidhogg is a Visual Studio/WDK Windows kernel project. The repository contains a WDM kernel driver and a C++ console client used to communicate through a filter port, with IOCTL fallback and internal IOCTL usage. Treat all driver work as security-sensitive kernel-mode work and keep changes narrow, explicit, and easy to review.

## Repository Layout

- `Nidhogg/` contains the WDM kernel driver.
  - `Nidhogg.cpp` owns driver entry, initialization, feature setup, unload, and global cleanup.
  - `IrpHandlers.cpp` owns `IRP_MJ_DEVICE_CONTROL` dispatch and IOCTL validation.
  - `IoctlShared.h` defines the shared IOCTL numbers, enums, and request/response structs used by both driver and client.
  - Handler/helper pairs such as `ProcessHandler`, `ThreadHandler`, `MemoryHandler`, `RegistryHandler`, `FileHandler`, `NetworkHandler`, and `AntiAnalysisHandler` own feature-specific behavior.
- `NidhoggClient/` contains the C++ console client. Command routing starts in `NidhoggClient.cpp` and `NidhoggInterface.cpp`, then delegates to feature handlers.
- `termcolor/` is a git submodule dependency for client terminal colors. Do not modify it unless the user explicitly asks.
- `mquickjs/` is a git submodule dependency for the QuickJS JavaScript engine. Do not modify it unless the user explicitly asks.
- `.codex/skills/` contains project-local skills. Use them when their domain applies.

## Coding Guidelines

- Preserve the existing C++23, precompiled-header, Visual Studio project style.
- Reuse existing functions, helpers, and shared code before introducing new implementations or abstractions. Prefer `MemoryAllocator`, `AutoLock`, `PushLock`, `IrqlGuard`, `FindPattern`, `WriteProcessMemory`, and the existing handler classes when their contracts fit.
- Implement tasks efficiently using the current codebase conventions and best practices. Keep the design simple; add complexity only when correctness or the requested behavior requires it.
- Do not add large amounts of code unless necessary. Explain why any substantial addition is required and why existing code cannot serve the task.
- Add function documentation to every new or modified function, matching the existing Description, Parameters, and Returns comment format, including templates and private helpers.
- Use `.hpp` for headers containing function implementations and `.h` for declaration-only headers. Apply this convention to new headers and headers whose implementation placement changes.
- Do not use anonymous namespaces. Use file-local `static` declarations where appropriate.
- Do not introduce namespaces inside `Nidhogg.cpp`. Put declarations in `Nidhogg.h` and append their implementations at the end of `Nidhogg.cpp` when adding driver lifecycle or initial-operation functions.
- Do not use `RtlCopyMemory` in new or modified code. Reuse the appropriate existing memory helper in `MemoryHelper.cpp`, including `WriteProcessMemory` without protection changes for current-process communication buffers and `CopyKernelBuffer` for bounded kernel copies. Validate destination capacity before copying, check `NTSTATUS`, and keep source provenance and IRQL requirements explicit. Do not change page protections for communication buffers.
- Keep IOCTL ABI changes synchronized across driver and client. If `IoctlShared.h` changes, inspect all matching `DeviceIoControl` callers and `IrpHandlers.cpp` cases.
- Keep the NOF C ABI versioned and typed. Resolve only exact PascalCase `nidhogg$` imports from the native allowlist; do not expose `execNof` as a NOF import. Lists and binary results use caller-owned buffers and report required count or size with `STATUS_BUFFER_TOO_SMALL`.
- Keep JavaScript value conversion and execution deadlines in the JavaScript adapter. Route shared Nidhogg operations through the same native layer used by NOF, preserving feature checks and the restriction on optional shellcode parameters.
- Use `ProbeAddress` for user-buffer probing and check its `NTSTATUS`. Do not call `ProbeForRead` or `ProbeForWrite` directly outside the `ProbeAddress` implementation; request write access when validating a destination. Probing does not replace guarded access or bounded copies.
- Treat user-mode input as hostile. Validate buffer sizes, enum ranges, integer ranges, pointer provenance, string lengths and termination, access rights, IRQL requirements, and cleanup paths before using input.
- Respect kernel IRQL and lifetime contracts. Do not call pageable, blocking, allocating, or user-access APIs from unsafe contexts.
- Prefer deterministic cleanup and fail-closed behavior. Partial failures should leave driver state unchanged or safely disabled.
- When touching Windows-version-sensitive code, update offsets/signatures for every supported build from Windows 10 1507 through Windows 11 25H2, or clearly gate unsupported builds.
- Do not add broad arbitrary read/write, code-execution, stealth, or bypass surfaces unless the user explicitly requests that exact behavior and the change is scoped to the existing project model.
- Keep comments useful and sparse. Match the surrounding style when editing existing code.
- Do not add function documentation to `main` or `DriverEntry` functions.

## Build And Verification

- Use `powershell -NoProfile` where practical in this environment; the current PowerShell profile emits permission errors.
- Primary validation command:

```powershell
msbuild Nidhogg.sln /m /p:Configuration=Release /p:Platform=x64
```

- Driver builds require Visual Studio 2022 and the Windows Driver Kit. The client uses the VS 2022 `v143` toolset.
- For driver or shared ABI changes, prefer at least a Release x64 solution build. If MSBuild or the WDK is unavailable, state exactly what could not be run and why.
- For functional behavior changes, add or describe targeted testing in an authorized Windows test VM.

## Safety Boundaries

- Treat driver loading, service creation, test-signing changes, and kernel debugging as lab-only, elevated operations.
- Do not change solution or project signing settings unless the user explicitly requests it.
- Do not run `bcdedit`, create/start/stop the driver service, attach a live kernel debugger, or execute crash-inducing tests unless the user explicitly asks.
- Do not assume the local host is an appropriate driver test target.

## Git Hygiene

- Check the worktree before editing. Do not revert, overwrite, or reformat unrelated user changes.
- A modified `.gitignore` may already exist in this workspace; leave it alone unless the user explicitly asks.
- Keep changes scoped to the requested subsystem. Avoid rewriting `.vcxproj`, `.filters`, generated files, or submodule content unless needed for the requested change.
- Prefer `rg` or `rg --files` for repository searches.
