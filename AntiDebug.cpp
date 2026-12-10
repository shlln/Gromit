#include "AntiDebug.h"

#include <Windows.h>
#include <winternl.h>
#include <VersionHelpers.h>

bool AntiDebug::IsDebuggerPresent() {
    return ::IsDebuggerPresent();
}

bool AntiDebug::CheckRemoteDebuggerPresent() {
    BOOL bDebuggerPresent;
    if (::CheckRemoteDebuggerPresent(GetCurrentProcess(), &bDebuggerPresent) == TRUE &&
        bDebuggerPresent == TRUE)
        return true;
    return false;
}

bool AntiDebug::IsDebuggerPresent_DebugPort() {
    typedef NTSTATUS(NTAPI* TNtQueryInformationProcess)(
        IN HANDLE           ProcessHandle,
        IN PROCESSINFOCLASS ProcessInformationClass,
        OUT PVOID           ProcessInformation,
        IN ULONG            ProcessInformationLength,
        OUT PULONG          ReturnLength
        );
    auto hMod = LoadLibraryA("ntdll.dll");
    if (hMod) {
        auto pfnNtQueryInformationProcess = (TNtQueryInformationProcess)GetProcAddress(
            hMod, "NtQueryInformationProcess");
        if (pfnNtQueryInformationProcess) {
#ifndef _WIN64
#else
            DWORD_PTR dwProcessDebugPort;
            ULONG ulReturned;
            NTSTATUS status = pfnNtQueryInformationProcess(
                GetCurrentProcess(),
                ProcessDebugPort,
                &dwProcessDebugPort,
                sizeof(DWORD_PTR),
                &ulReturned);
            return NT_SUCCESS(status) && dwProcessDebugPort == -1;
#endif  // _WIN64
        }
    }
    return false;
}

bool AntiDebug::IsDebuggerPresent_ProcessDebugFlags() {
    typedef NTSTATUS(NTAPI* TNtQueryInformationProcess)(
        IN HANDLE           ProcessHandle,
        IN PROCESSINFOCLASS ProcessInformationClass,
        OUT PVOID           ProcessInformation,
        IN ULONG            ProcessInformationLength,
        OUT PULONG          ReturnLength
        );
    auto hMod = LoadLibraryA("ntdll.dll");
    if (hMod) {
        auto pfnNtQueryInformationProcess = (TNtQueryInformationProcess)GetProcAddress(
            hMod, "NtQueryInformationProcess");
        if (pfnNtQueryInformationProcess) {
#ifndef _WIN64
#else
            ULONG ulProcessDebugFlags;
            ULONG ulReturned;
            NTSTATUS status = pfnNtQueryInformationProcess(
                GetCurrentProcess(),
                (PROCESSINFOCLASS)0x1f, //ProcessDebugFlag
                &ulProcessDebugFlags,
                sizeof(ULONG),
                &ulReturned);
            return NT_SUCCESS(status) && ulProcessDebugFlags == 0;
#endif  // _WIN64
        }
    }
    return false;
}

/*
* Reads PEB->BeingDebugged directly, so this check still works even if IsDebuggerPresent is hooked.
* Note: does not protect against BeingDebugged being patched to 0.
*/
bool AntiDebug::IsDebuggerPresent_PEB() {
#ifndef _WIN64
    PPEB pPeb = (PPEB)__readfsdword(0x30);
#else
    PPEB pPeb = (PPEB)__readgsqword(0x60);
#endif // _WIN64
    if (!pPeb)
        return false;
    return pPeb->BeingDebugged;
}

bool AntiDebug::IsDebuggerPresent_NtGlobalFlag() {
    DWORD dwNtGlobalFlag;
#ifndef _WIN64
    PPEB pPeb = (PPEB)__readfsdword(0x30);
    dwNtGlobalFlag = *(PDWORD)((PBYTE)pPeb + 0x68);
#else
    PPEB pPeb = (PPEB)__readgsqword(0x60);
    dwNtGlobalFlag = *(PDWORD)((PBYTE)pPeb + 0xBC);
#endif // _WIN64
    if (dwNtGlobalFlag & NT_GLOBAL_FLAG_DEBUGGED)
        return true;
    return false;
}

/*
* For the NT heap only. Not applicable to the segment heap.
*/
bool AntiDebug::IsDebuggerPresent_HeapFlags() {
#ifndef _WIN64
    PPEB pPeb = (PPEB)__readfsdword(0x30);
    PBYTE pHeapBase = *(PBYTE*)((PBYTE)pPeb + 0x18);
    DWORD dwSignatureOffset = 0x08;
    DWORD dwHeapFlagsOffset = 0x40;
    DWORD dwHeapForceFlagsOffset = 0x44;
#else
    PPEB pPeb = (PPEB)__readgsqword(0x60);
    PBYTE pHeapBase = *(PBYTE*)((PBYTE)pPeb + 0x30);
    DWORD dwSignatureOffset = 0x10;
    DWORD dwHeapFlagsOffset = 0x70;
    DWORD dwHeapForceFlagsOffset = 0x74;
#endif // _WIN64
    // Check whether the process heap is an NT heap.
    if (*(PDWORD)(pHeapBase + dwSignatureOffset) != 0xFFEEFFEE)
        return false;

    DWORD dwHeapFlags = *(PDWORD)(pHeapBase + dwHeapFlagsOffset);
    DWORD dwHeapForceFlags = *(PDWORD)(pHeapBase + dwHeapForceFlagsOffset);

    return (dwHeapFlags & HEAP_FLAG_DEBUGGED) != 0 ||
        dwHeapForceFlags != 0;
}