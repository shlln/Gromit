#include "AntiDebug.h"

#include <Windows.h>
#include <winternl.h>
#include <VersionHelpers.h>
#include <wchar.h>

namespace {
struct Check {
    const char *name;
    bool (AntiDebug::*fn)();
};
}

void AntiDebug::DetectDebugger() {
    const Check checks[] = {
        {"IsDebuggerPresent", &AntiDebug::IsDebuggerPresent},
        {"CheckRemoteDebuggerPresent", &AntiDebug::CheckRemoteDebuggerPresent},
        {"IsDebuggerPresent_DebugPort", &AntiDebug::IsDebuggerPresent_DebugPort},
        {"IsDebuggerPresent_ProcessDebugFlags", &AntiDebug::IsDebuggerPresent_ProcessDebugFlags},
        {"IsDebuggerPresent_PEB", &AntiDebug::IsDebuggerPresent_PEB},
        {"IsDebuggerPresent_NtGlobalFlag", &AntiDebug::IsDebuggerPresent_NtGlobalFlag},
        {"IsDebuggerPresent_HeapFlags", &AntiDebug::IsDebuggerPresent_HeapFlags}
    };
    for (const auto &c : checks) {
        if ((this->*c.fn)())
            wprintf(L"[X] debugger detected: %s\n", c.name);
    }
}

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
* PEB->BeingDebugged를 직접 읽음. IsDebuggerPresent API를 후킹해도 정상 동작함
* 단, BeingDebugged를 아예 0으로 패치해버리면 의미없음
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
* NT heap 전용. segment heap은 해당 없음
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
    // 프로세스의 heap이 NT heap인지 검사
    if (*(PDWORD)(pHeapBase + dwSignatureOffset) != 0xFFEEFFEE)
        return false;

    DWORD dwHeapFlags = *(PDWORD)(pHeapBase + dwHeapFlagsOffset);
    DWORD dwHeapForceFlags = *(PDWORD)(pHeapBase + dwHeapForceFlagsOffset);

    return (dwHeapFlags & HEAP_FLAG_DEBUGGED) != 0 ||
        dwHeapForceFlags != 0;
}