#pragma once
#include <Windows.h>

#define FLG_HEAP_ENABLE_TAIL_CHECK 0x10
#define FLG_HEAP_ENABLE_FREE_CHECK 0x20
#define FLG_HEAP_VALIDATE_PARAMETERS 0x40
#define NT_GLOBAL_FLAG_DEBUGGED                                                \
    (FLG_HEAP_ENABLE_TAIL_CHECK | FLG_HEAP_ENABLE_FREE_CHECK |                 \
     FLG_HEAP_VALIDATE_PARAMETERS)

#define HEAP_VALIDATE_PARAMETERS_ENABLED 0x40000000
#define HEAP_FLAG_DEBUGGED                                                     \
    (HEAP_TAIL_CHECKING_ENABLED | HEAP_FREE_CHECKING_ENABLED |                 \
     HEAP_VALIDATE_PARAMETERS_ENABLED)

class AntiDebug {
public:
    void DetectDebugger();

private:
    /*
     * Win32 API를 사용하여 프로세스 메모리 내의 시스템 구조를 확인하여, 해당
     * 프로세스가 현재 디버깅 중임을 나타내는 특정 값을 검사함
     */
    bool IsDebuggerPresent();
    bool CheckRemoteDebuggerPresent();
    bool IsDebuggerPresent_DebugPort();
    bool IsDebuggerPresent_ProcessDebugFlags();

    /*
     * API를 사용하지 않고 프로세스 메모리를 수동으로 검사함
     */
    bool IsDebuggerPresent_PEB();
    bool IsDebuggerPresent_NtGlobalFlag();
    bool IsDebuggerPresent_HeapFlags();
};