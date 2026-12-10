#pragma once
#include <Windows.h>

#define FLG_HEAP_ENABLE_TAIL_CHECK   0x10
#define FLG_HEAP_ENABLE_FREE_CHECK   0x20
#define FLG_HEAP_VALIDATE_PARAMETERS 0x40
#define NT_GLOBAL_FLAG_DEBUGGED (FLG_HEAP_ENABLE_TAIL_CHECK | FLG_HEAP_ENABLE_FREE_CHECK | FLG_HEAP_VALIDATE_PARAMETERS)

#define HEAP_VALIDATE_PARAMETERS_ENABLED 0x40000000
#define HEAP_FLAG_DEBUGGED (HEAP_TAIL_CHECKING_ENABLED | HEAP_FREE_CHECKING_ENABLED | HEAP_VALIDATE_PARAMETERS_ENABLED)

class AntiDebug {
public:
    /*
    * Use Win32 APIs that check system structures in the process memory for particular
    * flags that indicate the process is being debugged right now.
    */
    bool IsDebuggerPresent();
    bool CheckRemoteDebuggerPresent();
    bool IsDebuggerPresent_DebugPort();
    bool IsDebuggerPresent_ProcessDebugFlags();

    /*
    * Examine the process memory manually without using special debug API functions.
    */
    bool IsDebuggerPresent_PEB();
    bool IsDebuggerPresent_NtGlobalFlag();
    bool IsDebuggerPresent_HeapFlags();
};