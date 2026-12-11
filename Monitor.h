#pragma once

#ifndef STATUS_INFO_LENGTH_MISMATCH
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)
#endif

#include <Windows.h>
#include <map>
#include <set>
#include <string>
#include <vector>

typedef struct _SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX {
    PVOID Object;
    HANDLE UniqueProcessId;
    HANDLE HandleValue;
    ACCESS_MASK GrantedAccess;
    USHORT CreatorBackTraceIndex;
    USHORT ObjectTypeIndex;
    ULONG HandleAttributes;
    ULONG Reserved;
} SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX;

typedef struct _SYSTEM_HANDLE_INFORMATION_EX {
    ULONG_PTR NumberOfHandles;
    ULONG_PTR Reserved;
    SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX Handles[1];
} SYSTEM_HANDLE_INFORMATION_EX;

bool EnableDebugPrivilege();

class Monitor {
public:
    /*
     * Detect suspicious activities outside this process
     * e.g. other processe
     */
    void DetectHandleOpen();

private:
    /*
     * Code Sign
     */
    const wchar_t *CheckEntry(DWORD, std::wstring &);
    LONG VerifySigner(const wchar_t *, std::wstring &);
    LONG VerifyEmbeddedSigner(const wchar_t *, std::wstring &, bool);
    LONG VerifyCatalogSigner(const wchar_t *, std::wstring &, bool);
    std::wstring GetSigner(HANDLE);
    bool IsAllowed(const wchar_t *, const wchar_t *, const std::wstring &);
    bool IsAllowedDll(const wchar_t *, const std::wstring &);

public:
    /*
     * Detect suspicious activities inside this process
     * e.g. loaded moudles
     */
    void CheckDllSignature();
    void DetectExecOutsideImage();
    void DetectTextPatch();
};