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
     * 프로세스 외부의 의심되는 행위들 감지
     */
    void DetectHandleOpen();

private:
    /*
     * 서명 검증 관련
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
     * 프로세스 내부의 의심되는 행위들 감지
     */
    void CheckDllSignature();
    void DetectExecOutsideImage();
    void DetectTextPatch();
};