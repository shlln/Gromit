#include "Monitor.h"

#include <Psapi.h>
#include <SoftPub.h>
#include <WinTrust.h>
#include <appmodel.h>
#include <mscat.h>
#include <tchar.h>
#include <tlhelp32.h>
#include <wincrypt.h>
#include <winternl.h>

#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")

namespace {
struct Rule {
    std::wstring path;
    const wchar_t *signer;
};
struct PkgRule {
    const wchar_t *family;
    const wchar_t *file;
    const wchar_t *signer;
};
} // namespace

bool EnableDebugPrivilege() {
    HANDLE hToken;
    if (!OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &hToken))
        return false;

    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    bool ok =
        LookupPrivilegeValue(nullptr, SE_DEBUG_NAME, &tp.Privileges[0].Luid) &&
        AdjustTokenPrivileges(
            hToken,
            FALSE,
            &tp,
            sizeof(tp),
            nullptr,
            nullptr) &&
        GetLastError() == ERROR_SUCCESS;
    CloseHandle(hToken);
    return ok;
}

void Monitor::DetectHandleOpen() {
    typedef NTSTATUS(NTAPI * TNtQuerySystemInformation)(
        SYSTEM_INFORMATION_CLASS SystemInformationClass,
        PVOID SystemInformation,
        ULONG SystemInformationLength,
        PULONG ReturnLength);
    auto hMod = LoadLibraryA("ntdll.dll");
    if (hMod) {
        auto pfnNtQuerySystemInformation = (TNtQuerySystemInformation)
            GetProcAddress(hMod, "NtQuerySystemInformation");
        if (pfnNtQuerySystemInformation) {
            auto hSelf = OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION,
                FALSE,
                GetCurrentProcessId());
            std::vector<BYTE> buffer(1 << 20);
            ULONG returnLength;
            NTSTATUS status;
            do {
                status = pfnNtQuerySystemInformation(
                    (SYSTEM_INFORMATION_CLASS)0x40, // SystemExtendedHandleInformation
                    buffer.data(),
                    (ULONG)buffer.size(),
                    &returnLength);
                if (status == STATUS_INFO_LENGTH_MISMATCH)
                    buffer.resize(returnLength + 0x1000);
            } while (status == STATUS_INFO_LENGTH_MISMATCH);

            if (hSelf && NT_SUCCESS(status)) {
                auto info = reinterpret_cast<SYSTEM_HANDLE_INFORMATION_EX *>(
                    buffer.data());
                const HANDLE myPid = ULongToHandle(GetCurrentProcessId());
                PVOID myObj = nullptr;
                for (auto i = 0; i < info->NumberOfHandles; ++i) {
                    const auto &entry = info->Handles[i];
                    if (entry.UniqueProcessId == myPid &&
                        entry.HandleValue == hSelf) {
                        myObj = entry.Object;
                        break;
                    }
                }

                if (!myObj) {
                    printf("Object addresses are hidden\n");
                } else {
                    for (auto i = 0; i < info->NumberOfHandles; ++i) {
                        const auto &entry = info->Handles[i];
                        if (entry.UniqueProcessId != myPid &&
                            entry.Object == myObj) {
                            const int grantedAccess =
                                entry.GrantedAccess &
                                (PROCESS_VM_READ | PROCESS_VM_WRITE |
                                 PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD);

                            // 프로세스가 READ, WRITE, OPERATION(메모리 속성 변경),
                            // 스레드 생성 권한이 없다면 허용
                            if (!grantedAccess)
                                continue;

                            // 프로세스가 SYSTEM인 경우 (PID 4), 허용
                            if (HandleToULong(entry.UniqueProcessId) == 4)
                                continue;

                            // 서명 검증 후 허용 리스트 확인
                            DWORD pid = HandleToULong(entry.UniqueProcessId);
                            std::wstring path;
                            const wchar_t *reason = CheckEntry(pid, path);
                            if (reason)
                                wprintf(
                                    L"[X] PID %lu\taccess 0x%08lx %s (%s)\n",
                                    pid,
                                    entry.GrantedAccess,
                                    path.c_str(),
                                    reason);
                        }
                    }
                }
            }
            if (hSelf)
                CloseHandle(hSelf);
        }
    }
}

const wchar_t *Monitor::CheckEntry(DWORD pid, std::wstring &path) {
    auto hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hProc) {
        return L"OpenProcess Failed";
    }

    wchar_t entryPath[MAX_PATH];
    DWORD len = MAX_PATH;
    auto ok = QueryFullProcessImageNameW(hProc, 0, entryPath, &len);

    wchar_t family[PACKAGE_FAMILY_NAME_MAX_LENGTH + 1];
    UINT32 famLen = ARRAYSIZE(family);
    if (GetPackageFamilyName(hProc, &famLen, family) != ERROR_SUCCESS)
        family[0] = L'\0';

    CloseHandle(hProc);
    if (!ok)
        return L"path query failed";
    path = entryPath;

    std::wstring signer;
    auto status = VerifySigner(entryPath, signer);
    if (status != ERROR_SUCCESS)
        return L"signature not valid";

    if (!IsAllowed(entryPath, family, signer))
        return L"not in allowlist";

    return nullptr;
}

LONG Monitor::VerifySigner(const wchar_t *path, std::wstring &signer) {
    auto status = VerifyEmbeddedSigner(path, signer, true);
    if (status == TRUST_E_NOSIGNATURE)
        status = VerifyCatalogSigner(path, signer, true);
    return status;
}

LONG Monitor::VerifyEmbeddedSigner(
    const wchar_t *path, std::wstring &signer, bool isStrong) {
    WINTRUST_FILE_INFO wfi;
    memset(&wfi, 0, sizeof(wfi));
    wfi.cbStruct = sizeof(wfi);
    wfi.pcwszFilePath = path;

    WINTRUST_DATA wtd;
    memset(&wtd, 0, sizeof(wtd));
    wtd.cbStruct = sizeof(wtd);
    wtd.dwStateAction = WTD_STATEACTION_VERIFY;
    wtd.dwUIChoice = WTD_UI_NONE;
    wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wtd.dwUnionChoice = WTD_CHOICE_FILE;
    wtd.pFile = &wfi;

    WINTRUST_SIGNATURE_SETTINGS wss;
    memset(&wss, 0, sizeof(wss));
    wss.cbStruct = sizeof(wss);
    wss.dwFlags = WSS_GET_SECONDARY_SIG_COUNT | WSS_VERIFY_SPECIFIC;
    wss.dwIndex = 0;
    wtd.pSignatureSettings = &wss;

    CERT_STRONG_SIGN_PARA cssp;
    memset(&cssp, 0, sizeof(cssp));
    if (isStrong) {
        cssp.cbSize = sizeof(cssp);
        cssp.dwInfoChoice = CERT_STRONG_SIGN_OID_INFO_CHOICE;
        cssp.pszOID = (LPSTR)szOID_CERT_STRONG_SIGN_OS_CURRENT;
        wtd.pSignatureSettings->pCryptoPolicy = &cssp;
    }

    bool isClosed = false;

    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG status = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &wtd);
    if (status != ERROR_SUCCESS)
        goto Cleanup;

    for (DWORD i = 1; i <= wtd.pSignatureSettings->cSecondarySigs; ++i) {
        wtd.dwStateAction = WTD_STATEACTION_CLOSE;
        status = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &wtd);
        if (status != ERROR_SUCCESS) {
            isClosed = true;
            goto Cleanup;
        }

        wtd.dwStateAction = WTD_STATEACTION_VERIFY;
        wtd.pSignatureSettings->dwIndex = i;
        status = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &wtd);
        if (status != ERROR_SUCCESS)
            goto Cleanup;
    }

    wtd.dwStateAction = WTD_STATEACTION_CLOSE;
    status = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &wtd);
    if (status != ERROR_SUCCESS) {
        isClosed = true;
        goto Cleanup;
    }

    wtd.dwStateAction = WTD_STATEACTION_VERIFY;
    wtd.pSignatureSettings->dwIndex = 0;
    status = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &wtd);
    if (status != ERROR_SUCCESS)
        goto Cleanup;

    signer = GetSigner(wtd.hWVTStateData);

Cleanup:
    if (!isClosed) {
        wtd.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &wtd);
    }
    return status;
}

LONG Monitor::VerifyCatalogSigner(
    const wchar_t *path, std::wstring &signer, bool isStrong) {
    HCATADMIN hCatAdmin = nullptr;
    HCATINFO hCatInfo = nullptr;
    PBYTE hashData = nullptr;
    LONG status = TRUST_E_NOSIGNATURE;

    HANDLE hFile = INVALID_HANDLE_VALUE;
    DWORD hashLen = 0;

    CERT_STRONG_SIGN_PARA cssp;
    memset(&cssp, 0, sizeof(cssp));
    if (isStrong) {
        cssp.cbSize = sizeof(cssp);
        cssp.dwInfoChoice = CERT_STRONG_SIGN_OID_INFO_CHOICE;
        cssp.pszOID = (LPSTR)szOID_CERT_STRONG_SIGN_OS_CURRENT;
        if (!CryptCATAdminAcquireContext2(
                &hCatAdmin,
                NULL,
                BCRYPT_SHA256_ALGORITHM,
                &cssp,
                0)) {
            status = HRESULT_FROM_WIN32(GetLastError());
            goto Cleanup;
        }
    } else {
        // 1. catalog 데이터베이스 핸들을 open
        if (!CryptCATAdminAcquireContext2(
                &hCatAdmin,
                NULL,
                BCRYPT_SHA256_ALGORITHM,
                NULL,
                0)) {
            status = HRESULT_FROM_WIN32(GetLastError());
            goto Cleanup;
        }
    }

    hFile = CreateFileW(
        path,
        GENERIC_READ,
        FILE_SHARE_READ,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        status = HRESULT_FROM_WIN32(GetLastError());
        goto Cleanup;
    }
    // 2. 파일 hash 계산
    if (!CryptCATAdminCalcHashFromFileHandle2(
            hCatAdmin,
            hFile,
            &hashLen,
            NULL,
            NULL)) {
        status = HRESULT_FROM_WIN32(GetLastError());
        goto Cleanup;
    }

    hashData = (PBYTE)HeapAlloc(GetProcessHeap(), 0, hashLen);
    if (!hashData) {
        status = E_OUTOFMEMORY;
        goto Cleanup;
    }

    if (!CryptCATAdminCalcHashFromFileHandle2(
            hCatAdmin,
            hFile,
            &hashLen,
            hashData,
            NULL)) {
        status = HRESULT_FROM_WIN32(GetLastError());
        goto Cleanup;
    }

    // 3. 파일 hash를 가지고 있는 catalog를 찾아냄
    hCatInfo = CryptCATAdminEnumCatalogFromHash(
        hCatAdmin,
        hashData,
        hashLen,
        0,
        &hCatInfo);
    while (hCatInfo != nullptr) {
        CATALOG_INFO catInfo;
        memset(&catInfo, 0, sizeof(catInfo));
        catInfo.cbStruct = sizeof(catInfo);
        // 4. catalog 파일 경로 찾아냄
        if (!CryptCATCatalogInfoFromContext(hCatInfo, &catInfo, 0)) {
            status = HRESULT_FROM_WIN32(GetLastError());
            goto Cleanup;
        }

        WINTRUST_CATALOG_INFO wci;
        memset(&wci, 0, sizeof(wci));
        wci.cbStruct = sizeof(wci);
        wci.pcwszCatalogFilePath = catInfo.wszCatalogFile;
        wci.pcwszMemberFilePath = path;
        wci.hMemberFile = hFile;
        wci.pbCalculatedFileHash = hashData;
        wci.cbCalculatedFileHash = hashLen;
        wci.hCatAdmin = hCatAdmin;

        WINTRUST_DATA wtd;
        memset(&wtd, 0, sizeof(wtd));
        wtd.cbStruct = sizeof(wtd);
        wtd.dwStateAction = WTD_STATEACTION_VERIFY;
        wtd.dwUIChoice = WTD_UI_NONE;
        wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
        wtd.dwUnionChoice = WTD_CHOICE_CATALOG;
        wtd.pCatalog = &wci;

        // 5. catalog 서명 검증
        GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        status = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &wtd);
        if (status == ERROR_SUCCESS)
            signer = GetSigner(wtd.hWVTStateData);

        wtd.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &wtd);
        if (status == ERROR_SUCCESS)
            break;

        hCatInfo = CryptCATAdminEnumCatalogFromHash(
            hCatAdmin,
            hashData,
            hashLen,
            0,
            &hCatInfo);
    }

Cleanup:
    if (hCatAdmin != nullptr) {
        if (hCatInfo != nullptr)
            CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
        CryptCATAdminReleaseContext(hCatAdmin, 0);
    }

    if (hashData != nullptr)
        HeapFree(GetProcessHeap(), 0, hashData);

    if (hFile != INVALID_HANDLE_VALUE)
        CloseHandle(hFile);

    return status;
}

std::wstring Monitor::GetSigner(HANDLE hWVTStateData) {
    PCCERT_CONTEXT pCert = nullptr;
    auto pCPD = WTHelperProvDataFromStateData(hWVTStateData);
    auto pCPS =
        pCPD ? WTHelperGetProvSignerFromChain(pCPD, 0, FALSE, 0) : nullptr;
    if (pCPS && pCPS->csCertChain && pCPS->pasCertChain)
        pCert = pCPS->pasCertChain[0].pCert;
    if (pCert) {
        wchar_t name[MAX_PATH];
        CertGetNameStringW(
            pCert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            nullptr,
            name,
            ARRAYSIZE(name));
        return name;
    }
    return L"";
}

bool Monitor::IsAllowed(
    const wchar_t *path, const wchar_t *family, const std::wstring &signer) {
    /* a. 고정 경로 + 서명자 */
    wchar_t sysDir[MAX_PATH];
    GetSystemDirectoryW(sysDir, _countof(sysDir));
    const std::wstring sys = sysDir;
    const Rule rules[] = {
        /* embedded 서명 */
        {sys + L"\\csrss.exe", L"Microsoft Windows Publisher"},

        /* catalog 서명 */
        {sys + L"\\conhost.exe", L"Microsoft Windows"},
    };
    for (const auto &r : rules)
        if (_wcsicmp(path, r.path.c_str()) == 0 && signer == r.signer)
            return true;

    /* b. 패키징된 app: 경로에 버전 정보 있음 */
    const PkgRule pkgRules[] = {
        {L"Microsoft.WindowsTerminal_8wekyb3d8bbwe",
         L"OpenConsole.exe",
         L"Microsoft Corporation"}};
    const wchar_t *file = wcsrchr(path, L'\\');
    file = file ? file + 1 : path;
    for (const auto &r : pkgRules)
        if (_wcsicmp(family, r.family) == 0 && _wcsicmp(file, r.file) == 0 &&
            signer == r.signer)
            return true;

    return false;
}

// TODO: WinSxS 처리 필요. comctl32이 계속 검출됨
bool Monitor::IsAllowedDll(const wchar_t *path, const std::wstring &signer) {
    // 폴더 + 서명자
    wchar_t sysDir[MAX_PATH];
    GetSystemDirectoryW(sysDir, _countof(sysDir));
    const std::wstring sys = sysDir;
    const Rule rules[] = {
        {sys, L"Microsoft Windows"},
        {sys, L"Microsoft Windows Software Compatibility Publisher"},
        {sys, L"Microsoft Corporation"}};
    for (const auto &r : rules) {
        const size_t n = r.path.size();
        // System32evil or System32\xxx 같은 트릭 방지
        if (_wcsnicmp(path, r.path.c_str(), n) == 0 && path[n] == L'\\' &&
            !wcschr(path + n + 1, L'\\') && signer == r.signer)
            return true;
    }
    return false;
}

void Monitor::CheckDllSignature() {
    const HANDLE hProc = GetCurrentProcess();
    DWORD cbNeeded = 0;
    std::vector<HMODULE> hModules;
    if (!EnumProcessModules(hProc, NULL, 0, &cbNeeded)) {
        wprintf(L"[X] EnumProcessModules failed: %lu\n", GetLastError());
        return;
    }
    do {
        hModules.resize(cbNeeded / sizeof(HMODULE));
        if (!EnumProcessModules(hProc, hModules.data(), cbNeeded, &cbNeeded)) {
            wprintf(L"[X] EnumProcessModules failed: %lu\n", GetLastError());
            return;
        }
    } while (cbNeeded > hModules.size() * sizeof(HMODULE));
    hModules.resize(cbNeeded / sizeof(HMODULE));

    for (auto i = 0; i < hModules.size(); ++i) {
        auto hMod = hModules[i];
        wchar_t path[MAX_PATH];
        auto len = GetModuleFileNameW(hMod, path, MAX_PATH);
        if (len == 0 || len == MAX_PATH)
            continue;
        std::wstring signer;
        auto status = VerifySigner(path, signer);
        if (status != ERROR_SUCCESS)
            wprintf(L"[X] 0x%08lx %s\n", status, path);
        else if (!IsAllowedDll(path, signer))
            wprintf(L"[X] not in allowlist: %s (%s)\n", path, signer.c_str());
    }
}

void Monitor::DetectExecOutsideImage() {
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    const DWORD execMask = PAGE_EXECUTE | PAGE_EXECUTE_READ |
                           PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    MEMORY_BASIC_INFORMATION mbi;
    BYTE *addr = (BYTE *)si.lpMinimumApplicationAddress;
    while (addr < si.lpMaximumApplicationAddress &&
           VirtualQuery(addr, &mbi, sizeof(mbi))) {
        if (mbi.State == MEM_COMMIT && mbi.Type != MEM_IMAGE &&
            (mbi.Protect & execMask)) {
            wprintf(
                L"[X] exec outside image: %p size 0x%zx protect 0x%lx type "
                L"0x%lx\n",
                mbi.BaseAddress,
                mbi.RegionSize,
                mbi.Protect,
                mbi.Type);
        }
        addr = (BYTE *)mbi.BaseAddress + mbi.RegionSize;
    }
}

// TODO: 감시대상 exe의 .text 섹션 hash 값과 비교하는 작업 추가 및 base를
// 실제대상으로 변경
void Monitor::DetectTextPatch() {
    PBYTE base = (PBYTE)GetModuleHandleW(NULL);
    PIMAGE_DOS_HEADER pdh = (PIMAGE_DOS_HEADER)base;
    PIMAGE_NT_HEADERS pnh = (PIMAGE_NT_HEADERS)(base + pdh->e_lfanew);

    auto psh = IMAGE_FIRST_SECTION(pnh);
    PBYTE textStart = nullptr;
    DWORD textSize = 0;
    for (int i = 0; i < pnh->FileHeader.NumberOfSections; ++i, ++psh) {
        // Debug 빌드에서 .textbss는 쓰기 권한을 가지고 있기 때문에 제외
        if ((psh->Characteristics & IMAGE_SCN_MEM_EXECUTE) &&
            !(psh->Characteristics & IMAGE_SCN_MEM_WRITE)) {
            textStart = base + psh->VirtualAddress;
            textSize = psh->Misc.VirtualSize;
            break;
        }
    }
}