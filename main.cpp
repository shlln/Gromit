#include "AntiDebug.h"
#include "Monitor.h"

#include <thread>
#include <chrono>

#include <Windows.h>

int main(void) {
    Monitor pr;
    EnableDebugPrivilege();
    printf("PID %lu\n", GetCurrentProcessId());
    while (1) {
        printf("-------- SCAN --------\n");
        pr.DetectHandleOpen();
        pr.CheckDllSignature();
        pr.DetectExecOutsideImage();
        std::this_thread::sleep_for(std::chrono::seconds(2));
    }
    return 0;
}