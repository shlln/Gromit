#include "AntiDebug.h"
#include "Monitor.h"

#include <thread>
#include <chrono>

#include <Windows.h>

int main(void) {
    AntiDebug ad;
    Monitor pr;
    EnableDebugPrivilege();
    while (1) {
        printf("------------ SCAN ------------\n");
        ad.DetectDebugger();
        pr.DetectHandleOpen();
        pr.CheckDllSignature();
        pr.DetectExecOutsideImage();
        std::this_thread::sleep_for(std::chrono::seconds(1));
    }
    return 0;
}