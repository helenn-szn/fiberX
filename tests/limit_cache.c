/* Test helper: caps the Windows file cache at 512 MB until reboot, so that writing the RAM
 * image does not push the programs under test out of RAM. Needs administrator rights. */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
int main(void){
    HANDLE t; TOKEN_PRIVILEGES p={1,{{{0,0},SE_PRIVILEGE_ENABLED}}};
    if(!OpenProcessToken(GetCurrentProcess(),TOKEN_ADJUST_PRIVILEGES,&t)) return 1;
    if(!LookupPrivilegeValueA(NULL,"SeIncreaseQuotaPrivilege",&p.Privileges[0].Luid)) return 2;
    if(!AdjustTokenPrivileges(t,FALSE,&p,0,NULL,NULL) || GetLastError()) return 3;
    if(!SetSystemFileCacheSize(1<<20,(SIZE_T)512<<20,FILE_CACHE_MAX_HARD_ENABLE)){ printf("error %lu\n",GetLastError()); return 4; }
    puts("file cache capped at 512 MB"); return 0;
}
