/* Harmless fiber test program for memory-forensics research (x64 Windows only).
 * The code placed in private memory only calls SwitchToFiber() or Sleep() in a loop.
 * No network, touches no other process, writes only the ground-truth file.
 * Usage: fiber_demo.exe dormant|running|never|benign truth.json
 * A separate monitor thread records the truth AFTER the fibers reach their final state. */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <string.h>
#define STUB_RETURN 0x0E                                   /* address after the stub's call */
typedef struct { void *fn; void *arg; } Params;            /* read by the stub */
/* push rbx; sub rsp,20h; mov rbx,rcx; L: mov rcx,[rbx+8]; call [rbx]; jmp L */
static const unsigned char stub[] = {0x53,0x48,0x83,0xEC,0x20,0x48,0x8B,0xD9,
                                     0x48,0x8B,0x4B,0x08,0xFF,0x13,0xEB,0xF8};
static Params P;
static const char *mode, *out;
static unsigned char *code, *mainF, *testF, *teb;
static HANDLE mainThread; static DWORD mainTid;
static volatile LONG ready;

static void hex(FILE *f, const unsigned char *p, size_t n){ while(n--) fprintf(f,"%02x",*p++); }

static DWORD WINAPI monitor(LPVOID x){
    static unsigned char m[0x530], t[0x530], tail[64], stk[128];
    static CONTEXT c; ULONG_PTR p, top, live=0, rip; unsigned short flags; void *cur; char tmp[MAX_PATH]; FILE *f;
    (void)x;
    while(!ready) Sleep(50);
    Sleep(2500);                                           /* let the last switch happen */
    c.ContextFlags=CONTEXT_CONTROL;
    if(SuspendThread(mainThread)==(DWORD)-1) ExitProcess(10);
    if(!GetThreadContext(mainThread,&c)){ ResumeThread(mainThread); ExitProcess(11); }
    flags=*(unsigned short*)(teb+0x17EE); cur=*(void**)(teb+0x20);
    memcpy(m,mainF,sizeof m); memcpy(t,testF,sizeof t);
    top=*(ULONG_PTR*)(teb+0x08);                           /* StackBase of the live stack */
    for(p=c.Rsp & ~(ULONG_PTR)7; p+8<=top; p+=8)
        if(*(ULONG_PTR*)p==(ULONG_PTR)code+STUB_RETURN){ live=*(ULONG_PTR*)p; break; }
    ResumeThread(mainThread);
    rip=*(ULONG_PTR*)(t+0x30+0xF8);
    if(rip){ memcpy(tail,(void*)rip,sizeof tail); memcpy(stk,*(void**)(t+0x30+0x98),sizeof stk); }
    snprintf(tmp,sizeof tmp,"%s.tmp",out);
    if(!(f=fopen(tmp,"w"))) ExitProcess(12);
    fprintf(f,"{\"mode\":\"%s\",\"pid\":%lu,\"tid\":%lu,\"same_teb_flags\":%u,\"current_fiber\":%llu,"
      "\"main_fiber\":%llu,\"test_fiber\":%llu,\"code\":%llu,\"stub_return\":%llu,\"live_return\":%llu,\"live_rsp\":%llu,"
      "\"test_saved_rip\":%llu,\"switch_to_fiber\":%llu,",
      mode,GetCurrentProcessId(),mainTid,flags,(unsigned long long)(ULONG_PTR)cur,
      (unsigned long long)(ULONG_PTR)mainF,(unsigned long long)(ULONG_PTR)testF,
      (unsigned long long)(ULONG_PTR)code,(unsigned long long)(ULONG_PTR)code+STUB_RETURN,
      (unsigned long long)live,(unsigned long long)c.Rsp,(unsigned long long)rip,(unsigned long long)(ULONG_PTR)SwitchToFiber);
    fprintf(f,"\"rip_bytes\":\""); hex(f,tail,sizeof tail);
    fprintf(f,"\",\"saved_stack\":\""); hex(f,stk,sizeof stk);
    fprintf(f,"\",\"main_raw\":\""); hex(f,m,sizeof m);
    fprintf(f,"\",\"test_raw\":\""); hex(f,t,sizeof t); fprintf(f,"\"}\n");
    if(fclose(f) || !MoveFileExA(tmp,out,MOVEFILE_REPLACE_EXISTING)) ExitProcess(13);
    Sleep(INFINITE); return 0;
}
static VOID CALLBACK benign(LPVOID a){ for(;;) SwitchToFiber(a); }

int main(int c, char **v){
    if(c<3 || (strcmp(v[1],"dormant") && strcmp(v[1],"running") && strcmp(v[1],"never") && strcmp(v[1],"benign"))){
        puts("usage: fiber_demo dormant|running|never|benign truth.json"); return 2; }
    mode=v[1]; out=v[2]; teb=(unsigned char*)NtCurrentTeb(); mainTid=GetCurrentThreadId();
    if(!DuplicateHandle(GetCurrentProcess(),GetCurrentThread(),GetCurrentProcess(),&mainThread,0,FALSE,DUPLICATE_SAME_ACCESS)) return 3;
    if(!CreateThread(NULL,0,monitor,NULL,0,NULL)) return 4;
    if(!(mainF=ConvertThreadToFiber(NULL))) return 5;
    if(!strcmp(mode,"benign")){ code=(unsigned char*)benign; testF=CreateFiber(0,benign,mainF); }
    else {
        DWORD old; int run=!strcmp(mode,"running");
        code=VirtualAlloc(NULL,4096,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
        if(!code) return 6;
        memcpy(code,stub,sizeof stub);
        if(!VirtualProtect(code,4096,PAGE_EXECUTE_READ,&old)) return 7;
        FlushInstructionCache(GetCurrentProcess(),code,sizeof stub);
        P.fn = run ? (void*)Sleep : (void*)SwitchToFiber;
        P.arg= run ? (void*)(ULONG_PTR)1000 : mainF;
        testF=CreateFiber(0,(LPFIBER_START_ROUTINE)code,&P);
    }
    if(!testF) return 8;
    if(!strcmp(mode,"running")) InterlockedExchange(&ready,1);
    if(strcmp(mode,"never")) SwitchToFiber(testF);         /* running: stays there; others: returns */
    InterlockedExchange(&ready,1);
    Sleep(INFINITE); return 0;
}
