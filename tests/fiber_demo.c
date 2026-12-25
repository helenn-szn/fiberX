/* Harmless fiber test program for memory-forensics research (x64 Windows only).
 * The code placed in private memory only calls SwitchToFiber(), Sleep() or yield_fn() in a loop.
 * No network, touches no other process, writes only the ground-truth file.
 * Usage: fiber_demo.exe MODE truth.json
 *   dormant  private code, paused             rwx      as dormant, but writable+executable memory
 *   running  private code, running now        nested   private code paused inside a normal function
 *   never    private code, created, not run   orphan   as dormant, but the thread stopped being a fiber
 *   benign   normal code, paused              many     20 normal fibers
 *   jit      normal fibers, plus private executable memory that no fiber uses
 * A separate monitor thread records the truth AFTER the fibers reach their final state. */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <string.h>
#define STUB_RETURN 0x0E                                   /* address after the stub's call */
#define SIZE 0x530
typedef struct { void *fn; void *arg; } Params;            /* read by the stub */
/* push rbx; sub rsp,20h; mov rbx,rcx; L: mov rcx,[rbx+8]; call [rbx]; jmp L */
static const unsigned char stub[] = {0x53,0x48,0x83,0xEC,0x20,0x48,0x8B,0xD9,
                                     0x48,0x8B,0x4B,0x08,0xFF,0x13,0xEB,0xF8};
static const char *modes[] = {"dormant","running","never","benign","rwx","nested","orphan","many","jit"};
static Params P;
static const char *mode, *out;
static unsigned char *code, *mainF, *testF, *teb;
static void *deletedF;                                 /* orphan: the main fiber, freed by ConvertFiberToThread */
static void *extra[20]; static int extras;
static HANDLE mainThread; static DWORD mainTid;
static volatile LONG ready;

static int is(const char *m){ return !strcmp(mode,m); }
static void hex(FILE *f, const unsigned char *p, size_t n){ while(n--) fprintf(f,"%02x",*p++); }
#define N(x) ((unsigned long long)(ULONG_PTR)(x))

static DWORD WINAPI monitor(LPVOID x){
    static unsigned char t[SIZE], tail[64], stk[128];
    static CONTEXT c; ULONG_PTR p, top, live=0, rip; unsigned short flags; void *cur; char tmp[MAX_PATH]; FILE *f; int i;
    (void)x;
    while(!ready) Sleep(50);
    Sleep(2500);                                           /* let the last switch happen */
    c.ContextFlags=CONTEXT_CONTROL;
    if(SuspendThread(mainThread)==(DWORD)-1) ExitProcess(10);
    if(!GetThreadContext(mainThread,&c)){ ResumeThread(mainThread); ExitProcess(11); }
    flags=*(unsigned short*)(teb+0x17EE); cur=*(void**)(teb+0x20);
    memcpy(t,testF,sizeof t);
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
      "\"test_saved_rip\":%llu,\"switch_to_fiber\":%llu,\"deleted_fiber\":%llu,\"extra\":[",
      mode,GetCurrentProcessId(),mainTid,flags,N(cur),N(mainF),N(testF),N(code),N(code)+STUB_RETURN,
      (unsigned long long)live,(unsigned long long)c.Rsp,(unsigned long long)rip,N(SwitchToFiber),N(deletedF));
    for(i=0;i<extras;i++) fprintf(f,"%s%llu",i?",":"",N(extra[i]));
    fprintf(f,"],\"rip_bytes\":\""); hex(f,tail,sizeof tail);
    fprintf(f,"\",\"saved_stack\":\""); hex(f,stk,sizeof stk);
    fprintf(f,"\",\"test_raw\":\""); hex(f,t,sizeof t); fprintf(f,"\"}\n");
    if(fclose(f) || !MoveFileExA(tmp,out,MOVEFILE_REPLACE_EXISTING)) ExitProcess(13);
    Sleep(INFINITE); return 0;
}
static VOID CALLBACK benign(LPVOID a){ for(;;) SwitchToFiber(a); }
static __attribute__((noinline)) void yield_fn(void *a){ SwitchToFiber(a); *(volatile LONG*)&ready; }

static unsigned char *private_code(DWORD protect){
    DWORD old; unsigned char *m=VirtualAlloc(NULL,4096,MEM_COMMIT|MEM_RESERVE,
                                             protect==PAGE_EXECUTE_READWRITE?protect:PAGE_READWRITE);
    if(!m) return NULL;
    memcpy(m,stub,sizeof stub);
    if(protect!=PAGE_EXECUTE_READWRITE && !VirtualProtect(m,4096,protect,&old)) return NULL;
    FlushInstructionCache(GetCurrentProcess(),m,sizeof stub);
    return m;
}
int main(int c, char **v){
    size_t i; int known=0;
    if(c==3) for(i=0;i<sizeof modes/sizeof*modes;i++) known|=!strcmp(v[1],modes[i]);
    if(!known){ puts("usage: fiber_demo MODE truth.json (modes are listed in fiber_demo.c)"); return 2; }
    mode=v[1]; out=v[2]; teb=(unsigned char*)NtCurrentTeb(); mainTid=GetCurrentThreadId();
    if(!DuplicateHandle(GetCurrentProcess(),GetCurrentThread(),GetCurrentProcess(),&mainThread,0,FALSE,DUPLICATE_SAME_ACCESS)) return 3;
    if(!CreateThread(NULL,0,monitor,NULL,0,NULL)) return 4;
    if(!(mainF=ConvertThreadToFiber(NULL))) return 5;
    if(is("benign") || is("many") || is("jit")){
        if(is("jit") && !private_code(PAGE_EXECUTE_READ)) return 6;
        if(is("many")) for(;extras<19;extras++){
            if(!(extra[extras]=CreateFiber(0,benign,mainF))) return 7;
            SwitchToFiber(extra[extras]);
        }
        code=(unsigned char*)benign; testF=CreateFiber(0,benign,mainF);
    } else {
        if(!(code=private_code(is("rwx")?PAGE_EXECUTE_READWRITE:PAGE_EXECUTE_READ))) return 6;
        P.fn = is("running") ? (void*)Sleep : is("nested") ? (void*)yield_fn : (void*)SwitchToFiber;
        P.arg= is("running") ? (void*)(ULONG_PTR)1000 : mainF;
        testF=CreateFiber(0,(LPFIBER_START_ROUTINE)code,&P);
    }
    if(!testF) return 8;
    if(is("running")) InterlockedExchange(&ready,1);
    if(!is("never")) SwitchToFiber(testF);                 /* running: stays there; others: returns */
    if(is("orphan")){ deletedF=mainF; if(!ConvertFiberToThread()) return 9; mainF=NULL; }
    InterlockedExchange(&ready,1);
    Sleep(INFINITE); return 0;
}
