# How Fiber-X works

1. **Find active fibers.** For each thread, read its TEB. `SameTebFlags` bit 2 (`HasFiberData`) says it is a fiber, and
   `NtTib.FiberData` points to the fiber object. A TEB that does not hold its own address is rejected as damaged.
2. **Learn the process secret.** Each fiber stores `cookie = secret ^ StackBase ^ its own address`. An active fiber gives us the secret.
3. **Find paused fibers.** Search memory with no file for blocks shaped like a fiber (0x530 bytes), and keep only those
   whose cookie gives the same secret. With `--orphans` and no active fiber, the saved RIP must match the value at the saved RSP.
4. **Find where each one continues.**
   - *Paused:* the saved RIP is the end of `SwitchToFiber`, not the caller. Fiber-X follows that ending
     (`add rsp, 28h; ret`) to the real return address. Checking only the saved RIP would miss hidden code.
   - *Never run:* the saved RIP is zero, and the start address is in RCX.
   - *Running:* the saved registers are old, so it searches the live stack, using the trap frame and the TEB's stack limits.
5. **Search the rest of the stack** for return addresses, so hidden code is found even when a normal function called `SwitchToFiber`.
6. **Decide.** Flag the fiber if the address is executable **now** (from the page table, not the region's original
   protection) and the region has no file.

## Why existing plugins can miss this
- `suspicious_threads` looks at where a thread **started**. Switching fibers does not change that.
- `malfind` looks for regions created as writable and executable. Memory made executable later is not listed.
  It does find our `rwx` test case, and it does not say that a fiber uses the code.

## Shared pages
A DLL page can be in RAM but missing from one process's page table. Fiber-X then reads it through Windows' prototype
page-table entries, which it needs to follow `SwitchToFiber`.
