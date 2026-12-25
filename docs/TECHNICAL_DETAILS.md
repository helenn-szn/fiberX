# Fiber-X: technical details

## Introduction
This page is for anyone who wants to know what Fiber-X is really doing, or wants to check our reasoning. It covers x64
Windows only. In short, we find the fiber objects in a process's memory, work out where each one will carry on, and report
the ones that end up in executable memory with no file behind it.

## Windows fibers in memory
A thread becomes a fiber with `ConvertThreadToFiber`. `CreateFiber` allocates another fiber with its own stack, and
`SwitchToFiber` saves the current registers and loads the other fiber's. All of this happens inside the process, so the
kernel's thread list stays exactly the same.

### Fields used (x64)
| Structure | Offset | Field | Use |
|---|---|---|---|
| TEB | `0x08`, `0x10` | StackBase, StackLimit | Limits of the stack in use now |
| TEB | `0x20` | NtTib.FiberData | Address of the active fiber |
| TEB | `0x30` | Self | Must equal the TEB's address, or the page is damaged |
| TEB | `0x17EE` | SameTebFlags | Bit 2 is `HasFiberData` |
| Fiber (size `0x530`) | `0x10`, `0x18`, `0x20` | StackBase, StackLimit, DeallocationStack | Structure checks |
| Fiber | `0x30` | CONTEXT | Saved registers: RCX `0xB0`, RSP `0xC8`, RIP `0x128` |
| Fiber | `0x520` | Cookie | Proves the fiber belongs to this process |

We didn't work this layout out ourselves. It comes from public research on Windows 10 build 19044, and our tests showed
that it still holds on Windows 10 22H2, Windows 11, and Windows Server 2016 to 2025.

## Finding fibers

### Active fibers
These are easy. We read each thread's TEB, and if `HasFiberData` is set, `NtTib.FiberData` is the active fiber.

The flag and the pointer sit on different memory pages. If the computer was running while its RAM was copied, one of them can
be junk. An ordinary thread holds `0x1E00` where the pointer would be, so that value is never taken as a fiber. If the flag is
missing but the pointer leads to a fiber with the same stack as the thread, we still count it.

### Paused and never-started fibers
Each fiber stores `cookie = secret ^ StackBase ^ address of the fiber`. The secret is the same for the whole process, so
one active fiber reveals it. Fiber-X then searches memory with no file for blocks shaped like a fiber and keeps only
those whose cookie gives the same secret. It would take a remarkable coincidence for random data to pass.

### Orphans
A thread can stop being a fiber and leave others behind. With `--orphans`, a process with no active fiber is searched
too. This time we have no secret to compare with, so we insist that the value at the saved RSP matches the saved RIP. The result
also tells you that the cookie couldn't be checked.

## Following a fiber

| State | How the code address is found |
|---|---|
| `SWITCHED_OUT` | On newer Windows, the saved RIP is the last part of `SwitchToFiber`, not the caller. Fiber-X follows that ending (`add rsp, 28h; ret`) to the real return address. On Server 2016 and 2019, the saved RIP is the caller itself |
| `NEVER_RUN` | The saved RIP is zero, and the start address is in RCX |
| `ACTIVE` | The saved registers are old. The live stack is followed from the trap frame up to the TEB's StackBase |
| `STALE` | The fiber was deleted, so nothing is followed. See below |
| `UNKNOWN` | The saved stack is not in RAM, or the saved RIP does not lead to a recognised ending. Fiber-X says which |

If the saved RIP already points into memory with no file, Fiber-X takes it as it is. Otherwise hidden code could pass itself
off as the ending of `SwitchToFiber`.

This matters because on newer Windows the saved RIP points into a Windows DLL. If we stopped there, every paused fiber would look
clean.

### Deleted fibers
`DeleteFiber` frees the fiber object, but its bytes can stay in RAM with a correct cookie. Its stack may already belong
to something else. If we followed it, we'd be mixing up two unrelated things. That is exactly how our false alarm on
SmartScreen happened.

Windows resumes a paused fiber through the stack slot at its saved RSP, and `SwitchToFiber` leaves that slot equal to
the saved RIP. If the slot holds anything else, or the stack no longer exists, the fiber cannot be resumed. Fiber-X marks
it `STALE` and does not flag it. If the slot itself points to code with no file, the evidence carries a WARNING.

### The rest of the stack
If the code address belongs to a file, the functions that called it are checked too. This finds hidden code that called
a normal function, which then called `SwitchToFiber`.

1. **Stack walk.** Every x64 program carries tables that say how to undo each function. Fiber-X reads them from memory
   and follows the real call chain, as Windows does. An old address that no function returns to is not flagged, but it
   is mentioned in the evidence.
2. **Stack search.** If those tables are not in RAM, Fiber-X searches the stack for addresses in executable memory with
   no file. An address counts only if a CALL instruction comes just before it. That is weaker evidence, so the Recovery column tells you when we had to do it.

`tests/test_unwind.py` runs compiled Windows code in a CPU emulator and compares the walk with the calls that really happened.

## Deciding what to flag
A fiber is flagged when its code address is:

1. **executable now**, read from the page table and not from the region's original protection; and
2. in a region with **no file behind it**.

Sometimes a program or DLL is there but its name isn't in RAM. We still count that as a file, otherwise it would set off a
false alarm.

## Reading pages that are not in the process's page table
- **Transition pages:** still in RAM but removed from the process. Their permission is read from Windows' protection bits.
- **Shared pages:** DLL code can be in RAM but trimmed from one process. Fiber-X reads it through the region's prototype
  page-table entries, which it often needs to follow `SwitchToFiber`.

## Comparison with existing plugins

| Plugin | What it checks | Why it can miss a fiber |
|---|---|---|
| `suspicious_threads` | Each thread's start addresses | Switching fibers does not change them |
| `malfind` | Regions created writable and executable | Memory made executable later is not listed |
| **Fiber-X** | Where each fiber continues | See the limitations in the README |

To be fair to `malfind`, it does find our `rwx` test program. It just can't tell you that a fiber is using the code.

## Case report
`case_report.py` joins `windows.registry.printkey` (the `RunMRU` key, which records Win+R commands), `windows.pslist`,
`windows.cmdline` and Fiber-X. It walks from the flagged process to its parents, and rejects a parent that is younger
than its child because Windows reuses process numbers.

| Link | Meaning |
|---|---|
| `STRONG` | Same text, within 15 seconds, and started by the desktop |
| `MEDIUM` | Same text, but the time does not match or is unknown |
| `WEAK` | Same moment and started by the desktop, but different text |

If the registry record is not in RAM, the tool searches the whole image for a leftover copy. Windows ends each Win+R entry
with `\1`, which separates that record from an ordinary command line. If nothing is found, the report says so.

There is one thing it can't know: who actually typed or pasted the command.
