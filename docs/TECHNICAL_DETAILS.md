# Fiber-X: technical details

## Introduction
Fiber-X is one Volatility 3 plugin, `fiberx.FiberX`, for x64 Windows. It finds fiber objects in user memory, works out
where each one continues, and reports the ones that lead to executable memory with no file behind it.

## Windows fibers in memory
A thread becomes a fiber with `ConvertThreadToFiber`. `CreateFiber` allocates another fiber with its own stack, and
`SwitchToFiber` saves the current registers and loads the other fiber's. All of this happens inside the process, so the
kernel's thread list does not change.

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

The fiber layout comes from public research on Windows 10 build 19044. Our tests confirm it on Windows 10 22H2,
Windows 11, and Windows Server 2022 and 2025.

## Finding fibers

### Active fibers
For each thread, read the TEB. If `HasFiberData` is set, `NtTib.FiberData` is the active fiber.

### Paused and never-started fibers
Each fiber stores `cookie = secret ^ StackBase ^ address of the fiber`. The secret is the same for the whole process, so
one active fiber reveals it. Fiber-X then searches memory with no file for blocks shaped like a fiber and keeps only
those whose cookie gives the same secret. Random data almost never passes this check.

### Orphans
A thread can stop being a fiber and leave others behind. With `--orphans`, a process with no active fiber is searched
too. There is no known secret, so the value at the saved RSP must match the saved RIP. The result says that the cookie
could not be checked.

## Following a fiber

| State | How the code address is found |
|---|---|
| `SWITCHED_OUT` | The saved RIP is the last part of `SwitchToFiber`, not the caller. Fiber-X follows that ending (`add rsp, 28h; ret`) to the real return address |
| `NEVER_RUN` | The saved RIP is zero, and the start address is in RCX |
| `ACTIVE` | The saved registers are old. The live stack is searched, from the trap frame's RSP up to the TEB's StackBase |
| `UNKNOWN` | The saved RIP does not lead to a recognised ending. Fiber-X reports this and does not guess |

Checking only the saved RIP would miss hidden code, because it normally points into a Windows DLL.

If that address belongs to a file, the rest of the stack is searched as well. This finds hidden code that called a normal
function, which then called `SwitchToFiber`. An address counts only if a CALL instruction comes just before it.

## Deciding what to flag
A fiber is flagged when its code address is:

1. **executable now**, read from the page table and not from the region's original protection; and
2. in a region with **no file behind it**.

A program or DLL whose name is missing from RAM still counts as a file, so it does not cause a false alarm.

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

`malfind` does find our `rwx` test program, but it does not say that a fiber uses the code.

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

It cannot tell who typed or pasted a command.
