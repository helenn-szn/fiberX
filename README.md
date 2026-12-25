# Fiber-X: Volatility 3 plugin for hidden code in Windows fibers

Fiber-X recovers Windows fibers from a memory image, shows which ones lead to code that belongs to no file, and traces
the program back to the command that started it. It was written for the 2026 Volatility Plugin Contest.

![Fiber-X finding hidden code in the Windows 11 sample](docs/images/fiberx_result.png)

## Contents
[The problem](#the-problem) · [Results](#results) · [Try it on our samples](#try-it-on-our-samples) ·
[Worked example](#worked-example) · [Installation](#installation) · [Usage](#usage) ·
[Reading the output](#reading-the-output) · [How it works](#how-it-works) · [Testing](#testing) ·
[Limitations](#limitations) · [Contest 2026](#volatility-plugin-contest-2026) · [Documentation](#documentation)

## The problem

A **fiber** lets a program pause one piece of code and switch to another by itself. It is a normal Windows feature, but
it is also a good hiding place. ACR Stealer, a password-stealing malware reported in 2026, used fibers to run its payload
in memory.

Three things make hidden fiber code hard to find:

- **Windows keeps no kernel record of fibers.** A list of processes and threads does not show them.
- **The thread looks normal.** `suspicious_threads` checks where a thread *started*. Switching to a fiber does not change that.
- **The memory can look normal too.** `malfind` lists memory *created* as writable and executable. Code can be written
  first and made executable later.

A paused fiber adds one more trap: its saved address points into a Windows DLL, so a quick check says it is fine.
Fiber-X follows that address to the place where the fiber will really *continue*.

## Forensic uses

| What Fiber-X recovers | What it helps answer |
|---|---|
| Running, paused and never-started fibers | Is this program switching between pieces of code by itself? |
| The address where each fiber continues | Does that code belong to a file? |
| The hidden code (`--code`, `--dump`) | What does it do? |
| Fibers left behind by a thread (`--orphans`) | Was something hidden here earlier? |
| Records of deleted fibers (`STALE`) | Did this program use fibers before? |
| The command that started the program (`case_report.py`) | How did it begin? |

## Results

Six of our nine harmless test programs hide code in different ways. The other three are normal programs meant to fool the plugin.

| Tool | Hidden code found | False alarms on the three normal programs |
|---|---|---|
| **Fiber-X** | **6 of 6** | **0** |
| `windows.malware.malfind` | 1 of 6 | 0 |
| `windows.malware.suspicious_threads` | 0 of 6 | 0 |

The result is the same on Windows 10 and Windows 11, and every answer is compared with what Windows itself recorded.

## Try it on our samples
[Download `windows-11-demo.elf.zst`](https://github.com/helenn-szn/fiberX/releases/tag/samples-v1) (1.6 GB, no sign-in needed), then:
```bash
zstd -d windows-11-demo.elf.zst
vol -p plugins -f windows-11-demo.elf fiberx.FiberX --suspicious --orphans
```
You should see six flagged fibers. The page also has clean and ClickFix samples for Windows 10 and Windows 11.

## Worked example

In a ClickFix scam, a fake "I am not a robot" page tricks someone into pasting a command into the Windows Run box. Our
ClickFix sample repeats this with a harmless command and a harmless program. All output below is from
`windows-11-clickfix.elf`; the tables show selected columns.

**Step 1: is any program running code that belongs to no file?**
```text
$ vol -p plugins -f windows-11-clickfix.elf fiberx.FiberX --suspicious
PID   Process     State         Code           Protection      Suspicious  Recovery     Evidence
3548  verify.exe  SWITCHED_OUT  0x224264e000e  PAGE_READWRITE  True        saved state  Paused in code with no file behind it
```
One paused fiber in `verify.exe` will continue in memory that no file explains. That memory was created as
`PAGE_READWRITE`, so a search for memory created as executable would pass over it.

**Step 2: what is the code?** Add `--code` to see it, or `--dump` to save it.
```text
0x224264e000e:  jmp  0x224264e0008
```
In this harmless sample, the code only jumps back to switch fibers again.

**Step 3: how did it get there?**
```text
$ python case_report.py windows-11-clickfix.elf
```
![Case report for the ClickFix sample](docs/images/case_report.png)

Read from the top, the report goes from the pasted command, to PowerShell, to `verify.exe`, to the hidden code. All of it
comes from the memory image alone.

## Installation

### Prerequisites
- Python 3.8 or later
- Volatility 3. Version 2.28.2 works for most images; some newer Windows images need 2.29.0
- A 64-bit Windows memory image
- Optional: `pip install capstone`, to show instructions with `--code`

### Method 1: plugin path (recommended)
```bash
git clone https://github.com/helenn-szn/fiberX
cd fiberX
vol -p plugins -f memory.raw fiberx.FiberX
```

### Method 2: copy into Volatility
Copy `plugins/fiberx.py` into Volatility's `volatility3/framework/plugins/windows/` folder, then run:
```bash
vol -f memory.raw windows.fiberx.FiberX
```

## Usage

```bash
vol -p plugins -f memory.raw fiberx.FiberX --suspicious                  # only fibers leading to code with no file
vol -p plugins -f memory.raw fiberx.FiberX --suspicious --orphans        # complete search, slower
vol -p plugins -f memory.raw fiberx.FiberX --suspicious --code           # show the hidden code
vol -p plugins -f memory.raw -o out fiberx.FiberX --suspicious --dump    # save the hidden code
python case_report.py memory.raw                                         # trace it back to the command
```

| Option | Description |
|---|---|
| `--pid` | Look only at these process IDs |
| `--suspicious` | Show only fibers that lead to code with no file behind it |
| `--orphans` | Also search processes with no active fiber |
| `--code` | Show the bytes and instructions where the fiber continues |
| `--dump` | Save the memory region holding the hidden code |

## Reading the output

| State | Meaning |
|---|---|
| `ACTIVE` | The fiber is running now |
| `SWITCHED_OUT` | Paused. It will continue at the address in `Code` |
| `NEVER_RUN` | Created but not started. `Code` is its start address |
| `STALE` | Left over from a deleted fiber. Not followed and not flagged |
| `UNKNOWN` | Part of it is not in RAM, so it could not be followed. The evidence says what is missing |

| Recovery | How the address was found |
|---|---|
| `saved state` | Read from the fiber itself |
| `stack walk` | A function in the fiber's real call chain returns there |
| `stack search` | Found on the stack, but the call chain could not be followed. Check it more carefully |

`Suspicious` is True when that code is executable now and has no file behind it. The `Evidence` column gives the reason
in plain words. The [usage guide](docs/USAGE.md) covers every column and what to do next.

## How it works

1. **Find the running fibers.** Each thread's TEB says whether it is a fiber and where the fiber is.
2. **Find the others.** Every fiber stores a cookie made with a secret that the whole process shares. One running fiber
   reveals the secret, and Fiber-X keeps only the memory blocks whose cookie matches it.
3. **Leave out deleted fibers.** Windows can resume a fiber only if one slot on its stack still holds the right address.
4. **Follow each fiber** out of Windows' switching code to its real caller, then through the functions that called it.
5. **Check that code** against the current page permissions and the files Windows has mapped.

[Technical details](docs/TECHNICAL_DETAILS.md) has the offsets, the method and the reasons.

## Testing

| Test | Result |
|---|---|
| Nine test programs on Windows 10 and Windows 11, compared with Windows' own record | All correct |
| Edge and SmartScreen kept busy: 48 memory snapshots, 5,038 fiber records | 0 flagged |
| Stack walk compared with real calls in a CPU emulator | 1,256 places, all correct |
| ClickFix sample on both versions | Pasted command linked to the hidden code |

The virtual machines are frozen while their RAM is copied. The whole test, including installing Windows, runs in
[GitHub Actions](.github/workflows/vm-samples.yml), and the [validation guide](sample/VALIDATION.md) shows how to repeat it.

**A mistake we found and fixed.** An earlier version flagged SmartScreen, a normal Windows program. Records of deleted
fibers were still in RAM after their stacks had been used again. [Step 3 above](#how-it-works) is the fix, and it applies
to every program; there is no list of exceptions. [More about it](docs/TECHNICAL_DETAILS.md#deleted-fibers).

**Not tested yet:** live malware, a computer in everyday use, and browsers other than Edge.

## Limitations
- A flagged fiber is evidence to investigate, **not proof of malware**. Browsers, .NET and Java can create code while running.
- 64-bit processes only.
- Hidden code placed inside memory that does belong to a file is not flagged.
- Data that was paged out cannot be read. Copying the RAM of a running machine can also damage the copy; Fiber-X warns
  where it can. Freeze a virtual machine before copying if possible.
- Tested with harmless programs that use the same Windows functions as real malware, not with live malware.

**Never run a file saved with `--dump`.**

## Volatility Plugin Contest 2026

| Judges look at | What Fiber-X offers |
|---|---|
| Creativity | We found no other Volatility plugin that recovers fibers from a memory image |
| Usefulness | Finds hidden code that existing plugins missed in our tests, then shows how the program was started |
| Effort | Nine test programs, six public samples, and an automatic test that installs Windows and checks every answer |
| Completeness | Running, paused, never-started, left-behind and deleted fibers; code shown or saved; a full case report |
| Clear documentation | This page, a usage guide, technical details, and a validation guide with expected results |

| Contest asks for | Where it is |
|---|---|
| Source code | [`plugins/fiberx.py`](plugins/fiberx.py) and [`case_report.py`](case_report.py) |
| Memory sample | [Six samples](https://github.com/helenn-szn/fiberX/releases/tag/samples-v1) |
| How it is used | [Usage guide](docs/USAGE.md) |
| Motivation | [The problem](#the-problem), and the write-up sent with the entry |

## Documentation

| Document | Contents |
|---|---|
| [Usage guide](docs/USAGE.md) | Every option and column, what to do with a result, troubleshooting |
| [Technical details](docs/TECHNICAL_DETAILS.md) | How fibers are found, checked and followed |
| [Validation](sample/VALIDATION.md) | Samples, ground truth and expected output |

## Repository layout

```
plugins/fiberx.py     the plugin
case_report.py        follows a flagged fiber back to the command that started it
docs/                 usage guide, technical details, images
sample/               validation guide and real results from Windows 10 and 11
tests/                test programs, checks, and the scripts that build the memory samples
```

## License
[MIT](LICENSE). Volatility 3 itself is covered by the [Volatility Software License](https://volatilityfoundation.org/license/).

## Authors
Helen ([@helenn-szn](https://github.com/helenn-szn)) and team, for the 2026 Volatility Plugin Contest.
AI assistants (Claude and ChatGPT) helped research, write and review the code.

## Acknowledgments
- J. Jary, for the 2023 Black Hat research on extracting fibers and the [Weetabix](https://github.com/JanielDary/weetabix)
  tool, the source of the fiber layout and cookie rule used here.
- The Volatility Foundation and the Volatility 3 developers.
- [WinPmem](https://github.com/Velocidex/WinPmem) and [dockur/windows](https://github.com/dockur/windows), used to build the tests.
