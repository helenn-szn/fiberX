# Fiber-X: Volatility 3 plugin for hidden code in Windows fibers

Fiber-X recovers Windows fibers from a memory image and shows which ones lead to code that belongs to no file.

![Fiber-X finding hidden code in the Windows 11 sample](docs/images/fiberx_result.png)

## Overview

A **fiber** lets a program pause one piece of code and switch to another by itself. Windows keeps no kernel record of
fibers, so a thread that started normally can be running code that no file on the computer explains. ACR Stealer, a
password-stealing malware reported in 2026, used fibers to run its payload in memory.

Existing plugins look at where a thread *started*, or at how its memory was *created*. Fiber-X looks at where each
fiber will *continue*.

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
See [Validation](sample/VALIDATION.md) to repeat it.

We also keep Windows SmartScreen and Edge busy while taking memory snapshots, because they create and delete many
fibers. In 48 snapshots with 5,038 fiber records, nothing was flagged.
An earlier version of Fiber-X raised a false alarm there. [Technical details](docs/TECHNICAL_DETAILS.md#deleted-fibers) explains the cause and the fix.

## Try it on our samples
[Download `windows-11-demo.elf.zst`](https://github.com/helenn-szn/fiberX/releases/tag/samples-v1) (1.6 GB, no sign-in needed), then:
```bash
zstd -d windows-11-demo.elf.zst
vol -p plugins -f windows-11-demo.elf fiberx.FiberX --suspicious --orphans
```
You should see six flagged fibers. The page also has clean and ClickFix samples for Windows 10 and Windows 11.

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

### From a pasted command to hidden code
In a ClickFix scam, a fake "I am not a robot" page tricks someone into pasting a command into the Windows Run box.
`case_report.py` follows a flagged fiber back to that command, using only the memory image:

![Case report for the ClickFix sample](docs/images/case_report.png)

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

## Limitations
- A flagged fiber is evidence to investigate, **not proof of malware**. Browsers, .NET and Java can create code while running.
- 64-bit processes only.
- Hidden code placed inside memory that does belong to a file is not flagged.
- Data that was paged out cannot be read. Copying the RAM of a running machine can also damage the copy; Fiber-X warns
  where it can. Freeze a virtual machine before copying if possible.
- Tested with harmless programs that use the same Windows functions as real malware, not with live malware.

**Never run a file saved with `--dump`.**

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
