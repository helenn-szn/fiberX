# Fiber-X: finding hidden code in Windows fibers

Fiber-X is a Volatility 3 plugin. Give it a Windows memory image and it digs out the fibers, tells you which ones are
about to run code that doesn't belong to any file, and helps you work back to the command that started it all. We built
it for the 2026 Volatility Plugin Contest.

![Fiber-X finding hidden code in the Windows 11 sample](docs/images/fiberx_result.png)

## Contents
[The problem](#the-problem) · [Results](#results) · [Try it on our samples](#try-it-on-our-samples) ·
[Worked example](#worked-example) · [Installation](#installation) · [Usage](#usage) ·
[Reading the output](#reading-the-output) · [How it works](#how-it-works) · [Testing](#testing) ·
[Limitations](#limitations) · [Contest 2026](#volatility-plugin-contest-2026) · [Documentation](#documentation)

## The problem

This project started with ClickFix, the scam where a fake "I am not a robot" page gets someone to paste a command into
the Windows Run box. We wanted to know what an investigator could still find in memory after that happens. Reading about
it led us to ACR Stealer, a password stealer reported in 2026 that ran its payload inside a Windows fiber. We went
looking for a Volatility plugin that could show us fibers and couldn't find one.

A fiber is a way for a program to pause one piece of code and jump to another without asking Windows to do it. Plenty of
normal software uses them. The trouble is that the Windows kernel keeps no record of them, so they don't appear in any
list of processes or threads.

The usual checks can miss them as well. `suspicious_threads` looks at where a thread started, and switching to a fiber
doesn't change that. `malfind` looks for memory that was created writable and executable, but code can be written first
and made executable afterwards.

Even if you do find a paused fiber, the address saved inside it points into a Windows DLL, so it looks harmless. You have
to follow it a little further to see where the fiber will really carry on. That is what Fiber-X does.

### Where this has been seen for real

Attackers already use fibers. These five reports are the ones we found and read:

| Reported | Malware | How it used fibers | What it was built to do |
|---|---|---|---|
| July 2026 | [ACR Stealer](https://www.microsoft.com/en-us/security/blog/2026/07/16/acr-stealer-two-observed-intrusion-chains-amid-increased-threat-activity/) (Microsoft) | A Python loader started the hidden code inside a fiber | Steal browser passwords, cookies and sign-in tokens, and collect documents |
| May 2026 | [RUSTCLOAK](https://www.seqrite.com/blog/operation-dragon-weave-uncovering-a-china-linked-campaign-targeting-czech-republic-and-taiwan-using-azure-cloud-c2/) (Seqrite) | Ran its payload in a fiber so it didn't have to create a new thread | Give spies remote control of computers and copy files out. Aimed at the Czech Republic and Taiwan |
| May 2025 | [Earth Ammit](https://www.trendmicro.com/en_us/research/25/e/earth-ammit.html) (Trend Micro) | One version of its loader ran the hidden code in a new fiber | Steal credentials, take screenshots and turn off security tools. Aimed at military and satellite companies in Taiwan |
| April 2025 | [Earth Kurma](https://www.trendmicro.com/en_us/research/25/d/earth-kurma-apt-campaign.html) (Trend Micro) | Its TESDAT loader switched to a fiber to run hidden code instead of creating a thread | Spy on government and telecom networks in Southeast Asia, steal credentials and copy files out |
| March 2025 | [CoffeeLoader](https://www.zscaler.com/blogs/security-research/coffeeloader-brew-stealthy-techniques) (Zscaler) | Can use fibers to stay hidden while it sleeps | Bring in more malware, including the Rhadamanthys stealer |

None of the five reports says how many people were hit. We haven't run Fiber-X against these samples either: our tests
use harmless programs that hide code in similar ways.

## What you can use it for

| You get | It helps you answer |
|---|---|
| Running, paused and never-started fibers | Is this program switching between pieces of code by itself? |
| The address where each fiber continues | Does that code belong to a file? |
| The hidden code (`--code`, `--dump`) | What does it do? |
| Fibers left behind by a thread (`--orphans`) | Was something hidden here earlier? |
| Records of deleted fibers (`STALE`) | Did this program use fibers before? |
| The command that started the program (`case_report.py`) | How did it begin? |

## Results

We wrote nine harmless test programs. Six of them hide code, each in its own way, and the other three are there to try
to trick the plugin into a false alarm.

| Tool | Hidden code found | False alarms on the three normal programs |
|---|---|---|
| **Fiber-X** | **6 of 6** | **0** |
| `windows.malware.malfind` | 1 of 6 | 0 |
| `windows.malware.suspicious_threads` | 0 of 6 | 0 |

Fiber-X got the same result on eight versions of Windows, from Server 2016 to Windows 11 26H2. Each test program also asks Windows for the right answers while it
runs, so we were never marking our own homework.

We also tried seven more of Volatility's own checks on our Windows 10 and Windows 11 samples: `hollowprocesses`,
`processghosting`, `pebmasquerade`, `direct_system_calls`, `indirect_system_calls`, `suspended_threads` and `ldrmodules`.
None of them pointed at the six programs. That isn't a fault in those plugins. Each one looks for a different trick, and
none of them was written to look at fibers.

### When to use Fiber-X, and when not to
- **Start with `malfind` and `suspicious_threads`** if you're looking for injected code in general.
- **Add Fiber-X** when those come back clean but you still don't trust a program, or when a report mentions fibers.
- **Use `case_report.py`** when you have a flagged fiber and want to know what started the program.

## Try it on our samples
[Download `windows-11-demo.elf.zst`](https://github.com/helenn-szn/fiberX/releases/tag/samples-v1) (1.6 GB, no sign-in needed), then:
```bash
zstd -d windows-11-demo.elf.zst
vol -p plugins -f windows-11-demo.elf fiberx.FiberX --suspicious --orphans
```
You should see six flagged fibers. If you want more to play with, the same page has a clean image and a ClickFix image
for both Windows versions.

## Worked example

Say you've been handed a memory image from someone who pasted a command from one of those fake pages. Our ClickFix sample
recreates that with a harmless command and a harmless program. Everything below comes from `windows-11-clickfix.elf`,
with some columns left out so it fits.

**First, is anything running code that has no file behind it?**
```text
$ vol -p plugins -f windows-11-clickfix.elf fiberx.FiberX --suspicious
PID   Process     State         Code           Protection      Suspicious  Recovery     Evidence
3548  verify.exe  SWITCHED_OUT  0x224264e000e  PAGE_READWRITE  True        saved state  Paused in code with no file behind it
```
There's one. A paused fiber in `verify.exe` is going to carry on in memory that no file accounts for. Notice that the
memory was created as `PAGE_READWRITE`, which is why a search for memory created as executable would walk right past it.

**What is that code?** Add `--code` to look at it, or `--dump` to save it.
```text
0x224264e000e:  jmp  0x224264e0008
```
Nothing scary here. It's our own test code, and all it does is jump back and switch fibers again.

**And how did it get there?**
```text
$ python case_report.py windows-11-clickfix.elf
```
![Case report for the ClickFix sample](docs/images/case_report.png)

Now you have the whole story: the command that was pasted, the PowerShell it opened, the program PowerShell started,
and the hidden code inside it. We never touched the disk to get any of this.

## Installation

### Prerequisites
- Python 3.8 or later
- Volatility 3. We found 2.28.2 fine for most images, but some newer Windows images need 2.29.0
- A 64-bit Windows memory image
- `pip install capstone` if you want `--code` to show instructions (optional)

### Point Volatility at the folder (easiest)
```bash
git clone https://github.com/helenn-szn/fiberX
cd fiberX
vol -p plugins -f memory.raw fiberx.FiberX
```

### Or copy it into Volatility
Put `plugins/fiberx.py` into Volatility's `volatility3/framework/plugins/windows/` folder and run:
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
| `SWITCHED_OUT` | Paused. It will carry on at the address in `Code` |
| `NEVER_RUN` | Created but never started. `Code` is where it would begin |
| `STALE` | Leftovers of a deleted fiber. We don't follow or flag these |
| `UNKNOWN` | We couldn't follow it, usually because part of it isn't in RAM. The evidence says why |

| Recovery | How the address was found |
|---|---|
| `saved state` | Read from the fiber itself |
| `stack walk` | A function in the fiber's real call chain returns there |
| `stack search` | It was on the stack, but we couldn't follow the call chain, so look at this one more carefully |

`Suspicious` is True when the code can run right now and has no file behind it. The `Evidence` column tells you why in
plain words. The [usage guide](docs/USAGE.md) goes through every column and what to do with a hit.

## How it works

Windows leaves a pointer to the running fiber in each thread's TEB, so those are the easy ones. The paused ones are
harder, because nothing points to them. Luckily every fiber carries a cookie, and all the cookies in a process are made
with the same secret. One running fiber gives us that secret, and then we can search the process's memory for blocks
that look like fibers and throw away any whose cookie doesn't fit.

Next we check that the fiber is still alive. Windows can only wake up a paused fiber if a certain slot on its stack still
holds the right address. If the slot has been overwritten, the fiber was deleted and we leave it alone.

For the living ones, we follow the saved address out of Windows' switching code to whoever called it, and then up through
the functions before that. If any of them sits in memory that is executable and has no file behind it, the fiber is flagged.

The offsets and the reasoning are in the [technical details](docs/TECHNICAL_DETAILS.md).

## Testing

| What we tried | What happened |
|---|---|
| Our nine programs on eight Windows versions, checked against Windows' own record ([run](https://github.com/helenn-szn/fiberX/actions/runs/51815061431)) | All correct |
| 48 memory snapshots while Edge and SmartScreen were kept busy, 5,370 fiber records in all ([run](https://github.com/helenn-szn/fiberX/actions/runs/51818659158)) | 0 flagged |
| Windows 10 with Chrome, Firefox, Edge, VS Code, LibreOffice and Java in use, 16 snapshots, 1,658 fiber records | 0 flagged. `malfind` listed 35 to 62 items on each |
| Our nine programs hidden among those everyday ones, 242 and 236 programs on Windows 10 and 231 on Windows 11 ([Windows 11 run](https://github.com/helenn-szn/fiberX/actions/runs/51802586747)) | 6 of 6 each time, nothing else flagged |
| A real Windows 11 laptop in ordinary use, 261 programs ([result](sample/real-laptop/result.txt)) | 0 flagged. `malfind` listed 601 items |
| The stack walk against real function calls in a CPU emulator | 1,256 places checked, all correct |
| The ClickFix sample on both versions | Pasted command linked to the hidden code |

| Windows version | Build | Hidden code found | False alarms |
|---|---|---|---|
| Windows 10 21H2 (LTSC) and 22H2 | 19044, 19045 | 6 of 6 | 0 |
| Windows 11 24H2 (LTSC) and 26H2 | 26100, 26300 | 6 of 6 | 0 |
| Windows Server 2016 and 2019 | 14393, 17763 | 6 of 6 | 0 |
| Windows Server 2022 and 2025 | 20348, 26100 | 6 of 6 | 0 |

We freeze each virtual machine before copying its RAM, so nothing moves while we're copying. The whole thing, Windows
install included, runs by itself in [GitHub Actions](.github/workflows/vm-samples.yml). If you'd like to repeat it, start
with the [validation guide](sample/VALIDATION.md).

### The bug SmartScreen found for us
At one point Fiber-X flagged SmartScreen, which is part of Windows. That was our mistake. SmartScreen creates and deletes
a lot of fibers, and the records of the deleted ones were still sitting in RAM after their stacks had been reused. We were
following addresses that had nothing to do with those fibers any more. We could have added SmartScreen to a list of
exceptions, but then malware could hide inside SmartScreen. So we fixed the real cause, and
[wrote down how](docs/TECHNICAL_DETAILS.md#deleted-fibers).

### The gap Server 2019 found for us
When we tried older versions of Windows, Fiber-X missed three of the six programs on Server 2016 and 2019. Those versions
save a paused fiber's position in a different way, and we had only handled the newer one. Now it handles both.

### The mistake a real laptop found for us
All of that was on frozen virtual machines, so we also copied the RAM of a laptop while it was running. Fiber-X listed nine
fibers that weren't there. It didn't flag any of them, but it was still wrong. Part of each thread's record had changed
during the copy, and an ordinary thread ended up looking like a fiber. After the fix, the same image gives no rows.
There was no test program on that laptop, so it shows that Fiber-X stays quiet on a normal computer. It doesn't show
Fiber-X finding anything there.

### How long it takes
On our 4 GB samples, a normal search took 19 to 25 seconds, and one with `--orphans` took 42 to 69 seconds. A single
program with `--pid` took about a second. Busy computers take longer: with 8 GB of RAM and more than 200 programs open,
`--orphans` took between 4 and 38 minutes. So start without it.

We haven't tried it on live malware.

## Limitations
- A flagged fiber is a reason to look closer. It is **not proof of malware**, because browsers, .NET and Java can all
  create code while they run.
- It only handles 64-bit processes.
- If someone hides code inside memory that does belong to a file, Fiber-X won't flag it.
- We can't read what was paged out. Copying RAM from a running machine can also leave you with a damaged image. Fiber-X
  warns you where it can tell, but if it's a virtual machine, freeze it first.
- Our test programs are harmless. They use the same Windows functions as real malware, but they aren't real malware.

**Please don't run anything you save with `--dump`.**

## Volatility Plugin Contest 2026

| Judges look at | What Fiber-X offers |
|---|---|
| Creativity | We looked for another Volatility plugin that recovers fibers from a memory image and found none |
| Usefulness | It caught hidden code that existing plugins missed in our tests, and it shows how the program was started |
| Effort | We wrote nine test programs, published six samples, and built a test that installs Windows and checks every answer |
| Completeness | It handles running, paused, never-started, left-behind and deleted fibers, shows or saves the code, and writes a case report |
| Clear documentation | This page, plus guides for using it, understanding it and checking our results |

| Contest asks for | Where it is |
|---|---|
| Source code | [`plugins/fiberx.py`](plugins/fiberx.py) and [`case_report.py`](case_report.py) |
| Memory sample | [Six samples](https://github.com/helenn-szn/fiberX/releases/tag/samples-v1) |
| How it is used | [Usage guide](docs/USAGE.md) |
| Motivation | [The problem](#the-problem), and the write-up we send with the entry |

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
sample/               validation guide and real results from Windows 10, Windows 11 and a laptop
tests/                test programs, checks, and the scripts that build the memory samples
```

## License
[MIT](LICENSE). Volatility 3 itself is covered by the [Volatility Software License](https://volatilityfoundation.org/license/).

## Author
Helen ([@helenn-szn](https://github.com/helenn-szn))

## Acknowledgments
- J. Jary, whose 2023 Black Hat research on extracting fibers made this possible, and the [Weetabix](https://github.com/JanielDary/weetabix)
  tool, the source of the fiber layout and cookie rule used here.
- The Volatility Foundation and the Volatility 3 developers.
- [WinPmem](https://github.com/Velocidex/WinPmem) and [dockur/windows](https://github.com/dockur/windows), which our tests are built on.
