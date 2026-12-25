# Fiber-X usage guide

## What it answers
"Is any program in this memory image running code through a Windows fiber that belongs to no file?"

A **fiber** is a piece of a program with its own stack that the program switches to by itself. Windows keeps no
kernel record of fibers. Malware such as ACR Stealer (2026) has used them to run hidden code.

## Install
1. Python 3.8 or newer.
2. Volatility 3. Version 2.28.2 works for most images. If it cannot read a newer Windows image, use 2.29.0.
3. `pip install capstone` if you want `--code` to show instructions.
4. Copy this repository. The plugin is one file: `plugins/fiberx.py`.

## First run
```
vol -p plugins -f memory.raw fiberx.FiberX --suspicious
```
No rows means no flagged fibers were found in programs that currently use fibers. Add `--orphans` for a complete search.

| Option | What it does |
|---|---|
| `--pid 123 456` | Look only at these processes |
| `--suspicious` | Hide fibers whose code belongs to files |
| `--orphans` | Also search programs with no active fiber. Slower, but finds fibers left behind |
| `--code` | Show the bytes and instructions where the fiber continues |
| `--dump` | Save the hidden region (use `vol -o FOLDER`). **Never run the saved file** |

## Reading a row
| Column | Meaning |
|---|---|
| State | `ACTIVE` running, `SWITCHED_OUT` paused, `NEVER_RUN` created only, `STALE` left over from a deleted fiber, `UNKNOWN` could not be followed |
| Code | The address the evidence leads to |
| Protection | What the memory was **created** as. Hidden code often says `PAGE_READWRITE` because it was made executable later |
| Suspicious | True when the code is executable now and has no file behind it |
| Recovery | `saved state`: read from the fiber itself. `stack walk`: a function in its call chain returns there. `stack search`: found on its stack, but the call chain could not be followed, so check it more carefully |
| Evidence | Plain-language reason, with a WARNING if the image looks damaged there |

## What to do with a flagged fiber
1. Check the program. Browsers, .NET and Java can create code while running, so this can be normal for them.
2. Use `--code` and `--dump`, and study the saved bytes with your usual tools.
3. Run `python case_report.py memory.raw` to see what started the program.

## Case report
`case_report.py` follows a flagged fiber back to the command that started it. It joins `printkey` (commands entered in
Win+R), `pslist`, `cmdline` and Fiber-X. The link is **STRONG** (same text, same moment, started by the desktop),
**MEDIUM** (same text, time different or unknown) or **WEAK** (same moment only). It cannot tell who typed or pasted a command.

## Check it yourself
The [validation guide](../sample/VALIDATION.md) has the answers to expect. [Download the samples](https://github.com/helenn-szn/fiberX/releases/tag/samples-v1), then:
```
zstd -d windows-11-demo.elf.zst -o demo.elf
zstd -d windows-11-clickfix.elf.zst -o clickfix.elf
vol -p plugins -f demo.elf fiberx.FiberX --suspicious --orphans
python case_report.py clickfix.elf
```
In `demo.elf`, six programs hide code (dormant, running, never, rwx, nested, orphan) and three do not (benign, many, jit).

## If something goes wrong
| Problem | Try |
|---|---|
| "Unable to validate the plugin requirements" | Run `windows.info` first. If it fails too, use Volatility 2.29.0 |
| "thread skipped" warnings | The image changed while it was being copied. Freeze the machine first if you can |
| Nothing found, but you expect something | Add `--orphans` |
