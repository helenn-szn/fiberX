# Fiber-X usage guide

Fiber-X answers one question: is any program in this memory image using a fiber to run code that doesn't belong to a file?

If fibers are new to you, think of a program that can put one piece of work down and pick up another whenever it likes,
without Windows keeping track. That's useful for normal software, and it's also what malware such as ACR Stealer used to
keep its code out of sight.

## Install
1. Python 3.8 or newer.
2. Volatility 3. Most images work with 2.28.2. If yours is a newer Windows and it won't open, try 2.29.0.
3. `pip install capstone` if you want `--code` to show instructions.
4. A copy of this repository. The plugin itself is a single file, `plugins/fiberx.py`.

## First run
```
vol -p plugins -f memory.raw fiberx.FiberX --suspicious
```
If you get no rows, nothing was flagged in the programs using fibers right now. It's worth running it once more with
`--orphans`, which also checks programs that have stopped using them.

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
1. Ask what kind of program it is. Browsers, .NET and Java create code while they run, so a hit there may be normal.
2. Look at the code with `--code`, or save it with `--dump` and open it in the tools you normally use.
3. Run `python case_report.py memory.raw` to find out what started the program.

## Case report
Once you have a flagged fiber, `case_report.py` tries to work back to the command that started it. It puts together `printkey` (commands entered in
Win+R), `pslist`, `cmdline` and Fiber-X. The link is **STRONG** (same text, same moment, started by the desktop),
**MEDIUM** (same text, time different or unknown) or **WEAK** (same moment only). What it can't tell you is who typed or
pasted the command.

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
| It takes very long | Leave out `--orphans`, or check one program with `--pid` |
| "thread skipped" warnings | The image changed while it was being copied. Freeze the machine first if you can |
| It finds nothing, but you're sure something is there | Add `--orphans` |
