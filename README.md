# Fiber-X

A Volatility 3 plugin that finds hidden code running in Windows fibers, from a copy of RAM.

A fiber lets a program pause one piece of code and switch to another. Windows keeps no kernel record of
fibers, so a thread that started normally can be running code that belongs to no file. Fiber-X recovers the
fibers and shows the code they lead to.

## Use
```
vol -p plugins -f memory.raw fiberx.FiberX                 # every fiber in processes that use them
vol -p plugins -f memory.raw fiberx.FiberX --suspicious    # only those leading to code with no file
vol -p plugins -f memory.raw -o out fiberx.FiberX --suspicious --dump    # also save that code
```
Add `--code` to see the instructions. `--pid` limits the search. `--orphans` also searches processes with no active fiber (slower).

**A flagged fiber is evidence to investigate, not proof of malware.** Never run a file saved with `--dump`.

## Read more
- [Guide](docs/GUIDE.md): install, options, reading the results
- [How it works](docs/HOW_IT_WORKS.md)

## Files
- `case_report.py`: follows a flagged fiber back to the command that started it.
- `plugins/fiberx.py`: the plugin.
- `fiber_demo.c`: harmless test program with nine modes, described at the top of the file.
- `run_experiment.py`: runs Fiber-X and existing plugins, and compares every answer with Windows' own record.
- `test_*.py`: tests that need no Windows machine.
- `vm/` and `.github/workflows/vm-samples.yml`: the main test. Installs a clean Windows 10 and Windows 11 virtual
  machine, freezes it, copies its RAM with and without the test programs, and checks Fiber-X on both copies.
- `.github/workflows/fiber-test.yml`: stress test on Windows Server machines that keep running while their RAM is
  copied, so some copies are damaged. Started by hand.

Never add passwords or keys to this repository. RAM images are not uploaded.

## Limits
- x64 processes only. Tested on Windows 10 22H2, Windows 11, and Windows Server 2022 and 2025.
- Some newer images (we saw it with Windows Server 2025) need Volatility 2.29.0 or newer.
- Data that was paged out cannot be read. Copying the RAM of a running machine can also damage the copy: in our
  tests a few images were incomplete, and Fiber-X (like `malfind`) missed fibers in them. It warns where it can.
  Prefer a virtual machine snapshot, which freezes the memory first.
- Code hidden inside memory that does belong to a file is not flagged.
- Programs that generate code while running, such as browsers, can legitimately have code with no file.

## Credit
Fiber layout and cookie rule: Black Hat USA 2023 research by J. Jary (github.com/JanielDary/weetabix).
