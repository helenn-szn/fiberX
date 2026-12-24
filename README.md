# Fiber-X

Finds hidden code running in Windows fibers, from a copy of RAM. A Volatility 3 plugin, currently a proof of concept.

Question: can Volatility 3 recover Windows fibers from a RAM image and show which code they lead to?

## Files
- `fiber_demo.c`: harmless test program. Its private code only calls Sleep or SwitchToFiber.
- `plugins/fiberscan_poc.py`: the recovery script.
- `test_layout.py`, `test_pagetable.py`, `test_checker.py`: tests that need no Windows machine.
- `run_experiment.py`: runs all plugins and compares every answer with Windows' own record.
- `.github/workflows/fiber-test.yml`: builds, captures RAM and compares results on temporary Windows machines.

## Run it on GitHub
The test starts by itself when code is pushed to `main`. To run it again, open Actions,
choose "fiber recovery test", then Run workflow. Results are attached to the run page.

Never add passwords or keys to this repository. The RAM image itself is not uploaded.

## Expected result
| Test | Expected |
|---|---|
| dormant | SWITCHED_OUT, code address inside the private page, flagged |
| running | CURRENT, code address inside the private page, flagged |
| never | NEVER_RUN, not flagged |
| benign | SWITCHED_OUT, code belongs to fiber_demo.exe, not flagged |

`run_experiment.py` checks this and the run turns red if any answer is wrong or missing.
The result is in `verdict.txt`. Error output is kept even when a step fails.

## Go or no-go
A green run means the fiber answers matched. It does not mean the tool is new: read the baseline
results (`malfind`, `suspicious_threads`, `threads`, `vadinfo`) before deciding.

## Status
- Tests on made-up data pass and Volatility 2.28.2 loads the script.
- NOT yet tested on a real Windows memory image. The demo compiles but has not been run on Windows.
- x64 only. The fiber layout comes from research on Windows 10 build 19044.

## Assumptions the real run must settle
- A never-started fiber has a saved RIP of zero.
- The end of SwitchToFiber is a simple add/pop/ret sequence (its real bytes are saved in `truth_*.json`).
- The layout and cookie rule from Windows 10 still hold on both servers.
- GitHub's machines allow a memory capture driver.

## Limits
- A flagged fiber is evidence to investigate, not proof of malware.
- Switched-out fibers are found only if the process still has a thread running as a fiber.
- Data that was paged out cannot be read.
- Capture tools such as WinPmem load a driver. Use a disposable machine.

## Credit
Fiber layout and cookie check: Black Hat USA 2023 research by J. Jary (github.com/JanielDary/weetabix).
