# Fiber-X validation guide

This guide lets you check Fiber-X yourself. Every expected answer was recorded by Windows, not by Fiber-X.

## Samples

Each sample comes from a clean virtual machine with 4 GB of RAM and Microsoft's evaluation edition of Windows. The
machine was **frozen** while its RAM was copied, so nothing could change halfway. It holds no personal data.

| Sample | Contents |
|---|---|
| `clean.elf` | Normal programs only. Nothing should be flagged |
| `clickfix.elf` | A harmless command pasted into Win+R, as in a ClickFix scam |
| `demo.elf` | Our nine harmless test programs |

| Windows | Sample | Compressed size | SHA-256 of the `.elf` file |
|---|---|---|---|
| 10 | `clean.elf` | 1.92 GB | `239fbdc38671f8cc55ea5cc829be9d9f34e5164304dd0e235cb8d38bf217a027` |
| 10 | `clickfix.elf` | 2.00 GB | `38ae051b14c4e2b3953df485f58a21389228daa32e0f2b3397a9a3038f8821c7` |
| 10 | `demo.elf` | 1.90 GB | `9eeafdfee53d0b5fb965ff7fab6e99865aec8047159deeac50b622c34f910c7b` |
| 11 | `clean.elf` | 1.61 GB | `ff72c593866d4e23addf300dd47587da2907a4a9fa3a2d4b9d39ed588642da48` |
| 11 | `clickfix.elf` | 1.61 GB | `824361514a723a3a3a05f08155e2c72e44fb681a47e0bdd6a43c84bdb7bc8092` |
| 11 | `demo.elf` | 1.60 GB | `f80a1777fc7183bc8fa9276920e8f0880af597ea3f09249a1cd86c632c9372af` |

**[Download the samples](https://github.com/helenn-szn/fiberX/releases/tag/samples-v1)** (no sign-in needed). Files are named `windows-10-demo.elf.zst`, `windows-11-demo.elf.zst`
and so on. They were made by [this test run](https://github.com/helenn-szn/fiberX/actions/runs/51708115610) with Volatility 3
2.29.0, which can be installed like this:
```bash
pip install "volatility3 @ git+https://github.com/volatilityfoundation/volatility3@d65e75a24caed84751a27a2e18c6917b2ea7e09d"
```
Unpack a sample (about 4 GB each) and give it the short name used below:
```bash
zstd -d windows-11-demo.elf.zst -o demo.elf
zstd -d windows-11-clean.elf.zst -o clean.elf
zstd -d windows-11-clickfix.elf.zst -o clickfix.elf
```

## Ground truth

Each test program has a separate thread that waits until the fibers are in their final state, then records their
addresses, the active fiber and the code address. Those records are in `ground_truth.txt` for
[Windows 10](windows-10/ground_truth.txt) and [Windows 11](windows-11/ground_truth.txt).

| Test program | What it does | Expected |
|---|---|---|
| `dormant` | Hidden code, paused | Flagged |
| `running` | Hidden code, running now | Flagged |
| `never` | Hidden code, created but not started | Flagged |
| `rwx` | As `dormant`, in memory that is writable and executable | Flagged |
| `nested` | Hidden code, paused inside a normal function | Flagged |
| `orphan` | As `dormant`, but the thread stopped being a fiber | Flagged with `--orphans` |
| `benign` | Normal code, paused | Not flagged |
| `many` | 20 normal fibers | Not flagged |
| `jit` | Normal fibers, plus executable memory that no fiber uses | Not flagged |

The "hidden code" only calls `Sleep`, `SwitchToFiber` or a small function that calls `SwitchToFiber`.

## Step 1: find the hidden code
```bash
vol -p plugins -f demo.elf fiberx.FiberX --suspicious --orphans
```
**Expected:** six rows, one for each program that hides code. Compare the Fiber and Code columns with `test_fiber` and
`stub_return` in the ground truth (for `never`, compare Code with `code`).
Full results: [Windows 10](windows-10/fiberx_result.txt), [Windows 11](windows-11/fiberx_result.txt).

## Step 2: compare with existing plugins
```bash
vol -f demo.elf windows.malware.malfind
vol -f demo.elf windows.malware.suspicious_threads
```
**Expected:** of our nine programs, `malfind` lists only `rwx`, and `suspicious_threads` lists none.
Row counts: [Windows 10](windows-10/existing_plugins.txt), [Windows 11](windows-11/existing_plugins.txt).

## Step 3: check the clean sample
```bash
vol -p plugins -f clean.elf fiberx.FiberX --orphans
```
**Expected:** nothing flagged. The Windows 10 sample has 88 fibers in three normal programs, all correctly left alone.
The Windows 11 sample had none at that moment.

## Step 4: follow the ClickFix story
```bash
python case_report.py clickfix.elf
```
**Expected:** the exact pasted command, then `powershell.exe`, then `verify.exe`, then the hidden code. The link is `STRONG` on
Windows 11. On Windows 10 the registry record was not in RAM, so the report uses a leftover copy and says `MEDIUM`.
Full reports: [Windows 10](windows-10/clickfix_report.txt), [Windows 11](windows-11/clickfix_report.txt).

## Extra check: busy programs that delete fibers
SmartScreen and Edge create and delete many fibers. [This test run](https://github.com/helenn-szn/fiberX/actions/runs/51708115706)
kept them busy on four Windows 10 machines and took 12 memory snapshots of each: 48 snapshots, 5,038 fiber records,
**0 flagged**. To repeat it: `python tests/vm/false_alarms.py work`.

## Appendix: build the samples yourself
On Linux with KVM, Docker, `gcc-mingw-w64-x86-64` and Volatility 3:
```bash
python tests/vm/make_samples.py 11e work    # or 10e
```
This installs Windows, makes the three samples and runs every check above. Addresses and checksums will differ each time.
The same script runs in [GitHub Actions](../.github/workflows/vm-samples.yml).
