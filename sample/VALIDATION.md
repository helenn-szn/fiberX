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
| 10 | `clean.elf` | 1.59 GB | `25462bf6cfa40b313e81a4e911feda24223f38d1f3ac6ec1e8b17529acb0d1b0` |
| 10 | `clickfix.elf` | 1.95 GB | `3f85921e27c4197a09be600327f956f1681be685a41493efdf388613c747f29e` |
| 10 | `demo.elf` | 1.94 GB | `88ed67384773e55723e1d020d704140d40607ed01b2b5cd6ade90ba43c0add0b` |
| 11 | `clean.elf` | 1.48 GB | `6d24de35a8cc9ef548bb1f86d5ac5133d0302c86aebdc67a4c83ef20e3cf97a5` |
| 11 | `clickfix.elf` | 1.65 GB | `81a546c374c606fa19a4d4a9e8a3dd7a3149b4bbae21c5a54e45034adbe2da4d` |
| 11 | `demo.elf` | 1.64 GB | `dcb2fcb4625ed2fd014b0c2d788e333d2aadf5b21ff79d358452319c54d8d100` |

The images are attached to [this test run](https://github.com/helenn-szn/fiberX/actions/runs/51666359501) (GitHub sign-in needed). Unpack them with `zstd -d demo.elf.zst`.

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
**Expected:** nothing flagged. The Windows 10 sample has 80 fibers in three normal programs, all correctly left alone.
The Windows 11 sample had none at that moment.

## Step 4: follow the ClickFix story
```bash
python case_report.py clickfix.elf
```
**Expected:** the exact pasted command, then `powershell.exe`, then `verify.exe`, then the hidden code, with a `STRONG` link.
Full reports: [Windows 10](windows-10/clickfix_report.txt), [Windows 11](windows-11/clickfix_report.txt).

## Appendix: build the samples yourself
On Linux with KVM, Docker, `gcc-mingw-w64-x86-64` and Volatility 3:
```bash
python tests/vm/make_samples.py 11e work    # or 10e
```
This installs Windows, makes the three samples and runs every check above. Addresses and checksums will differ each time.
The same script runs in [GitHub Actions](../.github/workflows/vm-samples.yml).
