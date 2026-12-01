# CryptoBench

A benchmark of classical and post-quantum cryptography in Python's
[pyca/cryptography](https://cryptography.io) (version 50), built to the spec in
[Crypto-Project.pdf](Crypto-Project.pdf). It times three kinds of process:

| Part in `raw.csv` | Algorithms (spec table) | Operations |
|---|---|---|
| `kem`: key establishment | RSA-OAEP-3072, RSA-OAEP-7680, ECDH-P-256, ECDH-P-384, ECDH-P-521, X25519, ML-KEM-768, ML-KEM-1024 (Table 1) | `keygen`, `encapsulate`, `decapsulate` |
| `signature`: digital signatures | RSA-PSS-3072, RSA-PSS-7680, ECDSA-P-256, ECDSA-P-384, ECDSA-P-521, Ed25519, ML-DSA-44, ML-DSA-65, ML-DSA-87 (Table 2) | `keygen`, `sign`, `verify` |
| `aead`: authenticated encryption | AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305, AES-256-GCM-SIV (Table 3) | `encrypt`, `decrypt`, on 64 B, 1024 B, 16,384 B and 1,048,576 B |

`my_project.py` makes all of the measurements in one run and writes every timed run to
`raw.csv`. `analyse_results.py` turns `raw.csv` into the report's tables and plots.

## Files

| File | Purpose |
|---|---|
| [my_project.py](my_project.py) | The measurement script the spec asks for. It uses only pyca/cryptography and the standard library, and writes `raw.csv` and `environment.json` into the directory named on its command line. |
| [analyse_results.py](analyse_results.py) | Reads `raw.csv`, checks it against the spec, and writes the report's tables (Markdown, LaTeX and CSV) and its three plots (PNG and PDF). |
| [requirements.txt](requirements.txt) | `cryptography==50.0.2`, which is all the benchmark needs. Install the same version in both environments. |
| [requirements-analysis.txt](requirements-analysis.txt) | `matplotlib`, needed for the plots only. |
| `results/run-1/`, `results/run-2/` | Created by your two runs: the usual machine, then the second environment. |
| [Crypto-Project.pdf](Crypto-Project.pdf), [labs/](labs/) | The spec, and the practical sheets that the code comments cite. |

## How to run

Run every command from this folder.

### 1. Set up a virtual environment (once in each environment)

Follow Lab 2, Section 1 (Listings 1–5). The spec requires pip in a virtual environment rather
than the operating system's package. That matters here, because Linux Mint's own
`python3-cryptography` is version 41.0.7, which has no ML-KEM or ML-DSA.

```bash
python3 -m venv .venv
```

```bash
source .venv/bin/activate
```

```bash
pip install --upgrade pip && pip install -r requirements.txt -r requirements-analysis.txt
```

On Windows, activate with `.venv\Scripts\activate.bat` instead. If you start a new terminal
later, run `source .venv/bin/activate` again before the commands below.

### 2. Run 1: your usual machine

Plug the laptop in and close every other program (browser, IDE, chat apps). Then run:

```bash
python my_project.py results/run-1
```

It prints a line for each of the 83 measurements and takes about 7–12 minutes on the
Intel i7-8565U laptop. Most of that time is the 44 RSA-7680 key generations, at about 10 s
each, and the random search for primes makes that vary from run to run. Leave the machine alone until it prints `Wrote 8063 timed runs`. `raw.csv` appears only
when the run completes. If you stop it with Ctrl+C, the partial data stays in
`raw.csv.partial` and nothing is overwritten.

**Run it once per environment.** Each run already repeats every operation 101 times (21 for
RSA key generation), and the median and IQR come from those repeats. If a run was disturbed
(you used the machine, the power source changed, or you stopped it), run the same command
again. The new `raw.csv` replaces the old one when the run completes. Never average, merge or
hand-pick measurements from different runs. The report's tables must come from one unedited
`raw.csv` per environment, and the lecturer checks them against it.

### 3. Run 2: the second environment

Run the same, unchanged script with the same versions of Python and pyca/cryptography
(spec, "A Second Environment"):

```bash
python my_project.py results/run-2
```

The spec allows these options. Choose one and describe it in Parts 1 and 5.

- **The same laptop on battery** is the easiest. Unplug before you start, and keep it
  unplugged until the run ends (start with a well-charged battery). It uses the same `.venv`,
  so the versions match automatically. `environment.json` records the power state and the
  CPU's power policy. On this laptop the policy changes from `balance_performance` on mains
  to `balance_power` on battery.
- **A virtual machine**, for example under VirtualBox. Give it, say, 2 cores and 4 GB, and
  note what you gave it. Install Python 3.12 and run `pip install -r requirements.txt` inside
  it. Copy `my_project.py` in and run it, then copy `raw.csv` and `environment.json` back to
  `results/run-2/`. `environment.json` records the hypervisor, and the cores and memory that
  the VM sees.
- **Another device**, such as a Raspberry Pi or a lab machine: the same steps as for a VM.
  The Python version must match the usual machine's (3.12).

### 4. Tables and plots

```bash
python analyse_results.py
```

This analyses every `results/*/raw.csv`. To choose the runs yourself, use for example
`python analyse_results.py results/run-1 results/run-2`. For each run it writes these files
next to `raw.csv`:

| Output | Contents |
|---|---|
| `tables.md` | The report's three tables in milliseconds to 3 significant figures, with the plots embedded and an environment summary for Part 1. It opens nicely on GitHub. |
| `tables.tex` | The same tables in LaTeX (`booktabs`), laid out like the spec's Table 4. |
| `summary.csv` | Every measurement at full precision: runs used, median, Q1, Q3 and IQR, in ns and ms. |
| `kem.png`, `kem.pdf` | Part 2 plot: median keygen, encapsulate and decapsulate per algorithm, on a log time axis. |
| `signature.png`, `signature.pdf` | Part 3 plot: median keygen, sign and verify per algorithm, on a log time axis. |
| `aead.png`, `aead.pdf` | Part 4 plot: median encrypt time against message length, one line per algorithm, both axes log. |

When there are two or more runs, it also writes `results/comparison.md`. That file lists
every run-2 median divided by the matching run-1 median, plus a geometric-mean ratio for each
part, as material for "what the second environment changed".

`analyse_results.py` also checks each `raw.csv` against the spec. It looks for every
algorithm, operation and message length, with runs numbered 0–100 (0–20 for RSA keygen).
It prints a warning for anything missing.

, ChaCha20-Poly1305, AES-GCM-SIV |
| Lab 11 | `crypto-prac-11.pdf` | ML-KEM, X25519 as a KEM (hybrid listing), ML-DSA |
