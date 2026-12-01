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

## What is measured, and how

Each measurement is one operation of one algorithm (and, for AEAD, one message length).
`my_project.py` follows the spec's "How to Measure" for each one:

1. **Set-up happens outside the timing.** That covers one key pair per algorithm; the
   ciphertext, signature or AEAD ciphertext that decapsulate, verify or decrypt reuse in
   every run; one random 1 KiB message shared by all the signature algorithms; and a fresh
   random key and message for each AEAD algorithm and length.
2. **The operation runs 101 times in a row** (21 for RSA key generation). Each run is timed
   on its own, with `time.perf_counter_ns()` read immediately before and after the call
   (`time_runs()` in `my_project.py`).
3. **Every run goes into `raw.csv`**, including run 0, the warm-up.
4. `analyse_results.py` **reports the median and the IQR** of runs 1–100 (1–20), with
   quartiles from `statistics.quantiles(times, n=4)` and IQR = Q3 − Q1.

Everything an operation does is timed, including random secrets and ephemeral keys. The only
exception is the AEAD nonce, which is generated before the clock starts.

| Algorithm | `keygen` (timed) | `encapsulate` / `sign` / `encrypt` (timed) | `decapsulate` / `verify` / `decrypt` (timed) | Code taken from |
|---|---|---|---|---|
| RSA-OAEP | `rsa.generate_private_key(65537, bits)` | `os.urandom(32)`, then `encrypt` with OAEP (SHA-256, MGF1-SHA-256) | `decrypt` | Lab 8, Sections 2–3, Listings 1–2 |
| ECDH | `ec.generate_private_key(curve)` | ephemeral key pair, `exchange(ECDH())`, uncompressed X9.62 point | `from_encoded_point`, then `exchange` | Lab 8, Section 3.1; Lab 6, Section 2.3 |
| X25519 | `X25519PrivateKey.generate()` | ephemeral key pair, `exchange`, `public_bytes_raw()` | `from_public_bytes`, then `exchange` | Lab 11, Listing 2 |
| ML-KEM | `MLKEM768PrivateKey.generate()` (or 1024) | `public_key.encapsulate()` | `private_key.decapsulate(ciphertext)` | Lab 11, Listing 1 |
| RSA-PSS | `rsa.generate_private_key(65537, bits)` | `sign` with PSS (MGF1-SHA-256, salt = digest length) and SHA-256 | `verify` | Lab 8, Listing 3 |
| ECDSA | `ec.generate_private_key(curve)` | `sign(message, ECDSA(SHA-256 / SHA-384 / SHA-512))` | `verify` | Lab 8, Listing 5 and Table 2 |
| Ed25519 | `Ed25519PrivateKey.generate()` | `sign(message)` | `verify(signature, message)` | Lab 8, Section 4 |
| ML-DSA | `MLDSA44PrivateKey.generate()` (or 65, 87) | `sign(message)` | `verify(signature, message)` | Lab 11, Listing 3 |
| AES-GCM, ChaCha20-Poly1305, AES-GCM-SIV | none (`generate_key()` in set-up) | `encrypt(nonce, message, None)` with a fresh 12 B nonce made before the clock | `decrypt(nonce, ciphertext, None)` on one fixed ciphertext | Lab 10, Listings 1–3 |

Some implementation choices are worth a sentence in the report's method:

- **`keygen` times the generate call.** The private-key object already holds the public key,
  and `public_key()` only extracts it.
- **All four KEMs go through the same two functions,** `encapsulate(public_key)` and
  `decapsulate(private_key, ciphertext)`. These have the same signatures as Lab 8, Listing 2,
  which is what Lab 8, Section 3.2 asks for.
- **Results are checked before timing.** Decapsulate must recover the shared secret (ML-KEM
  never raises an error on a bad ciphertext, so comparing secrets is the only check), the
  signature must verify, and decrypt must return the message. A wrong result stops the run.
- **Python's garbage collector is paused while a measurement's runs are timed,** as `timeit`
  does. Each result is freed only after the clock is read. This way neither can land inside
  a run.
- **`environment.json` records the setup for Part 1:** CPU model and architecture,
  physical and logical cores, memory, OS, virtualisation, power source, CPU frequency policy,
  and the versions of Python, pyca/cryptography and OpenSSL. It contains no hostname, user
  name or file path, because it goes into the repository.

`raw.csv` starts with the spec's header and has one row for every timed run:

```text
part,algorithm,operation,message_bytes,run,nanoseconds
kem,RSA-OAEP-3072,keygen,0,0,341032600
```

A complete run has 8063 rows below the header.

## Writing the report

| Report part | Where the material is |
|---|---|
| 1. Experimental setup | `results/run-1/environment.json` and `results/run-2/environment.json` (also the "Environment" section of each `tables.md`). Add what the second environment is, and the link to your repository. |
| 2. Key establishment | The key establishment table in `results/run-1/tables.md` (or `tables.tex`), and `results/run-1/kem.png` |
| 3. Digital signatures | The signatures table in `results/run-1/tables.md`, and `results/run-1/signature.png` |
| 4. Authenticated encryption | The AEAD table (16 rows) in `results/run-1/tables.md`, and `results/run-1/aead.png` |
| 5. Second environment | The same three tables and plots from `results/run-2/`, labelled as the second environment |
| 6. Discussion | Your own analysis, citing numbers from your tables. `results/comparison.md` gives the run-2 / run-1 ratios. |

Commit `my_project.py`, `results/run-1/raw.csv` and `results/run-2/raw.csv` to the GitHub
repository; the generated tables and plots can go in too. If the repository is private, add
`setumartin` as a collaborator. Make no changes after the deadline (23:59, 7 December 2026).

## Troubleshooting

- **"pyca/cryptography 41.0.7 is too old"**: the system Python is running instead of the
  virtual environment's. Run `source .venv/bin/activate` first.
- **The run seems stuck on RSA-OAEP-7680 or RSA-PSS-7680 keygen**: it isn't. Each of those
  measurements takes about 4–5 minutes, because each 7680-bit key takes about 10 s to generate.
- **`analyse_results.py` warns about runs or missing measurements**: that `raw.csv` comes
  from an interrupted or modified run. Run `my_project.py` again.
- **ModuleNotFoundError: matplotlib**: run `pip install -r requirements-analysis.txt` (only
  needed where you run the analysis).

## Lab references used in the code comments

| Tag | File in `labs/` | Used for |
|---|---|---|
| Lab 2 | `crypto-prac-02.pdf` | Virtual environments and `requirements.txt` |
| Lab 4 | `crypto-prac-04-1.pdf` | AES key sizes and rounds |
| Lab 5 | `crypto-prac-05(1)-2.pdf` | Timing with `time.perf_counter()`, ChaCha20, never reusing a nonce |
| Lab 6 | `crypto-prac-06.pdf` | Diffie–Hellman `exchange()` |
| Lab 8 | `crypto-prac-08.pdf` | RSA key generation, OAEP, RSA as a KEM, ECDH as a KEM, PSS, ECDSA, Ed25519 |
| Lab 9 | `crypto-prac-09.pdf` | SHA-2 hash functions, timing a derivation |
| Lab 10 | `crypto-prac-10.pdf` | AES-GCM, ChaCha20-Poly1305, AES-GCM-SIV |
| Lab 11 | `crypto-prac-11.pdf` | ML-KEM, X25519 as a KEM (hybrid listing), ML-DSA |
