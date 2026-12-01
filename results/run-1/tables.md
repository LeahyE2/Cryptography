# CryptoBench results: run-1: usual machine

Computed by `analyse_results.py` from `raw.csv`. Run 0, the warm-up, is left out. Each cell is the median or the interquartile range (IQR = Q3 - Q1, with the quartiles from Python's `statistics.quantiles(n=4)`) of the remaining 100 runs (20 for RSA key generation). Times are in milliseconds, to 3 significant figures.

Data check: 83 measurements and 8063 timed runs in raw.csv; complete, as the spec requires.

## Environment (Part 1)

| Detail | Value |
|:---|:---|
| CPU model | Intel(R) Core(TM) i7-8565U CPU @ 1.80GHz |
| Architecture | x86_64 |
| Cores | 4 physical cores, 8 logical CPUs |
| Memory | 7.5 GiB |
| Operating system | Linux Mint 22.3 (Linux kernel 7.0.0-44-generic) |
| Virtualisation | none (not a virtual machine) |
| Power | AC: mains power disconnected; BAT0: battery discharging, 94% charged |
| CPU frequency governor | powersave (balance_power) |
| Python | CPython 3.12.3 |
| pyca/cryptography | 50.0.2 |
| OpenSSL | OpenSSL 4.0.3 29 Sep 2026 |
| Inside a virtual environment | True |
| Run started | 2026-12-01T09:06:15+00:00 |
| Run duration | 7.3 minutes |

Recorded automatically: check it, and add anything it could not see (for a virtual machine, the hypervisor settings).

## Key establishment (Part 2)

![Key establishment](kem.png)

Table: Key establishment (run-1: usual machine): median and IQR in milliseconds.

| Algorithm | keygen median | keygen IQR | encapsulate median | encapsulate IQR | decapsulate median | decapsulate IQR |
|:---|---:|---:|---:|---:|---:|---:|
| RSA-OAEP-3072 | 212 | 225 | 0.0830 | 0.00308 | 2.19 | 0.615 |
| RSA-OAEP-7680 | 6,560 | 9,310 | 0.421 | 0.0232 | 62.8 | 4.19 |
| ECDH-P-256 | 0.0327 | 0.00301 | 0.162 | 0.00603 | 0.128 | 0.00797 |
| ECDH-P-384 | 0.289 | 0.00645 | 1.05 | 0.00637 | 0.732 | 0.0164 |
| ECDH-P-521 | 0.300 | 0.00636 | 0.977 | 0.0993 | 0.706 | 0.0484 |
| X25519 | 0.0667 | 0.000625 | 0.137 | 0.00165 | 0.0678 | 0.000260 |
| ML-KEM-768 | 0.223 | 0.00861 | 0.0520 | 0.000499 | 0.0776 | 0.000260 |
| ML-KEM-1024 | 0.314 | 0.00845 | 0.0682 | 0.000235 | 0.103 | 0.00190 |

## Digital signatures (Part 3)

![Digital signatures](signature.png)

Table: Digital signatures (run-1: usual machine): median and IQR in milliseconds.

| Algorithm | keygen median | keygen IQR | sign median | sign IQR | verify median | verify IQR |
|:---|---:|---:|---:|---:|---:|---:|
| RSA-PSS-3072 | 308 | 208 | 2.93 | 0.160 | 0.0870 | 0.000956 |
| RSA-PSS-7680 | 8,610 | 7,460 | 46.7 | 1.57 | 0.306 | 0.0258 |
| ECDSA-P-256 | 0.0327 | 0.00910 | 0.0598 | 0.00152 | 0.138 | 0.00856 |
| ECDSA-P-384 | 0.293 | 0.0167 | 0.390 | 0.0237 | 0.869 | 0.108 |
| ECDSA-P-521 | 0.286 | 0.00843 | 0.523 | 0.0132 | 0.890 | 0.128 |
| Ed25519 | 0.0671 | 0.00598 | 0.0735 | 0.000931 | 0.217 | 0.00550 |
| ML-DSA-44 | 0.248 | 0.00768 | 1.08 | 1.23 | 0.266 | 0.0131 |
| ML-DSA-65 | 0.399 | 0.0188 | 1.25 | 1.38 | 0.389 | 0.0219 |
| ML-DSA-87 | 0.550 | 0.0327 | 1.83 | 1.58 | 0.591 | 0.0273 |

## Authenticated encryption (Part 4)

![Authenticated encryption](aead.png)

Table: Authenticated encryption (run-1: usual machine): median and IQR in milliseconds.

| Algorithm | Message (B) | encrypt median | encrypt IQR | decrypt median | decrypt IQR |
|:---|---:|---:|---:|---:|---:|
| AES-128-GCM | 64 | 0.00139 | 0.0000117 | 0.00138 | 0.0000288 |
| AES-128-GCM | 1,024 | 0.00185 | 0.0000460 | 0.00182 | 0.0000340 |
| AES-128-GCM | 16,384 | 0.00796 | 0.000136 | 0.00753 | 0.0000410 |
| AES-128-GCM | 1,048,576 | 0.397 | 0.0305 | 0.375 | 0.0272 |
| AES-256-GCM | 64 | 0.00139 | 0.0000278 | 0.00132 | 0.0000230 |
| AES-256-GCM | 1,024 | 0.00197 | 0.0000380 | 0.00195 | 0.0000240 |
| AES-256-GCM | 16,384 | 0.00991 | 0.0000638 | 0.00964 | 0.0000305 |
| AES-256-GCM | 1,048,576 | 0.505 | 0.0518 | 0.505 | 0.0334 |
| ChaCha20-Poly1305 | 64 | 0.00175 | 0.0000257 | 0.00174 | 0.0000317 |
| ChaCha20-Poly1305 | 1,024 | 0.00264 | 0.0000598 | 0.00257 | 0.0000278 |
| ChaCha20-Poly1305 | 16,384 | 0.0169 | 0.000230 | 0.0167 | 0.0000748 |
| ChaCha20-Poly1305 | 1,048,576 | 0.888 | 0.170 | 0.890 | 0.0897 |
| AES-256-GCM-SIV | 64 | 0.00267 | 0.0000928 | 0.00301 | 0.0000387 |
| AES-256-GCM-SIV | 1,024 | 0.00757 | 0.0000573 | 0.00749 | 0.0000578 |
| AES-256-GCM-SIV | 16,384 | 0.0786 | 0.000267 | 0.0784 | 0.000289 |
| AES-256-GCM-SIV | 1,048,576 | 3.38 | 0.259 | 3.29 | 0.0548 |
