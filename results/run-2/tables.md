# CryptoBench results: run-2: second environment

Computed by `analyse_results.py` from `raw.csv`. Run 0, the warm-up, is left out. Each cell is the median or the interquartile range (IQR = Q3 - Q1, with the quartiles from Python's `statistics.quantiles(n=4)`) of the remaining 100 runs (20 for RSA key generation). Times are in milliseconds, to 3 significant figures.

Data check: 83 measurements and 8063 timed runs in raw.csv; complete, as the spec requires.

## Environment (Parts 1 and 5)

| Detail | Value |
|:---|:---|
| CPU model | INTEL(R) XEON(R) PLATINUM 8573C |
| Architecture | x86_64 |
| Cores | 1 physical cores, 2 logical CPUs |
| Memory | 7.8 GiB |
| Operating system | Ubuntu 24.04.5 LTS (Linux kernel 6.8.0-1070-azure) |
| Virtualisation | docker |
| Power | no mains/battery information (desktop or virtual machine?) |
| CPU frequency governor | schedutil |
| Python | CPython 3.14.2 |
| pyca/cryptography | 50.0.2 |
| OpenSSL | OpenSSL 4.0.3 29 Sep 2026 |
| Inside a virtual environment | True |
| Run started | 2026-12-04T10:17:31+00:00 |
| Run duration | 5.5 minutes |

Recorded automatically: check it, and add anything it could not see (for a virtual machine, the hypervisor settings).

## Key establishment (Part 5: second environment)

![Key establishment](kem.png)

Table: Key establishment (run-2: second environment): median and IQR in milliseconds.

| Algorithm | keygen median | keygen IQR | encapsulate median | encapsulate IQR | decapsulate median | decapsulate IQR |
|:---|---:|---:|---:|---:|---:|---:|
| RSA-OAEP-3072 | 158 | 106 | 0.0484 | 0.0101 | 0.944 | 0.0658 |
| RSA-OAEP-7680 | 7,430 | 5,730 | 0.258 | 0.00713 | 41.4 | 0.834 |
| ECDH-P-256 | 0.0196 | 0.00349 | 0.124 | 0.0140 | 0.104 | 0.00712 |
| ECDH-P-384 | 0.252 | 0.0262 | 0.457 | 0.0184 | 0.320 | 0.0369 |
| ECDH-P-521 | 0.135 | 0.00673 | 0.499 | 0.171 | 0.332 | 0.222 |
| X25519 | 0.0405 | 0.0170 | 0.0922 | 0.0336 | 0.0456 | 0.0121 |
| ML-KEM-768 | 0.0939 | 0.00765 | 0.0218 | 0.00873 | 0.0491 | 0.0209 |
| ML-KEM-1024 | 0.132 | 0.0579 | 0.0298 | 0.0116 | 0.0448 | 0.0156 |

## Digital signatures (Part 5: second environment)

![Digital signatures](signature.png)

Table: Digital signatures (run-2: second environment): median and IQR in milliseconds.

| Algorithm | keygen median | keygen IQR | sign median | sign IQR | verify median | verify IQR |
|:---|---:|---:|---:|---:|---:|---:|
| RSA-PSS-3072 | 126 | 74.2 | 0.942 | 0.0355 | 0.0508 | 0.0143 |
| RSA-PSS-7680 | 5,090 | 5,430 | 41.5 | 1.79 | 0.264 | 0.0496 |
| ECDSA-P-256 | 0.0162 | 0.00424 | 0.0313 | 0.00731 | 0.104 | 0.00952 |
| ECDSA-P-384 | 0.240 | 0.0385 | 0.185 | 0.150 | 0.394 | 0.0194 |
| ECDSA-P-521 | 0.134 | 0.00773 | 0.249 | 0.0234 | 0.474 | 0.0257 |
| Ed25519 | 0.0471 | 0.0163 | 0.0459 | 0.0184 | 0.111 | 0.00366 |
| ML-DSA-44 | 0.128 | 0.0585 | 0.498 | 0.372 | 0.154 | 0.0674 |
| ML-DSA-65 | 0.286 | 0.0456 | 0.760 | 0.807 | 0.176 | 0.0162 |
| ML-DSA-87 | 0.258 | 0.0226 | 1.10 | 0.987 | 0.286 | 0.151 |

## Authenticated encryption (Part 5: second environment)

![Authenticated encryption](aead.png)

Table: Authenticated encryption (run-2: second environment): median and IQR in milliseconds.

| Algorithm | Message (B) | encrypt median | encrypt IQR | decrypt median | decrypt IQR |
|:---|---:|---:|---:|---:|---:|
| AES-128-GCM | 64 | 0.00110 | 0.000116 | 0.00102 | 0.000152 |
| AES-128-GCM | 1,024 | 0.00144 | 0.000120 | 0.00120 | 0.000167 |
| AES-128-GCM | 16,384 | 0.00267 | 0.000269 | 0.00263 | 0.000215 |
| AES-128-GCM | 1,048,576 | 0.108 | 0.0226 | 0.112 | 0.0229 |
| AES-256-GCM | 64 | 0.00111 | 0.000126 | 0.000988 | 0.000111 |
| AES-256-GCM | 1,024 | 0.00136 | 0.000128 | 0.00125 | 0.000138 |
| AES-256-GCM | 16,384 | 0.00287 | 0.000256 | 0.00333 | 0.000433 |
| AES-256-GCM | 1,048,576 | 0.129 | 0.0231 | 0.126 | 0.0199 |
| ChaCha20-Poly1305 | 64 | 0.00166 | 0.00117 | 0.00206 | 0.000210 |
| ChaCha20-Poly1305 | 1,024 | 0.00287 | 0.000246 | 0.00248 | 0.000859 |
| ChaCha20-Poly1305 | 16,384 | 0.0100 | 0.000622 | 0.00825 | 0.00197 |
| ChaCha20-Poly1305 | 1,048,576 | 0.383 | 0.0522 | 0.352 | 0.0434 |
| AES-256-GCM-SIV | 64 | 0.00240 | 0.000280 | 0.00155 | 0.000776 |
| AES-256-GCM-SIV | 1,024 | 0.00524 | 0.000457 | 0.00475 | 0.000762 |
| AES-256-GCM-SIV | 16,384 | 0.0317 | 0.000405 | 0.0421 | 0.0142 |
| AES-256-GCM-SIV | 1,048,576 | 1.99 | 0.0614 | 2.01 | 0.0748 |
