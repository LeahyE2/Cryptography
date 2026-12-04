# CryptoBench: comparison of runs

Each ratio is a median from the named run divided by the same median from run-1: usual machine (above 1 means slower than the first run). Medians are in milliseconds, to 3 significant figures. The geometric mean summarises the ratios of a whole part.

## run-2: second environment compared with run-1: usual machine

### Key establishment

| Algorithm | Operation | run-1: usual machine (ms) | run-2: second environment (ms) | Ratio |
|:---|:---|---:|---:|---:|
| RSA-OAEP-3072 | keygen | 212 | 158 | 0.74 |
| RSA-OAEP-3072 | encapsulate | 0.0830 | 0.0484 | 0.58 |
| RSA-OAEP-3072 | decapsulate | 2.19 | 0.944 | 0.43 |
| RSA-OAEP-7680 | keygen | 6,560 | 7,430 | 1.13 |
| RSA-OAEP-7680 | encapsulate | 0.421 | 0.258 | 0.61 |
| RSA-OAEP-7680 | decapsulate | 62.8 | 41.4 | 0.66 |
| ECDH-P-256 | keygen | 0.0327 | 0.0196 | 0.60 |
| ECDH-P-256 | encapsulate | 0.162 | 0.124 | 0.76 |
| ECDH-P-256 | decapsulate | 0.128 | 0.104 | 0.81 |
| ECDH-P-384 | keygen | 0.289 | 0.252 | 0.87 |
| ECDH-P-384 | encapsulate | 1.05 | 0.457 | 0.43 |
| ECDH-P-384 | decapsulate | 0.732 | 0.320 | 0.44 |
| ECDH-P-521 | keygen | 0.300 | 0.135 | 0.45 |
| ECDH-P-521 | encapsulate | 0.977 | 0.499 | 0.51 |
| ECDH-P-521 | decapsulate | 0.706 | 0.332 | 0.47 |
| X25519 | keygen | 0.0667 | 0.0405 | 0.61 |
| X25519 | encapsulate | 0.137 | 0.0922 | 0.67 |
| X25519 | decapsulate | 0.0678 | 0.0456 | 0.67 |
| ML-KEM-768 | keygen | 0.223 | 0.0939 | 0.42 |
| ML-KEM-768 | encapsulate | 0.0520 | 0.0218 | 0.42 |
| ML-KEM-768 | decapsulate | 0.0776 | 0.0491 | 0.63 |
| ML-KEM-1024 | keygen | 0.314 | 0.132 | 0.42 |
| ML-KEM-1024 | encapsulate | 0.0682 | 0.0298 | 0.44 |
| ML-KEM-1024 | decapsulate | 0.103 | 0.0448 | 0.44 |

Geometric mean ratio for key establishment: 0.57 (range 0.42 to 1.13).

### Digital signatures

| Algorithm | Operation | run-1: usual machine (ms) | run-2: second environment (ms) | Ratio |
|:---|:---|---:|---:|---:|
| RSA-PSS-3072 | keygen | 308 | 126 | 0.41 |
| RSA-PSS-3072 | sign | 2.93 | 0.942 | 0.32 |
| RSA-PSS-3072 | verify | 0.0870 | 0.0508 | 0.58 |
| RSA-PSS-7680 | keygen | 8,610 | 5,090 | 0.59 |
| RSA-PSS-7680 | sign | 46.7 | 41.5 | 0.89 |
| RSA-PSS-7680 | verify | 0.306 | 0.264 | 0.86 |
| ECDSA-P-256 | keygen | 0.0327 | 0.0162 | 0.50 |
| ECDSA-P-256 | sign | 0.0598 | 0.0313 | 0.52 |
| ECDSA-P-256 | verify | 0.138 | 0.104 | 0.75 |
| ECDSA-P-384 | keygen | 0.293 | 0.240 | 0.82 |
| ECDSA-P-384 | sign | 0.390 | 0.185 | 0.48 |
| ECDSA-P-384 | verify | 0.869 | 0.394 | 0.45 |
| ECDSA-P-521 | keygen | 0.286 | 0.134 | 0.47 |
| ECDSA-P-521 | sign | 0.523 | 0.249 | 0.48 |
| ECDSA-P-521 | verify | 0.890 | 0.474 | 0.53 |
| Ed25519 | keygen | 0.0671 | 0.0471 | 0.70 |
| Ed25519 | sign | 0.0735 | 0.0459 | 0.63 |
| Ed25519 | verify | 0.217 | 0.111 | 0.51 |
| ML-DSA-44 | keygen | 0.248 | 0.128 | 0.52 |
| ML-DSA-44 | sign | 1.08 | 0.498 | 0.46 |
| ML-DSA-44 | verify | 0.266 | 0.154 | 0.58 |
| ML-DSA-65 | keygen | 0.399 | 0.286 | 0.72 |
| ML-DSA-65 | sign | 1.25 | 0.760 | 0.61 |
| ML-DSA-65 | verify | 0.389 | 0.176 | 0.45 |
| ML-DSA-87 | keygen | 0.550 | 0.258 | 0.47 |
| ML-DSA-87 | sign | 1.83 | 1.10 | 0.60 |
| ML-DSA-87 | verify | 0.591 | 0.286 | 0.48 |

Geometric mean ratio for digital signatures: 0.55 (range 0.32 to 0.89).

### Authenticated encryption

| Algorithm | Operation | Message (B) | run-1: usual machine (ms) | run-2: second environment (ms) | Ratio |
|:---|:---|---:|---:|---:|---:|
| AES-128-GCM | encrypt | 64 | 0.00139 | 0.00110 | 0.79 |
| AES-128-GCM | decrypt | 64 | 0.00138 | 0.00102 | 0.74 |
| AES-128-GCM | encrypt | 1,024 | 0.00185 | 0.00144 | 0.78 |
| AES-128-GCM | decrypt | 1,024 | 0.00182 | 0.00120 | 0.66 |
| AES-128-GCM | encrypt | 16,384 | 0.00796 | 0.00267 | 0.34 |
| AES-128-GCM | decrypt | 16,384 | 0.00753 | 0.00263 | 0.35 |
| AES-128-GCM | encrypt | 1,048,576 | 0.397 | 0.108 | 0.27 |
| AES-128-GCM | decrypt | 1,048,576 | 0.375 | 0.112 | 0.30 |
| AES-256-GCM | encrypt | 64 | 0.00139 | 0.00111 | 0.80 |
| AES-256-GCM | decrypt | 64 | 0.00132 | 0.000988 | 0.75 |
| AES-256-GCM | encrypt | 1,024 | 0.00197 | 0.00136 | 0.69 |
| AES-256-GCM | decrypt | 1,024 | 0.00195 | 0.00125 | 0.64 |
| AES-256-GCM | encrypt | 16,384 | 0.00991 | 0.00287 | 0.29 |
| AES-256-GCM | decrypt | 16,384 | 0.00964 | 0.00333 | 0.35 |
| AES-256-GCM | encrypt | 1,048,576 | 0.505 | 0.129 | 0.26 |
| AES-256-GCM | decrypt | 1,048,576 | 0.505 | 0.126 | 0.25 |
| ChaCha20-Poly1305 | encrypt | 64 | 0.00175 | 0.00166 | 0.95 |
| ChaCha20-Poly1305 | decrypt | 64 | 0.00174 | 0.00206 | 1.18 |
| ChaCha20-Poly1305 | encrypt | 1,024 | 0.00264 | 0.00287 | 1.09 |
| ChaCha20-Poly1305 | decrypt | 1,024 | 0.00257 | 0.00248 | 0.97 |
| ChaCha20-Poly1305 | encrypt | 16,384 | 0.0169 | 0.0100 | 0.59 |
| ChaCha20-Poly1305 | decrypt | 16,384 | 0.0167 | 0.00825 | 0.49 |
| ChaCha20-Poly1305 | encrypt | 1,048,576 | 0.888 | 0.383 | 0.43 |
| ChaCha20-Poly1305 | decrypt | 1,048,576 | 0.890 | 0.352 | 0.40 |
| AES-256-GCM-SIV | encrypt | 64 | 0.00267 | 0.00240 | 0.90 |
| AES-256-GCM-SIV | decrypt | 64 | 0.00301 | 0.00155 | 0.51 |
| AES-256-GCM-SIV | encrypt | 1,024 | 0.00757 | 0.00524 | 0.69 |
| AES-256-GCM-SIV | decrypt | 1,024 | 0.00749 | 0.00475 | 0.63 |
| AES-256-GCM-SIV | encrypt | 16,384 | 0.0786 | 0.0317 | 0.40 |
| AES-256-GCM-SIV | decrypt | 16,384 | 0.0784 | 0.0421 | 0.54 |
| AES-256-GCM-SIV | encrypt | 1,048,576 | 3.38 | 1.99 | 0.59 |
| AES-256-GCM-SIV | decrypt | 1,048,576 | 3.29 | 2.01 | 0.61 |

Geometric mean ratio for authenticated encryption: 0.55 (range 0.25 to 1.18).
