#!/usr/bin/env python3
"""CryptoBench: time classical and post-quantum algorithms with pyca/cryptography.

This is the measurement script for the CryptoBench project (Crypto-Project.pdf,
called "the spec" below). Run it from inside the virtual environment:

    python my_project.py results/run-1

It times every operation of every algorithm in the spec's Tables 1 to 3 and writes
every timed run, warm-ups included, to results/run-1/raw.csv, which starts with:

    part,algorithm,operation,message_bytes,run,nanoseconds

    part       algorithms (spec table)                     operations
    ---------  ------------------------------------------  --------------------------------
    kem        RSA-OAEP, ECDH, X25519, ML-KEM (Table 1)    keygen, encapsulate, decapsulate
    signature  RSA-PSS, ECDSA, Ed25519, ML-DSA (Table 2)   keygen, sign, verify
    aead       AES-GCM, ChaCha20-Poly1305, AES-GCM-SIV     encrypt, decrypt, on messages of
               (Table 3)                                   64 B, 1 KiB, 16 KiB and 1 MiB

It also writes environment.json next to raw.csv. That file records the CPU, cores,
memory, operating system, power source, and the Python, pyca/cryptography and
OpenSSL versions, which Parts 1 and 5 of the report have to describe.

The measurements use only pyca/cryptography (version 50 or later, installed with pip
into a virtual environment) and Python's standard library, as the spec requires.
analyse_results.py then turns raw.csv into the report's tables and plots.

Comments that cite a lab use these tags. The PDFs are in labs/:
    [Lab 2]  crypto-prac-02.pdf       Practical 2:  Python virtual environments (Section 1)
    [Lab 4]  crypto-prac-04-1.pdf     Practical 4:  Block Ciphers: DES and AES
    [Lab 5]  crypto-prac-05(1)-2.pdf  Practical 5:  Stream Ciphers
    [Lab 6]  crypto-prac-06.pdf       Practical 6:  Diffie-Hellman
    [Lab 8]  crypto-prac-08.pdf       Practical 8:  RSA, DSA, and ECC
    [Lab 9]  crypto-prac-09.pdf       Practical 9:  Hashing and Keyed Hashing
    [Lab 10] crypto-prac-10.pdf       Practical 10: Authenticated Encryption
    [Lab 11] crypto-prac-11.pdf       Practical 11: Post-Quantum Cryptography
"""

import argparse
import csv
import gc
import glob
import json
import os
import platform
import statistics
import subprocess
import sys
import time
from datetime import datetime

import cryptography

# [Spec] Project Description: the algorithms are "all of which pyca/cryptography
# provides from version 50". ML-KEM and ML-DSA do not exist in older versions, and
# the operating system's package is often much older (41.x on Ubuntu 24.04 / Mint 22).
# Stopping here gives a clear message rather than an ImportError further down.
if int(cryptography.__version__.split(".")[0]) < 50:
    sys.exit(
        f"pyca/cryptography {cryptography.__version__} is too old: the spec needs version 50 "
        "or later.\nCreate a virtual environment and install it with pip ([Lab 2] Section 1):\n"
        "    python3 -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt"
    )

# These imports come after the version check on purpose (see above).
from cryptography.hazmat.backends.openssl.backend import backend  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import (  # noqa: E402
    ec,
    ed25519,
    mldsa,
    mlkem,
    padding,
    rsa,
    x25519,
)
from cryptography.hazmat.primitives.ciphers.aead import (  # noqa: E402
    AESGCM,
    AESGCMSIV,
    ChaCha20Poly1305,
)

# ---------------------------------------------------------------------------
# Parameters taken directly from the spec
# ---------------------------------------------------------------------------

# [Spec] How to Measure, steps 2-4: each operation runs 101 times in a row. Run 0 is
# the warm-up: it is written to raw.csv but left out of the statistics, so 100 runs
# are reported. RSA key generation is slow, so it runs 21 times (20 reported).
RUNS = 101
RSA_KEYGEN_RUNS = 21

# [Spec] and [Lab 8] Section 1: RSA keys use the public exponent 65537.
RSA_PUBLIC_EXPONENT = 65537

# [Spec] Key Establishment: RSA-OAEP encapsulates "32 B of random data". [Lab 8]
# Listing 2 uses the same 32 B so the secret can serve directly as an AES-256 key.
RSA_OAEP_SECRET_BYTES = 32

# [Spec] Digital Signatures: "one random 1 KiB message", the same os.urandom(1024)
# that [Lab 8] Section 4.1 signs with every scheme.
SIGNATURE_MESSAGE_BYTES = 1024

# [Spec] Authenticated Encryption: four message lengths, and a fresh random 12 B
# (96 bit) nonce for every encryption, as in [Lab 10] Listings 1-3 (os.urandom(12)).
AEAD_MESSAGE_LENGTHS = (64, 1024, 16_384, 1_048_576)
AEAD_NONCE_BYTES = 12

# [Spec] Your Repository: the exact header line of raw.csv.
CSV_HEADER = ("part", "algorithm", "operation", "message_bytes", "run", "nanoseconds")


# ---------------------------------------------------------------------------
# Timing
# ---------------------------------------------------------------------------


def time_runs(function, make_args, runs):
    """Call function(*make_args()) `runs` times in a row and return each time in ns.

    [Spec] How to Measure, step 2: "time each run on its own: read the clock with
    time.perf_counter_ns() immediately before and immediately after the call."
    This is the time.perf_counter() pattern from [Lab 5] Section 3, [Lab 9] Section 3
    and [Lab 10] Section 2. perf_counter_ns() returns whole nanoseconds, so no
    precision is lost to floating point.

    make_args() runs before the clock starts. For most operations it returns the same
    arguments every time. For AEAD encryption it returns a fresh nonce, which the spec
    says to generate "before starting the clock".
    """
    clock = time.perf_counter_ns  # bound once, so no attribute lookup happens inside the timing
    times = []
    # Garbage collection is switched off while the runs are timed, which is also what
    # Python's timeit module does. Otherwise a collection pause triggered by unrelated
    # objects could land inside a run. Reference counting still frees memory as normal.
    gc_was_enabled = gc.isenabled()
    gc.disable()
    try:
        for _ in range(runs):
            args = make_args()  # per-run set-up, outside the timing
            start = clock()  # immediately before the call ...
            result = function(*args)
            end = clock()  # ... and immediately after it
            # Free the result only after the clock has been read. Dropping a 1 MiB
            # ciphertext is the caller's work, not the operation's.
            del result
            times.append(end - start)
    finally:
        if gc_was_enabled:
            gc.enable()
    return times


class Recorder:
    """Runs each measurement, appends its rows to raw.csv and prints progress."""

    def __init__(self, csv_file, total):
        self.csv_file = csv_file
        self.writer = csv.writer(csv_file, lineterminator="\n")
        self.writer.writerow(CSV_HEADER)
        self.total = total
        self.measurements = 0
        self.rows = 0
        self.started = time.perf_counter()

    def measure(self, part, algorithm, operation, function, args=(), *,
                make_args=None, runs=None, message_bytes=0):
        """Time one measurement: one operation of one algorithm (and one message length)."""
        runs = RUNS if runs is None else runs
        if make_args is None:
            def make_args():
                return args  # the same arguments in every run

        self.measurements += 1
        label = f"{part:<9} {algorithm:<17} {operation:<11}"
        label += f" {message_bytes:>7} B" if part == "aead" else " " * 10
        minutes = (time.perf_counter() - self.started) / 60
        print(f"[{self.measurements:2d}/{self.total} {minutes:4.1f} min] {label} x{runs:<3}",
              end="", flush=True)

        times = time_runs(function, make_args, runs)

        # [Spec] How to Measure, step 3: record every run in raw.csv, warm-up included.
        self.writer.writerows(
            (part, algorithm, operation, message_bytes, run, nanoseconds)
            for run, nanoseconds in enumerate(times)
        )
        self.csv_file.flush()
        self.rows += len(times)

        # Progress only. analyse_results.py computes the reported statistics from raw.csv.
        median_ms = statistics.median(times[1:]) / 1_000_000  # run 0 (the warm-up) left out
        print(f"  median {median_ms:11.4f} ms", flush=True)
        gc.collect()  # tidy up between measurements, never during one


def keygen_runs(keygen):
    """[Spec] step 2: RSA key generation (RSA-OAEP and RSA-PSS) runs 21 times, not 101."""
    return RSA_KEYGEN_RUNS if keygen is rsa.generate_private_key else RUNS


# ---------------------------------------------------------------------------
# Part 1 of the benchmark: key establishment (spec Table 1, part "kem")
#
# A KEM has three operations ([Lab 8] Section 3, [Lab 11] Section 1):
#   keygen       the receiver generates a key pair,
#   encapsulate  the sender uses the receiver's public key to produce a fresh shared
#                secret and a ciphertext (the encapsulation) to send,
#   decapsulate  the receiver recovers the same secret from the ciphertext.
# [Lab 8] Section 3.2 asks for encapsulate(public_key) and decapsulate(private_key,
# encapsulation) functions with the same signatures as Listing 2, so every family
# below uses that pair of signatures.
# ---------------------------------------------------------------------------

# OAEP padding with SHA-256 as both the hash and the hash inside MGF1. This is the
# OAEP constant of [Lab 8] Listing 2 (rsa_hybrid_encrypt_decrypt.py), explained in
# Section 2. It is configuration, built once outside the timing.
OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def rsa_oaep_encapsulate(public_key):
    """RSA-OAEP: encrypt 32 fresh random bytes under the receiver's public key.

    Snippet: encapsulate() from [Lab 8] Listing 2. os.urandom() is part of the
    operation, so it is timed ([Spec]: "Everything an operation does is timed,
    including any random secret ... it generates").
    """
    secret = os.urandom(RSA_OAEP_SECRET_BYTES)
    return secret, public_key.encrypt(secret, OAEP)


def rsa_oaep_decapsulate(private_key, ciphertext):
    """RSA-OAEP: decrypt with the private key. Snippet: decapsulate() from [Lab 8] Listing 2."""
    return private_key.decrypt(ciphertext, OAEP)


def ecdh_encapsulate(public_key):
    """ECDH as a KEM, following [Lab 8] Section 3.1.

    Generate an ephemeral key pair on the receiver's curve, run the Diffie-Hellman
    exchange with the receiver's public key (exchange() as in [Lab 6] Section 2.3),
    and convert the ephemeral public key to an uncompressed X9.62 point
    (0x04 || x || y). Those bytes are the ciphertext.
    """
    ephemeral = ec.generate_private_key(public_key.curve)
    secret = ephemeral.exchange(ec.ECDH(), public_key)
    ciphertext = ephemeral.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    return secret, ciphertext


def ecdh_decapsulate(private_key, ciphertext):
    """ECDH: load the ephemeral public key from its bytes, then do the exchange ([Lab 8] 3.1).

    from_encoded_point() checks that the point lies on the curve. That check is part
    of decapsulating safely, so it is timed too.
    """
    ephemeral_public_key = ec.EllipticCurvePublicKey.from_encoded_point(private_key.curve, ciphertext)
    return private_key.exchange(ec.ECDH(), ephemeral_public_key)


def x25519_encapsulate(public_key):
    """X25519 as a KEM: the X25519 half of alice_encapsulate() in [Lab 11] Listing 2.

    The ephemeral public key in raw bytes (32 B) is the ciphertext.
    """
    ephemeral = x25519.X25519PrivateKey.generate()
    secret = ephemeral.exchange(public_key)
    return secret, ephemeral.public_key().public_bytes_raw()


def x25519_decapsulate(private_key, ciphertext):
    """X25519: the X25519 half of bob_decapsulate() in [Lab 11] Listing 2."""
    ephemeral_public_key = x25519.X25519PublicKey.from_public_bytes(ciphertext)
    return private_key.exchange(ephemeral_public_key)


def mlkem_encapsulate(public_key):
    """ML-KEM (FIPS 203): the key's own encapsulate() method ([Lab 11] Listing 1, step 2).

    It returns (shared_secret, ciphertext), the same order as the functions above.
    """
    return public_key.encapsulate()


def mlkem_decapsulate(private_key, ciphertext):
    """ML-KEM: the key's own decapsulate() method ([Lab 11] Listing 1, step 3)."""
    return private_key.decapsulate(ciphertext)


# One entry per algorithm in spec Table 1, named exactly as there:
#   (name, keygen function, keygen arguments, encapsulate, decapsulate)
# Key sizes and curves per security level come from [Lab 8] Table 1 (RSA 3072 bit for
# 128 bit security, 7680 bit for 192 bit; P-256 / P-384 / P-521).
KEM_ALGORITHMS = (
    ("RSA-OAEP-3072", rsa.generate_private_key, (RSA_PUBLIC_EXPONENT, 3072),
     rsa_oaep_encapsulate, rsa_oaep_decapsulate),
    ("RSA-OAEP-7680", rsa.generate_private_key, (RSA_PUBLIC_EXPONENT, 7680),
     rsa_oaep_encapsulate, rsa_oaep_decapsulate),
    ("ECDH-P-256", ec.generate_private_key, (ec.SECP256R1(),), ecdh_encapsulate, ecdh_decapsulate),
    ("ECDH-P-384", ec.generate_private_key, (ec.SECP384R1(),), ecdh_encapsulate, ecdh_decapsulate),
    ("ECDH-P-521", ec.generate_private_key, (ec.SECP521R1(),), ecdh_encapsulate, ecdh_decapsulate),
    ("X25519", x25519.X25519PrivateKey.generate, (), x25519_encapsulate, x25519_decapsulate),
    ("ML-KEM-768", mlkem.MLKEM768PrivateKey.generate, (), mlkem_encapsulate, mlkem_decapsulate),
    ("ML-KEM-1024", mlkem.MLKEM1024PrivateKey.generate, (), mlkem_encapsulate, mlkem_decapsulate),
)


def benchmark_key_establishment(recorder):
    for name, keygen, keygen_args, encapsulate, decapsulate in KEM_ALGORITHMS:
        # keygen: every run generates a fresh receiver key pair. The private-key object
        # already holds the public key; public_key() only extracts it ([Lab 8] Section 1).
        recorder.measure("kem", name, "keygen", keygen, keygen_args, runs=keygen_runs(keygen))

        # Set-up, outside the timing ([Spec]): one key pair for the algorithm, used by
        # every run of its other operations.
        private_key = keygen(*keygen_args)
        public_key = private_key.public_key()

        # encapsulate: the sender's whole operation is timed in every run, including the
        # random secret (RSA-OAEP), the ephemeral key pair (ECDH, X25519) and ML-KEM's
        # internal randomness.
        recorder.measure("kem", name, "encapsulate", encapsulate, (public_key,))

        # decapsulate: "Time decapsulate on the same ciphertext in every run, one that you
        # produce with encapsulate before starting" ([Spec]). Before timing, check that it
        # recovers the secret. ML-KEM never raises on a bad ciphertext ([Lab 11] Section 1,
        # Q4), so comparing the secrets is the only way to tell.
        secret, ciphertext = encapsulate(public_key)
        if decapsulate(private_key, ciphertext) != secret:
            raise RuntimeError(f"{name}: decapsulate did not recover the shared secret")
        recorder.measure("kem", name, "decapsulate", decapsulate, (private_key, ciphertext))


# ---------------------------------------------------------------------------
# Part 2 of the benchmark: digital signatures (spec Table 2, part "signature")
# ---------------------------------------------------------------------------

# PSS padding with SHA-256 inside MGF1 and a salt the length of the digest. This is
# the pss object of [Lab 8] Listing 3 (rsa_sign_verify.py), built once outside the timing.
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)

# One entry per algorithm in spec Table 2, named exactly as there:
#   (name, keygen function, keygen arguments, extra arguments for sign() and verify())
# private_key.sign(message, *extra) and public_key.verify(signature, message, *extra)
# are then the exact calls from the labs:
#   RSA-PSS  sign(message, pss, hashes.SHA256())            [Lab 8] Listing 3
#   ECDSA    sign(message, ec.ECDSA(hashes.SHA256()))       [Lab 8] Listing 5, with the
#            hash matched to the curve as in [Lab 8] Table 2 (hashes as in [Lab 9] Section 1)
#   Ed25519  sign(message), message passed directly         [Lab 8] Section 4 (EdDSA)
#   ML-DSA   sign(message), message passed directly         [Lab 11] Listing 3 (FIPS 204)
SIGNATURE_ALGORITHMS = (
    ("RSA-PSS-3072", rsa.generate_private_key, (RSA_PUBLIC_EXPONENT, 3072), (PSS, hashes.SHA256())),
    ("RSA-PSS-7680", rsa.generate_private_key, (RSA_PUBLIC_EXPONENT, 7680), (PSS, hashes.SHA256())),
    ("ECDSA-P-256", ec.generate_private_key, (ec.SECP256R1(),), (ec.ECDSA(hashes.SHA256()),)),
    ("ECDSA-P-384", ec.generate_private_key, (ec.SECP384R1(),), (ec.ECDSA(hashes.SHA384()),)),
    ("ECDSA-P-521", ec.generate_private_key, (ec.SECP521R1(),), (ec.ECDSA(hashes.SHA512()),)),
    ("Ed25519", ed25519.Ed25519PrivateKey.generate, (), ()),
    ("ML-DSA-44", mldsa.MLDSA44PrivateKey.generate, (), ()),
    ("ML-DSA-65", mldsa.MLDSA65PrivateKey.generate, (), ()),
    ("ML-DSA-87", mldsa.MLDSA87PrivateKey.generate, (), ()),
)


def benchmark_signatures(recorder):
    # "Generate one random 1 KiB message before you start, and sign that message in every
    # run of every algorithm" ([Spec]). [Lab 8] Section 4.1 uses os.urandom(1024) too.
    message = os.urandom(SIGNATURE_MESSAGE_BYTES)

    for name, keygen, keygen_args, extra in SIGNATURE_ALGORITHMS:
        # keygen: a fresh key pair in every run ([Lab 8] Section 1, [Lab 11] Listing 3).
        recorder.measure("signature", name, "keygen", keygen, keygen_args, runs=keygen_runs(keygen))

        # Set-up, outside the timing: one key pair for the algorithm's other operations.
        private_key = keygen(*keygen_args)
        public_key = private_key.public_key()

        # sign: hash-then-sign ([Lab 8] Section 4). RSA-PSS, ECDSA and ML-DSA draw fresh
        # randomness on every signature, and that is timed as part of signing.
        # Ed25519 is deterministic.
        recorder.measure("signature", name, "sign", private_key.sign, (message, *extra))

        # verify: "Time verify on the same signature in every run, one that you make with
        # the algorithm's key pair before starting" ([Spec]). verify() raises
        # InvalidSignature on failure ([Lab 8] Listings 3-5, [Lab 11] Listing 3), so every
        # timed run is also a check.
        signature = private_key.sign(message, *extra)
        public_key.verify(signature, message, *extra)
        recorder.measure("signature", name, "verify", public_key.verify, (signature, message, *extra))


# ---------------------------------------------------------------------------
# Part 3 of the benchmark: authenticated encryption (spec Table 3, part "aead")
# ---------------------------------------------------------------------------

# One entry per algorithm in spec Table 3, named exactly as there:
#   (name, AEAD class, key generator)
# The key generators are the ones in [Lab 10] Listings 1-3 and give a random key of
# 16 B for AES-128-GCM and 32 B for the others, as the spec requires. ([Lab 4]
# Section 2: AES takes 128, 192 or 256 bit keys with 10, 12 or 14 rounds. [Lab 5]
# Section 2: ChaCha20 takes a 256 bit key.)
AEAD_ALGORITHMS = (
    ("AES-128-GCM", AESGCM, lambda: AESGCM.generate_key(bit_length=128)),
    ("AES-256-GCM", AESGCM, lambda: AESGCM.generate_key(bit_length=256)),
    ("ChaCha20-Poly1305", ChaCha20Poly1305, ChaCha20Poly1305.generate_key),
    ("AES-256-GCM-SIV", AESGCMSIV, lambda: AESGCMSIV.generate_key(bit_length=256)),
)


def benchmark_authenticated_encryption(recorder):
    for name, aead_class, generate_key in AEAD_ALGORITHMS:
        for length in AEAD_MESSAGE_LENGTHS:
            # Set-up, outside the timing: "For each algorithm and message length, generate
            # a random key ... and a random message before you start" ([Spec]). The cipher
            # object is built once, as in [Lab 10] Listings 1-3.
            key = generate_key()
            aead = aead_class(key)
            message = os.urandom(length)

            # encrypt: "Encrypt the message in every run with a fresh random 12 B nonce and
            # no associated data" ([Spec]). A nonce must never repeat under one key
            # ([Lab 5] Section 4, [Lab 10] Section 5), and it is "the one exception" that is
            # generated before the clock starts. That is why it comes from make_args.
            # encrypt() returns the ciphertext with the 16 B tag appended ([Lab 10] Section 1).
            def fresh_nonce_args(message=message):
                return os.urandom(AEAD_NONCE_BYTES), message, None

            recorder.measure("aead", name, "encrypt", aead.encrypt,
                             make_args=fresh_nonce_args, message_bytes=length)

            # decrypt: "Time decrypt on the same ciphertext in every run, one that you produce
            # before starting" ([Spec]). decrypt() raises InvalidTag if anything was changed
            # ([Lab 10] Listing 1). Check the round trip once before timing.
            nonce = os.urandom(AEAD_NONCE_BYTES)
            ciphertext = aead.encrypt(nonce, message, None)
            if aead.decrypt(nonce, ciphertext, None) != message:
                raise RuntimeError(f"{name}: decrypt did not recover the {length} B message")
            recorder.measure("aead", name, "decrypt", aead.decrypt, (nonce, ciphertext, None),
                             message_bytes=length)


# ---------------------------------------------------------------------------
# Environment description for Parts 1 and 5 of the report. It is collected before
# the benchmark starts, so it never overlaps any timing. Every detail is best effort
# and can never stop the benchmark. Check environment.json before using it.
# ---------------------------------------------------------------------------

# Names printed by systemd-detect-virt, mapped to what the report should say.
HYPERVISORS = {
    "none": "none (not a virtual machine)",
    "oracle": "Oracle VirtualBox",
    "kvm": "KVM",
    "qemu": "QEMU",
    "vmware": "VMware",
    "microsoft": "Microsoft Hyper-V",
    "wsl": "Windows Subsystem for Linux (WSL)",
    "parallels": "Parallels",
    "xen": "Xen",
    "apple": "Apple Virtualization framework",
    "hypervisor": "unknown hypervisor (the CPU reports the 'hypervisor' flag)",
}


def _run(command):
    """Return a command's standard output, or "" if the command is unavailable."""
    try:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=30,
                                   env={**os.environ, "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError):
        return ""
    return completed.stdout.strip()


def _read(path):
    """Return a small text file's contents, or "" if it cannot be read."""
    try:
        with open(path, encoding="utf-8", errors="replace") as file:
            return file.read().strip().rstrip("\x00")
    except OSError:
        return ""


def _fields(text, separator=":"):
    """Parse "key: value" lines into a dict. The first occurrence of a key wins."""
    fields = {}
    for line in text.splitlines():
        key, found, value = line.partition(separator)
        if found:
            fields.setdefault(key.strip(), value.strip().strip('"'))
    return fields


def _describe_linux(env):
    os_release = _fields(_read("/etc/os-release"), "=")
    env["os"] = f"{os_release.get('PRETTY_NAME', 'Linux')} (Linux kernel {platform.release()})"

    cpuinfo = _fields(_read("/proc/cpuinfo"))
    env["cpu_model"] = (_fields(_run(["lscpu"])).get("Model name") or cpuinfo.get("model name")
                        or cpuinfo.get("Model") or env["cpu_model"])
    board = _read("/sys/firmware/devicetree/base/model")  # e.g. "Raspberry Pi 4 Model B Rev 1.4"
    if board:
        env["board"] = board

    # One line per logical CPU. The distinct (socket, core) pairs are the physical cores.
    cores = {line for line in _run(["lscpu", "--parse=SOCKET,CORE"]).splitlines()
             if line and not line.startswith("#")}
    if cores:
        env["physical_cores"] = len(cores)

    memory = _fields(_read("/proc/meminfo")).get("MemTotal", "")  # e.g. "7864320 kB"
    if memory.endswith("kB"):
        env["memory_bytes"] = int(memory.split()[0]) * 1024

    virtualisation = _run(["systemd-detect-virt"])
    if not virtualisation:
        virtualisation = "hypervisor" if "hypervisor" in cpuinfo.get("flags", "").split() else "none"
    env["virtualisation"] = HYPERVISORS.get(virtualisation, virtualisation)

    # Mains or battery: one of the spec's suggested second environments is "a laptop on
    # battery rather than mains power".
    supplies = []
    for supply in sorted(glob.glob("/sys/class/power_supply/*")):
        kind, name = _read(f"{supply}/type"), os.path.basename(supply)
        if kind == "Mains":
            state = "connected" if _read(f"{supply}/online") == "1" else "disconnected"
            supplies.append(f"{name}: mains power {state}")
        elif kind == "Battery":
            supplies.append(f"{name}: battery {_read(f'{supply}/status').lower()}, "
                            f"{_read(f'{supply}/capacity')}% charged")
    env["power"] = "; ".join(supplies) or "no mains/battery information (desktop or virtual machine?)"

    governor = _read("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
    if governor:
        preference = _read("/sys/devices/system/cpu/cpu0/cpufreq/energy_performance_preference")
        env["cpu_frequency_governor"] = governor + (f" ({preference})" if preference else "")


def _describe_macos(env):
    env["os"] = f"macOS {platform.mac_ver()[0]}"
    env["cpu_model"] = _run(["sysctl", "-n", "machdep.cpu.brand_string"]) or env["cpu_model"]
    cores, memory = _run(["sysctl", "-n", "hw.physicalcpu"]), _run(["sysctl", "-n", "hw.memsize"])
    env["physical_cores"] = int(cores) if cores.isdigit() else None
    env["memory_bytes"] = int(memory) if memory.isdigit() else None
    in_vm = _run(["sysctl", "-n", "kern.hv_vmm_present"]) == "1"
    env["virtualisation"] = "virtual machine (hypervisor unknown)" if in_vm else HYPERVISORS["none"]
    env["power"] = (_run(["pmset", "-g", "batt"]).splitlines() or [None])[0]


def _describe_windows(env):
    def cim(expression):
        return _run(["powershell", "-NoProfile", "-Command", expression])

    cpu = cim("(Get-CimInstance Win32_Processor | Select-Object -First 1).Name")
    env["cpu_model"] = cpu or env["cpu_model"]
    cores = cim("(Get-CimInstance Win32_Processor | Measure-Object -Property NumberOfCores -Sum).Sum")
    memory = cim("(Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory")
    env["physical_cores"] = int(cores) if cores.isdigit() else None
    env["memory_bytes"] = int(memory) if memory.isdigit() else None
    model = cim("(Get-CimInstance Win32_ComputerSystem).Model")  # e.g. "VirtualBox" inside a VM
    env["virtualisation"] = f"computer model: {model or 'unknown'}"


def describe_environment():
    """Describe the machine for Part 1 of the report.

    Nothing here is timed. Only the standard library is used, plus pyca/cryptography for
    its own version and for the version of OpenSSL it was built with. There is no
    hostname, user name or path, because the file goes into the repository.
    """
    env = {
        "cpu_model": platform.processor() or None,
        "architecture": platform.machine(),
        "physical_cores": None,
        "logical_cpus": os.cpu_count(),
        "memory_bytes": None,
        "memory": None,
        "os": platform.platform(),
        "virtualisation": None,
        "power": None,
        "python": f"{platform.python_implementation()} {platform.python_version()}",
        "cryptography": cryptography.__version__,
        "openssl": backend.openssl_version_text(),
        "in_virtual_environment": sys.prefix != sys.base_prefix,  # [Spec]: pip into a venv
        "started": datetime.now().astimezone().isoformat(timespec="seconds"),
    }
    describe = {"Linux": _describe_linux, "Darwin": _describe_macos,
                "Windows": _describe_windows}.get(platform.system())
    if describe is not None:
        try:
            describe(env)
        except Exception as error:  # a missing detail must never stop the benchmark
            env["note"] = f"some details could not be read: {error!r}"
    if env["memory_bytes"]:
        env["memory"] = f"{env['memory_bytes'] / 2**30:.1f} GiB"
    return env


def print_environment(env, raw_path):
    print(f"CryptoBench: writing {raw_path}")
    print(f"  {env['python']}, pyca/cryptography {env['cryptography']}, {env['openssl']}")
    print(f"  CPU: {env['cpu_model']} ({env['architecture']}), {env['physical_cores'] or '?'} cores, "
          f"{env['logical_cpus']} logical CPUs, {env['memory'] or 'unknown'} memory")
    print(f"  OS: {env['os']}")
    print(f"  Virtualisation: {env['virtualisation']}; power: {env['power']}")
    if not env["in_virtual_environment"]:
        print("  Warning: not running inside a virtual environment (the spec asks for pip + venv).")
    print("  Close other programs and leave the machine alone until the run finishes.\n", flush=True)


# ---------------------------------------------------------------------------
# Main program
# ---------------------------------------------------------------------------


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Time the CryptoBench algorithms (spec Tables 1-3) and write raw.csv.")
    parser.add_argument("directory", help="directory for raw.csv and environment.json, e.g. results/run-1")
    directory = parser.parse_args(argv).directory

    # [Spec] Your Repository: "writing raw.csv to the directory named on its command line".
    os.makedirs(directory, exist_ok=True)
    raw_path = os.path.join(directory, "raw.csv")
    partial_path = raw_path + ".partial"

    environment = describe_environment()
    print_environment(environment, raw_path)

    total = (3 * len(KEM_ALGORITHMS) + 3 * len(SIGNATURE_ALGORITHMS)
             + 2 * len(AEAD_ALGORITHMS) * len(AEAD_MESSAGE_LENGTHS))
    started = time.perf_counter()
    try:
        # Rows go to raw.csv.partial as they are measured. The file is renamed to raw.csv
        # only when every measurement has finished, so raw.csv always holds a complete run.
        with open(partial_path, "w", newline="", encoding="utf-8") as csv_file:
            recorder = Recorder(csv_file, total)
            # One operation at a time, in a single thread, as the spec requires.
            benchmark_key_establishment(recorder)
            benchmark_signatures(recorder)
            benchmark_authenticated_encryption(recorder)
    except KeyboardInterrupt:
        print(f"\nInterrupted: {raw_path} was not written (partial data in {partial_path}).")
        return 130
    os.replace(partial_path, raw_path)

    seconds = time.perf_counter() - started
    environment["finished"] = datetime.now().astimezone().isoformat(timespec="seconds")
    environment["duration_seconds"] = round(seconds, 1)
    environment["raw_csv_rows"] = recorder.rows
    with open(os.path.join(directory, "environment.json"), "w", encoding="utf-8") as file:
        json.dump(environment, file, indent=2)
        file.write("\n")

    print(f"\nWrote {recorder.rows} timed runs ({recorder.measurements} measurements) to {raw_path} "
          f"in {seconds / 60:.1f} minutes.")
    print(f"Next: python analyse_results.py {directory}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
