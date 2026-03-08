# Password Hash Security Analyzer
### A C++ Cybersecurity Project

> **Pure C++ · No External Dependencies · Educational Demonstration**

---

## Overview

This project demonstrates how common hashing algorithms (MD5, SHA-1, SHA-256)
work internally and how they can be defeated by real-world cracking techniques.
All three hash functions are implemented from scratch using only the C++ standard
library — no OpenSSL, no Boost, no third-party code.

---

## Project Structure

```
password_analyzer/
├── main.cpp          – Interactive CLI & feature dispatcher
├── hash_utils.h/.cpp – MD5, SHA-1, SHA-256 implementations (RFC/FIPS)
├── attacks.h/.cpp    – Dictionary, Brute-Force, Rainbow Table attacks
├── entropy.h/.cpp    – Shannon entropy & password strength analysis
├── dictionary.txt    – Wordlist for dictionary attacks
└── Makefile
```

---

## Features

### 1. Hash Generation
Takes any password and generates its MD5, SHA-1, and SHA-256 digests.
All three algorithms are implemented from first principles:

| Algorithm | Digest size | Security status |
|-----------|-------------|----------------|
| MD5       | 128-bit     | **Broken** (collision attacks, ~1996) |
| SHA-1     | 160-bit     | **Broken** (SHAttered, 2017) |
| SHA-256   | 256-bit     | Secure (NIST recommended) |

### 2. Attack Simulation

#### Dictionary Attack
Reads every word in `dictionary.txt`, hashes it, and compares against the
target. Realistic — most real-world cracking starts here.

#### Brute-Force Attack
Systematically tries every combination of characters up to a given length.
Uses an "odometer" enumeration over the charset `[a-z][0-9]`.
Capped at 100 million attempts to stay responsive.

#### Rainbow Table Lookup
Pre-computes hashes for ~110 common passwords at startup and does an O(1)
hash-table lookup. Demonstrates why **salting** defeats rainbow tables.

### 3. Security Analysis
Every attack returns:
- **Time elapsed** (wall clock, in seconds)
- **Attempts count**
- **Result**: CRACKED or NOT CRACKED (+ found plaintext if cracked)

### 4. Password Strength / Entropy Report
- Shannon entropy (bits per character)
- Effective charset size
- Key-space bits: `log2(charset^length)`
- Strength classification: Very Weak → Very Strong
- Estimated crack time at 10⁹ guesses/second

### 5. Hash Comparison (Avalanche Effect)
Shows how a single character change produces a completely different hash,
illustrating the avalanche effect fundamental to cryptographic hash design.

---

## How to Build & Run

```bash
# Build
g++ -std=c++17 -O2 -o analyzer main.cpp hash_utils.cpp attacks.cpp entropy.cpp

# Or using make
make

# Run
./analyzer
```

Requires: `g++` with C++17 support (GCC 7+, Clang 5+).  
No external libraries needed.

---

## Sample Output

```
  ====================================================
    PASS  SECURITY ANALYZER
    Pure C++  |  No External Dependencies
  ====================================================

  MAIN MENU
  ----------------------------------------------------
   [1]  Generate hash(es) for a password
   [2]  Run attack suite on a password
   [3]  Password strength / entropy report
   [4]  Hash comparison (spot the difference)
   [0]  Exit

--- Hash generation for "password" ---
  MD5     : 5f4dcc3b5aa765d61d8327deb882cf99
  SHA-1   : 5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8
  SHA-256 : 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8

--- Attack on "dragon" (MD5) ---
  Dictionary Attack:  CRACKED → "dragon"   (0.000039s, 16 attempts)
  Rainbow Table:      CRACKED → "dragon"   (0.000179s, 110 attempts)
  Brute-Force:        Not cracked           (time limit)

--- Entropy: "P@ssw0rd!2024" ---
  Key-space bits : 85.21
  Strength       : Very Strong ✓
  Est. crack time: Centuries+
```

---

## Key Concepts Demonstrated

| Concept | Where demonstrated |
|---------|-------------------|
| Hash one-wayness | Attacks show you must brute-force to reverse a hash |
| Avalanche effect | Feature 4 – 1 char change → ~50% bit difference |
| Weak algorithm risk | MD5/SHA-1 crack instantly via dictionary/rainbow |
| Salt defeats rainbows | Rainbow table only covers unsalted hashes |
| Entropy & strength | Feature 3 – quantifies guessability |
| Algorithmic design | Hash source code implements FIPS/RFC specs exactly |

---

## Implementation Notes

- **MD5**: Implements RFC 1321 exactly — little-endian word packing,
  64-round Feistel construction, pre-computed sine table K[i].
- **SHA-1**: Implements FIPS 180-4 — big-endian, 80-round,
  rotate-left message schedule expansion.
- **SHA-256**: Implements FIPS 180-4 — 64-round, σ/Σ/Ch/Maj operations,
  fractional-prime constants for both K[] and initial H[].
- All three pass known-correct test vectors (verified during development).

---

## Ethical Disclaimer

This project is for **educational purposes only**.  
All attacks are run locally against passwords you provide yourself.
No real systems are targeted. The goal is to understand *why* password
hashing matters and *how* weak passwords get cracked — so you can
choose better ones.
