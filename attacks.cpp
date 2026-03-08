/*
 * attacks.cpp
 * ───────────
 * Three simulated password-cracking strategies:
 *   1. Dictionary attack
 *   2. Brute-force attack
 *   3. Rainbow table lookup
 *
 * Each attack measures elapsed wall-clock time and attempt count,
 * then returns a Result struct for reporting.
 */

#include "attacks.h"
#include "hash_utils.h"
#include <iostream>
#include <fstream>
#include <chrono>
#include <iomanip>
#include <unordered_map>
#include <vector>
#include <functional>
#include <algorithm>

// ── Timing helpers ───────────────────────────────────────────
using Clock     = std::chrono::high_resolution_clock;
using TimePoint = std::chrono::time_point<Clock>;

static double elapsed(TimePoint start) {
    auto end = Clock::now();
    return std::chrono::duration<double>(end - start).count();
}

// ════════════════════════════════════════════════════════════
//  1. Dictionary Attack
// ════════════════════════════════════════════════════════════
namespace Attacks {

Result dictionaryAttack(const std::string& targetHash,
                        const std::string& algorithm,
                        const std::string& wordlistPath)
{
    Result r;
    std::ifstream file(wordlistPath);

    if (!file.is_open()) {
        std::cerr << "  [!] Cannot open wordlist: " << wordlistPath << "\n";
        return r;
    }

    auto start = Clock::now();
    std::string word;

    while (std::getline(file, word)) {
        // Strip trailing whitespace / CR
        while (!word.empty() &&
               (word.back() == '\r' || word.back() == ' '))
            word.pop_back();

        if (word.empty()) continue;
        ++r.attempts;

        if (HashUtils::hash(word, algorithm) == targetHash) {
            r.cracked        = true;
            r.foundPassword  = word;
            break;
        }
    }

    r.elapsedSeconds = elapsed(start);
    return r;
}


// ════════════════════════════════════════════════════════════
//  2. Brute-Force Attack
//     Iterates over all strings of length 1..maxLength
//     drawn from 'charset', in lexicographic order.
// ════════════════════════════════════════════════════════════
Result bruteForce(const std::string& targetHash,
                  const std::string& algorithm,
                  int                maxLength,
                  const std::string& charset)
{
    Result r;
    auto start = Clock::now();

    int  csLen = (int)charset.size();
    // cap: avoid running forever (100M guesses max)
    const uint64_t MAX_ATTEMPTS = 100'000'000ULL;

    // We represent the current candidate as a vector of indices
    // into charset.  We iterate like an odometer.
    for (int length = 1; length <= maxLength; ++length) {
        std::vector<int> idx(length, 0);   // all zeros → all charset[0]

        while (true) {
            // Build candidate string
            std::string candidate(length, ' ');
            for (int i = 0; i < length; ++i)
                candidate[i] = charset[idx[i]];

            ++r.attempts;

            if (HashUtils::hash(candidate, algorithm) == targetHash) {
                r.cracked       = true;
                r.foundPassword = candidate;
                r.elapsedSeconds = elapsed(start);
                return r;
            }

            if (r.attempts >= MAX_ATTEMPTS) {
                r.elapsedSeconds = elapsed(start);
                return r;        // gave up
            }

            // Increment odometer (rightmost first)
            int pos = length - 1;
            while (pos >= 0) {
                idx[pos]++;
                if (idx[pos] < csLen) break;
                idx[pos] = 0;
                --pos;
            }
            if (pos < 0) break;  // exhausted this length
        }
    }

    r.elapsedSeconds = elapsed(start);
    return r;
}


// ════════════════════════════════════════════════════════════
//  3. Rainbow Table Lookup
//     Pre-computes hashes for a list of common passwords
//     (the "rainbow table") and does an O(1) lookup.
// ════════════════════════════════════════════════════════════

// The table below is built once per process and shared across
// all algorithm calls.  Passwords are taken from the classic
// "Top-500 most common passwords" set, truncated here to a
// representative subset for demonstration purposes.
static const std::vector<std::string> COMMON_PASSWORDS = {
    // Top common passwords (educational demonstration)
    "123456","password","123456789","12345678","12345",
    "1234567","1234567890","qwerty","abc123","000000",
    "1234","iloveyou","111111","admin","letmein",
    "monkey","1q2w3e4r","dragon","master","123123",
    "hello","freedom","whatever","shadow","sunshine",
    "princess","superman","michael","football","charlie",
    "batman","pass","trustno1","login","welcome",
    "ninja","mustang","access","test","password1",
    "hunter","ranger","hockey","solo","cookie",
    "flower","jordan","harley","ranger","killer",
    "qwerty123","qwertyuiop","guest","pass123","letmein1",
    "1111","2222","3333","4444","5555","6666","7777",
    "8888","9999","0000","11111","22222","33333",
    "55555","66666","77777","88888","99999","00000",
    "password2","password123","1234abcd","abcd1234",
    "summer","winter","spring","autumn","soccer",
    "computer","android","baseball","ferrari","porsche",
    "loveme","love","sexy","secret","123qwe",
    "daniel","jessica","michael","andrew","joseph",
    "thunder","silver","golden","blue","green","red",
    "black","white","alpha","beta","gamma","delta"
};

// Cache table: algorithm → { hash → password }
static std::unordered_map<std::string,
    std::unordered_map<std::string, std::string>> rainbowCache;

static void buildTable(const std::string& algorithm) {
    if (rainbowCache.count(algorithm)) return;  // already built
    auto& table = rainbowCache[algorithm];
    for (const auto& pw : COMMON_PASSWORDS) {
        table[HashUtils::hash(pw, algorithm)] = pw;
    }
}

Result rainbowLookup(const std::string& targetHash,
                     const std::string& algorithm)
{
    Result r;
    auto start = Clock::now();

    buildTable(algorithm);
    r.attempts = (uint64_t)COMMON_PASSWORDS.size();

    const auto& table = rainbowCache[algorithm];
    auto it = table.find(targetHash);
    if (it != table.end()) {
        r.cracked       = true;
        r.foundPassword = it->second;
    }

    r.elapsedSeconds = elapsed(start);
    return r;
}


// ════════════════════════════════════════════════════════════
//  Pretty-print Result
// ════════════════════════════════════════════════════════════
void printResult(const Result& r,
                 const std::string& attackName,
                 const std::string& algorithm)
{
    std::cout << std::fixed << std::setprecision(6);
    std::cout << "\n  --------------------------------------------------\n";
    std::cout <<   "  Attack   : " << attackName  << "\n";
    std::cout <<   "  Algorithm: " << algorithm   << "\n";
    std::cout <<   "  --------------------------------------------------\n";
    std::cout <<   "  Time     : " << r.elapsedSeconds << " s\n";
    std::cout <<   "  Attempts : " << r.attempts       << "\n";
    std::string resultStr = r.cracked
        ? ("CRACKED  --> \"" + r.foundPassword + "\"")
        : "NOT CRACKED";
    std::cout <<   "  Result   : " << resultStr << "\n";
    std::cout <<   "  --------------------------------------------------\n";
}

} // namespace Attacks