#pragma once
#include <string>
#include <cstdint>

// ─────────────────────────────────────────────
//  Attacks – simulated password cracking
// ─────────────────────────────────────────────
namespace Attacks {

    struct Result {
        bool        cracked       = false;
        uint64_t    attempts      = 0;
        double      elapsedSeconds= 0.0;
        std::string foundPassword;  // non-empty when cracked
    };

    // Dictionary attack: tries every line in wordlistPath
    Result dictionaryAttack(const std::string& targetHash,
                            const std::string& algorithm,
                            const std::string& wordlistPath);

    // Brute-force: tries all combinations up to maxLength
    // charset: characters to use (default: a-z + 0-9)
    Result bruteForce(const std::string& targetHash,
                      const std::string& algorithm,
                      int                maxLength,
                      const std::string& charset =
                          "abcdefghijklmnopqrstuvwxyz"
                          "0123456789");

    // Rainbow table: looks up hash in a pre-built in-memory table
    Result rainbowLookup(const std::string& targetHash,
                         const std::string& algorithm);

    // Pretty-print a Result
    void printResult(const Result& r,
                     const std::string& attackName,
                     const std::string& algorithm);
}
