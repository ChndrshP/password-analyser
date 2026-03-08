#pragma once
#include <string>

// ─────────────────────────────────────────────
//  Entropy – password strength analysis
// ─────────────────────────────────────────────
namespace Entropy {

    enum class Strength { VERY_WEAK, WEAK, MODERATE, STRONG, VERY_STRONG };

    // Shannon entropy in bits (H = -Σ p·log2(p))
    double    calculate(const std::string& password);

    // Charset size used (lower/upper/digit/symbol)
    int       charsetSize(const std::string& password);

    // Total key-space bits:  log2(charsetSize ^ length)
    double    keyspaceBits(const std::string& password);

    Strength  classify(const std::string& password);
    std::string strengthLabel(Strength s);
    std::string strengthBar  (Strength s);   // ASCII progress bar

    void printReport(const std::string& password);
}
