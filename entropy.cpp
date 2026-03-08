/*
 * entropy.cpp
 * ───────────
 * Password strength via Shannon entropy and key-space analysis.
 */

#include "entropy.h"
#include <cmath>
#include <map>
#include <iostream>
#include <iomanip>
#include <sstream>

namespace Entropy {

// ── Character-frequency Shannon entropy ─────────────────────
double calculate(const std::string& pw) {
    if (pw.empty()) return 0.0;
    std::map<char, int> freq;
    for (char c : pw) freq[c]++;
    double H = 0.0;
    double n = (double)pw.size();
    for (auto it = freq.begin(); it != freq.end(); ++it) {
        double p = it->second / n;
        H -= p * std::log2(p);
    }
    return H; // bits per character
}

// ── Effective charset size ───────────────────────────────────
int charsetSize(const std::string& pw) {
    bool hasLower = false, hasUpper = false,
         hasDigit = false, hasSymbol = false;
    for (char c : pw) {
        if (c >= 'a' && c <= 'z')         hasLower  = true;
        else if (c >= 'A' && c <= 'Z')    hasUpper  = true;
        else if (c >= '0' && c <= '9')    hasDigit  = true;
        else                               hasSymbol = true;
    }
    int size = 0;
    if (hasLower)  size += 26;
    if (hasUpper)  size += 26;
    if (hasDigit)  size += 10;
    if (hasSymbol) size += 32;
    return size;
}

// ── Key-space: log2(charset^length) ─────────────────────────
double keyspaceBits(const std::string& pw) {
    int cs = charsetSize(pw);
    if (cs == 0 || pw.empty()) return 0.0;
    return (double)pw.size() * std::log2((double)cs);
}

// ── Classify strength ────────────────────────────────────────
Strength classify(const std::string& pw) {
    double bits = keyspaceBits(pw);
    if (bits < 28)  return Strength::VERY_WEAK;
    if (bits < 36)  return Strength::WEAK;
    if (bits < 60)  return Strength::MODERATE;
    if (bits < 80)  return Strength::STRONG;
    return             Strength::VERY_STRONG;
}

std::string strengthLabel(Strength s) {
    switch (s) {
        case Strength::VERY_WEAK:   return "Very Weak   [!]";
        case Strength::WEAK:        return "Weak        [!]";
        case Strength::MODERATE:    return "Moderate    [~]";
        case Strength::STRONG:      return "Strong      [+]";
        case Strength::VERY_STRONG: return "Very Strong [*]";
    }
    return "Unknown";
}

std::string strengthBar(Strength s) {
    int level = (int)s + 1;   // 1-5
    std::string bar = "[";
    for (int i = 0; i < 5; ++i)
        bar += (i < level) ? "#" : ".";
    bar += "]";
    return bar;
}

// ── Full report ──────────────────────────────────────────────
void printReport(const std::string& pw) {
    double  H    = calculate(pw);
    double  ks   = keyspaceBits(pw);
    int     cs   = charsetSize(pw);
    Strength s   = classify(pw);

    std::cout << "\n  ==================================\n";
    std::cout <<   "    PASSWORD STRENGTH REPORT\n";
    std::cout <<   "  ==================================\n";
    std::cout << "  Length         : " << pw.size() << " characters\n";
    std::cout << "  Charset size   : " << cs << " symbols\n";
    std::cout << std::fixed << std::setprecision(2);
    std::cout << "  Shannon entropy: " << H  << " bits/char\n";
    std::cout << "  Key-space bits : " << ks << " bits\n";
    std::cout << "  Strength       : " << strengthLabel(s) << "\n";
    std::cout << "  Strength bar   : " << strengthBar(s)   << "\n";

    // Estimate crack time at 1 billion guesses/sec
    double guesses = std::pow(2.0, ks);
    double seconds = guesses / 1e9;
    std::cout << "  Est. crack time: ";
    if (seconds < 1)          std::cout << "< 1 second (trivial!)\n";
    else if (seconds < 60)    std::cout << (int)seconds << " seconds\n";
    else if (seconds < 3600)  std::cout << (int)(seconds/60) << " minutes\n";
    else if (seconds < 86400) std::cout << (int)(seconds/3600) << " hours\n";
    else if (seconds < 3.15e7)std::cout << (int)(seconds/86400) << " days\n";
    else if (seconds < 3.15e10)std::cout << (int)(seconds/3.15e7) << " years\n";
    else                      std::cout << "Centuries+ (excellent)\n";
    std::cout << "\n";
}

} // namespace Entropy