/*
 * main.cpp
 * --------
 * Password Hash Security Analyzer
 * Build:
 *   g++ -std=c++14 -O2 -o analyzer.exe main.cpp hash_utils.cpp attacks.cpp entropy.cpp
 * Run (Windows PowerShell):
 *   .\analyzer.exe
 */

#include "hash_utils.h"
#include "attacks.h"
#include "entropy.h"

#include <iostream>
#include <iomanip>
#include <string>
#include <vector>
#include <limits>

static void separator(char c = '-', int width = 54) {
    std::cout << "  ";
    for (int i = 0; i < width; ++i) std::cout << c;
    std::cout << "\n";
}

static void banner() {
    std::cout << "\n";
    separator('=');
    std::cout << "\n";
    std::cout << "      ____   _    ____  ____\n";
    std::cout << "     |  _ \\ / \\  / ___/ ___|\n";
    std::cout << "     | |_) / _ \\ \\___ \\___ \\\n";
    std::cout << "     |  __/ ___ \\ ___) |__) |\n";
    std::cout << "     |_| /_/   \\_\\____/____/\n";
    std::cout << "\n";
    std::cout << "      Password Hash Security Analyzer\n";
    std::cout << "      Pure C++  |  No External Dependencies\n";
    std::cout << "\n";
    separator('=');
    std::cout << "\n";
}

static int menu() {
    std::cout << "  MAIN MENU\n";
    separator();
    std::cout << "   [1]  Generate hash(es) for a password\n";
    std::cout << "   [2]  Run attack suite on a password\n";
    std::cout << "   [3]  Password strength / entropy report\n";
    std::cout << "   [4]  Hash comparison (avalanche effect demo)\n";
    std::cout << "   [0]  Exit\n";
    separator();
    std::cout << "  Choice: ";
    int c;
    std::cin >> c;
    std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
    return c;
}

static std::string askPassword(const std::string& prompt = "  Enter password: ") {
    std::string pw;
    std::cout << prompt;
    std::getline(std::cin, pw);
    return pw;
}

// ---- Feature 1: Hash generation -----------------------------------
static void featureHashGen() {
    std::cout << "\n";
    separator();
    std::cout << "  HASH GENERATION\n";
    separator();
    std::string pw = askPassword();
    if (pw.empty()) { std::cout << "  (empty input)\n"; return; }

    std::cout << "\n";
    std::cout << "  Input     : \"" << pw << "\"\n";
    std::cout << "  Length    : " << pw.size() << " characters\n\n";
    separator();
    std::cout << "  Algorithm | Hash digest\n";
    separator();
    std::cout << "  MD5       | " << HashUtils::md5(pw)    << "\n";
    std::cout << "  SHA-1     | " << HashUtils::sha1(pw)   << "\n";
    std::cout << "  SHA-256   | " << HashUtils::sha256(pw) << "\n";
    separator();
    std::cout << "\n";
    std::cout << "  NOTE: MD5 and SHA-1 are cryptographically broken.\n";
    std::cout << "        SHA-256 (or higher) is recommended today.\n";
}

// ---- Feature 2: Full attack suite ---------------------------------
static void featureAttackSuite() {
    std::cout << "\n";
    separator();
    std::cout << "  ATTACK SUITE\n";
    separator();

    std::string pw = askPassword("  Enter password to attack: ");
    if (pw.empty()) return;

    std::cout << "  Algorithm? [1] MD5  [2] SHA1  [3] SHA256 : ";
    int algoChoice;
    std::cin >> algoChoice;
    std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');

    std::string algo;
    switch (algoChoice) {
        case 2:  algo = "SHA1";   break;
        case 3:  algo = "SHA256"; break;
        default: algo = "MD5";    break;
    }

    std::string targetHash = HashUtils::hash(pw, algo);
    std::cout << "\n  Target hash (" << algo << "):\n  " << targetHash << "\n";

    std::cout << "\n  [1/3] Running dictionary attack...\n";
    auto r1 = Attacks::dictionaryAttack(targetHash, algo, "dictionary.txt");
    Attacks::printResult(r1, "Dictionary Attack", algo);

    std::cout << "\n  [2/3] Running rainbow table lookup...\n";
    auto r3 = Attacks::rainbowLookup(targetHash, algo);
    Attacks::printResult(r3, "Rainbow Table Lookup", algo);

    std::cout << "\n  [3/3] Max brute-force length? (1-6, recommend <=4): ";
    int bfLen;
    std::cin >> bfLen;
    std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
    bfLen = std::max(1, std::min(bfLen, 6));

    std::cout << "\n  Running brute-force (length 1.." << bfLen << ")...\n";
    auto r2 = Attacks::bruteForce(targetHash, algo, bfLen);
    Attacks::printResult(r2, "Brute-Force Attack", algo);

    std::cout << "\n";
    separator('=');
    std::cout << "  SUMMARY\n";
    separator('=');
    auto printLine = [&](const std::string& name, const Attacks::Result& r) {
        std::cout << "  " << std::left << std::setw(26) << name
                  << (r.cracked ? "CRACKED    " : "Not cracked")
                  << "  (" << std::fixed << std::setprecision(4)
                  << r.elapsedSeconds << "s, "
                  << r.attempts << " attempts)\n";
    };
    printLine("Dictionary Attack:", r1);
    printLine("Rainbow Table:",     r3);
    printLine("Brute-Force:",       r2);
    separator('=');
}

// ---- Feature 3: Entropy -------------------------------------------
static void featureEntropy() {
    std::cout << "\n";
    separator();
    std::cout << "  PASSWORD STRENGTH ANALYSIS\n";
    separator();
    std::string pw = askPassword();
    if (pw.empty()) return;
    Entropy::printReport(pw);
}

// ---- Feature 4: Hash comparison -----------------------------------
static void featureCompare() {
    std::cout << "\n";
    separator();
    std::cout << "  HASH COMPARISON  (Avalanche Effect Demo)\n";
    separator();
    std::cout << "  Even one character change flips ~50%% of all digest bits.\n\n";

    std::string pw1 = askPassword("  Enter first password : ");
    std::string pw2 = askPassword("  Enter second password: ");

    const std::vector<std::string> algos = {"MD5", "SHA1", "SHA256"};

    for (const auto& a : algos) {
        std::string h1 = HashUtils::hash(pw1, a);
        std::string h2 = HashUtils::hash(pw2, a);
        int diff = 0;
        size_t len = std::min(h1.size(), h2.size());
        for (size_t i = 0; i < len; ++i)
            if (h1[i] != h2[i]) ++diff;

        std::cout << "\n  [ " << a << " ]\n";
        std::cout << "  \"" << pw1 << "\"\n    -> " << h1 << "\n";
        std::cout << "  \"" << pw2 << "\"\n    -> " << h2 << "\n";
        std::cout << "  Different hex chars: " << diff << "/" << h1.size()
                  << "  (" << std::fixed << std::setprecision(1)
                  << (100.0 * diff / h1.size()) << "%)\n";
    }
    std::cout << "\n  Conclusion: a tiny input change produces a completely\n"
              << "  different digest -- this is the avalanche effect.\n";
}

// ---- Entry point --------------------------------------------------
int main() {
    banner();

    bool running = true;
    while (running) {
        switch (menu()) {
            case 1: featureHashGen();     break;
            case 2: featureAttackSuite(); break;
            case 3: featureEntropy();     break;
            case 4: featureCompare();     break;
            case 0: running = false;      break;
            default:
                std::cout << "  Invalid choice.\n";
        }
        if (running) {
            std::cout << "\n  Press Enter to continue...";
            std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
            std::cout << "\n";
        }
    }

    std::cout << "\n  Goodbye.\n\n";
    return 0;
}