#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

struct PatternByte {
  uint8_t value;
  bool wildcard;
};

uint16_t readU16LE(const std::vector<uint8_t>& buf, size_t off) {
  return static_cast<uint16_t>(buf[off]) |
         (static_cast<uint16_t>(buf[off + 1]) << 8);
}

uint16_t readU16BE(const std::vector<uint8_t>& buf, size_t off) {
  return (static_cast<uint16_t>(buf[off]) << 8) |
         static_cast<uint16_t>(buf[off + 1]);
}

uint32_t readU32LE(const std::vector<uint8_t>& buf, size_t off) {
  return static_cast<uint32_t>(buf[off]) |
         (static_cast<uint32_t>(buf[off + 1]) << 8) |
         (static_cast<uint32_t>(buf[off + 2]) << 16) |
         (static_cast<uint32_t>(buf[off + 3]) << 24);
}

uint32_t readU32BE(const std::vector<uint8_t>& buf, size_t off) {
  return (static_cast<uint32_t>(buf[off]) << 24) |
         (static_cast<uint32_t>(buf[off + 1]) << 16) |
         (static_cast<uint32_t>(buf[off + 2]) << 8) |
         static_cast<uint32_t>(buf[off + 3]);
}

uint64_t readU64LE(const std::vector<uint8_t>& buf, size_t off) {
  uint64_t v = 0;
  for (size_t i = 0; i < 8; ++i) {
    v |= static_cast<uint64_t>(buf[off + i]) << (i * 8);
  }
  return v;
}

uint64_t readU64BE(const std::vector<uint8_t>& buf, size_t off) {
  uint64_t v = 0;
  for (size_t i = 0; i < 8; ++i) {
    v = (v << 8) | static_cast<uint64_t>(buf[off + i]);
  }
  return v;
}

bool loadFile(const std::string& filePath, std::vector<uint8_t>& out) {
  std::ifstream ifs(filePath, std::ios::binary | std::ios::ate);
  if (!ifs) {
    std::cerr << "error: cannot open file: " << filePath << "\n";
    return false;
  }
  std::streamsize sz = ifs.tellg();
  if (sz < 0) {
    std::cerr << "error: failed to read file size: " << filePath << "\n";
    return false;
  }
  ifs.seekg(0, std::ios::beg);
  out.resize(static_cast<size_t>(sz));
  if (sz > 0 && !ifs.read(reinterpret_cast<char*>(out.data()), sz)) {
    std::cerr << "error: failed to read file bytes: " << filePath << "\n";
    return false;
  }
  return true;
}

bool parseSizeArg(const std::string& raw, size_t& out) {
  try {
    size_t idx = 0;
    unsigned long long val = std::stoull(raw, &idx, 0);
    if (idx != raw.size()) return false;
    out = static_cast<size_t>(val);
    return true;
  } catch (...) {
    return false;
  }
}

double shannonEntropy(const std::vector<uint8_t>& buf) {
  if (buf.empty()) return 0.0;
  std::array<size_t, 256> freq{};
  for (uint8_t b : buf) {
    freq[b] += 1;
  }
  double entropy = 0.0;
  double total = static_cast<double>(buf.size());
  for (size_t count : freq) {
    if (count == 0) continue;
    double p = static_cast<double>(count) / total;
    entropy -= p * std::log2(p);
  }
  return entropy;
}

std::string elfMachineName(uint16_t machine) {
  switch (machine) {
    case 0x03: return "x86";
    case 0x28: return "ARM";
    case 0x3E: return "x86_64";
    case 0xB7: return "AArch64";
    case 0xF3: return "RISC-V";
    default: {
      std::ostringstream oss;
      oss << "0x" << std::hex << machine;
      return oss.str();
    }
  }
}

std::string peMachineName(uint16_t machine) {
  switch (machine) {
    case 0x014C: return "x86";
    case 0x8664: return "x86_64";
    case 0x01C4: return "ARM";
    case 0xAA64: return "ARM64";
    default: {
      std::ostringstream oss;
      oss << "0x" << std::hex << machine;
      return oss.str();
    }
  }
}

int cmdInfo(const std::string& filePath) {
  std::vector<uint8_t> buf;
  if (!loadFile(filePath, buf)) return 1;

  double entropy = shannonEntropy(buf);
  std::cout << "file     : " << filePath << "\n";
  std::cout << "size     : " << buf.size() << " bytes\n";
  std::cout << "entropy  : " << std::fixed << std::setprecision(4) << entropy << " bits/byte\n";

  if (buf.size() >= 64 && buf[0] == 0x7F && buf[1] == 'E' && buf[2] == 'L' && buf[3] == 'F') {
    bool is64 = buf[4] == 2;
    bool isLE = buf[5] == 1;
    uint16_t machine = isLE ? readU16LE(buf, 18) : readU16BE(buf, 18);
    uint64_t entry = 0;
    uint16_t phnum = 0;
    uint16_t shnum = 0;

    if (is64) {
      entry = isLE ? readU64LE(buf, 24) : readU64BE(buf, 24);
      phnum = isLE ? readU16LE(buf, 56) : readU16BE(buf, 56);
      shnum = isLE ? readU16LE(buf, 60) : readU16BE(buf, 60);
    } else if (buf.size() >= 52) {
      entry = isLE ? readU32LE(buf, 24) : readU32BE(buf, 24);
      phnum = isLE ? readU16LE(buf, 44) : readU16BE(buf, 44);
      shnum = isLE ? readU16LE(buf, 48) : readU16BE(buf, 48);
    }

    std::cout << "format   : " << (is64 ? "ELF64" : "ELF32") << " (" << (isLE ? "LE" : "BE") << ")\n";
    std::cout << "machine  : " << elfMachineName(machine) << "\n";
    std::cout << "entry    : 0x" << std::hex << entry << std::dec << "\n";
    std::cout << "headers  : " << phnum << " program, " << shnum << " sections\n";
    return 0;
  }

  if (buf.size() >= 64 && buf[0] == 'M' && buf[1] == 'Z') {
    uint32_t peOff = readU32LE(buf, 60);
    if (peOff + 24 <= buf.size() &&
        buf[peOff] == 'P' && buf[peOff + 1] == 'E' &&
        buf[peOff + 2] == 0 && buf[peOff + 3] == 0) {
      uint16_t machine = readU16LE(buf, peOff + 4);
      uint16_t numSections = readU16LE(buf, peOff + 6);
      uint16_t optSize = readU16LE(buf, peOff + 20);
      size_t optOff = peOff + 24;
      std::string peType = "PE";
      uint32_t entryRva = 0;

      if (optOff + 20 <= buf.size()) {
        uint16_t optMagic = readU16LE(buf, optOff);
        if (optMagic == 0x20B) peType = "PE32+";
        else if (optMagic == 0x10B) peType = "PE32";
        entryRva = readU32LE(buf, optOff + 16);
      }

      std::cout << "format   : " << peType << "\n";
      std::cout << "machine  : " << peMachineName(machine) << "\n";
      std::cout << "entry    : 0x" << std::hex << entryRva << std::dec << " (RVA)\n";
      std::cout << "sections : " << numSections << "\n";

      size_t secOff = optOff + optSize;
      for (uint16_t i = 0; i < numSections && secOff + 40 <= buf.size(); ++i, secOff += 40) {
        std::string name;
        for (size_t j = 0; j < 8 && buf[secOff + j] != 0; ++j) {
          char c = static_cast<char>(buf[secOff + j]);
          name.push_back(std::isprint(static_cast<unsigned char>(c)) ? c : '.');
        }
        uint32_t vsize = readU32LE(buf, secOff + 8);
        uint32_t rawOff = readU32LE(buf, secOff + 20);
        std::cout << "  [" << std::setw(2) << i << "] "
                  << std::left << std::setw(10) << name << std::right
                  << " raw=0x" << std::hex << std::setw(8) << std::setfill('0') << rawOff
                  << " vsize=0x" << std::setw(8) << vsize
                  << std::dec << std::setfill(' ') << "\n";
      }
      return 0;
    }
  }

  if (buf.size() >= 4) {
    uint32_t magic = readU32BE(buf, 0);
    if (magic == 0xFEEDFACE || magic == 0xFEEDFACF ||
        magic == 0xCEFAEDFE || magic == 0xCFFAEDFE ||
        magic == 0xCAFEBABE) {
      std::cout << "format   : Mach-O\n";
      return 0;
    }
  }

  std::cout << "format   : RAW\n";
  return 0;
}

int cmdHex(const std::string& filePath, size_t offset, size_t length) {
  std::vector<uint8_t> buf;
  if (!loadFile(filePath, buf)) return 1;
  if (offset >= buf.size()) {
    std::cerr << "error: offset exceeds file size\n";
    return 1;
  }

  size_t end = std::min(buf.size(), offset + length);
  for (size_t row = offset; row < end; row += 16) {
    std::cout << std::hex << std::setw(8) << std::setfill('0') << row << ": ";
    for (size_t i = 0; i < 16; ++i) {
      if (row + i < end) {
        std::cout << std::setw(2) << static_cast<unsigned int>(buf[row + i]);
      } else {
        std::cout << "  ";
      }
      if (i % 2 == 1) std::cout << ' ';
    }
    std::cout << ' ';
    for (size_t i = 0; i < 16 && row + i < end; ++i) {
      uint8_t b = buf[row + i];
      std::cout << (b >= 0x20 && b <= 0x7E ? static_cast<char>(b) : '.');
    }
    std::cout << std::dec << std::setfill(' ') << "\n";
  }
  return 0;
}

bool parsePattern(const std::string& patternStr, std::vector<PatternByte>& out) {
  std::istringstream iss(patternStr);
  std::string tok;
  while (iss >> tok) {
    if (tok == "?" || tok == "??") {
      out.push_back({0, true});
      continue;
    }
    if (tok.size() != 2 ||
        !std::isxdigit(static_cast<unsigned char>(tok[0])) ||
        !std::isxdigit(static_cast<unsigned char>(tok[1]))) {
      return false;
    }
    uint8_t val = static_cast<uint8_t>(std::stoul(tok, nullptr, 16));
    out.push_back({val, false});
  }
  return !out.empty();
}

int cmdScan(const std::string& filePath, const std::string& patternStr) {
  std::vector<PatternByte> pattern;
  if (!parsePattern(patternStr, pattern)) {
    std::cerr << "error: invalid hex pattern (example: \"48 8B ?? ?? 89 45\")\n";
    return 1;
  }

  std::vector<uint8_t> buf;
  if (!loadFile(filePath, buf)) return 1;
  if (pattern.size() > buf.size()) {
    std::cout << "0 matches\n";
    return 0;
  }

  size_t matches = 0;
  size_t limit = buf.size() - pattern.size();
  for (size_t i = 0; i <= limit; ++i) {
    bool ok = true;
    for (size_t j = 0; j < pattern.size(); ++j) {
      if (!pattern[j].wildcard && buf[i + j] != pattern[j].value) {
        ok = false;
        break;
      }
    }
    if (!ok) continue;

    ++matches;
    std::cout << "0x" << std::hex << std::setw(8) << std::setfill('0') << i << "  ";
    size_t preview = std::min(pattern.size(), static_cast<size_t>(16));
    for (size_t j = 0; j < preview; ++j) {
      std::cout << std::setw(2) << static_cast<unsigned int>(buf[i + j]);
      if (j + 1 < preview) std::cout << ' ';
    }
    std::cout << std::dec << std::setfill(' ') << "\n";
  }

  std::cout << matches << (matches == 1 ? " match\n" : " matches\n");
  return 0;
}

int cmdStrings(const std::string& filePath, size_t minLen) {
  std::vector<uint8_t> buf;
  if (!loadFile(filePath, buf)) return 1;

  std::string current;
  size_t startOff = 0;
  for (size_t i = 0; i < buf.size(); ++i) {
    uint8_t b = buf[i];
    if (b >= 0x20 && b <= 0x7E) {
      if (current.empty()) startOff = i;
      current.push_back(static_cast<char>(b));
    } else {
      if (current.size() >= minLen) {
        std::cout << "0x" << std::hex << std::setw(8) << std::setfill('0')
                  << startOff << std::dec << std::setfill(' ') << "  " << current << "\n";
      }
      current.clear();
    }
  }
  if (current.size() >= minLen) {
    std::cout << "0x" << std::hex << std::setw(8) << std::setfill('0')
              << startOff << std::dec << std::setfill(' ') << "  " << current << "\n";
  }
  return 0;
}

void printUsage() {
  std::cout
      << "usage:\n"
      << "  binpeek info <file>\n"
      << "  binpeek hex <file> [--offset N] [--length N]\n"
      << "  binpeek scan <file> \"<ida pattern>\"\n"
      << "  binpeek strings <file> [--min N]\n";
}

}

int main(int argc, char** argv) {
  if (argc < 3) {
    printUsage();
    return 1;
  }

  std::string cmd = argv[1];
  std::string filePath = argv[2];

  if (cmd == "info") {
    return cmdInfo(filePath);
  }

  if (cmd == "hex") {
    size_t offset = 0;
    size_t length = 256;
    for (int i = 3; i < argc; ++i) {
      std::string flag = argv[i];
      if (flag == "--offset" && i + 1 < argc) {
        if (!parseSizeArg(argv[++i], offset)) {
          std::cerr << "error: invalid --offset value\n";
          return 1;
        }
      } else if (flag == "--length" && i + 1 < argc) {
        if (!parseSizeArg(argv[++i], length)) {
          std::cerr << "error: invalid --length value\n";
          return 1;
        }
      } else {
        std::cerr << "error: unknown flag: " << flag << "\n";
        return 1;
      }
    }
    return cmdHex(filePath, offset, length);
  }

  if (cmd == "scan") {
    if (argc < 4) {
      std::cerr << "error: missing pattern argument\n";
      return 1;
    }
    return cmdScan(filePath, argv[3]);
  }

  if (cmd == "strings") {
    size_t minLen = 4;
    for (int i = 3; i < argc; ++i) {
      std::string flag = argv[i];
      if (flag == "--min" && i + 1 < argc) {
        if (!parseSizeArg(argv[++i], minLen) || minLen == 0) {
          std::cerr << "error: invalid --min value\n";
          return 1;
        }
      } else {
        std::cerr << "error: unknown flag: " << flag << "\n";
        return 1;
      }
    }
    return cmdStrings(filePath, minLen);
  }

  printUsage();
  return 1;
}
