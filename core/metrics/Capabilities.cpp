#include "core/metrics/Capabilities.h"

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <linux/capability.h>
#include <net/ethernet.h>
#include <netinet/in.h>
#include <sstream>
#include <sys/socket.h>
#include <unistd.h>

namespace DitaCaps {

namespace {

bool hasCapBit(uint64_t capEff, int capBit) {
    if (capBit < 0 || capBit >= 64) {
        return false;
    }
    return (capEff & (uint64_t{1} << capBit)) != 0;
}

std::string joinComma(const std::vector<std::string>& items) {
    std::string out;
    for (size_t i = 0; i < items.size(); ++i) {
        if (i > 0) {
            out += ", ";
        }
        out += items[i];
    }
    return out;
}

} // namespace

bool parseCapEffFromProcStatus(const std::string& statusText, uint64_t& capEffOut) {
    std::istringstream iss(statusText);
    std::string line;
    while (std::getline(iss, line)) {
        constexpr const char* kPrefix = "CapEff:";
        if (line.rfind(kPrefix, 0) == 0) {
            const char* hexStr = line.c_str() + std::strlen(kPrefix);
            char* endPtr = nullptr;
            errno = 0;
            const unsigned long long val = std::strtoull(hexStr, &endPtr, 16);
            if (errno == 0 && endPtr != hexStr) {
                capEffOut = static_cast<uint64_t>(val);
                return true;
            }
            return false;
        }
    }
    return false;
}

CapabilityStatus evaluateCapabilities(uint64_t capEff,
                                      bool isRoot,
                                      bool rawSocketOk,
                                      int rawSocketErrno) {
    CapabilityStatus st;
    st.isRoot = isRoot;
    st.rawSocketOk = rawSocketOk;
    st.rawSocketErrno = rawSocketErrno;
    if (isRoot) {
        st.capNetRaw = true;
        st.capNetAdmin = true;
        st.capDacReadSearch = true;
        st.capSysPtrace = true;
        return st;
    }
    st.capNetRaw = hasCapBit(capEff, CAP_NET_RAW);
    st.capNetAdmin = hasCapBit(capEff, CAP_NET_ADMIN);
    st.capDacReadSearch = hasCapBit(capEff, CAP_DAC_READ_SEARCH);
    st.capSysPtrace = hasCapBit(capEff, CAP_SYS_PTRACE);
    return st;
}

CapabilityStatus queryProcessCapabilities() {
    const bool isRoot = (geteuid() == 0);

    int savedErrno = 0;
    bool rawOk = false;
    const int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd >= 0) {
        rawOk = true;
        ::close(fd);
    } else {
        savedErrno = errno;
    }

    uint64_t capEff = 0;
    std::ifstream in("/proc/self/status");
    if (in.is_open()) {
        std::ostringstream ss;
        ss << in.rdbuf();
        parseCapEffFromProcStatus(ss.str(), capEff);
    }

    return evaluateCapabilities(capEff, isRoot, rawOk, savedErrno);
}

std::vector<std::string> missingFlags(const CapabilityStatus& status) {
    std::vector<std::string> missing;
    if (status.isRoot) {
        return missing;
    }
    if (!status.capNetRaw && !status.rawSocketOk) {
        missing.emplace_back("cap_net_raw");
    }
    if (!status.capNetAdmin) {
        missing.emplace_back("cap_net_admin");
    }
    if (!status.capDacReadSearch) {
        missing.emplace_back("cap_dac_read_search");
    }
    if (!status.capSysPtrace) {
        missing.emplace_back("cap_sys_ptrace");
    }
    return missing;
}

std::vector<std::string> missingProcessFlags(const CapabilityStatus& status) {
    std::vector<std::string> missing;
    if (status.isRoot) {
        return missing;
    }
    if (!status.capDacReadSearch) {
        missing.emplace_back("cap_dac_read_search");
    }
    if (!status.capSysPtrace) {
        missing.emplace_back("cap_sys_ptrace");
    }
    return missing;
}

std::string formatCapabilityReport(const CapabilityStatus& status,
                                   const std::string& binaryPath) {
    const std::string bin = binaryPath.empty() ? "<path-to-dita>" : binaryPath;
    std::ostringstream out;

    if (!status.hasCaptureAccess()) {
        out << "Missing required packet-capture capability: cap_net_raw";
        if (status.rawSocketErrno != 0) {
            out << " (AF_PACKET SOCK_RAW failed: " << std::strerror(status.rawSocketErrno) << ")";
        }
        out << "\n";
    }

    const std::vector<std::string> missing = missingFlags(status);
    if (!missing.empty()) {
        out << "\nCapability status:\n";
        out << "  " << (status.hasCaptureAccess() ? "[OK]      " : "[MISSING] ")
            << "cap_net_raw          - open AF_PACKET sockets for live capture\n";
        out << "  " << (status.capNetAdmin ? "[OK]      " : "[MISSING] ")
            << "cap_net_admin        - enable promiscuous capture mode\n";
        out << "  " << (status.capDacReadSearch ? "[OK]      " : "[MISSING] ")
            << "cap_dac_read_search  - inspect /proc/<pid>/fd across all users\n";
        out << "  " << (status.capSysPtrace ? "[OK]      " : "[MISSING] ")
            << "cap_sys_ptrace       - map remote-user socket inodes to PIDs\n";

        out << "\nMissing flags: " << joinComma(missing) << "\n"
            << "Grant all required capabilities once with:\n"
            << "  sudo setcap cap_net_raw,cap_net_admin,cap_dac_read_search,cap_sys_ptrace+ep "
            << bin << "\n";
    }

    return out.str();
}

} // namespace DitaCaps
