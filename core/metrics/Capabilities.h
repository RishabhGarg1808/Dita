#ifndef DITA_CAPABILITIES_H
#define DITA_CAPABILITIES_H

#include <cstdint>
#include <string>
#include <vector>

struct CapabilityStatus {
    bool isRoot = false;
    bool rawSocketOk = false;
    int rawSocketErrno = 0;
    bool capNetRaw = false;
    bool capNetAdmin = false;
    bool capDacReadSearch = false;
    bool capSysPtrace = false;

    bool hasCaptureAccess() const { return isRoot || rawSocketOk || capNetRaw; }
    bool hasFullProcessInspection() const {
        return isRoot || (capDacReadSearch && capSysPtrace);
    }
    bool hasAllCapabilities() const {
        return isRoot || (capNetRaw && capNetAdmin && capDacReadSearch && capSysPtrace);
    }
};

namespace DitaCaps {

bool parseCapEffFromProcStatus(const std::string& statusText, uint64_t& capEffOut);
CapabilityStatus evaluateCapabilities(uint64_t capEff,
                                      bool isRoot,
                                      bool rawSocketOk,
                                      int rawSocketErrno);
CapabilityStatus queryProcessCapabilities();

std::vector<std::string> missingFlags(const CapabilityStatus& status);
std::vector<std::string> missingProcessFlags(const CapabilityStatus& status);
std::string formatCapabilityReport(const CapabilityStatus& status,
                                   const std::string& binaryPath);

} // namespace DitaCaps

#endif // DITA_CAPABILITIES_H
