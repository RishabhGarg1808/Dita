#include "ProcessMetrics.h"

#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include <unistd.h>

bool ProcessMetrics::readCpuTicks(uint64_t& ticksOut) {
    std::ifstream in("/proc/self/stat");
    if (!in.is_open()) {
        return false;
    }
    std::string line;
    if (!std::getline(in, line)) {
        return false;
    }
    // Field 2 (comm) may contain spaces and is enclosed in parentheses.
    const size_t rparen = line.rfind(')');
    if (rparen == std::string::npos || rparen + 2 >= line.size()) {
        return false;
    }
    std::istringstream iss(line.substr(rparen + 2));
    std::string token;
    // After ')', field 3 is state (index 0 here). utime is field 14 (index 11),
    // stime is field 15 (index 12).
    uint64_t utime = 0;
    uint64_t stime = 0;
    for (int i = 0; i <= 12; ++i) {
        if (!(iss >> token)) {
            return false;
        }
        if (i == 11) {
            utime = std::strtoull(token.c_str(), nullptr, 10);
        } else if (i == 12) {
            stime = std::strtoull(token.c_str(), nullptr, 10);
        }
    }
    ticksOut = utime + stime;
    return true;
}

double ProcessMetrics::readRssMb() {
    std::ifstream in("/proc/self/statm");
    if (!in.is_open()) {
        return 0.0;
    }
    uint64_t totalPages = 0;
    uint64_t rssPages = 0;
    if (!(in >> totalPages >> rssPages)) {
        return 0.0;
    }
    const long pageSize = sysconf(_SC_PAGESIZE);
    if (pageSize <= 0) {
        return 0.0;
    }
    return static_cast<double>(rssPages) * static_cast<double>(pageSize) / (1024.0 * 1024.0);
}

ProcessResourceSample ProcessMetrics::sample() {
    ProcessResourceSample out;
    out.rssMb = readRssMb();

    uint64_t nowTicks = 0;
    const auto nowWall = std::chrono::steady_clock::now();
    if (!readCpuTicks(nowTicks)) {
        return out;
    }

    if (!hasBaseline_) {
        hasBaseline_ = true;
        lastCpuTicks_ = nowTicks;
        lastWall_ = nowWall;
        return out;
    }

    const double wallSec = std::chrono::duration<double>(nowWall - lastWall_).count();
    const long clkTck = sysconf(_SC_CLK_TCK);
    if (wallSec > 0.0 && clkTck > 0 && nowTicks >= lastCpuTicks_) {
        const double cpuSec = static_cast<double>(nowTicks - lastCpuTicks_) /
                              static_cast<double>(clkTck);
        out.cpuPercent = (cpuSec / wallSec) * 100.0;
    }

    lastCpuTicks_ = nowTicks;
    lastWall_ = nowWall;
    return out;
}
