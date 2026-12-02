#ifndef DITA_PROCESS_METRICS_H
#define DITA_PROCESS_METRICS_H

#include <chrono>
#include <cstdint>

struct ProcessResourceSample {
    double cpuPercent = 0.0;
    double rssMb = 0.0;
};

class ProcessMetrics {
public:
    ProcessMetrics() = default;
    ProcessResourceSample sample();

private:
    bool hasBaseline_ = false;
    uint64_t lastCpuTicks_ = 0;
    std::chrono::steady_clock::time_point lastWall_{};

    static bool readCpuTicks(uint64_t& ticksOut);
    static double readRssMb();
};

#endif // DITA_PROCESS_METRICS_H
