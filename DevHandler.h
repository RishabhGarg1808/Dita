#ifndef DITA_DEVHANDLER_H
#define DITA_DEVHANDLER_H

#include <cstdint>
#include <string>
#include <vector>

#include "Graph/Graph.h"
#include "pcap.h"
#include "pcapplusplus/PcapLiveDeviceList.h"

struct CaptureStatsSnapshot {
    uint64_t packetsRecv = 0;
    uint64_t packetsDrop = 0;
    uint64_t packetsDropByInterface = 0;
};

class DevHandler {
public:
    static constexpr int kDefaultSnaplen = 2048;
    static constexpr int kDefaultBufferSizeBytes = 4 * 1024 * 1024;
    static constexpr int kDefaultBufferTimeoutMs = 50;

    explicit DevHandler(Graph* graph = nullptr);
    ~DevHandler();

    std::vector<std::string> get_dev_list() const;
    bool select_dev(int oneBasedIndex);
    bool selectDeviceByIndex(int zeroBasedIndex);
    bool selectDeviceByName(const std::string& name);

    void setPromiscuous(bool enabled) { promiscuous_ = enabled; }
    bool isPromiscuous() const { return promiscuous_; }
    bool fellBackToNonPromiscuous() const { return fellBackToNonPromiscuous_; }

    bool start_capture(std::string* errorOut = nullptr);
    void stop_capture();
    bool isCapturing() const;

    static bool validateBpfSyntax(const std::string& filter, std::string& errorOut);
    bool setBpfFilter(const std::string& filter, std::string& errorOut);
    std::string bpfFilter() const { return bpfFilter_; }
    const std::string& selectedDeviceName() const { return dev_name_; }

    CaptureStatsSnapshot getCaptureStats() const;
    pcpp::PcapLiveDevice* getDev() const { return dev_; }
    const std::string& lastError() const { return lastError_; }

private:
    static void onPacketArrivesCallback(pcpp::RawPacket* packet,
                                        pcpp::PcapLiveDevice* dev,
                                        void* cookie);

    std::string dev_name_;
    std::vector<std::string> dev_list_;
    pcpp::PcapLiveDevice* dev_ = nullptr;
    Graph* graph_ = nullptr;
    std::string bpfFilter_;
    std::string lastError_;
    bool promiscuous_ = true;
    bool fellBackToNonPromiscuous_ = false;
    bool capturing_ = false;
};

#endif // DITA_DEVHANDLER_H
