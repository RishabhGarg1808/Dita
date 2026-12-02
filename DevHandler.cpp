#include "DevHandler.h"

#include <iostream>

DevHandler::DevHandler(Graph* graph) : graph_(graph) {
    pcap_if_t* alldevsp = nullptr;
    char errbuf[PCAP_ERRBUF_SIZE] = {};
    const int ret = pcap_findalldevs(&alldevsp, errbuf);
    if (ret != 0) {
        lastError_ = errbuf[0] != '\0' ? std::string(errbuf) : "pcap_findalldevs failed";
        std::cerr << "DevHandler: " << lastError_ << std::endl;
        return;
    }

    for (pcap_if_t* temp = alldevsp; temp != nullptr; temp = temp->next) {
        if (temp->name != nullptr) {
            dev_list_.emplace_back(temp->name);
        }
    }
    pcap_freealldevs(alldevsp);
}

DevHandler::~DevHandler() {
    stop_capture();
}

void DevHandler::onPacketArrivesCallback(pcpp::RawPacket* packet,
                                         pcpp::PcapLiveDevice* dev,
                                         void* cookie) {
    auto* graph = static_cast<Graph*>(cookie);
    if (graph != nullptr) {
        graph->onPacketArrives(packet, dev, cookie);
    }
}

bool DevHandler::selectDeviceByIndex(int zeroBasedIndex) {
    if (dev_list_.empty()) {
        lastError_ = "No network interfaces available";
        return false;
    }
    if (zeroBasedIndex < 0 || static_cast<size_t>(zeroBasedIndex) >= dev_list_.size()) {
        lastError_ = "Selected interface index out of range";
        return false;
    }
    dev_name_ = dev_list_[static_cast<size_t>(zeroBasedIndex)];
    dev_ = pcpp::PcapLiveDeviceList::getInstance().getDeviceByName(dev_name_);
    if (dev_ == nullptr) {
        lastError_ = "Interface not found in PcapPlusPlus device list: " + dev_name_;
        return false;
    }
    lastError_.clear();
    return true;
}

bool DevHandler::selectDeviceByName(const std::string& name) {
    for (size_t i = 0; i < dev_list_.size(); ++i) {
        if (dev_list_[i] == name) {
            return selectDeviceByIndex(static_cast<int>(i));
        }
    }
    lastError_ = "Unknown network interface: " + name;
    return false;
}

bool DevHandler::select_dev(int oneBasedIndex) {
    return selectDeviceByIndex(oneBasedIndex - 1);
}

bool DevHandler::start_capture(std::string* errorOut) {
    if (capturing_) {
        return true;
    }
    if (dev_ == nullptr && !dev_name_.empty()) {
        dev_ = pcpp::PcapLiveDeviceList::getInstance().getDeviceByName(dev_name_);
    }
    if (dev_ == nullptr) {
        lastError_ = "Cannot find network interface";
        if (errorOut != nullptr) {
            *errorOut = lastError_;
        }
        return false;
    }

    fellBackToNonPromiscuous_ = false;
    if (!dev_->isOpened()) {
        bool opened = false;
        if (promiscuous_) {
            pcpp::PcapLiveDevice::DeviceConfiguration promiscCfg(
                pcpp::PcapLiveDevice::Promiscuous,
                kDefaultBufferTimeoutMs,
                kDefaultBufferSizeBytes,
                pcpp::PcapLiveDevice::PCPP_INOUT,
                kDefaultSnaplen);
            opened = dev_->open(promiscCfg);
        }

        if (!opened) {
            // Fall back to non-promiscuous mode when CAP_NET_ADMIN is unavailable or disabled.
            pcpp::PcapLiveDevice::DeviceConfiguration normalCfg(
                pcpp::PcapLiveDevice::Normal,
                kDefaultBufferTimeoutMs,
                kDefaultBufferSizeBytes,
                pcpp::PcapLiveDevice::PCPP_INOUT,
                kDefaultSnaplen);
            opened = dev_->open(normalCfg);
            if (opened && promiscuous_) {
                fellBackToNonPromiscuous_ = true;
            }
        }

        if (!opened) {
            lastError_ = "Cannot open " + dev_name_ +
                         " (missing cap_net_raw / pcap capture permission)";
            if (errorOut != nullptr) {
                *errorOut = lastError_;
            }
            return false;
        }
    }

    if (!bpfFilter_.empty()) {
        if (!dev_->setFilter(bpfFilter_)) {
            lastError_ = "Invalid BPF filter: " + bpfFilter_;
            if (errorOut != nullptr) {
                *errorOut = lastError_;
            }
            dev_->close();
            return false;
        }
    } else {
        dev_->clearFilter();
    }

    if (!dev_->startCapture(&DevHandler::onPacketArrivesCallback, graph_)) {
        lastError_ = "Failed to start capture on " + dev_name_;
        if (errorOut != nullptr) {
            *errorOut = lastError_;
        }
        dev_->close();
        return false;
    }

    capturing_ = true;
    lastError_.clear();
    return true;
}

void DevHandler::stop_capture() {
    if (dev_ != nullptr && dev_->isOpened()) {
        if (capturing_) {
            dev_->stopCapture();
        }
        dev_->close();
    }
    capturing_ = false;
}

bool DevHandler::isCapturing() const {
    return capturing_;
}

bool DevHandler::validateBpfSyntax(const std::string& filter, std::string& errorOut) {
    if (filter.empty()) {
        errorOut.clear();
        return true;
    }
    pcap_t* dead = pcap_open_dead(DLT_EN10MB, kDefaultSnaplen);
    if (dead == nullptr) {
        errorOut = "Failed to initialize BPF compiler";
        return false;
    }
    struct bpf_program prog{};
    const int rc = pcap_compile(dead, &prog, filter.c_str(), 1, PCAP_NETMASK_UNKNOWN);
    if (rc != 0) {
        const char* msg = pcap_geterr(dead);
        errorOut = (msg != nullptr && msg[0] != '\0')
                       ? std::string("BPF syntax error: ") + msg
                       : "Invalid BPF filter expression";
        pcap_close(dead);
        return false;
    }
    pcap_freecode(&prog);
    pcap_close(dead);
    errorOut.clear();
    return true;
}

bool DevHandler::setBpfFilter(const std::string& filter, std::string& errorOut) {
    if (!validateBpfSyntax(filter, errorOut)) {
        return false;
    }
    if (dev_ != nullptr && dev_->isOpened()) {
        if (filter.empty()) {
            if (!dev_->clearFilter()) {
                errorOut = "Failed to clear BPF filter";
                return false;
            }
        } else if (!dev_->setFilter(filter)) {
            errorOut = "Failed to apply BPF filter on " + dev_name_;
            return false;
        }
    }
    bpfFilter_ = filter;
    errorOut.clear();
    return true;
}

CaptureStatsSnapshot DevHandler::getCaptureStats() const {
    CaptureStatsSnapshot snap;
    if (dev_ != nullptr && dev_->isOpened()) {
        pcpp::PcapStats stats;
        dev_->getStatistics(stats);
        snap.packetsRecv = stats.packetsRecv;
        snap.packetsDrop = stats.packetsDrop;
        snap.packetsDropByInterface = stats.packetsDropByInterface;
    }
    return snap;
}

std::vector<std::string> DevHandler::get_dev_list() const {
    return dev_list_;
}
