# Dita

Dita is a lightweight Linux network monitor and packet analyzer written in C++17 and Qt 6 using `libpcap` and `PcapPlusPlus`. It captures live traffic with kernel-level BPF filtering, tracks stateful L4/L7 flows without hot-path heap churn, attributes bandwidth to local processes via `/proc`, and presents live traffic and resource telemetry in a tiling-friendly native desktop interface.

---

## Overview

- **Packet Capture (`DevHandler`, `Graph`)**
  - Uses `libpcap` via `PcapPlusPlus` with a 4 MiB ring buffer, `50 ms` dispatch timeout, and `2048`-byte snaplen.
  - Supports runtime kernel BPF filters (`tcp port 443`, `udp port 53`, etc.) validated with `pcap_compile` before applying.
  - Falls back cleanly from promiscuous to non-promiscuous capture when `CAP_NET_ADMIN` is not present.
  - Tracks per-protocol packet and byte rates with `std::atomic<uint64_t>` counters—no capture-thread locking on rate updates.

- **Protocol Inspection (`core/analyzer/`)**
  - Maintains a bounded (`8192`-entry) canonical 5-tuple flow table keyed by binary `IpAddressKey` / `FlowKey` hashes (`inet_ntop` runs only when building UI snapshots).
  - **TCP / UDP**: Full TCP state tracking (`SYN_SENT`, `SYN_RECV`, `ESTABLISHED`, `FIN_WAIT`, `CLOSED`, `RESET`), TTL eviction for closed/idle flows, and host-byte-order port decoding.
  - **TLS / SSL**: Extracts ClientHello SNI hostnames, TLS version (including TLS 1.3 `supported_versions`), and ServerHello cipher suites.
  - **DNS**: Parses query names/record types (`A`, `AAAA`, `CNAME`, `MX`, `TXT`, `PTR`, `SRV`), response codes, and resolved answers.
  - **HTTP**: Extracts request method, `Host`, URI path, and response status codes.
  - **SSH**: Extracts protocol/software banners (`SSH-2.0-...`) and deduplicates session connect/disconnect alerts.
  - **ICMP / ICMPv6 & ARP**: Decodes message types with sliding-window burst alerts and detects IP-to-MAC conflicts.

- **Per-Process Attribution (`core/nethogs/`, `ui/netutil_tab.cpp`)**
  - Resolves `/proc/<pid>/fd` socket inodes to PIDs and system users for live per-process send/receive throughput.

- **Interface & Controls (`ui/`, `mainwindow.cpp`)**
  - Designed for Linux Wayland/Hyprland tiling (`desktopFileName = "dita"`, `480x360` minimum size, persisted `QSplitter` panes, `Split` / `Flows` / `Processes` view modes).
  - Built-in **Dark** and **Light** themes (`--theme dark|light` or toolbar toggle, persisted via `QSettings`).
  - Interactive traffic rate chart (`Packets/s` or `Bandwidth`, `1m` / `5m` / `10m` windows, clickable protocol toggles, hover tooltips).
  - Numeric-sorted, selection-preserving flow and process tables with protocol filter chips, live search, and right-click IP/BPF actions.
  - Live telemetry bar reporting captured packets, `pcap_stats` kernel/interface drops, packet/byte rates, active flows, process CPU %, and RSS memory.

---

## Architecture

| Module | Role |
| --- | --- |
| `DevHandler` | Interface enumeration, capture configuration, BPF validation/filtering, `pcap_stats` |
| `Graph` | Lock-free atomic packet/byte counters and per-second rate sampling |
| `core/analyzer/` | Binary-key 5-tuple flow table, TCP state machine, DNS/TLS/HTTP/SSH/ICMP/ARP parsers |
| `core/metrics/` | `/proc/self/status` capability checks (`Capabilities`) and `/proc/self/stat[m]` CPU/RSS telemetry |
| `ui/` & `MainWindow` | Theme engine, `TrafficChartWidget`, `FlowTableModel`, `NetUtilTableModel`, alerts & interface tabs |
| `core/nethogs/` | Vendored NetHogs engine for `/proc` socket-to-PID attribution |

---

## Requirements

- Linux (`AF_PACKET` and `/proc`)
- CMake `>= 3.22` and a C++17 compiler (GCC / Clang)
- Qt 6 (`Core`, `Gui`, `Widgets`, `PrintSupport`, `Charts`, `Test`)
- `libpcap` and `PcapPlusPlus`
- `ncurses` (required by vendored `core/nethogs/src/`)

---

## Building & Testing

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

With `vcpkg`:

```bash
vcpkg install qt libpcap pcapplusplus ncurses
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_TOOLCHAIN_FILE="$VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake"
cmake --build build -j
```

---

## Capabilities & Usage

Dita does not require running as `root`. Grant Linux file capabilities once after building:

| Capability | Purpose | If Missing |
| --- | --- | --- |
| `cap_net_raw` | Open `AF_PACKET` capture sockets | Packet capture fails (exits with diagnostic report unless `--allow-no-capture`) |
| `cap_net_admin` | Enable promiscuous capture mode | Falls back to non-promiscuous mode |
| `cap_dac_read_search` | Read `/proc/<pid>/fd` across users | Process table limited to current UID |
| `cap_sys_ptrace` | Inspect socket inodes across users | Process table limited to current UID |

```bash
sudo setcap cap_net_raw,cap_net_admin,cap_dac_read_search,cap_sys_ptrace+ep build/Dita
./build/Dita --check-caps
./build/Dita
```

> File capabilities are cleared when the binary is rebuilt, overwritten, or moved. Re-run `setcap` after rebuilding.

For capture-only access via group membership (no cross-user process attribution, requires re-login):

```bash
sudo usermod -aG pcap "$USER"
```

### CLI Options

```text
-i, --interface <name>   Network interface to capture on
-f, --bpf <expr>         Initial BPF capture filter expression
    --no-promisc         Disable promiscuous mode on the capture device
    --theme <mode>       Color theme: dark or light
    --check-caps         Print per-capability status and exit
    --allow-no-capture   Launch UI in read-only mode without cap_net_raw
-h, --help               Show command-line help
-v, --version            Show version
```

### Keyboard Shortcuts

| Shortcut | Action |
| --- | --- |
| `/` or `Ctrl+F` | Focus flow search |
| `Ctrl+L` | Focus BPF filter input |
| `Space` or `Ctrl+P` | Pause / Resume capture |
| `Ctrl+R` | Reset counters, flows, and chart |
| `Ctrl+1` / `Ctrl+2` / `Ctrl+3` | Switch `Split` / `Flows` / `Processes` view |
| `Esc` | Clear search focus |
| `Ctrl+Q` | Quit |

---

## Benchmark

Offline mixed-traffic benchmark (`./build/dita_bench`, Release build on Linux x86_64, `200,000` synthetic TCP + DNS packets processed through `Graph` + `Analyzer`):

```text
Packets processed : 200000
Elapsed           : 0.0657689 s
Throughput        : 3040.95 kpps (2745.98 Mbps)
Per-packet cost   : 328.844 ns/pkt
Active flows      : 88
RSS memory        : 10.8164 MB
```

---

## License & Acknowledgments

Licensed under the **GNU General Public License v3.0** ([LICENSE](LICENSE)).

- [PcapPlusPlus](https://pcapplusplus.github.io/)
- [NetHogs](https://github.com/raboof/nethogs)
