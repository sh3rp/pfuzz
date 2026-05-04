# pfuzz

Raw socket packet fuzzer — craft and send packets at every layer without pcap.

## Build

```bash
go build -o pfuzz ./cmd/pfuzz
```

Requires root (raw sockets).

## Usage

```
pfuzz --dump -type <tcp|udp|icmp|arp|ethernet> [flags]
```

`--dump` shows the raw hex packet without sending. Drop it to actually transmit.

### Packet types

| Type   | Key flags                              |
|--------|----------------------------------------|
| tcp    | `--tcp-dport` `--tcp-flags syn|ack|fin|rst|psh|urg` |
| udp    | `--udp-dport` `--udp-payload <hex>`    |
| icmp   | `--icmp-type` `--icmp-seq`             |
| arp    | `--arp-src` `--arp-dst` `--arp-op request|reply` |
| ethernet | `--eth-dst` `--eth-type 0x0806`       |

### Common flags

| Flag          | Description                        | Default        |
|---------------|------------------------------------|----------------|
| `-type`       | Packet layer                       | `tcp`          |
| `-ip-src`     | Source IP                          | interface IP   |
| `-ip-dst`     | Destination IP                     | —              |
| `-ip-ttl`     | IP TTL                             | `64`           |
| `-ip-dscp`    | DSCP value (0-63)                  | `0`            |
| `-ip-id`      | IP identification (0=random)       | `0`            |
| `-ip-df`      | Don't Fragment flag                | `true`         |
| `-tcp-flags`  | TCP flags (hyphen-separated)       | `syn`          |
| `-tcp-payload`| Payload as hex string              | —              |
| `-udp-payload`| Payload as hex string              | —              |
| `-count`      | Packets to send (0=unlimited)      | `1`            |
| `-delay`      | Delay between sends                | `0`            |
| `-iface`      | Interface name                     | auto           |
| `-hex`        | Dump raw bytes before sending      | `false`        |
| `-dump`       | Hex dump and exit (no send)        | `false`        |

### Examples

```bash
# SYN scan to port 443
sudo ./pfuzz -type tcp --ip-src 192.168.1.100 --ip-dst 10.0.0.1 --tcp-dport 443 --tcp-flags syn

# UDP DNS query (hex payload)
sudo ./pfuzz -type udp --ip-src 192.168.1.100 --ip-dst 8.8.8.8 --udp-dport 53 --udp-payload 01000001000000000000

# Ping (ICMP echo)
sudo ./pfuzz -type icmp --ip-src 192.168.1.100 --ip-dst 10.0.0.1 --icmp-seq 1 --count 0 --delay 1s

# ARP request
sudo ./pfuzz -type arp --arp-src 192.168.1.100 --arp-dst 192.168.1.1 --arp-op request

# TCP with custom payload and flags
sudo ./pfuzz -type tcp --ip-src 192.168.1.100 --ip-dst 10.0.0.1 --tcp-sport 54321 --tcp-dport 80 --tcp-flags syn-ack --tcp-payload 48454c4c4f

# Raw Ethernet frame (no IP)
sudo ./pfuzz -type ethernet --eth-dst ff:ff:ff:ff:ff:ff --eth-src 00:11:22:33:44:55 --eth-type 0x0806

# Burst 100 SYN packets
sudo ./pfuzz -type tcp --ip-src 192.168.1.100 --ip-dst 10.0.0.1 --tcp-dport 80 --tcp-flags syn --count 100
```

## Architecture

```
pfuzz/
├── cmd/pfuzz/main.go     # CLI flags, packet dispatch, hex dump
├── internal/packet/      # Ethernet, ARP, IPv4, TCP, UDP, ICMP, OSPF builders
├── internal/replay/      # JSON replay loader and session runner
└── internal/socket/      # AF_INET/SOCK_RAW + AF_PACKET/SOCK_RAW senders
```

### Socket strategy

- **IP-layer packets** (TCP/UDP/ICMP/OSPF): `AF_INET` + `SOCK_RAW` + `IPPROTO_RAW` (255). Kernel doesn't add an IP header — we supply the full IP header. `IP_HDRINCL` set via `setsockopt`.
- **ARP and raw Ethernet**: `AF_PACKET` + `SOCK_RAW`, bound to the interface at layer 2. Sends the full Ethernet frame directly.
- **No pcap dependency**. No `gopacket`. Pure stdlib + `syscall`.

### Checksums

All checksums (IP, TCP, UDP, ICMP) are computed in userspace before sending. The raw socket sends the fully-formed frame with correct checksums already baked in.
