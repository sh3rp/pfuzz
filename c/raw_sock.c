// Cross-platform raw socket, interface discovery, and packet capture shim
// for pfuzz (Linux AF_PACKET/AF_INET + macOS BPF/AF_INET).

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/types.h>

#if defined(__APPLE__)
#include <fcntl.h>
#include <net/bpf.h>
#include <net/if_dl.h>
#elif defined(__linux__)
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#endif

static int set_err(int e) {
    return e > 0 ? -e : -1;
}

// Sleep for ms milliseconds.
int32_t pfuzz_sleep_ms(uint64_t ms) {
    if (ms == 0) {
        return 0;
    }
    struct timespec req;
    req.tv_sec = (time_t)(ms / 1000ULL);
    req.tv_nsec = (long)((ms % 1000ULL) * 1000000ULL);
    while (nanosleep(&req, &req) == -1 && errno == EINTR) {
        // retry remaining time
    }
    return 0;
}

// Look up an interface by name (or auto-detect first UP non-loopback interface
// with an IPv4 address if name_len == 0).
// Writes name into out_name (NUL-terminated if space allows), 6-byte MAC into
// out_mac, and 4-byte IPv4 into out_ip.
// Returns:
//   >= 0: length of resolved interface name
//   < 0: -errno (or -ENOENT if not found)
int32_t pfuzz_iface_info(
    const uint8_t *name_ptr,
    size_t name_len,
    uint8_t *out_name,
    size_t out_name_cap,
    uint8_t *out_mac,
    size_t out_mac_cap,
    uint8_t *out_ip,
    size_t out_ip_cap,
    uint32_t *out_flags,
    size_t out_flags_cap
) {
    if (!out_name || out_name_cap == 0 || !out_mac || out_mac_cap < 6 || !out_ip || out_ip_cap < 4) {
        return -EINVAL;
    }
    memset(out_mac, 0, 6);
    memset(out_ip, 0, 4);
    if (out_flags && out_flags_cap > 0) {
        out_flags[0] = 0;
    }

    char want[IFNAMSIZ + 1];
    want[0] = '\0';
    if (name_ptr && name_len > 0) {
        if (name_len >= sizeof(want)) {
            return -ENAMETOOLONG;
        }
        memcpy(want, name_ptr, name_len);
        want[name_len] = '\0';
    }

    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0) {
        return set_err(errno);
    }

    char chosen[IFNAMSIZ + 1];
    chosen[0] = '\0';

    if (want[0] != '\0') {
        for (struct ifaddrs *ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
            if (ifa->ifa_name && strcmp(ifa->ifa_name, want) == 0) {
                strncpy(chosen, ifa->ifa_name, IFNAMSIZ);
                chosen[IFNAMSIZ] = '\0';
                break;
            }
        }
    } else {
        // First pass: UP, non-loopback, has IPv4 address
        for (struct ifaddrs *ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
            if (!ifa->ifa_name || !ifa->ifa_addr) continue;
            if ((ifa->ifa_flags & IFF_UP) == 0) continue;
            if ((ifa->ifa_flags & IFF_LOOPBACK) != 0) continue;
            if (ifa->ifa_addr->sa_family == AF_INET) {
                strncpy(chosen, ifa->ifa_name, IFNAMSIZ);
                chosen[IFNAMSIZ] = '\0';
                break;
            }
        }
        // Fallback: any UP non-loopback interface
        if (chosen[0] == '\0') {
            for (struct ifaddrs *ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
                if (!ifa->ifa_name) continue;
                if ((ifa->ifa_flags & IFF_UP) == 0) continue;
                if ((ifa->ifa_flags & IFF_LOOPBACK) != 0) continue;
                strncpy(chosen, ifa->ifa_name, IFNAMSIZ);
                chosen[IFNAMSIZ] = '\0';
                break;
            }
        }
        // Last fallback: loopback
        if (chosen[0] == '\0') {
            for (struct ifaddrs *ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
                if (!ifa->ifa_name) continue;
                if ((ifa->ifa_flags & IFF_UP) != 0) {
                    strncpy(chosen, ifa->ifa_name, IFNAMSIZ);
                    chosen[IFNAMSIZ] = '\0';
                    break;
                }
            }
        }
    }

    if (chosen[0] == '\0') {
        freeifaddrs(ifap);
        return -ENOENT;
    }

    int have_ip = 0;
    int have_mac = 0;
    for (struct ifaddrs *ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name || strcmp(ifa->ifa_name, chosen) != 0) continue;
        if (!ifa->ifa_addr) continue;
        if (!have_ip && ifa->ifa_addr->sa_family == AF_INET) {
            struct sockaddr_in *sin = (struct sockaddr_in *)ifa->ifa_addr;
            memcpy(out_ip, &sin->sin_addr.s_addr, 4);
            have_ip = 1;
        }
#if defined(__APPLE__)
        if (!have_mac && ifa->ifa_addr->sa_family == AF_LINK) {
            struct sockaddr_dl *sdl = (struct sockaddr_dl *)ifa->ifa_addr;
            if (sdl->sdl_alen >= 6) {
                memcpy(out_mac, LLADDR(sdl), 6);
                have_mac = 1;
            }
        }
#elif defined(__linux__)
        if (!have_mac && ifa->ifa_addr->sa_family == AF_PACKET) {
            struct sockaddr_ll *sll = (struct sockaddr_ll *)ifa->ifa_addr;
            if (sll->sll_halen >= 6) {
                memcpy(out_mac, sll->sll_addr, 6);
                have_mac = 1;
            }
        }
#endif
    }

    freeifaddrs(ifap);

    size_t clen = strlen(chosen);
    if (clen >= out_name_cap) {
        clen = out_name_cap - 1;
    }
    memcpy(out_name, chosen, clen);
    out_name[clen] = '\0';
    if (out_flags && out_flags_cap > 0) {
        out_flags[0] = (uint32_t)((have_mac ? 1u : 0u) | (have_ip ? 2u : 0u));
    }
    return (int32_t)clen;
}

// Send a complete IPv4 packet (starting at IPv4 header) via AF_INET/SOCK_RAW.
int32_t pfuzz_send_ipv4(
    const uint8_t *iface_ptr,
    size_t iface_len,
    const uint8_t *pkt_ptr,
    size_t pkt_len,
    uint8_t d0,
    uint8_t d1,
    uint8_t d2,
    uint8_t d3
) {
    if (!pkt_ptr || pkt_len < 20) {
        return -EINVAL;
    }

    char ifname[IFNAMSIZ + 1];
    ifname[0] = '\0';
    if (iface_ptr && iface_len > 0) {
        if (iface_len >= sizeof(ifname)) {
            return -ENAMETOOLONG;
        }
        memcpy(ifname, iface_ptr, iface_len);
        ifname[iface_len] = '\0';
    }

    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (fd < 0) {
        return set_err(errno);
    }

    int one = 1;
    if (setsockopt(fd, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)) < 0) {
        int e = errno;
        close(fd);
        return set_err(e);
    }

    if (ifname[0] != '\0') {
#if defined(__linux__)
        if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, ifname, (socklen_t)(strlen(ifname) + 1)) < 0) {
            int e = errno;
            close(fd);
            return set_err(e);
        }
#elif defined(__APPLE__)
        unsigned int idx = if_nametoindex(ifname);
        if (idx == 0) {
            close(fd);
            return -ENODEV;
        }
        if (setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &idx, sizeof(idx)) < 0) {
            int e = errno;
            close(fd);
            return set_err(e);
        }
#endif
    }

    // macOS raw IP_HDRINCL sockets require ip_len and ip_off in host byte order
    // on older/BSD kernels; copy packet if we need to adjust on Darwin.
    uint8_t *send_buf = (uint8_t *)pkt_ptr;
#if defined(__APPLE__)
    uint8_t *copy = (uint8_t *)malloc(pkt_len);
    if (!copy) {
        close(fd);
        return -ENOMEM;
    }
    memcpy(copy, pkt_ptr, pkt_len);
    uint16_t ip_len_be = (uint16_t)(((uint16_t)copy[2] << 8) | copy[3]);
    uint16_t ip_off_be = (uint16_t)(((uint16_t)copy[6] << 8) | copy[7]);
    memcpy(copy + 2, &ip_len_be, 2);
    memcpy(copy + 6, &ip_off_be, 2);
    send_buf = copy;
#endif

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
#if defined(__APPLE__)
    dst.sin_len = sizeof(dst);
#endif
    uint8_t ip4[4] = {d0, d1, d2, d3};
    memcpy(&dst.sin_addr.s_addr, ip4, 4);

    ssize_t sent = sendto(fd, send_buf, pkt_len, 0, (struct sockaddr *)&dst, sizeof(dst));
    int saved_errno = errno;
#if defined(__APPLE__)
    free(copy);
#endif
    close(fd);

    if (sent < 0) {
        return set_err(saved_errno);
    }
    return (int32_t)sent;
}

#if defined(__APPLE__)
static int open_bpf_for_iface(const char *ifname, int immediate) {
    int fd = -1;
    char dev[32];
    for (int i = 0; i < 256; i++) {
        snprintf(dev, sizeof(dev), "/dev/bpf%d", i);
        fd = open(dev, O_RDWR);
        if (fd >= 0) {
            break;
        }
        if (errno != EBUSY) {
            return set_err(errno);
        }
    }
    if (fd < 0) {
        return -EBUSY;
    }

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name) - 1);
    if (ioctl(fd, BIOCSETIF, &ifr) < 0) {
        int e = errno;
        close(fd);
        return set_err(e);
    }

    int one = 1;
    (void)ioctl(fd, BIOCSHDRCMPLT, &one);
    if (immediate) {
        (void)ioctl(fd, BIOCIMMEDIATE, &one);
        (void)ioctl(fd, BIOCPROMISC, NULL);
    }
    return fd;
}
#endif

// Send a raw Ethernet frame (14-byte header + payload).
int32_t pfuzz_send_ethernet(
    const uint8_t *iface_ptr,
    size_t iface_len,
    const uint8_t *frame_ptr,
    size_t frame_len
) {
    if (!iface_ptr || iface_len == 0 || !frame_ptr || frame_len < 14) {
        return -EINVAL;
    }

    char ifname[IFNAMSIZ + 1];
    if (iface_len >= sizeof(ifname)) {
        return -ENAMETOOLONG;
    }
    memcpy(ifname, iface_ptr, iface_len);
    ifname[iface_len] = '\0';

#if defined(__linux__)
    unsigned int idx = if_nametoindex(ifname);
    if (idx == 0) {
        return -ENODEV;
    }
    uint16_t eth_type = (uint16_t)(((uint16_t)frame_ptr[12] << 8) | frame_ptr[13]);
    int fd = socket(AF_PACKET, SOCK_RAW, htons(eth_type));
    if (fd < 0) {
        return set_err(errno);
    }

    struct sockaddr_ll sa;
    memset(&sa, 0, sizeof(sa));
    sa.sll_family = AF_PACKET;
    sa.sll_protocol = htons(eth_type);
    sa.sll_ifindex = (int)idx;
    sa.sll_halen = 6;
    memcpy(sa.sll_addr, frame_ptr, 6);

    ssize_t sent = sendto(fd, frame_ptr, frame_len, 0, (struct sockaddr *)&sa, sizeof(sa));
    int saved_errno = errno;
    close(fd);
    if (sent < 0) {
        return set_err(saved_errno);
    }
    return (int32_t)sent;
#elif defined(__APPLE__)
    int fd = open_bpf_for_iface(ifname, 0);
    if (fd < 0) {
        return fd;
    }
    ssize_t sent = write(fd, frame_ptr, frame_len);
    int saved_errno = errno;
    close(fd);
    if (sent < 0) {
        return set_err(saved_errno);
    }
    return (int32_t)sent;
#else
    return -ENOSYS;
#endif
}

// Open a raw L2 capture handle on the given interface.
// Returns fd >= 0 on success, < 0 (-errno) on error.
int32_t pfuzz_capture_open(const uint8_t *iface_ptr, size_t iface_len) {
    if (!iface_ptr || iface_len == 0) {
        return -EINVAL;
    }
    char ifname[IFNAMSIZ + 1];
    if (iface_len >= sizeof(ifname)) {
        return -ENAMETOOLONG;
    }
    memcpy(ifname, iface_ptr, iface_len);
    ifname[iface_len] = '\0';

#if defined(__linux__)
    unsigned int idx = if_nametoindex(ifname);
    if (idx == 0) {
        return -ENODEV;
    }
    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) {
        return set_err(errno);
    }
    struct sockaddr_ll sa;
    memset(&sa, 0, sizeof(sa));
    sa.sll_family = AF_PACKET;
    sa.sll_protocol = htons(ETH_P_ALL);
    sa.sll_ifindex = (int)idx;
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        int e = errno;
        close(fd);
        return set_err(e);
    }
    return fd;
#elif defined(__APPLE__)
    return open_bpf_for_iface(ifname, 1);
#else
    return -ENOSYS;
#endif
}

// Read one raw Ethernet frame with timeout_ms.
// Returns:
//   > 0 : frame length written into out_buf
//     0 : timeout (no frame arrived before timeout_ms)
//   < 0 : -errno
int32_t pfuzz_capture_read(int32_t fd, uint64_t timeout_ms, uint8_t *out_buf, size_t out_cap) {
    if (fd < 0 || !out_buf || out_cap == 0) {
        return -EINVAL;
    }

    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(fd, &rfds);
    struct timeval tv;
    tv.tv_sec = (time_t)(timeout_ms / 1000ULL);
    tv.tv_usec = (suseconds_t)((timeout_ms % 1000ULL) * 1000ULL);

    int ready = select(fd + 1, &rfds, NULL, NULL, &tv);
    if (ready == 0) {
        return 0; // timeout
    }
    if (ready < 0) {
        if (errno == EINTR) {
            return 0;
        }
        return set_err(errno);
    }

#if defined(__APPLE__)
    // BPF reads return one or more struct bpf_hdr-prefixed packets into a buffer
    // sized to BIOCGBLEN.
    unsigned int blen = 0;
    if (ioctl(fd, BIOCGBLEN, &blen) < 0 || blen == 0) {
        blen = 65536;
    }
    uint8_t *tmp = (uint8_t *)malloc(blen);
    if (!tmp) {
        return -ENOMEM;
    }
    ssize_t n = read(fd, tmp, blen);
    if (n <= 0) {
        int e = errno;
        free(tmp);
        if (n == 0 || e == EAGAIN || e == EWOULDBLOCK) {
            return 0;
        }
        return set_err(e);
    }
    if ((size_t)n < sizeof(struct bpf_hdr)) {
        free(tmp);
        return 0;
    }
    struct bpf_hdr *bh = (struct bpf_hdr *)tmp;
    size_t hdr_len = bh->bh_hdrlen;
    size_t cap_len = bh->bh_caplen;
    if (hdr_len + cap_len > (size_t)n) {
        cap_len = (size_t)n > hdr_len ? (size_t)n - hdr_len : 0;
    }
    if (cap_len > out_cap) {
        cap_len = out_cap;
    }
    if (cap_len > 0) {
        memcpy(out_buf, tmp + hdr_len, cap_len);
    }
    free(tmp);
    return (int32_t)cap_len;
#else
    ssize_t n = read(fd, out_buf, out_cap);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return 0;
        }
        return set_err(errno);
    }
    return (int32_t)n;
#endif
}

int32_t pfuzz_capture_close(int32_t fd) {
    if (fd < 0) {
        return 0;
    }
    return close(fd) == 0 ? 0 : set_err(errno);
}
