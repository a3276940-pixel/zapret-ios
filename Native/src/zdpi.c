/*
 * Thin wrapper that makes byedpi embeddable and restartable inside an iOS
 * process (Network Extension or the app itself for the strategy tester).
 *
 * byedpi is compiled with -Dmain=ciadpi_main, so its own main() is unused.
 * conev.c is patched (see Native/build.sh) so the event loop also checks
 * zdpi_stop_requested.
 */
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#if defined(__APPLE__)
#include <sys/sysctl.h>
#include <sys/types.h>
#ifndef PF_ROUTE
#define PF_ROUTE 17
#endif
#ifndef NET_RT_DUMP
#define NET_RT_DUMP 1
#endif

/* The iOS SDK does not ship the public BSD <net/route.h>. These are the
 * stable XNU ABI fields needed to read sysctl(NET_RT_DUMP) routing messages;
 * a size assertion below catches accidental layout drift at compile time. */
struct zdpi_rt_metrics {
    uint32_t rmx_locks;
    uint32_t rmx_mtu;
    uint32_t rmx_hopcount;
    int32_t rmx_expire;
    uint32_t rmx_recvpipe;
    uint32_t rmx_sendpipe;
    uint32_t rmx_ssthresh;
    uint32_t rmx_rtt;
    uint32_t rmx_rttvar;
    uint32_t rmx_pksent;
    uint32_t rmx_filler[4];
};

struct zdpi_rt_msghdr {
    unsigned short rtm_msglen;
    unsigned char rtm_version;
    unsigned char rtm_type;
    unsigned short rtm_index;
    int rtm_flags;
    int rtm_addrs;
    pid_t rtm_pid;
    int rtm_seq;
    int rtm_errno;
    int rtm_use;
    uint32_t rtm_inits;
    struct zdpi_rt_metrics rtm_rmx;
};

typedef char zdpi_rt_msghdr_size_check[
    sizeof(struct zdpi_rt_msghdr) == 92 ? 1 : -1];

#define ZDPI_RTM_VERSION 5
#define ZDPI_RTF_UP 0x1
#define ZDPI_RTF_GATEWAY 0x2
#define ZDPI_RTF_REJECT 0x8
#define ZDPI_RTF_BLACKHOLE 0x1000
#define ZDPI_RTA_DST 0x1
#define ZDPI_RTA_GATEWAY 0x2
#define ZDPI_RTA_NETMASK 0x4
#define ZDPI_RTAX_DST 0
#define ZDPI_RTAX_GATEWAY 1
#define ZDPI_RTAX_NETMASK 2
#define ZDPI_RTAX_MAX 8
#endif

#include "params.h"
#include "proxy.h"
#include "zdpi.h"

extern int server_fd;
int parse_args(int argc, char **argv);
int init(void);
void clear_params(char *line, char **argv);

#ifndef IP_BOUND_IF
#define IP_BOUND_IF 25
#endif
#ifndef IPV6_BOUND_IF
#define IPV6_BOUND_IF 125
#endif

volatile int zdpi_stop_requested = 0;
static volatile unsigned int zdpi_bound_ifindex = 0;

/* Never bind outbound engine sockets to a virtual/tunnel interface: that
 * feeds the traffic back into the system VPN (e.g. sing-box) and loops. */
static int zdpi_is_virtual_interface(const char *name)
{
    static const char *const prefixes[] = {
        "lo", "utun", "ipsec", "tap", "tun", "ppp", "awdl", "llw", "anpi",
        "bridge", "ap", "gif", "stf", "vlan", "iptap", "feth", "XHC", "wg",
    };
    size_t i;
    for (i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
        if (strncmp(name, prefixes[i], strlen(prefixes[i])) == 0) {
            return 1;
        }
    }
    return 0;
}

/* Defined below with the rest of the physical-uplink helpers. */
static int zdpi_is_physical_interface(const char *name);

void zdpi_set_bound_interface(unsigned int ifindex)
{
    if (ifindex != 0) {
        char name[IFNAMSIZ];
        /* Accept only real physical uplinks (en0, pdp_ip0 and the broad
         * physical families). A virtual/tunnel index (utun, ipsec, lo,
         * bridge, ...) is ignored so the previous physical binding stays. */
        if (!if_indextoname(ifindex, name) ||
                !zdpi_is_physical_interface(name)) {
            return;
        }
    }
    zdpi_bound_ifindex = ifindex;
}

unsigned int zdpi_bound_interface(void)
{
    return zdpi_bound_ifindex;
}

/* Called by the patched remote_sock() for each outgoing TCP/UDP socket,
 * after nb_socket() and before socket_mod()/bind()/connect(). */
void zdpi_prepare_socket(int fd, int family)
{
    unsigned int idx = zdpi_bound_ifindex;
    char name[IFNAMSIZ];

    if (fd < 0 || idx == 0) {
        return;
    }
    /* Re-check on every socket: interface indices can be reused after a
     * tunnel disappears; never scope an outbound socket to a virtual one. */
    if (!if_indextoname(idx, name) || !zdpi_is_physical_interface(name)) {
        return;
    }
    /* XNU stores one bound interface per PCB, so IPV6_BOUND_IF also scopes
     * v4-mapped IPv4 traffic of dual-stack (AF_INET6) sockets. IP_BOUND_IF
     * covers plain AF_INET sockets; try both and ignore errors. */
    if (family == AF_INET6) {
        setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF,
            (const void *)&idx, sizeof(idx));
    }
    setsockopt(fd, IPPROTO_IP, IP_BOUND_IF,
        (const void *)&idx, sizeof(idx));
}

/* ---- IPv6 uplink detection ------------------------------------------- */

/* Physical interfaces only: Wi-Fi / cellular / wired NICs. Everything
 * tunnel-like, loopback or virtual is rejected by zdpi_is_virtual_interface(). */
static int zdpi_is_physical_interface(const char *name)
{
    static const char *const prefixes[] = {
        "en", "pdp_ip", "wwan", "eth", "em", "wl", "wlan",
    };
    size_t i;

    if (!name || !name[0]) {
        return 0;
    }
    if (zdpi_is_virtual_interface(name)) {
        return 0;
    }
    for (i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
        if (strncmp(name, prefixes[i], strlen(prefixes[i])) == 0) {
            return 1;
        }
    }
    return 0;
}

static int zdpi_ipv6_is_zero(const struct in6_addr *addr)
{
    const unsigned char *b = addr->s6_addr;
    size_t i;

    for (i = 0; i < 16; i++) {
        if (b[i] != 0) {
            return 0;
        }
    }
    return 1;
}

/* Accept global unicast 2000::/3 and ULA fc00::/7 only. Reject
 * unspecified, loopback (::1), link-local (fe80::/10), site-local
 * (fec0::/10), multicast (ff00::/8), IPv4-mapped and any other reserved
 * prefix. Called only for addresses on physical interfaces (below). */
static int zdpi_ipv6_addr_usable(const struct in6_addr *addr)
{
    const unsigned char *b = addr->s6_addr;

    if (IN6_IS_ADDR_UNSPECIFIED(addr) || IN6_IS_ADDR_LOOPBACK(addr) ||
            IN6_IS_ADDR_LINKLOCAL(addr) || IN6_IS_ADDR_MULTICAST(addr) ||
            IN6_IS_ADDR_V4MAPPED(addr)) {
        return 0;
    }
    if (b[0] == 0xfe && (b[1] & 0xc0) == 0xc0) {
        return 0; /* deprecated site-local fec0::/10 */
    }
    if ((b[0] & 0xfe) == 0xfc) {
        return 1; /* ULA fc00::/7 */
    }
    if ((b[0] & 0xe0) == 0x20) {
        return 1; /* global unicast 2000::/3 */
    }
    return 0;
}

/* getifaddrs() scan for a usable IPv6 address. When only_name is non-NULL,
 * only that interface is considered; otherwise every interface is scanned.
 * Virtual/tunnel/loopback names are always skipped via
 * zdpi_is_physical_interface(); the address filter is zdpi_ipv6_addr_usable(). */
static int zdpi_scan_usable_ipv6(const char *only_name)
{
    struct ifaddrs *ifap = NULL, *ifa;
    int found = 0;

    if (getifaddrs(&ifap) != 0 || !ifap) {
        return 0;
    }
    for (ifa = ifap; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name || !ifa->ifa_addr) {
            continue;
        }
        if (only_name && strcmp(ifa->ifa_name, only_name) != 0) {
            continue;
        }
        if (ifa->ifa_addr->sa_family != AF_INET6) {
            continue;
        }
        if (!(ifa->ifa_flags & IFF_UP) ||
                (ifa->ifa_flags & IFF_LOOPBACK)) {
            continue;
        }
        if (!zdpi_is_physical_interface(ifa->ifa_name)) {
            continue;
        }
        const struct sockaddr_in6 *sin6 =
            (const struct sockaddr_in6 *)(const void *)ifa->ifa_addr;
        if (zdpi_ipv6_addr_usable(&sin6->sin6_addr)) {
            found = 1;
            break;
        }
    }
    freeifaddrs(ifap);
    return found;
}

static int zdpi_interface_has_usable_ipv6(const char *name)
{
    if (!name || !name[0]) {
        return 0;
    }
    return zdpi_scan_usable_ipv6(name);
}

#if defined(__APPLE__)
/* BSD routing messages pad each sockaddr to a 4-byte boundary. */
#define ZDPI_RTA_ROUNDUP(len) \
    ((len) > 0 ? (1 + (((len) - 1) | (sizeof(uint32_t) - 1))) : \
        sizeof(uint32_t))

/* Common prefix of a BSD sockaddr as serialized in routing messages. */
struct zdpi_rt_sockaddr {
    uint8_t len;
    uint8_t family;
};

static int zdpi_darwin_default_route_via_physical(void)
{
    int mib[6];
    int tries;

    mib[0] = CTL_NET;
    mib[1] = PF_ROUTE;
    mib[2] = 0;
    mib[3] = AF_INET6;
    mib[4] = NET_RT_DUMP;
    mib[5] = 0;

    for (tries = 0; tries < 3; tries++) {
        size_t len = 0, got;
        char *buf, *p, *end;
        int result = 0;

        if (sysctl(mib, 6, NULL, &len, NULL, 0) != 0 || len == 0) {
            return 0;
        }
        buf = malloc(len);
        if (!buf) {
            return 0;
        }
        got = len;
        if (sysctl(mib, 6, buf, &got, NULL, 0) != 0) {
            int err = errno;
            free(buf);
            if (err == ENOMEM) {
                continue; /* table grew between the two calls */
            }
            return 0;
        }
        p = buf;
        end = buf + got;
        while (p + sizeof(struct zdpi_rt_msghdr) <= end) {
            struct zdpi_rt_msghdr *rtm = (struct zdpi_rt_msghdr *)(void *)p;
            size_t msglen = rtm->rtm_msglen;
            char *msg_end, *cp;
            int i, is_default = 0, netmask_nonzero = 0;
            unsigned int ifindex;

            if (msglen < sizeof(struct zdpi_rt_msghdr) ||
                    msglen > (size_t)(end - p)) {
                break;
            }
            msg_end = p + msglen;
            cp = (char *)(rtm + 1);
            p = msg_end;

            if (rtm->rtm_version != ZDPI_RTM_VERSION) {
                continue;
            }
            if (!(rtm->rtm_flags & ZDPI_RTF_UP)) {
                continue;
            }
            if (rtm->rtm_flags & (ZDPI_RTF_REJECT | ZDPI_RTF_BLACKHOLE)) {
                continue;
            }
            for (i = 0; i < ZDPI_RTAX_MAX; i++) {
                const struct zdpi_rt_sockaddr *sa;
                size_t salen, adv;

                if (!(rtm->rtm_addrs & (1 << i))) {
                    continue;
                }
                if ((size_t)(msg_end - cp) < sizeof(*sa)) {
                    break;
                }
                sa = (const struct zdpi_rt_sockaddr *)(const void *)cp;
                salen = sa->len;
                if (salen > (size_t)(msg_end - cp)) {
                    break;
                }
                if (i == ZDPI_RTAX_DST) {
                    if (sa->family == AF_INET6 &&
                            salen >= sizeof(struct sockaddr_in6)) {
                        const struct sockaddr_in6 *s6 =
                            (const struct sockaddr_in6 *)(const void *)cp;
                        if (zdpi_ipv6_is_zero(&s6->sin6_addr)) {
                            is_default = 1;
                        }
                    }
                } else if (i == ZDPI_RTAX_NETMASK && salen > 0) {
                    /* Darwin trims trailing zero mask bytes; sin6_addr
                     * starts at offset 8. Any non-zero byte means a
                     * non-zero prefix, i.e. not ::/0. A zero-length
                     * netmask entry is the trimmed all-zero (::/0) mask. */
                    size_t k;
                    for (k = offsetof(struct sockaddr_in6, sin6_addr);
                            k < salen; k++) {
                        if ((unsigned char)cp[k] != 0) {
                            netmask_nonzero = 1;
                            break;
                        }
                    }
                }
                adv = ZDPI_RTA_ROUNDUP(salen);
                if (adv > (size_t)(msg_end - cp)) {
                    break;
                }
                cp += adv;
            }
            if (!is_default || netmask_nonzero) {
                continue;
            }
            ifindex = rtm->rtm_index;
            if (ifindex == 0) {
                continue;
            }
            char ifname[IFNAMSIZ];
            if (if_indextoname(ifindex, ifname) &&
                    zdpi_is_physical_interface(ifname) &&
                    zdpi_interface_has_usable_ipv6(ifname)) {
                result = 1;
                break;
            }
        }
        free(buf);
        return result;
    }
    return 0;
}
#elif defined(__linux__)
static int zdpi_linux_default_route_via_physical(void)
{
    FILE *f;
    char line[256];
    int result = 0;

    f = fopen("/proc/net/ipv6_route", "r");
    if (!f) {
        return 0;
    }
    while (fgets(line, sizeof(line), f)) {
        char dest[33], dev[IFNAMSIZ];
        unsigned int dest_plen = 0, flags = 0;
        int n;

        n = sscanf(line, "%32s %x %*32s %*x %*32s %*x %*x %*x %x %15s",
            dest, &dest_plen, &flags, dev);
        if (n != 4) {
            continue;
        }
        if (dest_plen != 0 ||
                strcmp(dest, "00000000000000000000000000000000") != 0) {
            continue;
        }
        /* ZDPI_RTF_UP must be set; skip reject/blackhole routes. */
        if (!(flags & 0x1) || (flags & 0x200)) {
            continue;
        }
        if (!zdpi_is_physical_interface(dev)) {
            continue;
        }
        if (zdpi_interface_has_usable_ipv6(dev)) {
            result = 1;
            break;
        }
    }
    fclose(f);
    return result;
}
#endif

static int zdpi_detect_ipv6_available(void)
{
    /* Explicit getifaddrs() gate: a global unicast (2000::/3) or ULA
     * (fc00::/7) address must be present on a real physical interface
     * (en0, pdp_ip0 or the broad physical families). utun/ipsec/lo/bridge/tap/tun/
     * ppp/awdl/... virtual interfaces, loopback, link-local, site-local,
     * multicast and unspecified addresses never qualify. Then require an
     * IPv6 default route (::/0) via a physical interface as well. */
    if (!zdpi_scan_usable_ipv6(NULL)) {
        return 0;
    }
#if defined(__APPLE__)
    return zdpi_darwin_default_route_via_physical();
#elif defined(__linux__)
    return zdpi_linux_default_route_via_physical();
#else
    return 0;
#endif
}

/* ---- IPv4 gateway lookup --------------------------------------------- */

/* True when the named interface exists in getifaddrs, is up and is not
 * loopback. Physical-name filtering is done by the callers. */
static int zdpi_interface_is_up(const char *name)
{
    struct ifaddrs *ifap = NULL, *ifa;
    int up = 0;

    if (getifaddrs(&ifap) != 0 || !ifap) {
        return 0;
    }
    for (ifa = ifap; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name || strcmp(ifa->ifa_name, name) != 0) {
            continue;
        }
        if (!(ifa->ifa_flags & IFF_UP) ||
                (ifa->ifa_flags & IFF_LOOPBACK)) {
            continue;
        }
        up = 1;
        break;
    }
    freeifaddrs(ifap);
    return up;
}

static int zdpi_interface_owns_ipv4(const char *name,
        const struct in_addr *addr)
{
    struct ifaddrs *ifap = NULL, *ifa;
    int owns = 0;

    if (getifaddrs(&ifap) != 0 || !ifap) {
        return 0;
    }
    for (ifa = ifap; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name || !ifa->ifa_addr ||
                strcmp(ifa->ifa_name, name) != 0) {
            continue;
        }
        if (ifa->ifa_addr->sa_family != AF_INET) {
            continue;
        }
        const struct sockaddr_in *sin =
            (const struct sockaddr_in *)(const void *)ifa->ifa_addr;
        if (sin->sin_addr.s_addr == addr->s_addr) {
            owns = 1;
            break;
        }
    }
    freeifaddrs(ifap);
    return owns;
}

static int zdpi_ipv4_gw_usable(const struct in_addr *gw)
{
    uint32_t a = ntohl(gw->s_addr);

    if (a == 0 || a == 0xffffffffu) {
        return 0; /* unspecified / broadcast */
    }
    if ((a & 0xf0000000u) == 0xe0000000u) {
        return 0; /* multicast */
    }
    if ((a & 0xf0000000u) == 0xf0000000u) {
        return 0; /* class E reserved */
    }
    if ((a & 0xff000000u) == 0x7f000000u) {
        return 0; /* loopback */
    }
    return 1;
}

struct zdpi_ipv4_route {
    int have;
    int is_default;
    int prefix_len;
    struct in_addr gw;
};

/* Keep the best candidate: default route first, then smallest prefix
 * (broadest route). Equal candidates keep the first one seen. */
static void zdpi_ipv4_consider(struct zdpi_ipv4_route *best,
        const char *ifname, const struct in_addr *gw,
        int is_default, int prefix_len)
{
    if (!zdpi_ipv4_gw_usable(gw)) {
        return;
    }
    /* Self-address / point-to-point no-gateway entries. */
    if (zdpi_interface_owns_ipv4(ifname, gw)) {
        return;
    }
    if (best->have) {
        if (best->is_default) {
            return;
        }
        if (!is_default && prefix_len >= best->prefix_len) {
            return;
        }
    }
    best->have = 1;
    best->is_default = is_default;
    best->prefix_len = prefix_len;
    best->gw = *gw;
}

#if defined(__APPLE__)
/* XNU trims trailing zero bytes from RTA_NETMASK sockaddrs in sysctl dumps
 * (and emits a zero-length sockaddr for ::/0). The IPv4 mask bytes start at
 * offsetof(struct sockaddr_in, sin_addr); missing trailing bytes are zero. */
static int zdpi_darwin_ipv4_mask_prefix(const char *cp, size_t salen)
{
    size_t off = offsetof(struct sockaddr_in, sin_addr);
    size_t avail = salen > off ? salen - off : 0;
    size_t i;
    int bit, prefix = 0;

    if (avail > sizeof(struct in_addr)) {
        avail = sizeof(struct in_addr);
    }
    for (i = 0; i < avail; i++) {
        unsigned char b = (unsigned char)cp[off + i];
        for (bit = 7; bit >= 0; bit--) {
            if (b & (1u << bit)) {
                prefix++;
            } else {
                return prefix;
            }
        }
    }
    return prefix;
}

static int zdpi_darwin_ipv4_gateway(const char *ifname,
        struct in_addr *out_gw)
{
    int mib[6];
    int tries;

    mib[0] = CTL_NET;
    mib[1] = PF_ROUTE;
    mib[2] = 0;
    mib[3] = AF_INET;
    mib[4] = NET_RT_DUMP;
    mib[5] = 0;

    for (tries = 0; tries < 3; tries++) {
        size_t len = 0, got;
        char *buf, *p, *end;
        struct zdpi_ipv4_route best;

        memset(&best, 0, sizeof(best));
        if (sysctl(mib, 6, NULL, &len, NULL, 0) != 0 || len == 0) {
            return 0;
        }
        buf = malloc(len);
        if (!buf) {
            return 0;
        }
        got = len;
        if (sysctl(mib, 6, buf, &got, NULL, 0) != 0) {
            int err = errno;
            free(buf);
            if (err == ENOMEM) {
                continue; /* table grew between the two calls */
            }
            return 0;
        }
        p = buf;
        end = buf + got;
        while (p + sizeof(struct zdpi_rt_msghdr) <= end) {
            struct zdpi_rt_msghdr *rtm = (struct zdpi_rt_msghdr *)(void *)p;
            size_t msglen = rtm->rtm_msglen;
            char *msg_end, *cp;
            char rt_ifname[IFNAMSIZ];
            struct in_addr dst, gw;
            int i, have_dst = 0, have_gw = 0, have_mask = 0;
            int prefix = 0, is_default;
            const size_t addr_off = offsetof(struct sockaddr_in, sin_addr);

            if (msglen < sizeof(struct zdpi_rt_msghdr) ||
                    msglen > (size_t)(end - p)) {
                break;
            }
            msg_end = p + msglen;
            cp = (char *)(rtm + 1);
            p = msg_end;

            if (rtm->rtm_version != ZDPI_RTM_VERSION) {
                continue;
            }
            if (!(rtm->rtm_flags & ZDPI_RTF_UP)) {
                continue;
            }
            if (rtm->rtm_flags & (ZDPI_RTF_REJECT | ZDPI_RTF_BLACKHOLE)) {
                continue;
            }
            if (rtm->rtm_index == 0 ||
                    !if_indextoname(rtm->rtm_index, rt_ifname)) {
                continue;
            }
            if (strcmp(rt_ifname, ifname) != 0) {
                continue;
            }
            memset(&dst, 0, sizeof(dst));
            memset(&gw, 0, sizeof(gw));
            for (i = 0; i < ZDPI_RTAX_MAX; i++) {
                const struct zdpi_rt_sockaddr *sa;
                size_t salen, adv;

                if (!(rtm->rtm_addrs & (1 << i))) {
                    continue;
                }
                if ((size_t)(msg_end - cp) < sizeof(*sa)) {
                    break;
                }
                sa = (const struct zdpi_rt_sockaddr *)(const void *)cp;
                salen = sa->len;
                if (salen > (size_t)(msg_end - cp)) {
                    break;
                }
                if (i == ZDPI_RTAX_DST) {
                    if (sa->family == AF_INET &&
                            salen >= addr_off + sizeof(struct in_addr)) {
                        const struct sockaddr_in *s4 =
                            (const struct sockaddr_in *)(const void *)cp;
                        dst = s4->sin_addr;
                        have_dst = 1;
                    }
                } else if (i == ZDPI_RTAX_GATEWAY) {
                    if (sa->family == AF_INET &&
                            salen >= addr_off + sizeof(struct in_addr)) {
                        const struct sockaddr_in *s4 =
                            (const struct sockaddr_in *)(const void *)cp;
                        gw = s4->sin_addr;
                        have_gw = 1;
                    }
                } else if (i == ZDPI_RTAX_NETMASK) {
                    /* Netmask sa_family is not reliable after XNU scrub;
                     * the dump is AF_INET only, so decode it as IPv4. */
                    have_mask = 1;
                    prefix = zdpi_darwin_ipv4_mask_prefix(cp, salen);
                }
                adv = ZDPI_RTA_ROUNDUP(salen);
                if (adv > (size_t)(msg_end - cp)) {
                    break;
                }
                cp += adv;
            }
            if (!have_dst || !have_gw) {
                continue;
            }
            if (!have_mask && dst.s_addr != 0) {
                prefix = 32;
            }
            is_default = (dst.s_addr == 0 && prefix == 0);
            zdpi_ipv4_consider(&best, ifname, &gw, is_default, prefix);
        }
        free(buf);
        if (best.have) {
            *out_gw = best.gw;
            return 1;
        }
        return 0;
    }
    return 0;
}
#elif defined(__linux__)
static int zdpi_linux_ipv4_mask_prefix(uint32_t mask_field)
{
    struct in_addr mask;
    uint32_t m;
    int prefix = 0;

    mask.s_addr = mask_field;
    m = ntohl(mask.s_addr);
    while (prefix < 32 && (m & 0x80000000u)) {
        prefix++;
        m <<= 1;
    }
    return prefix;
}

static int zdpi_linux_ipv4_gateway(const char *ifname,
        struct in_addr *out_gw)
{
    FILE *f;
    char line[256];
    struct zdpi_ipv4_route best;

    memset(&best, 0, sizeof(best));
    f = fopen("/proc/net/route", "r");
    if (!f) {
        return 0;
    }
    while (fgets(line, sizeof(line), f)) {
        char dev[IFNAMSIZ];
        unsigned int dest = 0, gw = 0, flags = 0, mask = 0;
        struct in_addr dst_addr, gw_addr;
        int n, prefix, is_default;

        n = sscanf(line, "%15s %8x %8x %x %*s %*s %*s %8x",
            dev, &dest, &gw, &flags, &mask);
        if (n != 5) {
            continue;
        }
        if (strcmp(dev, ifname) != 0) {
            continue;
        }
        /* ZDPI_RTF_UP must be set; skip reject/blackhole routes. */
        if (!(flags & 0x1) || (flags & 0x200)) {
            continue;
        }
        memset(&dst_addr, 0, sizeof(dst_addr));
        memset(&gw_addr, 0, sizeof(gw_addr));
        dst_addr.s_addr = (uint32_t)dest;
        gw_addr.s_addr = (uint32_t)gw;
        prefix = zdpi_linux_ipv4_mask_prefix(mask);
        is_default = (dst_addr.s_addr == 0 && prefix == 0);
        if (!is_default && dst_addr.s_addr != 0 && prefix == 0) {
            continue; /* malformed destination/prefix combination */
        }
        zdpi_ipv4_consider(&best, ifname, &gw_addr, is_default, prefix);
    }
    fclose(f);
    if (best.have) {
        *out_gw = best.gw;
        return 1;
    }
    return 0;
}
#endif

int zdpi_ipv4_gateway(const char *ifname, char *out, int outlen)
{
    struct in_addr gw;
    int found = 0;

    if (out && outlen > 0) {
        out[0] = '\0';
    }
    if (!ifname || !ifname[0] || !out || outlen <= 0) {
        return 0;
    }
    if (!zdpi_is_physical_interface(ifname)) {
        return 0;
    }
    if (!zdpi_interface_is_up(ifname)) {
        return 0;
    }
    memset(&gw, 0, sizeof(gw));
#if defined(__APPLE__)
    found = zdpi_darwin_ipv4_gateway(ifname, &gw);
#elif defined(__linux__)
    found = zdpi_linux_ipv4_gateway(ifname, &gw);
#else
    found = 0;
#endif
    if (!found) {
        return 0;
    }
    if (!inet_ntop(AF_INET, &gw, out, (socklen_t)outlen)) {
        out[0] = '\0';
        return 0;
    }
    return 1;
}

#define ZDPI_IPV6_CACHE_MS 1000

static pthread_mutex_t zdpi_ipv6_lock = PTHREAD_MUTEX_INITIALIZER;
static int zdpi_ipv6_cache_valid = 0;
static int zdpi_ipv6_cached_value = 0;
static struct timespec zdpi_ipv6_cached_at;

static long long zdpi_ipv6_elapsed_ms(const struct timespec *now,
        const struct timespec *then)
{
    long long sec = (long long)now->tv_sec - (long long)then->tv_sec;
    long long nsec = (long long)now->tv_nsec - (long long)then->tv_nsec;

    if (nsec < 0) {
        sec--;
        nsec += 1000000000LL;
    }
    if (sec < 0) {
        return -1;
    }
    return sec * 1000LL + nsec / 1000000LL;
}

int zdpi_ipv6_available(void)
{
    struct timespec now;
    int have_now = clock_gettime(CLOCK_MONOTONIC, &now) == 0;
    int value;

    pthread_mutex_lock(&zdpi_ipv6_lock);
    if (have_now && zdpi_ipv6_cache_valid) {
        long long elapsed = zdpi_ipv6_elapsed_ms(&now,
            &zdpi_ipv6_cached_at);
        if (elapsed >= 0 && elapsed < ZDPI_IPV6_CACHE_MS) {
            value = zdpi_ipv6_cached_value;
            pthread_mutex_unlock(&zdpi_ipv6_lock);
            return value;
        }
    }
    value = zdpi_detect_ipv6_available() ? 1 : 0;
    zdpi_ipv6_cached_value = value;
    if (have_now) {
        zdpi_ipv6_cached_at = now;
        zdpi_ipv6_cache_valid = 1;
    }
    pthread_mutex_unlock(&zdpi_ipv6_lock);
    return value;
}

void zdpi_ipv6_invalidate(void)
{
    pthread_mutex_lock(&zdpi_ipv6_lock);
    zdpi_ipv6_cache_valid = 0;
    pthread_mutex_unlock(&zdpi_ipv6_lock);
}

static pthread_mutex_t zdpi_lock = PTHREAD_MUTEX_INITIALIZER;
static struct params zdpi_defaults;
static int zdpi_defaults_saved = 0;
static int zdpi_running = 0;
static int zdpi_listen_fd = -1;
static union sockaddr_u zdpi_listen_addr;

int zdpi_redirect_stderr(const char *path)
{
    if (!path) {
        return -1;
    }
    if (!freopen(path, "a", stderr)) {
        return -1;
    }
    setvbuf(stderr, NULL, _IONBF, 0);
    return 0;
}

int zdpi_is_running(void)
{
    pthread_mutex_lock(&zdpi_lock);
    int r = zdpi_running && zdpi_listen_fd >= 0;
    pthread_mutex_unlock(&zdpi_lock);
    return r;
}

static void zdpi_finish(void)
{
    pthread_mutex_lock(&zdpi_lock);
    zdpi_running = 0;
    zdpi_listen_fd = -1;
    pthread_mutex_unlock(&zdpi_lock);
}

int zdpi_run(int argc, const char **argv)
{
    pthread_mutex_lock(&zdpi_lock);
    if (zdpi_running) {
        pthread_mutex_unlock(&zdpi_lock);
        return -2;
    }
    zdpi_running = 1;
    zdpi_listen_fd = -1;
    zdpi_stop_requested = 0;

    /* Restore pristine global params so the engine can be restarted. */
    if (!zdpi_defaults_saved) {
        zdpi_defaults = params;
        zdpi_defaults_saved = 1;
    } else {
        params = zdpi_defaults;
    }
    pthread_mutex_unlock(&zdpi_lock);

    signal(SIGPIPE, SIG_IGN);

    /* Re-evaluate IPv6 connectivity on engine start (cache is <= 1s anyway). */
    zdpi_ipv6_invalidate();

    /* Reset getopt state (BSD libc has optreset; glibc resets on optind=0). */
#ifdef __APPLE__
    optind = 1;
    optreset = 1;
    opterr = 1;
#else
    optind = 0;
    opterr = 1;
#endif

    int status = parse_args(argc, (char **)argv);
    if (status) {
        clear_params(NULL, NULL);
        zdpi_finish();
        return -3;
    }
    if (init() < 0) {
        clear_params(NULL, NULL);
        zdpi_finish();
        return -4;
    }
    int fd = listen_socket(&params.laddr);
    if (fd < 0) {
        fprintf(stderr, "[zdpi] cannot listen on %s:%d (port is used by another app?)\n",
            inet_ntoa(params.laddr.in.sin_addr), ntohs(params.laddr.in.sin_port));
        clear_params(NULL, NULL);
        zdpi_finish();
        return -5;
    }

    pthread_mutex_lock(&zdpi_lock);
    zdpi_listen_fd = fd;
    zdpi_listen_addr = params.laddr;
    int stop_early = zdpi_stop_requested;
    pthread_mutex_unlock(&zdpi_lock);

    if (stop_early) {
        close(fd);
        clear_params(NULL, NULL);
        zdpi_finish();
        return 0;
    }

    fprintf(stderr, "[zdpi] listening on %s:%d\n",
        inet_ntoa(params.laddr.in.sin_addr), ntohs(params.laddr.in.sin_port));

    start_event_loop(fd);

    fprintf(stderr, "[zdpi] event loop finished\n");
    clear_params(NULL, NULL);
    zdpi_finish();
    return 0;
}

void zdpi_stop(void)
{
    pthread_mutex_lock(&zdpi_lock);
    zdpi_stop_requested = 1;
    int fd = zdpi_listen_fd;
    union sockaddr_u addr = zdpi_listen_addr;
    pthread_mutex_unlock(&zdpi_lock);

    if (fd < 0) {
        return;
    }
    /* Wake up poll(): connect to our own listening socket. The loop
     * checks zdpi_stop_requested after handling the event and exits. */
    int s = socket(addr.sa.sa_family, SOCK_STREAM, 0);
    if (s >= 0) {
        int flags = fcntl(s, F_GETFL, 0);
        fcntl(s, F_SETFL, flags | O_NONBLOCK);
        connect(s, &addr.sa, SA_SIZE(&addr));
        usleep(20 * 1000);
        close(s);
    }
}
