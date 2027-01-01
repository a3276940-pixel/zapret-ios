#ifndef ZDPI_H
#define ZDPI_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Embedded byedpi ("ciadpi") engine.
 *
 * zdpi_run() parses byedpi command line arguments, binds the local SOCKS5
 * server and runs the event loop. It BLOCKS until zdpi_stop() is called or
 * the loop fails, so call it from a dedicated thread.
 *
 * Only one engine instance can run per process (byedpi keeps global state).
 *
 * Return values:
 *    0  - stopped normally
 *   -2  - engine is already running
 *   -3  - invalid arguments
 *   -4  - init failed
 *   -5  - could not bind the listening socket
 */
int zdpi_run(int argc, const char **argv);

/* Thread safe. Requests the running loop to stop and wakes it up. */
void zdpi_stop(void);

/* 1 while zdpi_run() is inside its event loop. */
int zdpi_is_running(void);

/*
 * Bind every outgoing engine socket to this interface index
 * (IP_BOUND_IF / IPV6_BOUND_IF). 0 disables binding. Takes effect for new
 * connections immediately, no restart needed. Used in proxy mode so traffic
 * of the engine is not captured again by a third-party VPN app.
 *
 * Only physical uplink indices are accepted (en0, pdp_ip0 and the broad
 * physical families). Virtual/tunnel indices such as utun, ipsec, lo, bridge,
 * tap*, tun*, ppp*, awdl* and any other non-physical name are ignored,
 * preserving the previous binding.
 */
void zdpi_set_bound_interface(unsigned int ifindex);
unsigned int zdpi_bound_interface(void);

/*
 * Apply the current physical-interface binding to a newly created outbound
 * socket. Called by the patched remote_sock() for every outgoing TCP and UDP
 * associate socket before socket_mod()/bind()/connect(). AF_INET6 sockets
 * (including IPv4-mapped traffic on dual-stack sockets) get IPV6_BOUND_IF,
 * and all sockets get IP_BOUND_IF. The interface index is re-validated as a
 * real physical uplink; no virtual index is ever bound.
 */
void zdpi_prepare_socket(int fd, int family);

/*
 * 1 when the device currently has a usable physical IPv6 uplink:
 * a real physical interface (Wi-Fi `en`, cellular `pdp_ip`, wired/eth-like,
 * never utun/ipsec/lo/tap/tun/ppp/awdl/bridge/... virtual interfaces) that,
 * per getifaddrs(), has a usable IPv6 address AND an IPv6 default route (::/0)
 * in the routing table via a physical interface. Thread safe; the result is
 * cached for at most 1 second so resolve() does not query the kernel per
 * connection.
 *
 * Usable address: global unicast 2000::/3 or ULA fc00::/7 only. Rejected:
 * unspecified (::), loopback (::1), link-local (fe80::/10), site-local
 * (fec0::/10), multicast (ff00::/8), IPv4-mapped (::ffff:0:0/96) and any
 * address not assigned to a physical interface.
 */
int zdpi_ipv6_available(void);

/* Drop the cached zdpi_ipv6_available() result (e.g. after a path change). */
void zdpi_ipv6_invalidate(void);

/*
 * Resolve the IPv4 gateway of the physical interface `ifname`.
 * Prefers an IPv4 default route (0.0.0.0/0) via that interface; when a VPN
 * owns the main default route and no default route is exposed for this
 * interface, falls back to the broadest-prefix gateway route via the same
 * interface. Ignores 0.0.0.0 / self-address / no-gateway entries.
 *
 * Returns 1 and writes the dotted-quad gateway into `out` (NUL terminated,
 * bounded by `outlen`), or 0 when no usable gateway exists or args are bad.
 */
int zdpi_ipv4_gateway(const char *ifname, char *out, int outlen);

/* Redirect process stderr (where byedpi writes its log) to a file. */
int zdpi_redirect_stderr(const char *path);

#ifdef __cplusplus
}
#endif

#endif /* ZDPI_H */
