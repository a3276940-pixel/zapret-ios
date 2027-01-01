#!/usr/bin/env python3
"""Apply the embedded-engine IPv6/dual-stack safety patch to a byedpi proxy.c copy.

Native/build.sh copies Vendor/byedpi/*.c to Native/build/src/byedpi/ and then
runs this script on the copy (the Vendor submodule stays untouched). The script
is deterministic and idempotent, and verifies every post-condition before
exiting successfully.

Changes:
  1. #include "zdpi.h"
  2. resolve(): use AF_UNSPEC only when params.ipv6 is enabled AND a real
     physical IPv6 uplink exists (zdpi_ipv6_available()); otherwise force
     AF_INET so SOCKS5 domain requests resolve A records only. AI_ADDRCONFIG
     and no-resolve (AI_NUMERICHOST) behavior are preserved.
  3. s5_get_addr(S_ATP_I6): reject raw IPv6 targets with -S_ER_ATP
     (SOCKS5 REP 0x08, "Address type not supported", RFC 1928) and a clear
     log message when params.ipv6 is off or no usable physical IPv6 route
     exists. resp_s5_error() sends -s5e as the reply code, so the client gets
     REP 0x08 instead of 0x01/0x04 and can fall back cleanly.
  4. remote_sock(): defense in depth; refuse to dial a raw IPv6 target when
     IPv6 is unavailable (IPv4-mapped addresses are still allowed because the
     default bind address is the IPv6 wildcard and carries IPv4 traffic).
"""

import sys
from pathlib import Path

INCLUDE_OLD = '#include "params.h"\n#include "conev.h"\n'
INCLUDE_NEW = '#include "params.h"\n#include "zdpi.h"\n#include "conev.h"\n'

RESOLVE_OLD = "    hints.ai_family = params.ipv6 ? AF_UNSPEC : AF_INET;\n"
RESOLVE_NEW = (
    "    /* Embedded engine: only use IPv6 when a real physical IPv6 uplink\n"
    "     * exists; otherwise force IPv4-only resolution. */\n"
    "    hints.ai_family = (params.ipv6 && zdpi_ipv6_available())\n"
    "        ? AF_UNSPEC : AF_INET;\n"
)

I6_OLD = """        case S_ATP_I6:
            if (!params.ipv6)
                return -S_ER_ATP;
            else {
                addr->in6.sin6_family = AF_INET6;
                addr->in6.sin6_addr = r->dst.i6.ip;
            }
"""

I6_NEW = """        case S_ATP_I6:
            /* Reject raw IPv6 targets (ATYP 0x04) when IPv6 is disabled or no
             * usable physical IPv6 uplink exists. Reply with SOCKS5 REP 0x08
             * \"Address type not supported\" (RFC 1928), not REP 0x01/0x04. */
            if (!params.ipv6 || !zdpi_ipv6_available()) {
                union sockaddr_u target6 = {0};
                target6.in6.sin6_family = AF_INET6;
                target6.in6.sin6_addr = r->dst.i6.ip;
                LOG(LOG_E, "ss: ipv6 unavailable, rejecting [%s] (ATYP 0x04, REP 0x08)\\n",
                    straddr(target6).s);
                return -S_ER_ATP;
            }
            else {
                addr->in6.sin6_family = AF_INET6;
                addr->in6.sin6_addr = r->dst.i6.ip;
            }
"""

# Previous revision of this script used REP 0x04 (-S_ER_HOST) here. Keep the
# upgrade path idempotent so an already-patched build tree is fixed in place.
I6_LEGACY_NEW = """        case S_ATP_I6:
            /* Reject raw IPv6 targets when no usable physical IPv6 uplink
             * exists. Reply with SOCKS5 REP 0x04 (host unreachable) instead
             * of the generic ATYP / general failure codes. */
            if (!params.ipv6 || !zdpi_ipv6_available()) {
                union sockaddr_u target6 = {0};
                target6.in6.sin6_family = AF_INET6;
                target6.in6.sin6_addr = r->dst.i6.ip;
                LOG(LOG_E, "ss: ipv6 unavailable, rejecting [%s]\\n",
                    straddr(target6).s);
                return -S_ER_HOST;
            }
            else {
                addr->in6.sin6_family = AF_INET6;
                addr->in6.sin6_addr = r->dst.i6.ip;
            }
"""

SOCK_ANCHOR = """    if (dst->sa.sa_family != params.baddr.sa.sa_family) {
        LOG(LOG_E, "different addresses family\\n");
        return -1;
    }
"""

SOCK_GUARD = """    if (dst->sa.sa_family == AF_INET6 &&
            !IN6_IS_ADDR_V4MAPPED(&dst->in6.sin6_addr) &&
            (!params.ipv6 || !zdpi_ipv6_available())) {
        LOG(LOG_E, "remote_sock: ipv6 unavailable, refusing raw ipv6 target\\n");
        return -1;
    }
"""

SOCK_NEW = SOCK_ANCHOR + SOCK_GUARD


def fail(message: str) -> None:
    print(f"apply_proxy_patch.py: error: {message}", file=sys.stderr)
    sys.exit(1)


def require_once(text: str, needle: str, what: str) -> None:
    count = text.count(needle)
    if count != 1:
        fail(f"{what}: expected exactly one match, found {count}")


def main() -> None:
    path = Path(sys.argv[1] if len(sys.argv) > 1 else "proxy.c")
    if not path.is_file():
        fail(f"file not found: {path}")

    original = path.read_text()
    text = original
    changed = []

    # 1. Add #include "zdpi.h".
    if '#include "zdpi.h"' not in text:
        require_once(text, INCLUDE_OLD, "include block")
        text = text.replace(INCLUDE_OLD, INCLUDE_NEW, 1)
        changed.append("include")

    # 2. resolve(): IPv4-only when IPv6 is disabled or no physical IPv6 uplink.
    if RESOLVE_NEW not in text:
        if RESOLVE_OLD in text:
            require_once(text, RESOLVE_OLD, "resolve() family selection")
            text = text.replace(RESOLVE_OLD, RESOLVE_NEW, 1)
            changed.append("resolve")
        else:
            fail("resolve() family selection pattern not found (unsupported vendor version?)")

    # 3. s5_get_addr(): reject raw IPv6 cleanly with -S_ER_ATP (REP 0x08).
    if I6_NEW not in text:
        if I6_OLD in text:
            require_once(text, I6_OLD, "s5_get_addr S_ATP_I6 block")
            text = text.replace(I6_OLD, I6_NEW, 1)
            changed.append("s5_get_addr")
        elif I6_LEGACY_NEW in text:
            require_once(text, I6_LEGACY_NEW, "legacy s5_get_addr S_ATP_I6 patch")
            text = text.replace(I6_LEGACY_NEW, I6_NEW, 1)
            changed.append("s5_get_addr(upgrade)")
        else:
            fail("s5_get_addr S_ATP_I6 block pattern not found (unsupported vendor version?)")

    # 4. remote_sock(): refuse raw IPv6 dial when IPv6 is unavailable.
    if SOCK_GUARD not in text:
        require_once(text, SOCK_ANCHOR, "remote_sock family check")
        text = text.replace(SOCK_ANCHOR, SOCK_NEW, 1)
        changed.append("remote_sock")

    # Post-conditions: verify all patched blocks exist and originals are gone.
    checks = [
        ('#include "zdpi.h"' in text, 'zdpi.h include missing'),
        (RESOLVE_NEW in text, 'resolve() patch missing'),
        (RESOLVE_OLD not in text, 'old resolve() code still present'),
        ('hints.ai_flags = AI_ADDRCONFIG;' in text,
         'AI_ADDRCONFIG behavior changed'),
        ('hints.ai_flags |= AI_NUMERICHOST;' in text,
         'no-resolve behavior changed'),
        (I6_NEW in text, 's5_get_addr S_ATP_I6 patch missing'),
        (I6_OLD not in text, 'old S_ATP_I6 block still present'),
        (I6_LEGACY_NEW not in text, 'legacy S_ER_HOST raw IPv6 patch still present'),
        (SOCK_GUARD in text, 'remote_sock IPv6 guard missing'),
        ('return -S_ER_ATP;' in I6_NEW,
         'raw IPv6 reject code is not S_ER_ATP (REP 0x08)'),
        ('return -S_ER_HOST;' not in I6_NEW,
         'raw IPv6 must not be rejected with S_ER_HOST (REP 0x04)'),
    ]
    for ok, message in checks:
        if not ok:
            fail(f"post-condition failed: {message}")

    if text != original:
        path.write_text(text)

    if changed:
        print(f"apply_proxy_patch.py: patched {path} ({', '.join(changed)})")
    else:
        print(f"apply_proxy_patch.py: {path} already patched, verified")


if __name__ == "__main__":
    main()
