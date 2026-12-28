#!/usr/bin/env bash
# dnsnova installer
#
#   curl -fsSL https://raw.githubusercontent.com/harryheros/dnsnova/main/install.sh | sh
#
# Installs or upgrades dnsnova, or removes it (--uninstall). With no options
# it asks nothing: it installs dnsnova for the internet, starts the web
# interface on port 7000 of this server only (reach it through an SSH tunnel)
# and prints how to open it; everything else is set up in the browser. For a
# home or office network (--lan, or by itself when this server has only
# private IPv4 addresses and is not a cloud server), the web interface opens
# directly from that network instead. Run with
# --help for the options that configure everything here instead.
# Run by sh (curl ... | sh): fetch the script again and run it with bash.
if [ -z "${BASH_VERSION:-}" ]; then
    if command -v bash >/dev/null 2>&1; then
        if command -v curl >/dev/null 2>&1; then
            exec bash -c "$(curl -fsSL https://raw.githubusercontent.com/harryheros/dnsnova/main/install.sh)" install.sh "$@"
        elif command -v wget >/dev/null 2>&1; then
            exec bash -c "$(wget -qO- https://raw.githubusercontent.com/harryheros/dnsnova/main/install.sh)" install.sh "$@"
        fi
    fi
    echo "error: this installer needs bash, and curl or wget" >&2
    exit 1
fi
set -euo pipefail

# Not root: use sudo when there is one (Debian often has none; then log in
# as root, for example with "su -", and run the command again).
if [ "$(id -u)" -ne 0 ] && [ -z "${DNSNOVA_ROOT:-}" ]; then
    if command -v sudo >/dev/null 2>&1; then
        if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then exec sudo bash "${BASH_SOURCE[0]}" "$@"; fi
        exec sudo bash -c "$(curl -fsSL https://raw.githubusercontent.com/harryheros/dnsnova/main/install.sh)" install.sh "$@"
    fi
    echo "error: run this as root (for example, log in with: su -)" >&2
    exit 1
fi

REPO="harryheros/dnsnova"
ROOT="${DNSNOVA_ROOT:-}"                      # install prefix (tests only)
BIN="$ROOT/usr/local/bin/dnsnova"
ETC="$ROOT/etc/dnsnova"
CONF="$ETC/dnsnova.toml"
VAR="$ROOT/var/lib/dnsnova"
UNIT="$ROOT/etc/systemd/system/dnsnova.service"
SYSCTL="$ROOT/etc/sysctl.d/90-dnsnova.conf"
DROPIN="$ROOT/etc/systemd/system/dnsnova.service.d"
CERTBOT_HOOK="$ROOT/etc/letsencrypt/renewal-hooks/deploy/dnsnova.sh"
USER_NAME="dnsnova"
SKIP_SYSTEMD="${DNSNOVA_SKIP_SYSTEMD:-0}"     # tests only

# ── options ──
YES=0 FORCE=0 UNINSTALL=0 PURGE=0 DOH_PROXY=0 IP_CERT=1 LAN=0
MODE="" VERSION="" DOMAIN="" EMAIL="" CERT_FILE="" KEY_FILE="" ADMIN="" ADMIN_PORT=7000
LISTEN=() UPSTREAMS=() FALLBACKS=() ALLOW=()
METRICS_PORT=9153 CERTBOT_LIVE="" GIVEN=0

usage() {
    cat <<'EOF'
Usage: install.sh [options]

With no options: install a server for the internet, start the web
interface on port 7000 of this server only and print how to open it through
an SSH tunnel; or, when this server has only private IPv4 addresses and is
not a cloud server, as with --lan. Choose addresses, upstreams and
everything else in the browser.

  --lan                   install for a home or office network: DNS answers private
                          networks only, and the web interface opens directly from
                          them (http://<this server>:7000, no setup code)
  --admin-port PORT       port for the web interface (default 7000)
  --admin public          (without --lan) also open the web interface to other
                          machines, over HTTPS once a domain's certificate is ready
  --version vX.Y.Z        install this release instead of the latest

Configure here instead of in the browser (for scripts):
  --mode public|private   who may query: anyone (with rate limits) or listed networks
  --listen ADDR:PORT      address to serve DNS on; repeatable (default: every
                          public address of this host, port 53)
  --upstream URL          upstream resolver; repeatable, required for a new install
                          e.g. https://1.1.1.1/dns-query  tls://dns.google  8.8.8.8
  --fallback URL          upstream used only when the primaries fail; repeatable
  --allow CIDR            network allowed in private mode; repeatable
  --domain NAME           enable DNS over TLS (TCP 853), DNS over QUIC (UDP 853) and
                          DNS over HTTPS (TCP and UDP 443, HTTP/2 and HTTP/3) with
                          an automatic Let's Encrypt certificate for NAME
  --email ADDR            contact address for Let's Encrypt (optional)
  --no-ip-cert            do not include this host's IP addresses in the
                          certificate (they let clients upgrade to encrypted DNS
                          automatically; such certificates are renewed every few days)
  --doh-proxy             serve DNS over HTTPS on 127.0.0.1:8053 for nginx instead
  --cert-file PATH        with --doh-proxy: certificate for DNS over TLS and QUIC (e.g. nginx's)
  --key-file PATH         its private key
  --admin local|public|off
                          admin API and web interface (on --admin-port): local = only
                          from this server, through an SSH tunnel (the default for
                          the internet); public = also from other machines: from the
                          allowed private networks directly in private mode (the
                          default with --lan), otherwise over HTTPS only, once a
                          certificate exists; off = not at all. Given, the server
                          is never taken for a home or office one by itself
  --yes                  accepted for compatibility (the installer asks nothing)
  --force                 continue even if another program uses port 53

Remove:
  -u, --uninstall         stop and remove dnsnova, keep the configuration
  --purge                 with --uninstall: also remove configuration and data
EOF
}

for a in "$@"; do case "$a" in -u|--uninstall|--purge|-h|--help|--yes|-y|--force|--version) ;; -*) GIVEN=1 ;; esac; done
while [ $# -gt 0 ]; do
    case "$1" in
        --mode)      MODE="${2:-}"; shift ;;
        --listen)    LISTEN+=("${2:-}"); shift ;;
        --upstream)  UPSTREAMS+=("${2:-}"); shift ;;
        --fallback)  FALLBACKS+=("${2:-}"); shift ;;
        --allow)     ALLOW+=("${2:-}"); shift ;;
        --doh-proxy) DOH_PROXY=1 ;;
        --lan)       LAN=1 ;;
        --domain)    DOMAIN="${2:-}"; shift ;;
        --email)     EMAIL="${2:-}"; shift ;;
        --no-ip-cert) IP_CERT=0 ;;
        --cert-file) CERT_FILE="${2:-}"; shift ;;
        --key-file)  KEY_FILE="${2:-}"; shift ;;
        --admin)     ADMIN="${2:-}"; shift ;;
        --admin-port) ADMIN_PORT="${2:-}"; shift ;;
        --version)   VERSION="${2:-}"; shift ;;
        --yes|-y)    YES=1 ;;
        --force)     FORCE=1 ;;
        -u|--uninstall) UNINSTALL=1 ;;
        --purge)     PURGE=1 ;;
        -h|--help)   usage; exit 0 ;;
        *)           echo "Unknown option: $1 (see --help)" >&2; exit 2 ;;
    esac
    shift
done

# ── output ──
if [ -t 1 ]; then B=$'\033[1m' G=$'\033[32m' Y=$'\033[33m' R=$'\033[31m' N=$'\033[0m'; else B="" G="" Y="" R="" N=""; fi
step() { echo "${B}==>${N} $*"; }
ok()   { echo "  ${G}✓${N} $*"; }
warn() { echo "  ${Y}!${N} $*"; }
die()  { echo "${R}error:${N} $*" >&2; exit 1; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# The installer asks no questions: a plain install is finished in the
# browser, and the options cover unattended installs.
TTY=""
ask() { # ask "question" default -> REPLY
    local q="$1" def="${2:-}"
    if [ -z "$TTY" ]; then REPLY="$def"; return; fi
    if [ -n "$def" ]; then printf '%s [%s]: ' "$q" "$def" > /dev/tty; else printf '%s: ' "$q" > /dev/tty; fi
    IFS= read -r REPLY < /dev/tty || REPLY=""
    [ -n "$REPLY" ] || REPLY="$def"
}

have() { command -v "$1" >/dev/null 2>&1; }
systemd() { [ "$SKIP_SYSTEMD" = "1" ] || systemctl "$@"; }

# ── checks ──
preflight() {
    [ "$(id -u)" -eq 0 ] || [ -n "$ROOT" ] || die "run as root"
    [ "$(uname -s)" = "Linux" ] || die "dnsnova supports Linux only"
    if [ "$SKIP_SYSTEMD" != "1" ]; then
        [ -d /run/systemd/system ] || die "systemd is required"
    fi
    case "$(uname -m)" in
        x86_64|amd64)  ARCH=amd64 ;;
        aarch64|arm64) ARCH=arm64 ;;
        armv6l|armv7l|armv8l|armhf) ARCH=arm ;;  # 32-bit ARM, e.g. Raspberry Pi OS 32-bit
        *) die "unsupported CPU architecture: $(uname -m) (amd64, arm64 and 32-bit ARM are supported)" ;;
    esac
    have sha256sum || die "sha256sum is required"
    have tar || die "tar is required"
    if have curl; then DL="curl"; elif have wget; then DL="wget"; else die "curl or wget is required"; fi
}

# HTTPS only: a download over plain HTTP could be swapped on the way. A
# mirror given in DNSNOVA_RELEASE_URL may be plain HTTP (a local test).
PROTO='=https'
case "${DNSNOVA_RELEASE_URL:-}" in http://*) PROTO='=https,http' ;; esac

fetch() { # fetch URL FILE [progress]
    # a progress bar for the download itself, when someone is watching
    if [ -n "${3:-}" ] && [ -t 2 ]; then
        if [ "$DL" = curl ]; then curl -fL -# --proto "$PROTO" --retry 2 -o "$2" "$1"
        elif wget --help 2>&1 | grep -q -- --show-progress; then wget -q --show-progress -O "$2" "$1"
        else wget -O "$2" "$1"; fi
        return
    fi
    if [ "$DL" = curl ]; then curl -fsSL --proto "$PROTO" --retry 2 -o "$2" "$1"
    else wget -q -O "$2" "$1"; fi
}

# ── download and verify ──
download() {
    local base
    if [ -n "${DNSNOVA_RELEASE_URL:-}" ]; then
        base="$DNSNOVA_RELEASE_URL"
    elif [ -n "$VERSION" ]; then
        base="https://github.com/$REPO/releases/download/$VERSION"
    else
        base="https://github.com/$REPO/releases/latest/download"
    fi
    local asset="dnsnova-linux-$ARCH.tar.gz"
    step "Downloading $asset"
    fetch "$base/$asset" "$TMP/$asset" progress || die "download failed: $base/$asset
  Has a release been published? See https://github.com/$REPO/releases"
    fetch "$base/SHA256SUMS" "$TMP/SHA256SUMS" || die "could not download SHA256SUMS"
    (cd "$TMP" && grep " $asset\$" SHA256SUMS | sha256sum -c --status) \
        || die "checksum mismatch for $asset: refusing to install"
    ok "checksum verified"
    tar -xzf "$TMP/$asset" -C "$TMP"
    PKG="$(find "$TMP" -mindepth 1 -maxdepth 1 -type d -name 'dnsnova-*' | head -n1)"
    [ -n "$PKG" ] && [ -x "$PKG/dnsnova" ] || die "unexpected archive layout"
    NEW_VERSION="$("$PKG/dnsnova" -v 2>/dev/null | awk '{print $2}')"
    ok "dnsnova ${NEW_VERSION:-unknown}"
}

# ── ports ──
# listeners PORT -> "program address" for every other program listening on
# PORT (TCP or UDP); nothing without ss.
listeners() {
    have ss || return 0
    { ss -H -lnup "sport = :$1"; ss -H -lntp "sport = :$1"; } 2>/dev/null |
        awk '/"dnsnova"/ { next } { p = "another-program"; if (match($0, /users:\(\("[^"]*"/)) p = substr($0, RSTART + 9, RLENGTH - 10); print p, $4 }' |
        sort -u || true
}

# host_of ADDR:PORT -> the address alone: no brackets, no %interface
host_of() { local h="${1%:*}"; h="${h#[}"; h="${h%]}"; printf '%s' "${h%%%*}"; }

# taken_by HOST PORT -> the programs whose sockets keep dnsnova from binding
# HOST:PORT: on the same address, or either side on every address. Another
# DNS server on its own address (systemd-resolved on 127.0.0.53, dnsmasq on
# libvirt's 192.168.122.1, NetworkManager's on 127.0.1.1) is no conflict.
taken_by() {
    local want="$1" port="$2" prog addr h
    case "$want" in "*"|"") want="::" ;; esac # ":7000": every address, both families
    listeners "$port" | while read -r prog addr; do
        h="$(host_of "$addr")"
        case "$h" in
            "*"|"::") echo "$prog"; continue ;;                 # every address, both families
            0.0.0.0) case "$want" in *:*) ;; *) echo "$prog" ;; esac; continue ;;
        esac
        case "$want" in
            0.0.0.0) case "$h" in *:*) ;; *) echo "$prog" ;; esac ;;
            ::) echo "$prog" ;;
            *) if [ "$h" = "$want" ]; then echo "$prog"; fi ;;
        esac
    done | sort -u | tr '\n' ' ' | sed 's/ $//' || true
}

# port_users PORT -> "prog (addr), ..." of every other program on PORT
port_users() {
    listeners "$1" |
        awk '$2 ~ /^127\.0\.0\.5[34](%[a-z0-9]+)?:/ { next } { a[$1] = a[$1] (a[$1] ? " " : "") $2 } END { for (p in a) printf "%s%s (%s)", (n++ ? ", " : ""), p, a[p] }' || true
}

check_ports() { # check_ports HOST:PORT...
    local l busy=0 users
    for l in "$@"; do
        users="$(taken_by "$(host_of "$l")" "${l##*:}")"
        [ -n "$users" ] || continue
        busy=1
        warn "$l is already in use by: $users"
        case "$users" in *AdGuardHome*) warn "stop it first: systemctl disable --now AdGuardHome" ;; esac
    done
    [ "$busy" -eq 1 ] || return 0
    if [ "$FORCE" -eq 1 ]; then warn "continuing because of --force"; return 0; fi
    if [ -n "$TTY" ]; then
        ask "Continue anyway? dnsnova will fail to start on addresses that are taken (y/N)" "n"
        case "$REPLY" in y|Y|yes) return 0 ;; esac
    fi
    die "an address dnsnova needs is in use; stop the other program, choose other addresses with --listen, or run with --force"
}

# metrics_port: 9153 (a common metrics port), or the next free one
metrics_port() {
    local p
    for p in $(seq 9153 9163); do
        [ -n "$(taken_by 127.0.0.1 "$p")" ] || { METRICS_PORT="$p"; return; }
    done
}

# ── configuration (new installs only) ──
# This host's addresses, IPv4 first. As the web setup: not those of virtual
# bridges (containers, VMs) and not IPv6 privacy addresses, which change
# every day or so (a listen address that goes away is no longer answered).
VIRTUAL_IFS='^(docker|veth|br-|virbr|cni|flannel|lxc|lxd|vmnet|vboxnet|zt)'
public_addrs() {
    if ! have ip; then
        hostname -I 2>/dev/null | tr ' ' '\n' | grep -v -i -e '^$' -e '^fe80' -e '^127\.' -e '^::1$' || true
        return 0
    fi
    local fam
    for fam in -4 -6; do
        ip -o "$fam" addr show scope global 2>/dev/null |
            awk -v virt="$VIRTUAL_IFS" '$2 ~ virt || / temporary/ || / deprecated/ { next } { split($4, a, "/"); print a[1] }' |
            grep -v -i '^fe80' || true
    done
}

public_listen_ips() { # prints listen IPs that a public CA could reach
    local l h
    for l in "${LISTEN[@]}"; do
        h="${l%:*}"; h="${h#[}"; h="${h%]}"
        case "$h" in
            10.*|127.*|192.168.*|169.254.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*|fc*|fd*|fe80*|::1|0.0.0.0|::|"") ;;
            *) echo "$h" ;;
        esac
    done
}

fmt_addr() { case "$1" in *:*) printf '[%s]:53' "$1" ;; *) printf '%s:53' "$1" ;; esac; }

toml_list() { # toml_list items... -> ["a", "b"]
    local out="" x
    for x in "$@"; do
        case "$x" in *[\"\\]*) die "invalid character in: $x" ;; esac
        out="$out${out:+, }\"$x\""
    done
    printf '[%s]' "$out"
}

# the address other machines most likely use to reach this one
primary_ip() {
    local a=""
    if have ip; then
        a="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") { print $(i + 1); exit }}')"
        [ -n "$a" ] || a="$(ip -6 route get 2606:4700:4700::1111 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") { print $(i + 1); exit }}')"
    fi
    [ -n "$a" ] || a="$(public_addrs | head -n1)"
    [ -n "$a" ] || a="$(hostname -I 2>/dev/null | awk '{print $1}')"
    case "$a" in *:*) a="[$a]" ;; esac
    printf '%s' "$a"
}

# LAN_NETS are the networks a home or office install serves (as the setup
# wizard's "My network"): private, shared (CGNAT, VPNs such as Tailscale)
# and unique local IPv6 addresses, none of them routed on the internet.
LAN_NETS=(10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 fc00::/7)

# private_v4: this host's IPv4 addresses are all private (RFC 1918), and
# there is one: a machine on a home or office network, or a cloud server
# behind NAT. Its IPv6 addresses do not tell: at home they are often global,
# with the router keeping the internet out. (Shared addresses, 100.64.0.0/10,
# may be a provider's network shared with others: not taken for a home.)
private_v4() {
    local a n=0
    while read -r a; do
        case "$a" in
            *:*) ;;
            10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*) n=$((n + 1)) ;;
            *) return 1 ;;
        esac
    done < <(public_addrs)
    [ "$n" -gt 0 ]
}

# METADATA is where a cloud tells its servers about themselves (tests: a
# stand-in).
METADATA="${DNSNOVA_METADATA_URL:-http://169.254.169.254/}"

# cloud_server prints what shows this host to be a cloud server, or
# nothing: the maker its firmware names, or a metadata service answering at
# METADATA (any answer, even a refusal: on a home or office network
# nothing answers there; the wait is at most two seconds).
cloud_server() {
    local f v
    for f in sys_vendor product_name chassis_asset_tag; do
        [ -r "$ROOT/sys/class/dmi/id/$f" ] || continue
        v="$(tr -d '\0' < "$ROOT/sys/class/dmi/id/$f")"
        case "$v" in
            # (the last: the asset tag of every Azure virtual machine)
            *"Amazon EC2"*|*"Google Compute Engine"*|*OracleCloud*|*"Alibaba Cloud"*|*"Tencent Cloud"*|*OpenStack*|*DigitalOcean*|*Hetzner*|*Vultr*|*Linode*|*Akamai*|*Scaleway*|*OVH*|7783-7084-3265-9085-8269-3286-77)
                echo "$v"; return ;;
        esac
    done
    local answered=0 rc=0
    if [ "$DL" = curl ]; then
        if [ "$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' --connect-timeout 1 -m 2 "$METADATA" 2>/dev/null)" != 000 ]; then answered=1; fi
    else
        wget -q --no-proxy -T 2 -t 1 -O /dev/null "$METADATA" 2>/dev/null || rc=$?
        if [ "$rc" -eq 0 ] || [ "$rc" -eq 8 ]; then answered=1; fi # (8: an error page is an answer)
    fi
    if [ "$answered" -eq 1 ]; then echo "a cloud metadata service answers"; fi
}

# auto_lan installs for a home or office network, as --lan does, when no
# option says otherwise (--lan, --admin) and this host can only be on one:
# private IPv4 addresses only, and nothing of a cloud server. CLOUD: what
# showed a cloud server instead.
AUTO_LAN=0 CLOUD=""
auto_lan() {
    { [ "$LAN" -eq 0 ] && [ -z "$ADMIN" ] && private_v4; } || return 0
    CLOUD="$(cloud_server)"
    [ -n "$CLOUD" ] || LAN=1 AUTO_LAN=1
}

# simple: no DNS options given, so DNS is set up in the browser
simple() {
    [ ${#LISTEN[@]} -eq 0 ] && [ ${#UPSTREAMS[@]} -eq 0 ] && [ -z "$MODE" ] && [ ${#ALLOW[@]} -eq 0 ] &&
        [ -z "$DOMAIN" ] && [ -z "$CERT_FILE" ] && [ "$DOH_PROXY" -eq 0 ]
}

configure_simple() {
    step "Configuring"
    case "$ADMIN_PORT" in ''|*[!0-9]*) die "--admin-port must be a number" ;; esac
    local def=local mode=public
    [ "$LAN" -eq 0 ] || def=public mode=private
    case "${ADMIN:-$def}" in
        local)  ADMIN=local ;;
        public) ADMIN=public ;;
        *) die "--admin off needs the DNS options (--listen, --upstream, ...): there would be nothing to set it up with" ;;
    esac
    mkdir -p "$TMP/cfg"
    local f="$TMP/cfg/dnsnova.toml" listen=":$ADMIN_PORT"
    [ "$ADMIN" = local ] && listen="127.0.0.1:$ADMIN_PORT"
    {
        echo "# dnsnova configuration, written by install.sh on $(date -u +%Y-%m-%d)."
        echo "# Every setting is described in /usr/local/share/doc/dnsnova/dnsnova.example.toml."
        echo "# Changes are applied automatically when this file is saved."
        echo "# DNS starts once setup is finished in the web interface."
        echo
        echo "[server]"
        echo "mode = \"$mode\""
        echo "listen = []"
        echo
        if [ "$mode" = private ]; then
            echo "[access]"
            echo "# a home or office network: DNS, and the web interface over plain HTTP,"
            echo "# for these networks only"
            echo "allow = $(toml_list "${LAN_NETS[@]}")"
            echo
        fi
        echo "[upstream]"
        echo "primary = []"
        echo
        echo "[metrics]"
        echo "listen = \"127.0.0.1:$METRICS_PORT\""
        echo
        echo "[admin]"
        echo "listen = \"$listen\""
    } > "$f"
    local errs
    if ! errs="$("$PKG/dnsnova" -t -c "$f" 2>&1)"; then
        echo "$errs" | sed "s#$TMP/cfg/##" >&2
        die "the configuration is not valid; nothing was installed"
    fi
    ok "configuration valid"
    NEW_CONF="$f"
}

configure() {
    step "Configuring"
    local addrs=() a
    while IFS= read -r a; do [ -n "$a" ] && addrs+=("$a"); done < <(public_addrs)

    # listen addresses
    if [ ${#LISTEN[@]} -eq 0 ]; then
        local defaults=() users
        for a in "${addrs[@]}"; do
            users="$(taken_by "$a" 53)"
            if [ -n "$users" ]; then warn "not serving on $a: $users already answers there"; continue; fi
            defaults+=("$(fmt_addr "$a")")
        done
        # As the web setup does: also 127.0.0.1, so programs on this machine
        # can use it (nameserver 127.0.0.1 in /etc/resolv.conf). Only when ss
        # shows it free (without ss that cannot be told), and not alone: no
        # address for anyone else.
        if [ ${#defaults[@]} -gt 0 ] && have ss && [ -z "$(taken_by 127.0.0.1 53)" ]; then defaults+=("127.0.0.1:53"); fi
        if [ -n "$TTY" ]; then
            echo "  This host's public addresses: ${addrs[*]:-(none found)}"
            ask "Serve DNS on (space-separated address:port)" "${defaults[*]:-}"
            read -r -a LISTEN <<< "$REPLY"
        else
            LISTEN=("${defaults[@]}")
        fi
    fi
    if [ ${#LISTEN[@]} -eq 0 ] && [ ${#addrs[@]} -gt 0 ]; then
        die "port 53 is taken on every address of this host (see above): stop the other DNS server, or pass --listen"
    fi
    [ ${#LISTEN[@]} -gt 0 ] || die "no listen address: pass --listen 203.0.113.10:53"

    # mode
    if [ "$LAN" -eq 1 ]; then
        [ "${MODE:-private}" = private ] || die "--lan installs for a private network: it cannot be combined with --mode $MODE"
        MODE=private
        [ ${#ALLOW[@]} -gt 0 ] || ALLOW=("${LAN_NETS[@]}")
    fi
    if [ -z "$MODE" ]; then
        if [ -n "$TTY" ]; then
            echo "  Who may use this DNS server?"
            echo "    1) public  - anyone, protected by rate limits"
            echo "    2) private - only networks you list"
            ask "Choose" "1"
            case "$REPLY" in 2|private) MODE=private ;; *) MODE=public ;; esac
        else
            MODE=public
        fi
    fi
    case "$MODE" in public|private) ;; *) die "--mode must be public or private" ;; esac

    if [ "$MODE" = private ] && [ ${#ALLOW[@]} -eq 0 ]; then
        local mine="${SSH_CLIENT:-}"; mine="${mine%% *}"
        if [ -n "$TTY" ]; then
            ask "Allowed networks (space-separated, e.g. 198.51.100.0/24)" "$mine"
            read -r -a ALLOW <<< "$REPLY"
        elif [ -n "$mine" ]; then
            ALLOW=("$mine")
        fi
        [ ${#ALLOW[@]} -gt 0 ] || die "private mode needs --allow"
    fi

    # upstreams: there is deliberately no default
    while [ ${#UPSTREAMS[@]} -eq 0 ]; do
        [ -n "$TTY" ] || die "no upstream: pass --upstream (e.g. --upstream https://1.1.1.1/dns-query)"
        echo "  Upstream resolvers, for example:"
        echo "    https://1.1.1.1/dns-query   https://dns.google/dns-query   tls://one.one.one.one   8.8.8.8"
        ask "Upstreams (space-separated)" ""
        read -r -a UPSTREAMS <<< "$REPLY"
    done
    if [ ${#FALLBACKS[@]} -eq 0 ] && [ -n "$TTY" ]; then
        ask "Fallback upstreams, used only if those fail (optional)" ""
        read -r -a FALLBACKS <<< "$REPLY"
    fi

    if [ "$DOH_PROXY" -eq 0 ] && [ -n "$TTY" ]; then
        ask "Serve DNS over HTTPS through nginx on 127.0.0.1:8053? (y/N)" "n"
        case "$REPLY" in y|Y|yes) DOH_PROXY=1 ;; esac
    fi

    # encrypted DNS
    if [ "$DOH_PROXY" -eq 0 ] && [ -z "$DOMAIN" ] && [ -n "$TTY" ]; then
        echo "  Encrypted DNS (DNS over TLS and QUIC on 853, DNS over HTTPS on 443) needs a domain"
        echo "  name pointing to this server. A Let's Encrypt certificate is obtained and"
        echo "  renewed automatically."
        ask "Domain for encrypted DNS (leave empty to skip)" ""
        DOMAIN="$REPLY"
        if [ -n "$DOMAIN" ] && [ -z "$EMAIL" ]; then
            ask "Contact email for Let's Encrypt (optional)" ""
            EMAIL="$REPLY"
        fi
    fi
    if [ "$DOH_PROXY" -eq 1 ] && [ -z "$CERT_FILE" ] && [ -n "$TTY" ]; then
        ask "Certificate file for DNS over TLS and QUIC on 853, e.g. nginx's fullchain.pem (leave empty to skip)" ""
        CERT_FILE="$REPLY"
        if [ -n "$CERT_FILE" ]; then
            ask "Private key file" "${CERT_FILE%/*}/privkey.pem"
            KEY_FILE="$REPLY"
        fi
    fi
    # admin interface: without a terminal, the safer one
    case "$ADMIN_PORT" in ''|*[!0-9]*) die "--admin-port must be a number" ;; esac
    [ "$ADMIN_PORT" -ge 1 ] && [ "$ADMIN_PORT" -le 65535 ] || die "--admin-port must be 1 to 65535"
    [ -n "$ADMIN" ] || [ "$LAN" -eq 0 ] || ADMIN=public
    while [ -z "$ADMIN" ]; do
        if [ -z "$TTY" ]; then ADMIN=local; break; fi
        echo "  How should the admin interface (port $ADMIN_PORT) be reached?"
        echo "    1) only from this server, through an SSH tunnel (more secure)"
        if [ "$MODE" = private ]; then
            echo "    2) also directly from the allowed networks, with a password"
        else
            echo "    2) also from other machines, over HTTPS with a password ${B}(needs a certificate: --domain or --cert-file)${N}"
        fi
        ask "Choose 1 or 2" ""
        case "$REPLY" in 1) ADMIN=local ;; 2) ADMIN=public ;; esac
    done
    case "$ADMIN" in local|public|off) ;; *) die "--admin must be local, public or off" ;; esac

    [ -z "$DOMAIN" ] || [ "$DOH_PROXY" -eq 0 ] || die "--domain and --doh-proxy cannot be combined: nginx owns port 443; use --cert-file/--key-file for DoT"
    if [ -n "$CERT_FILE" ] && [ -z "$KEY_FILE" ]; then die "--cert-file needs --key-file"; fi
    if [ -n "$CERT_FILE" ]; then
        [ -r "$CERT_FILE" ] || die "cannot read $CERT_FILE"
        [ -r "$KEY_FILE" ] || die "cannot read $KEY_FILE"
    fi

    # DoT, DoQ and DoH listen on the same addresses as port 53
    DOT_LISTEN=() HTTPS_LISTEN=()
    if [ -n "$DOMAIN" ] || [ -n "$CERT_FILE" ]; then
        local l host
        for l in "${LISTEN[@]}"; do
            host="${l%:*}"
            case "$host" in 127.*|"[::1]"|localhost) continue ;; esac # as the web setup: not on loopback
            DOT_LISTEN+=("$host:853")
            [ -n "$DOMAIN" ] && HTTPS_LISTEN+=("$host:443")
        done
    fi

    mkdir -p "$TMP/cfg"
    local f="$TMP/cfg/dnsnova.toml"
    {
        echo "# dnsnova configuration, written by install.sh on $(date -u +%Y-%m-%d)."
        echo "# Every setting is described in /usr/local/share/doc/dnsnova/dnsnova.example.toml."
        echo "# Changes are applied automatically when this file is saved."
        echo
        echo "[server]"
        echo "mode = \"$MODE\""
        echo "listen = $(toml_list "${LISTEN[@]}")"
        echo
        echo "[doh]"
        if [ "$DOH_PROXY" -eq 1 ]; then echo 'listen = "127.0.0.1:8053"'; else echo 'listen = ""   # e.g. "127.0.0.1:8053" behind nginx'; fi
        if [ ${#HTTPS_LISTEN[@]} -gt 0 ]; then echo "https_listen = $(toml_list "${HTTPS_LISTEN[@]}")"; fi
        echo
        if [ ${#DOT_LISTEN[@]} -gt 0 ]; then
            echo "[dot]"
            echo "listen = $(toml_list "${DOT_LISTEN[@]}")"
            echo
            echo "[doq]"
            echo "listen = $(toml_list "${DOT_LISTEN[@]}")   # UDP"
            echo
            echo "[tls]"
            if [ -n "$DOMAIN" ]; then
                echo 'certificate = "acme"'
                echo "domains = $(toml_list "$DOMAIN")"
                if [ "$IP_CERT" -eq 1 ] && [ -n "$(public_listen_ips)" ]; then
                    echo "ip_addresses = true   # lets clients upgrade to encrypted DNS automatically (DDR)"
                fi
                if [ -n "$EMAIL" ]; then echo "email = $(toml_list "$EMAIL" | tr -d '[]')"; fi
            else
                echo 'certificate = "files"'
                echo "cert_file = $(toml_list "$CERT_FILE" | tr -d '[]')"
                echo "key_file = $(toml_list "$KEY_FILE" | tr -d '[]')"
            fi
            echo
        fi
        echo "[upstream]"
        echo "primary = $(toml_list "${UPSTREAMS[@]}")"
        if [ ${#FALLBACKS[@]} -gt 0 ]; then echo "fallback = $(toml_list "${FALLBACKS[@]}")"; fi
        if [ "$MODE" = private ]; then
            echo
            echo "[access]"
            echo "allow = $(toml_list "${ALLOW[@]}")"
        fi
        echo
        echo "[metrics]"
        echo "listen = \"127.0.0.1:$METRICS_PORT\""
        case "$ADMIN" in
            local)  printf '\n[admin]\nlisten = "127.0.0.1:%s"   # reach it through an SSH tunnel\n' "$ADMIN_PORT" ;;
            public) if [ "$MODE" = private ]; then
                        printf '\n[admin]\nlisten = ":%s"   # this server and the allowed private networks\n' "$ADMIN_PORT"
                    else
                        printf '\n[admin]\nlisten = ":%s"   # other machines over HTTPS only; plain HTTP on this server alone\n' "$ADMIN_PORT"
                    fi ;;
        esac
    } > "$f"

    local errs
    if ! errs="$("$PKG/dnsnova" -t -c "$f" 2>&1)"; then
        echo "$errs" | sed "s#$TMP/cfg/##" >&2
        die "the configuration is not valid; nothing was installed"
    fi
    ok "configuration valid"
    # certbot keeps keys in directories only root can enter (0700), and
    # dnsnova runs as its own user: use copies that a certbot deploy hook
    # refreshes on every renewal (dnsnova reloads changed files)
    case "$CERT_FILE" in
        /etc/letsencrypt/live/*/*)
            CERTBOT_LIVE="$(dirname "$CERT_FILE")"
            sed -i "s#^cert_file = .*#cert_file = \"/etc/dnsnova/tls/$(basename "$CERT_FILE")\"#; s#^key_file = .*#key_file = \"/etc/dnsnova/tls/$(basename "$KEY_FILE")\"#" "$f" ;;
    esac
    NEW_CONF="$f"
}

# certbot_hook writes the deploy hook that copies a certbot certificate to
# /etc/dnsnova/tls for dnsnova, and runs it once.
certbot_hook() {
    [ -n "$CERTBOT_LIVE" ] || return 0
    install -d -m 755 "$(dirname "$CERTBOT_HOOK")"
    cat > "$CERTBOT_HOOK" <<HOOK
#!/bin/sh
# Written by the dnsnova installer: dnsnova runs as its own user and cannot
# read certbot's files, so each renewal copies them to /etc/dnsnova/tls
# (dnsnova reloads them by itself).
[ -z "\${RENEWED_LINEAGE:-}" ] || [ "\$RENEWED_LINEAGE" = "$CERTBOT_LIVE" ] || exit 0
install -d -m 750 -o $USER_NAME -g $USER_NAME $ROOT/etc/dnsnova/tls
install -m 644 -o $USER_NAME -g $USER_NAME "$ROOT$CERTBOT_LIVE/$(basename "$CERT_FILE")" $ROOT/etc/dnsnova/tls/
install -m 600 -o $USER_NAME -g $USER_NAME "$ROOT$CERTBOT_LIVE/$(basename "$KEY_FILE")" $ROOT/etc/dnsnova/tls/
HOOK
    chmod 755 "$CERTBOT_HOOK"
    if [ -z "$ROOT" ]; then
        "$CERTBOT_HOOK" || die "could not copy the certificate from $CERTBOT_LIVE"
    fi
    ok "certificate copied to /etc/dnsnova/tls; certbot copies it again on each renewal ($CERTBOT_HOOK)"
}

# ── install ──
install_files() {
    step "Installing"
    if [ -z "$ROOT" ] && ! id "$USER_NAME" >/dev/null 2>&1; then
        useradd --system --no-create-home --home-dir /var/lib/dnsnova --shell /usr/sbin/nologin "$USER_NAME"
        ok "created system user $USER_NAME"
    fi
    install -d -m 755 "$(dirname "$BIN")" "$(dirname "$UNIT")" "$ROOT/usr/local/share/doc/dnsnova"
    install -d -m 750 "$ETC" "$VAR"
    if [ -z "$ROOT" ]; then chown "$USER_NAME:$USER_NAME" "$ETC" "$VAR"; fi
    if [ -n "${NEW_CONF:-}" ]; then
        install -m 640 "$NEW_CONF" "$CONF"
        if [ -z "$ROOT" ]; then chown "$USER_NAME:$USER_NAME" "$CONF"; fi
        ok "wrote $CONF"
    fi
    local doc
    for doc in dnsnova.example.toml nginx-doh.conf; do
        if [ -f "$PKG/$doc" ]; then install -m 644 "$PKG/$doc" "$ROOT/usr/local/share/doc/dnsnova/$doc"; fi
    done
    install -m 644 "$PKG/dnsnova.service" "$UNIT"
    install -m 755 "$PKG/dnsnova" "$BIN.new"
    mv -f "$BIN.new" "$BIN"
    ok "installed $BIN"
    certbot_hook
    tune_udp
    sandbox_check
}

# Some containers (LXC without nesting, OpenVZ) cannot give a service its
# own view of the file system, and the unit's sandbox then keeps dnsnova
# from starting at all ("status=226/NAMESPACE"). Try the same settings on a
# throwaway unit; if they fail, run without them here.
sandbox_check() {
    local ok_=1
    if [ -n "${DNSNOVA_TEST_SANDBOX:-}" ]; then            # tests only
        [ "$DNSNOVA_TEST_SANDBOX" = ok ] || ok_=0
    elif [ "$SKIP_SYSTEMD" != "1" ] && have systemd-run; then
        systemd-run --quiet --wait --collect -p PrivateTmp=yes -p PrivateDevices=yes \
            -p ProtectSystem=strict -p ProtectHome=yes /bin/sh -c true >/dev/null 2>&1 || ok_=0
    fi
    if [ "$ok_" -eq 1 ]; then
        rm -f "$DROPIN/sandbox.conf"
        rmdir "$DROPIN" 2>/dev/null || true
        return 0
    fi
    install -d -m 755 "$DROPIN"
    cat > "$DROPIN/sandbox.conf" <<'UNIT'
# Written by the dnsnova installer: this system (a container) cannot set up
# the sandbox, so dnsnova runs without it, still as its own user with only
# the right to bind low ports.
[Service]
PrivateTmp=no
PrivateDevices=no
ProtectSystem=no
ProtectHome=no
ProtectKernelTunables=no
ProtectKernelModules=no
ProtectKernelLogs=no
ProtectControlGroups=no
ProtectClock=no
ProtectHostname=no
RestrictNamespaces=no
UNIT
    warn "service sandboxing is unavailable (a container?); DNSNova will run without the systemd sandbox ($DROPIN/sandbox.conf)"
}

# The kernel caps socket buffers (net.core.rmem_max, often about 200 KB),
# below the 4 MB dnsnova asks for to absorb bursts of UDP queries (and the
# 7 MB QUIC asks for). Raise the caps, never lower them.
SOCKBUF=7500000
tune_udp() {
    local key cur lines=""
    for key in rmem_max wmem_max; do
        cur="$(cat "/proc/sys/net/core/$key" 2>/dev/null || echo 0)"
        if [ "$cur" -lt "$SOCKBUF" ] 2>/dev/null; then lines="${lines}net.core.$key = $SOCKBUF"$'\n'; fi
    done
    [ -n "$lines" ] || return 0
    install -d -m 755 "$(dirname "$SYSCTL")"
    { echo "# written by the dnsnova installer: room for bursts of DNS queries over UDP"; printf '%s' "$lines"; } >"$SYSCTL"
    [ -z "$ROOT" ] || return 0
    if sysctl -q -p "$SYSCTL" >/dev/null 2>&1; then
        ok "raised the UDP socket buffer limit to 7.5 MB ($SYSCTL)"
    else
        warn "could not raise the UDP socket buffer limit (in a container, the host sets it): dnsnova works, but may drop queries in bursts"
    fi
}

# metrics_addr: the [metrics] listen address in the configuration, if any
metrics_addr() {
    awk -F'"' '/^\[/ { sec = $0 } sec == "[metrics]" && $1 ~ /^listen *= *$/ { print $2; exit }' "$CONF" 2>/dev/null
}

healthy() { # wait up to 10 s for the service to answer its health check
    [ "$SKIP_SYSTEMD" = "1" ] && return 0
    local i m
    m="$(metrics_addr)"
    case "$m" in :*) m="127.0.0.1$m" ;; 0.0.0.0:*) m="127.0.0.1:${m##*:}" ;; esac
    for i in $(seq 1 20); do
        if systemctl is-active --quiet dnsnova; then
            [ -n "$m" ] || return 0 # metrics not enabled
            if [ "$DL" = curl ]; then curl -fsS -m 2 "http://$m/healthz" >/dev/null 2>&1 && return 0
            else wget -q -T 2 -O /dev/null "http://$m/healthz" && return 0; fi
        fi
        sleep 0.5
    done
    return 1
}

fresh_install() {
    preflight
    download
    if simple; then
        auto_lan
        metrics_port
        configure_simple
        if [ "$ADMIN" = local ]; then check_ports "127.0.0.1:$ADMIN_PORT"; else check_ports ":$ADMIN_PORT"; fi
        local dns
        dns="$(port_users 53)"
        if [ -n "$dns" ]; then
            warn "port 53 is already in use by: $dns"
            case "$dns" in *AdGuardHome*) warn "stop it before you finish setup: systemctl disable --now AdGuardHome" ;;
                *) warn "stop that service, or choose a different DNS listen address before you finish setup" ;; esac
        fi
        install_files
        systemd daemon-reload
        systemd enable --now dnsnova
        if healthy; then ok "dnsnova is running"; else
            warn "DNSNova did not pass its health check. Review the service log: journalctl -u dnsnova -n 50"
        fi
        summary_simple
        return
    fi
    metrics_port
    configure
    local ports=("${LISTEN[@]}" ${DOT_LISTEN[@]+"${DOT_LISTEN[@]}"} ${HTTPS_LISTEN[@]+"${HTTPS_LISTEN[@]}"})
    case "$ADMIN" in
        local)  ports+=("127.0.0.1:$ADMIN_PORT") ;;
        public) ports+=(":$ADMIN_PORT") ;;
    esac
    check_ports "${ports[@]}"
    install_files
    systemd daemon-reload
    systemd enable --now dnsnova
    if healthy; then ok "dnsnova is running"; else
        warn "DNSNova did not pass its health check. Review the service log: journalctl -u dnsnova -n 50"
    fi
    summary
}

upgrade() {
    preflight
    local old
    old="$("$BIN" -v 2>/dev/null | awk '{print $2}' || true)"
    step "Upgrading dnsnova ${old:-}"
    if [ "$GIVEN" -eq 1 ]; then
        warn "DNSNova is already installed: these options apply only to new installations; your existing configuration is still at $CONF"
        warn "change settings in the web interface or in $CONF, or uninstall first (this deletes the configuration and stored data):"
        echo "    curl -fsSL https://raw.githubusercontent.com/$REPO/main/install.sh | sh -s -- -u --purge"
    fi
    download
    if [ -n "$old" ] && [ "$old" = "$NEW_VERSION" ] && [ -z "$VERSION" ]; then
        ok "already up to date"
        return
    fi
    "$PKG/dnsnova" -t -c "$CONF" >/dev/null || die "this version could not validate $CONF; the installer did not make any changes"
    cp -p "$BIN" "$VAR/dnsnova.prev"
    install_files
    systemd daemon-reload
    systemd restart dnsnova
    if healthy; then
        ok "upgraded to $NEW_VERSION"
    else
        warn "the new version failed its health check; restoring ${old:-the previous version}"
        install -m 755 "$VAR/dnsnova.prev" "$BIN"
        systemd restart dnsnova
        die "the upgrade failed; version ${old:-the previous version} has been restored. Review the service log: journalctl -u dnsnova -n 50"
    fi
}

uninstall() {
    step "Removing dnsnova"
    if [ "$SKIP_SYSTEMD" != "1" ] && systemctl list-unit-files dnsnova.service >/dev/null 2>&1; then
        systemctl disable --now dnsnova >/dev/null 2>&1 || true
    fi
    rm -f "$UNIT" "$BIN" "$VAR/dnsnova.prev" "$SYSCTL" "$CERTBOT_HOOK"
    rm -rf "$DROPIN"
    rm -rf "$ROOT/usr/local/share/doc/dnsnova"
    systemd daemon-reload || true
    ok "service and program removed"
    if [ "$PURGE" -eq 1 ]; then
        rm -rf "$ETC" "$VAR"
        if [ -z "$ROOT" ] && id "$USER_NAME" >/dev/null 2>&1; then userdel "$USER_NAME" 2>/dev/null || true; fi
        ok "configuration, data and the $USER_NAME user removed"
    else
        ok "configuration kept in $ETC; to remove it and the stored data too:"
        echo "    curl -fsSL https://raw.githubusercontent.com/$REPO/main/install.sh | sh -s -- -u --purge"
        if [ -d "$VAR/querylog" ]; then
            warn "query records kept in $VAR/querylog; delete them with: rm -r $VAR/querylog"
        fi
    fi
}

summary() {
    echo
    echo "${B}dnsnova is installed.${N}"
    echo "  Configuration:  $CONF  (applied automatically when saved)"
    echo "  Logs:           journalctl -u dnsnova -f"
    echo "  Health:         curl http://$(metrics_addr)/healthz"
    echo "  Serving DNS on: ${LISTEN[*]}  (mode: $MODE)"
    case " ${LISTEN[*]} " in *" 127.0.0.1:53 "*)
        echo "  This host:      to use DNSNova on this host, configure the system resolver to use 127.0.0.1 (docs/server-itself.md)" ;;
    esac
    if [ "$DOH_PROXY" -eq 1 ]; then
        echo "  DoH backend:    http://127.0.0.1:8053/dns-query  (nginx example: /usr/local/share/doc/dnsnova)"
    fi
    if [ -n "$DOMAIN" ]; then
        echo "  DNS over TLS:   $DOMAIN:853"
        echo "  DNS over QUIC:  quic://$DOMAIN"
        echo "  DNS over HTTPS: https://$DOMAIN/dns-query  (HTTP/2 and HTTP/3)"
        echo "  The certificate is being requested now. It needs $DOMAIN to point to this"
        echo "  server and port 443 reachable from the internet; follow it with:"
        echo "    journalctl -u dnsnova -f | grep tls"
    elif [ -n "$CERT_FILE" ]; then
        echo "  DNS over TLS and QUIC: port 853, certificate $CERT_FILE"
        if [ -z "$CERTBOT_LIVE" ]; then
            echo "  dnsnova runs as the user dnsnova and must be able to read the key and the"
            echo "  directories above it (for example: chown dnsnova $KEY_FILE)"
        fi
    fi
    local open="53 (UDP and TCP)" tcp=(53) udp=(53)
    if [ ${#DOT_LISTEN[@]} -gt 0 ]; then open="$open, 853 (TCP and UDP)"; tcp+=(853); udp+=(853); fi
    if [ ${#HTTPS_LISTEN[@]} -gt 0 ]; then open="$open, 443 (TCP and UDP)"; tcp+=(443); udp+=(443); fi
    if [ "$ADMIN" = public ] && { [ "$MODE" = private ] || has_cert; }; then open="$open, $ADMIN_PORT (TCP)"; tcp+=("$ADMIN_PORT"); fi
    if ! firewall_hint "${tcp[*]}" "${udp[*]}"; then
        echo "  Remember to open port $open in your firewall."
    fi
    admin_summary
}

# firewall_hint "TCP ports" "UDP ports": the commands for the firewall that
# is on (ufw or firewalld); fails when neither is, to say it in general.
firewall_hint() {
    local p cmds=()
    if have ufw && ufw status 2>/dev/null | grep -q '^Status: active'; then
        for p in $1; do cmds+=("ufw allow $p/tcp"); done
        for p in $2; do cmds+=("ufw allow $p/udp"); done
    elif have firewall-cmd && firewall-cmd --state >/dev/null 2>&1; then
        for p in $1; do cmds+=("firewall-cmd --permanent --add-port=$p/tcp"); done
        for p in $2; do cmds+=("firewall-cmd --permanent --add-port=$p/udp"); done
        cmds+=("firewall-cmd --reload")
    else
        return 1
    fi
    echo "  The firewall is on; open the ports with:"
    printf '    %s\n' "${cmds[@]}"
}

setup_code() { # waits for the service to write the code
    local i
    for i in $(seq 1 20); do
        if [ -r "$VAR/secrets/setup-code" ]; then tr -d '[:space:]' < "$VAR/secrets/setup-code"; return; fi
        [ "$SKIP_SYSTEMD" = "1" ] && return
        sleep 0.5
    done
}

# tunnel_hint prints the SSH command that brings the web interface to the
# computer the installer is used from.
tunnel_hint() {
    local host
    host="$(primary_ip)"
    printf 'ssh -L %s:127.0.0.1:%s %s@%s' "$ADMIN_PORT" "$ADMIN_PORT" "${SUDO_USER:-root}" "${host:-<this server>}"
}

# has_cert: a certificate is configured, so other machines can use HTTPS
has_cert() { [ -n "$DOMAIN" ] || [ -n "$CERT_FILE" ]; }

# lan_urls prints http://ADDR:PORT for this host's private addresses.
lan_urls() {
    local a
    while read -r a; do
        case "$a" in
            10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*) echo "http://$a:$ADMIN_PORT" ;;
            fc*|fd*) echo "http://[$a]:$ADMIN_PORT" ;;
        esac
    done < <(public_addrs) | awk '!seen[$0]++'
}

summary_simple() {
    echo
    echo "${B}DNSNova is installed and running.${N}"
    if [ "$LAN" -eq 1 ] && [ "$ADMIN" = public ]; then
        if [ "$AUTO_LAN" -eq 1 ]; then
            echo "This server's IPv4 addresses are all private and it is not a cloud server: it is"
            echo "set up for a home or office network (as with --lan)."
        fi
        echo "Open one of these addresses from a device on your network and follow the setup wizard:"
        { lan_urls; echo "http://127.0.0.1:$ADMIN_PORT"; } | sed 's/^/  /'
        firewall_hint "$ADMIN_PORT" "" || echo "If a firewall is on, open TCP port $ADMIN_PORT to your network."
        if [ "$AUTO_LAN" -eq 1 ]; then
            echo "Not on that network (a cloud server behind NAT)? Through an SSH tunnel:"
            echo "  $(tunnel_hint)"
            echo "then open http://127.0.0.1:$ADMIN_PORT/ and choose \"Anyone on the internet\" in the wizard."
        fi
    else
        echo "The admin interface is available locally over HTTP until HTTPS is configured."
        echo "To open it from your computer, start an SSH tunnel:"
        echo "  $(tunnel_hint)"
        echo "then open http://127.0.0.1:$ADMIN_PORT/ and follow the setup wizard."
        if [ "$ADMIN" = public ]; then
            echo "Once a domain is set up there, other machines can also open it over HTTPS on"
            echo "port $ADMIN_PORT (open TCP $ADMIN_PORT in the firewall)."
        fi
        if [ -n "$CLOUD" ]; then
            echo "(Set up for the internet: this is a cloud server, $CLOUD.)"
        elif [ "$LAN" -eq 0 ] && [ -n "$(lan_urls)" ] && [ "$(public_addrs | sort -u | wc -l)" -eq "$(lan_urls | wc -l)" ]; then
            echo
            echo "This server has only private addresses: a cloud server behind NAT (as on AWS"
            echo "or Google Cloud; then keep this install), or a machine on a home or office"
            echo "network. For a home or office network, reinstall with --lan, and the admin"
            echo "interface opens directly from that network. Uninstalling with --purge deletes"
            echo "the configuration and stored data:"
            echo "  curl -fsSL https://raw.githubusercontent.com/$REPO/main/install.sh | sh -s -- -u --purge"
            echo "  curl -fsSL https://raw.githubusercontent.com/$REPO/main/install.sh | sh -s -- --lan"
        fi
    fi
    echo
    echo "Service commands:"
    echo "  systemctl status dnsnova"
    echo "  systemctl restart dnsnova"
    echo "  systemctl stop dnsnova"
    echo "  systemctl start dnsnova"
    echo "Uninstall:"
    echo "  curl -fsSL https://raw.githubusercontent.com/$REPO/main/install.sh | sh -s -- -u"
    echo "Forgot your password? Run dnsnova -reset-admin, then create a new administrator"
    echo "account in the admin interface."
}

admin_summary() {
    [ "$ADMIN" = off ] && return 0
    local code="" i
    for i in $(seq 1 10); do # the service writes the code when it starts
        if [ -r "$VAR/secrets/setup-code" ]; then code="$(tr -d '[:space:]' < "$VAR/secrets/setup-code")"; break; fi
        [ "$SKIP_SYSTEMD" = "1" ] && break
        sleep 0.5
    done
    echo
    echo "${B}Admin interface${N}"
    if [ "$ADMIN" = public ] && [ "$MODE" = private ]; then
        echo "  From the allowed networks (no setup code needed there):"
        { lan_urls; echo "http://127.0.0.1:$ADMIN_PORT"; } | sed 's/^/    /'
        return 0
    fi
    echo "  On this server, or from your computer through a tunnel:"
    echo "    $(tunnel_hint)"
    echo "    then http://127.0.0.1:$ADMIN_PORT/ (no setup code needed)"
    if [ "$ADMIN" = public ]; then
        if [ -n "$DOMAIN" ]; then
            echo "  From other machines, once the certificate is issued: https://$DOMAIN:$ADMIN_PORT/"
        elif [ -n "$CERT_FILE" ]; then
            echo "  From other machines: https://<a name on $CERT_FILE>:$ADMIN_PORT/"
        else
            warn "no certificate: other machines are refused until one is set up (plain HTTP is answered only on this server)"
        fi
        if has_cert && [ -n "$code" ]; then
            echo "  Setup from another machine asks for this code: $code"
        fi
    fi
}

if [ "$UNINSTALL" -eq 1 ]; then
    uninstall
elif [ -x "$BIN" ] && [ -f "$CONF" ]; then
    upgrade
else
    fresh_install
fi
