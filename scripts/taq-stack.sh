#!/usr/bin/env bash
# taq-stack.sh — orchestrate ghostgate discovery, spoof-tunnel core,
# and the TAQ-BOSTAN WireGuard interface, in that order.
#
# Run once on each server with the matching role:
#   sudo ./scripts/taq-stack.sh nl   ...
#   sudo ./scripts/taq-stack.sh iran ...
#
# The two bootstrap stages must overlap in time (start NL first, then Iran).
# Each side generates the spoof-IP list for the OTHER side:
#   NL broker  -> iran_spoof_ips.txt  -> used by Iran local core
#   Iran beacon -> nl_spoof_ips.txt   -> used by NL remote core
# Copy those files to the peer (or use --peer-ssh) and both scripts continue.
#
# The spoof-IP files begin with a "# taq-stack direction=... transport=..." line.
# spoof-tunnel skips comment lines, so the same file can be passed directly to
# --spoof-ip-file. The transport recorded is the first working protocol in
# PREFERRED_PROTOCOLS for that direction.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)

STATE_DIR="${STATE_DIR:-/var/lib/taq-stack}"
KEY_FILE="${KEY_FILE:-$ROOT/psk.hex}"
BOOTSTRAP_TIMEOUT="${BOOTSTRAP_TIMEOUT:-60}"
BOOTSTRAP_PROTO="${BOOTSTRAP_PROTO:-all}"
PREFERRED_PROTOCOLS="${PREFERRED_PROTOCOLS:-tcp icmp udp}"
IFACE="${IFACE:-}"

IRAN_IP="${IRAN_IP:-}"
NL_IP="${NL_IP:-}"
HELLO_RANGES_ARR=()
PROBE_RANGES_ARR=()
if [ -n "${HELLO_RANGES:-}" ]; then read -r -a HELLO_RANGES_ARR <<< "$HELLO_RANGES"; fi
if [ -n "${PROBE_RANGES:-}" ]; then read -r -a PROBE_RANGES_ARR <<< "$PROBE_RANGES"; fi

SPOOF_BIN="${SPOOF_BIN:-}"
CORE_LISTEN="${CORE_LISTEN:-127.0.0.1:5000}"
REMOTE_PORT="${REMOTE_PORT:-8090}"
CLIENT_RECV_PORT="${CLIENT_RECV_PORT:-5001}"
SPOOF_PORT="${SPOOF_PORT:-443}"

WG_DIR="${WG_DIR:-/etc/wireguard}"
WG_IF="${WG_IF:-TAQBOSTANwg}"
WG_PORT="${WG_PORT:-51822}"
WG_MTU="${WG_MTU:-1280}"
WG_IRAN_ADDR="${WG_IRAN_ADDR:-2619:db8:85a3:1b2::1/64}"
WG_NL_ADDR="${WG_NL_ADDR:-2619:db8:85a3:1b2::2/64}"
WG_PEER_PUBLIC_KEY="${WG_PEER_PUBLIC_KEY:-}"
WG_ENABLE_SYSTEMD="${WG_ENABLE_SYSTEMD:-1}"
WG_CONF="$WG_DIR/${WG_IF}.conf"

WAIT_PEER_SECONDS="${WAIT_PEER_SECONDS:-300}"
PEER_SSH="${PEER_SSH:-}"
SKIP_BOOTSTRAP=0
BOOTSTRAP_ONLY=0
DRY_RUN="${DRY_RUN:-0}"

WG_PRIVATE_KEY=""
WG_MY_PUBLIC_KEY=""

usage() {
    cat <<'EOF'
Usage: taq-stack.sh <iran|nl> [options]

Order per node:
  1. bootstrap discovery (gg-beacon on Iran, gg-broker on NL)
  2. exchange spoof-IP lists with the peer
  3. start spoof-tunnel core with the discovered list
  4. write and bring up TAQBOSTANwg WireGuard

Required addresses (both roles):
  --iran-ip <ip>            Iran server real/public IPv4
  --nl-ip <ip>              Netherlands server real/public IPv4

Bootstrap ranges (repeatable; or env HELLO_RANGES / PROBE_RANGES):
  --hello-range <ip|cidr>   Iran role: candidate HELLO source spoofs
  --probe-range <ip|cidr>   NL role:   candidate PROBE source spoofs

Common options:
  --key-file <path>         shared tg-bootstrap key (default: $ROOT/psk.hex)
  --state-dir <dir>         state/log/list directory (default: /var/lib/taq-stack)
  --spoof-bin <path>        spoof-tunnel binary (default: auto-detect)
  --iface <name>            bootstrap capture interface (default: all)
  --bootstrap-timeout <s>   discovery run time (default: 60)
  --bootstrap-proto <list>  udp,tcp,icmp or all (default: all)
  --preferred-protocols <list>  preference order for choosing the transport
                            recorded in the spoof lists (default: tcp icmp udp)
  --wg-peer-public-key <key>    peer WireGuard public key. If absent, reads the
                            existing TAQBOSTANwg.conf, or prints local public key
                            and exits for you to exchange keys.
  --wg-dir <dir>            WireGuard directory (default: /etc/wireguard)
  --wg-port <p>             WireGuard ListenPort (default: 51822)
  --wg-iran-addr <cidr>     Iran WireGuard address (env WG_IRAN_ADDR)
  --wg-nl-addr <cidr>       NL WireGuard address (env WG_NL_ADDR)
  --wg-if <name>            WireGuard interface name (env WG_IF, default TAQBOSTANwg)
  --core-listen <ip:port>   spoof-tunnel local listen (default: 127.0.0.1:5000)
  --remote-port <p>         spoof-tunnel remote listen port (default: 8090)
  --client-recv-port <p>    spoof-tunnel client receive port (default: 5001)
  --spoof-port <p>          spoof-tunnel source port (default: 443)
  --wait-peer <sec>         wait for peer list file (default: 300)
  --peer-ssh <user@host>    optional: scp generated list to the peer
  --bootstrap-only          run discovery, create the list for the peer, exit
  --skip-bootstrap          use existing list files in --state-dir
  -h, --help

Examples:
  # First run on each node (exchange WireGuard public keys if not already done)
  sudo ./scripts/taq-stack.sh nl \\
      --iran-ip 203.0.113.20 --nl-ip 198.51.100.10 \\
      --probe-range 140.82.112.0/20 --probe-range 140.82.113.0/24
  sudo ./scripts/taq-stack.sh iran \\
      --iran-ip 203.0.113.20 --nl-ip 198.51.100.10 \\
      --hello-range 185.143.232.0/24 --hello-range 185.143.233.0/24

  # Optional staged run:
  sudo ./scripts/taq-stack.sh nl   ... --bootstrap-only
  sudo ./scripts/taq-stack.sh iran ... --bootstrap-only
  # copy the two list files between the servers, then:
  sudo ./scripts/taq-stack.sh nl   ... --skip-bootstrap
  sudo ./scripts/taq-stack.sh iran ... --skip-bootstrap
EOF
}

die() { echo "[!] $*" >&2; exit 1; }

ROLE="${1:-}"
if [ -z "$ROLE" ] || [ "$ROLE" = "-h" ] || [ "$ROLE" = "--help" ]; then
    usage
    exit 0
fi
case "$ROLE" in
    iran|nl) ;;
    *) die "role must be 'iran' or 'nl' (got '$ROLE')" ;;
esac
shift

while [ $# -gt 0 ]; do
    case "$1" in
        --iran-ip) IRAN_IP="$2"; shift 2 ;;
        --nl-ip) NL_IP="$2"; shift 2 ;;
        --hello-range) HELLO_RANGES_ARR+=("$2"); shift 2 ;;
        --probe-range) PROBE_RANGES_ARR+=("$2"); shift 2 ;;
        --key-file) KEY_FILE="$2"; shift 2 ;;
        --state-dir) STATE_DIR="$2"; shift 2 ;;
        --spoof-bin) SPOOF_BIN="$2"; shift 2 ;;
        --iface) IFACE="$2"; shift 2 ;;
        --bootstrap-timeout) BOOTSTRAP_TIMEOUT="$2"; shift 2 ;;
        --bootstrap-proto) BOOTSTRAP_PROTO="$2"; shift 2 ;;
        --preferred-protocols) PREFERRED_PROTOCOLS="$2"; shift 2 ;;
        --wg-peer-public-key) WG_PEER_PUBLIC_KEY="$2"; shift 2 ;;
        --wg-dir) WG_DIR="$2"; WG_CONF="$WG_DIR/${WG_IF}.conf"; shift 2 ;;
        --wg-port) WG_PORT="$2"; shift 2 ;;
        --wg-iran-addr) WG_IRAN_ADDR="$2"; shift 2 ;;
        --wg-nl-addr) WG_NL_ADDR="$2"; shift 2 ;;
        --wg-if) WG_IF="$2"; WG_CONF="$WG_DIR/${WG_IF}.conf"; shift 2 ;;
        --core-listen) CORE_LISTEN="$2"; shift 2 ;;
        --remote-port) REMOTE_PORT="$2"; shift 2 ;;
        --client-recv-port) CLIENT_RECV_PORT="$2"; shift 2 ;;
        --spoof-port) SPOOF_PORT="$2"; shift 2 ;;
        --wait-peer) WAIT_PEER_SECONDS="$2"; shift 2 ;;
        --peer-ssh) PEER_SSH="$2"; shift 2 ;;
        --bootstrap-only) BOOTSTRAP_ONLY=1; shift ;;
        --skip-bootstrap) SKIP_BOOTSTRAP=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option: $1" ;;
    esac
done

[ "$(id -u)" -eq 0 ] || die "run as root (raw sockets and WireGuard need it)"
[ -n "$IRAN_IP" ] || die "--iran-ip is required"
[ -n "$NL_IP" ] || die "--nl-ip is required"
case "$ROLE" in
    iran) NEED_FILE="$STATE_DIR/iran_spoof_ips.txt"; GIVE_FILE="$STATE_DIR/nl_spoof_ips.txt" ;;
    nl)   NEED_FILE="$STATE_DIR/nl_spoof_ips.txt";   GIVE_FILE="$STATE_DIR/iran_spoof_ips.txt" ;;
esac

# ── helpers ──────────────────────────────────────────────────────────────────

valid_proto() {
    case "$1" in tcp|udp|icmp|icmpv6) return 0 ;; *) return 1 ;; esac
}

pick_proto() {
    local log="$1" pattern="$2" p
    for p in $PREFERRED_PROTOCOLS; do
        if grep -q "$pattern $p" "$log"; then
            echo "$p"
            return 0
        fi
    done
    return 1
}

read_meta_proto() {
    awk '/^# taq-stack/ {
            for (i = 1; i <= NF; i++)
                if ($i ~ /^transport=/) { sub(/^transport=/, "", $i); print $i; exit }
         }' "$1"
}

list_count() {
    grep -cv '^[[:space:]]*#' "$1" 2>/dev/null || true
}

stop_pidfile() {
    local pidfile="$1" name="$2"
    if [ -f "$pidfile" ]; then
        local pid
        pid=$(cat "$pidfile" 2>/dev/null || true)
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            echo "[*] stopping previous $name (pid $pid)"
            kill "$pid" 2>/dev/null || true
            for _ in 1 2 3 4 5; do
                kill -0 "$pid" 2>/dev/null || break
                sleep 0.5
            done
            kill -9 "$pid" 2>/dev/null || true
        fi
        rm -f "$pidfile"
    fi
}

find_spoof_bin() {
    if [ -n "$SPOOF_BIN" ] && [ -x "$SPOOF_BIN" ]; then return 0; fi
    local cand
    for cand in "$ROOT/../spoof-tunnel/spoof" "$HOME/spoof-tunnel/spoof" "/root/spoof-tunnel/spoof"; do
        if [ -x "$cand" ]; then SPOOF_BIN="$cand"; return 0; fi
    done
    if command -v spoof >/dev/null 2>&1; then SPOOF_BIN=$(command -v spoof); return 0; fi
    return 1
}

ensure_state_dir() {
    mkdir -p "$STATE_DIR"
    chmod 700 "$STATE_DIR"
}

# Resolve WireGuard keys early so a missing peer key fails before the scan.
preflight_wireguard_keys() {
    if [ "$DRY_RUN" != "1" ] && { ! command -v wg >/dev/null 2>&1 || ! command -v wg-quick >/dev/null 2>&1; }; then
        die "WireGuard tools missing; run TAQ-BOSTAN wireguard.sh once or: apt-get update && apt-get install -y wireguard"
    fi

    mkdir -p "$WG_DIR"
    chmod 700 "$WG_DIR"

    local privfile pubfile
    if [ "$ROLE" = "iran" ]; then
        privfile="$WG_DIR/wg_ir_private.key"
        pubfile="$WG_DIR/wg_ir_public.key"
    else
        privfile="$WG_DIR/wg_for_private.key"
        pubfile="$WG_DIR/wg_for_public.key"
    fi

    if [ -s "$privfile" ]; then
        WG_PRIVATE_KEY=$(tr -d ' \r\n' < "$privfile")
    elif [ -f "$WG_CONF" ]; then
        WG_PRIVATE_KEY=$(awk -F= '/^[[:space:]]*PrivateKey[[:space:]]*=/{gsub(/[[:space:]]/,"",$2); print $2; exit}' "$WG_CONF")
    fi

    if [ -z "$WG_PRIVATE_KEY" ]; then
        if [ "$DRY_RUN" = "1" ]; then
            WG_PRIVATE_KEY="DRYRUN_PRIVATE_KEY"
        else
            WG_PRIVATE_KEY=$(wg genkey)
        fi
        (umask 077; printf '%s\n' "$WG_PRIVATE_KEY" > "$privfile")
    fi

    if [ -s "$pubfile" ]; then
        WG_MY_PUBLIC_KEY=$(tr -d ' \r\n' < "$pubfile")
    else
        if [ "$DRY_RUN" = "1" ] && ! command -v wg >/dev/null 2>&1; then
            WG_MY_PUBLIC_KEY="DRYRUN_PUBLIC_KEY"
        else
            WG_MY_PUBLIC_KEY=$(printf '%s' "$WG_PRIVATE_KEY" | wg pubkey)
        fi
        printf '%s\n' "$WG_MY_PUBLIC_KEY" > "$pubfile"
        chmod 644 "$pubfile"
    fi

    if [ -z "$WG_PEER_PUBLIC_KEY" ] && [ -f "$WG_CONF" ]; then
        WG_PEER_PUBLIC_KEY=$(awk -F= '/^[[:space:]]*PublicKey[[:space:]]*=/{gsub(/[[:space:]]/,"",$2); print $2; exit}' "$WG_CONF")
    fi

    if [ -z "$WG_PEER_PUBLIC_KEY" ]; then
        if [ "$DRY_RUN" = "1" ]; then
            WG_PEER_PUBLIC_KEY="DRYRUN_PEER_PUBLIC_KEY"
        else
            echo "[*] This node's WireGuard public key: $WG_MY_PUBLIC_KEY"
            echo "[!] Peer WireGuard public key is not known."
            echo "    Set --wg-peer-public-key <other-node-public-key> (or WG_PEER_PUBLIC_KEY)"
            echo "    and run this script again. The local key above is stable."
            exit 1
        fi
    fi
}

# ── stage 1: bootstrap discovery ─────────────────────────────────────────────

run_bootstrap() {
    [ -f "$KEY_FILE" ] || die "shared bootstrap key file not found: $KEY_FILE"

    ensure_state_dir
    local pairs="$STATE_DIR/bootstrap-${ROLE}.pairs"
    local log="$STATE_DIR/bootstrap-${ROLE}.log"
    local outfile proto direction pattern rc=0

    if [ "$ROLE" = "iran" ]; then
        [ "${#HELLO_RANGES_ARR[@]}" -gt 0 ] || die "Iran role needs at least one --hello-range (or HELLO_RANGES)"
        [ -x "$ROOT/gg-beacon" ] || die "missing executable $ROOT/gg-beacon (run make)"
        outfile="$STATE_DIR/nl_spoof_ips.txt"
        direction="nl-to-iran"
        pattern="verified PROBE via"
        local -a cmd=("$ROOT/gg-beacon"
            --broker "$NL_IP" --real-ip "$IRAN_IP" --key-file "$KEY_FILE"
            --proto "$BOOTSTRAP_PROTO" --timeout "$BOOTSTRAP_TIMEOUT" --verbose)
        local r
        for r in "${HELLO_RANGES_ARR[@]}"; do cmd+=(--range "$r"); done
        [ -n "$IFACE" ] && cmd+=(--iface "$IFACE")

        echo "[*] Iran bootstrap: sending HELLO candidates to broker $NL_IP ..."
        "${cmd[@]}" > "$pairs" 2> "$log" || rc=$?
    else
        [ "${#PROBE_RANGES_ARR[@]}" -gt 0 ] || die "NL role needs at least one --probe-range (or PROBE_RANGES)"
        [ -x "$ROOT/gg-broker" ] || die "missing executable $ROOT/gg-broker (run make)"
        outfile="$STATE_DIR/iran_spoof_ips.txt"
        direction="iran-to-nl"
        pattern="verified HELLO via"
        local -a cmd=("$ROOT/gg-broker"
            --key-file "$KEY_FILE" --proto "$BOOTSTRAP_PROTO"
            --timeout "$((BOOTSTRAP_TIMEOUT + 2))" --verbose)
        local r
        for r in "${PROBE_RANGES_ARR[@]}"; do cmd+=(--range "$r"); done
        [ -n "$IFACE" ] && cmd+=(--iface "$IFACE")

        echo "[*] NL bootstrap: listening for HELLO and probing PROBE candidates ..."
        "${cmd[@]}" > "$pairs" 2> "$log" || rc=$?
    fi

    if [ -s "$log" ]; then
        echo "[*] bootstrap $ROLE log: $log (rc=$rc)"
    fi

    local tmp="$outfile.tmp.$$"
    {
        echo "# taq-stack direction=$direction transport=__PROTO__"
        awk 'NF >= 2 {print $2}' "$pairs" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | sort -u
    } > "$tmp"

    if [ "$(list_count "$tmp")" -eq 0 ]; then
        rm -f "$tmp"
        echo "[!] bootstrap found no spoof IPs; see $log" >&2
        tail -n 20 "$log" >&2 || true
        exit 1
    fi

    if ! proto=$(pick_proto "$log" "$pattern"); then
        rm -f "$tmp"
        echo "[!] no verified protocol found in $log for '$pattern'" >&2
        exit 1
    fi
    valid_proto "$proto" || { rm -f "$tmp"; die "unsupported transport picked: $proto"; }
    sed -i "s/__PROTO__/$proto/" "$tmp"
    mv "$tmp" "$outfile"
    chmod 600 "$outfile"

    echo "[*] wrote $outfile ($(list_count "$outfile") IPs, transport $proto)"
    if [ -n "$PEER_SSH" ]; then
        echo "[*] copying $outfile to $PEER_SSH:$STATE_DIR/ ..."
        if timeout 15 ssh "$PEER_SSH" "mkdir -p '$STATE_DIR'" && \
           timeout 15 scp -q "$outfile" "$PEER_SSH:$STATE_DIR/"; then
            echo "[*] copied"
        else
            echo "[!] automatic peer copy failed; copy the file manually."
        fi
    fi

    if [ "$ROLE" = "iran" ]; then
        echo "[*] generated for the NL node: $outfile"
        echo "    copy it to:  $STATE_DIR/nl_spoof_ips.txt on $NL_IP"
        echo "    needed here from NL: $STATE_DIR/iran_spoof_ips.txt"
        echo "    scp hint: scp $outfile root@${NL_IP}:${STATE_DIR}/"
    else
        echo "[*] generated for the Iran node: $outfile"
        echo "    copy it to:  $STATE_DIR/iran_spoof_ips.txt on $IRAN_IP"
        echo "    needed here from Iran: $STATE_DIR/nl_spoof_ips.txt"
        echo "    scp hint: scp $outfile root@${IRAN_IP}:${STATE_DIR}/"
    fi
}

wait_for_needed() {
    if [ -s "$NEED_FILE" ]; then return 0; fi
    if [ "$WAIT_PEER_SECONDS" -le 0 ]; then
        die "missing $NEED_FILE; copy it from the peer or raise --wait-peer"
    fi
    echo "[*] waiting for $NEED_FILE from the peer (${WAIT_PEER_SECONDS}s) ..."
    local end=$((SECONDS + WAIT_PEER_SECONDS))
    while [ ! -s "$NEED_FILE" ]; do
        if [ "$SECONDS" -ge "$end" ]; then
            die "timed out waiting for $NEED_FILE; copy it from the peer and rerun with --skip-bootstrap"
        fi
        sleep 2
    done
    echo "[*] peer list arrived: $NEED_FILE"
}

# ── stage 2: spoof-tunnel core ───────────────────────────────────────────────

start_core() {
    local iran_to_nl nl_to_iran
    iran_to_nl=$(read_meta_proto "$STATE_DIR/iran_spoof_ips.txt")
    nl_to_iran=$(read_meta_proto "$STATE_DIR/nl_spoof_ips.txt")
    valid_proto "$iran_to_nl" || die "missing transport metadata in $STATE_DIR/iran_spoof_ips.txt"
    valid_proto "$nl_to_iran" || die "missing transport metadata in $STATE_DIR/nl_spoof_ips.txt"

    local n1 n2
    n1=$(list_count "$STATE_DIR/iran_spoof_ips.txt")
    n2=$(list_count "$STATE_DIR/nl_spoof_ips.txt")
    [ "$n1" -gt 0 ] || die "empty $STATE_DIR/iran_spoof_ips.txt"
    [ "$n2" -gt 0 ] || die "empty $STATE_DIR/nl_spoof_ips.txt"

    find_spoof_bin || die "spoof-tunnel binary not found; pass --spoof-bin /path/to/spoof"

    local pidfile="$STATE_DIR/spoof-tunnel.pid"
    local log="$STATE_DIR/spoof-tunnel.log"
    local -a cmd

    if [ "$ROLE" = "iran" ]; then
        cmd=("$SPOOF_BIN" local
            --listen "$CORE_LISTEN"
            --remote "$NL_IP"
            --remote-port "$REMOTE_PORT"
            --recv-port "$CLIENT_RECV_PORT"
            --spoof-ip-file "$STATE_DIR/iran_spoof_ips.txt"
            --spoof-port "$SPOOF_PORT"
            --send-transport "$iran_to_nl"
            --recv-transport "$nl_to_iran")
    else
        cmd=("$SPOOF_BIN" remote
            --listen-port "$REMOTE_PORT"
            --forward "127.0.0.1:${WG_PORT}"
            --client-ip "$IRAN_IP"
            --client-port "$CLIENT_RECV_PORT"
            --spoof-ip-file "$STATE_DIR/nl_spoof_ips.txt"
            --spoof-port "$SPOOF_PORT"
            --send-transport "$nl_to_iran"
            --recv-transport "$iran_to_nl")
    fi

    echo "[*] spoof-tunnel: Iran->NL=$iran_to_nl  NL->Iran=$nl_to_iran"
    echo "[*] Iran spoof IP list: $n1 IP(s)  |  NL spoof IP list: $n2 IP(s)"
    if [ "$DRY_RUN" = "1" ]; then
        printf '[dry-run] '; printf '%q ' "${cmd[@]}"; echo
        return 0
    fi

    stop_pidfile "$pidfile" "spoof-tunnel"
    echo "[*] starting spoof-tunnel ($ROLE) ..."
    nohup "${cmd[@]}" >> "$log" 2>&1 &
    echo $! > "$pidfile"
    sleep 1
    if ! kill -0 "$(cat "$pidfile")" 2>/dev/null; then
        echo "[!] spoof-tunnel exited immediately; see $log" >&2
        tail -n 25 "$log" >&2 || true
        rm -f "$pidfile"
        exit 1
    fi
    echo "[*] spoof-tunnel pid $(cat "$pidfile"), log $log"
}

# ── stage 3: WireGuard ───────────────────────────────────────────────────────

write_wg_config() {
    local addr allowed endpoint
    local iran_plain="${WG_IRAN_ADDR%/*}"
    local nl_plain="${WG_NL_ADDR%/*}"
    if [ "$ROLE" = "iran" ]; then
        addr="$WG_IRAN_ADDR"
        allowed="${nl_plain}/128"
        endpoint="127.0.0.1:${CORE_LISTEN##*:}"
    else
        addr="$WG_NL_ADDR"
        allowed="${iran_plain}/128"
        endpoint="${IRAN_IP}:${WG_PORT}"
    fi

    mkdir -p "$WG_DIR"
    if [ -f "$WG_CONF" ] && [ "$DRY_RUN" != "1" ]; then
        cp -a "$WG_CONF" "$WG_CONF.bak.$(date +%s)"
    fi

    local tmp="$WG_CONF.tmp.$$"
    (
        umask 077
        cat > "$tmp" <<EOF
# Managed by ghostgate/scripts/taq-stack.sh
# WireGuard setup follows TAQ-BOSTAN wireguard.sh (TAQBOSTANwg).
# MTU 1280 per spoof-tunnel README.
[Interface]
PrivateKey = ${WG_PRIVATE_KEY}
MTU = ${WG_MTU}
Address = ${addr}
ListenPort = ${WG_PORT}

[Peer]
PublicKey = ${WG_PEER_PUBLIC_KEY}
AllowedIPs = ${allowed}
Endpoint = ${endpoint}
PersistentKeepalive = 10
EOF
        chmod 600 "$tmp"
    )
    mv "$tmp" "$WG_CONF"
    echo "[*] wrote $WG_CONF (Address $addr, Endpoint $endpoint, MTU $WG_MTU)"
}

start_wireguard() {
    if [ "$DRY_RUN" = "1" ]; then
        echo "[dry-run] wg-quick down $WG_CONF; wg-quick up $WG_CONF"
        return 0
    fi
    modprobe wireguard 2>/dev/null || true
    wg-quick down "$WG_CONF" >/dev/null 2>&1 || true
    echo "[*] bringing up WireGuard $WG_IF from $WG_CONF ..."
    wg-quick up "$WG_CONF"
    if [ "$WG_ENABLE_SYSTEMD" = "1" ] && [ "$WG_DIR" = "/etc/wireguard" ]; then
        systemctl enable "wg-quick@$WG_IF" >/dev/null 2>&1 || true
    fi
    echo "[*] WireGuard $WG_IF is up"
}

# ── main flow ────────────────────────────────────────────────────────────────

if [ "$BOOTSTRAP_ONLY" != "1" ]; then
    # Fail early if WireGuard keys / peer key / spoof-tunnel binary are not ready.
    preflight_wireguard_keys
    find_spoof_bin || die "spoof-tunnel binary not found; pass --spoof-bin /path/to/spoof"
fi

if [ "$SKIP_BOOTSTRAP" != "1" ]; then
    run_bootstrap
else
    echo "[*] skipping bootstrap; using existing lists in $STATE_DIR"
fi

if [ "$BOOTSTRAP_ONLY" = "1" ]; then
    echo "[*] bootstrap-only complete. Copy the generated list to the peer, then rerun with --skip-bootstrap."
    exit 0
fi

wait_for_needed
start_core
write_wg_config
start_wireguard

echo
echo "[*] stack started on $ROLE: bootstrap -> spoof-tunnel core -> WireGuard ($WG_IF)"
if [ "$ROLE" = "iran" ]; then
    echo "    test from Iran: ping -6 -c 3 ${WG_NL_ADDR%/*}"
fi
