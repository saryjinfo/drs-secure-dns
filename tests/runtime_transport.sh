#!/bin/bash

set -euo pipefail
umask 077
export LC_ALL=C
export PYTHONDONTWRITEBYTECODE=1

cd "$(dirname "$(readlink -f "$0")")/.."

test "$(id -u)" -eq 0
echo "Legacy transport script disabled in public release" >&2
exit 1

test "$(systemctl is-enabled named.service)" = masked
test "$(systemctl show named.service -p ActiveState --value)" = inactive
test -z "$(pgrep -x named || true)"

HOST_MNT="$(readlink /proc/self/ns/mnt)"
HOST_NET="$(readlink /proc/self/ns/net)"
HOST_PID="$(readlink /proc/self/ns/pid)"

echo "=== UNIT TESTS ==="

python3 -B -m unittest discover -s tests -v

echo
echo "=== ISOLATED RUNTIME REGRESSION ==="

timeout --kill-after=5s 120s \
    unshare \
    --mount \
    --net \
    --pid \
    --fork \
    --kill-child \
    --mount-proc \
    --propagation private \
    -- /bin/bash -s -- \
    "$HOST_MNT" "$HOST_NET" "$HOST_PID" <<'SH'

set -euo pipefail
umask 077

test "$(readlink /proc/self/ns/mnt)" != "$1"
test "$(readlink /proc/self/ns/net)" != "$2"
test "$(readlink /proc/self/ns/pid)" != "$3"

ip link set lo up

test -z "$(ip -4 route show default)"
test -z "$(ip -6 route show default)"

echo "NAMESPACE ISOLATION: PASS"

for directory in \
    /etc/bind \
    /var/cache/bind \
    /var/lib/bind
do
    test -d "$directory"

    mount -t tmpfs \
        -o size=32M,mode=0750,nosuid,nodev,noexec \
        tmpfs "$directory"

    test "$(findmnt -n -o FSTYPE --mountpoint "$directory")" = tmpfs

    echo "ISOLATED: $directory"
done

mount -t tmpfs \
    -o size=8M,mode=0755,nosuid,nodev,noexec \
    tmpfs /run

mkdir /run/named

if test -d /var/log/named
then
    mount -t tmpfs \
        -o size=8M,mode=0750,nosuid,nodev,noexec \
        tmpfs /var/log/named

    chown bind:bind /var/log/named
fi

chown root:bind /etc/bind

chown bind:bind \
    /var/cache/bind \
    /var/lib/bind \
    /run/named

echo
echo "=== TEMPORARY TLS CERTIFICATE ==="

openssl req \
    -x509 \
    -newkey rsa:2048 \
    -noenc \
    -sha256 \
    -days 1 \
    -subj "/CN=dns.sandbox.test" \
    -addext "subjectAltName=DNS:dns.sandbox.test" \
    -addext "extendedKeyUsage=serverAuth" \
    -keyout /etc/bind/sandbox.key \
    -out /etc/bind/sandbox.crt \
    > /var/cache/bind/certificate.log 2>&1

chown root:bind /etc/bind/sandbox.{key,crt}
chmod 0640 /etc/bind/sandbox.{key,crt}

cat > /etc/bind/db.sandbox.test <<'ZONE'
$TTL 60
@ IN SOA ns.sandbox.test. hostmaster.sandbox.test. (
    1 60 60 60 60
)
@       IN NS   ns.sandbox.test.
ns      IN A    127.0.0.1
probe   IN A    192.0.2.10
probe   IN AAAA 2001:db8::10
ZONE

chown root:bind /etc/bind/db.sandbox.test
chmod 0640 /etc/bind/db.sandbox.test

BIND_PID=""
PASSED=0
NEGATIVE=0

cleanup() {
    if test -n "$BIND_PID"
    then
        kill -TERM "$BIND_PID" 2>/dev/null || true
        wait "$BIND_PID" 2>/dev/null || true
    fi
}

trap cleanup EXIT

query_test() {
    local label="$1"
    local expected="$2"
    shift 2

    local result

    result="$(dig "$@" \
        +short +norecurse +time=2 +tries=1 2>&1)" || {
        printf '%s\n' "$result"
        echo "$label: FAIL"
        return 1
    }

    test "$result" = "$expected" || {
        printf '%s\n' "$result"
        echo "$label: UNEXPECTED RESPONSE"
        return 1
    }

    PASSED=$((PASSED + 1))

    echo "$label: PASS ($result)"
}

TLS_ARGS=(
    +tls-ca=/etc/bind/sandbox.crt
    +tls-hostname=dns.sandbox.test
)

for strategy in native proxy
do
    echo
    echo "=== STRATEGY: $strategy ==="

    python3 -B - "$strategy" <<'PY' > /etc/bind/named.conf
import sys
from core.tls_config import render_tls_candidate

config = render_tls_candidate(
    strategy=sys.argv[1],
    ipv6=True,
)

replacements = {
    "tls ephemeral": "tls sandbox_tls",
    "recursion yes;": "recursion no;",
    "allow-recursion { drs_trusted; };": "",
    "dnssec-validation auto;": "dnssec-validation no;",
}

for old, new in replacements.items():
    if old not in config:
        raise RuntimeError(f"Missing configuration marker: {old}")
    config = config.replace(old, new)

marker = 'directory "/var/cache/bind";'

if config.count(marker) != 1:
    raise RuntimeError("Unexpected directory configuration")

config = config.replace(
    marker,
    '''directory "/var/cache/bind";
    pid-file "/run/named/named.pid";
    session-keyfile "/run/named/session.key";
    managed-keys-directory "/var/cache/bind";''',
    1,
)

print('''
tls sandbox_tls {
    cert-file "/etc/bind/sandbox.crt";
    key-file "/etc/bind/sandbox.key";
    protocols { TLSv1.2; TLSv1.3; };
};
''')

print(config)

print('''
zone "sandbox.test" {
    type primary;
    file "/etc/bind/db.sandbox.test";
    allow-update { none; };
};
''')
PY

    chown root:bind /etc/bind/named.conf
    chmod 0640 /etc/bind/named.conf

    named-checkconf -z /etc/bind/named.conf

    echo "CONFIGURATION SYNTAX: PASS"

    /usr/sbin/named \
        -g \
        -u bind \
        -n 2 \
        -c /etc/bind/named.conf \
        > /var/cache/bind/runtime.log 2>&1 &

    BIND_PID=$!
    READY=0

    for attempt in $(seq 1 10)
    do
        if ! kill -0 "$BIND_PID" 2>/dev/null
        then
            cat /var/cache/bind/runtime.log
            exit 1
        fi

        if test "$(
            dig @127.0.0.1 probe.sandbox.test A \
                +short +norecurse +time=1 +tries=1
        )" = "192.0.2.10"
        then
            READY=1
            break
        fi

        sleep 1
    done

    if test "$READY" -ne 1
    then
        cat /var/cache/bind/runtime.log
        exit 1
    fi

    test "$(ps -p "$BIND_PID" -o user= | xargs)" = bind

    test "$(cat "/proc/$BIND_PID/attr/current")" = \
        "named (enforce)"

    echo "BIND RUNTIME: PASS"
    echo "APPARMOR ENFORCEMENT: PASS"

    query_test "DNS UDP IPv4" "192.0.2.10" \
        @127.0.0.1 -p 53 probe.sandbox.test A

    query_test "DNS TCP IPv4" "192.0.2.10" \
        @127.0.0.1 -p 53 probe.sandbox.test A +tcp

    query_test "DNS UDP IPv6" "2001:db8::10" \
        @::1 -p 53 probe.sandbox.test AAAA

    query_test "DNS TCP IPv6" "2001:db8::10" \
        @::1 -p 53 probe.sandbox.test AAAA +tcp

    query_test "DoT IPv4" "192.0.2.10" \
        @127.0.0.1 -p 853 probe.sandbox.test A \
        +tls "${TLS_ARGS[@]}"

    query_test "DoT IPv6" "2001:db8::10" \
        @::1 -p 853 probe.sandbox.test AAAA \
        +tls "${TLS_ARGS[@]}"

    if test "$strategy" = native
    then
        query_test "DoH POST IPv4" "192.0.2.10" \
            @127.0.0.1 -p 443 probe.sandbox.test A \
            +https=/dns-query "${TLS_ARGS[@]}"

        query_test "DoH GET IPv4" "192.0.2.10" \
            @127.0.0.1 -p 443 probe.sandbox.test A \
            +https=/dns-query +https-get "${TLS_ARGS[@]}"

        query_test "DoH POST IPv6" "2001:db8::10" \
            @::1 -p 443 probe.sandbox.test AAAA \
            +https=/dns-query "${TLS_ARGS[@]}"
    else
        query_test "h2c POST" "192.0.2.10" \
            @127.0.0.1 -p 18080 probe.sandbox.test A \
            +http-plain=/dns-query

        query_test "h2c GET" "192.0.2.10" \
            @127.0.0.1 -p 18080 probe.sandbox.test A \
            +http-plain=/dns-query +http-plain-get
    fi

    echo
    echo "--- TLS NEGATIVE TEST ---"

    BAD_RESULT="$(
        dig @127.0.0.1 -p 853 \
            probe.sandbox.test A \
            +tls \
            +tls-ca=/etc/bind/sandbox.crt \
            +tls-hostname=wrong.sandbox.test \
            +short +norecurse +time=2 +tries=1 \
            2>&1 || true
    )"

    printf '%s\n' "$BAD_RESULT"

    if printf '%s\n' "$BAD_RESULT" |
        grep -Fxq "192.0.2.10"
    then
        echo "TLS NEGATIVE TEST: FAIL"
        exit 1
    fi

    printf '%s\n' "$BAD_RESULT" |
        grep -qi 'hostname mismatch'

    NEGATIVE=$((NEGATIVE + 1))

    echo "INVALID TLS HOSTNAME REJECTED: PASS"

    kill -TERM "$BIND_PID"
    wait "$BIND_PID"
    BIND_PID=""

    echo "STRATEGY $strategy: PASS"
done

test "$PASSED" -eq 17
test "$NEGATIVE" -eq 2

echo
echo "TRANSPORT TESTS: $PASSED/17"
echo "NEGATIVE TLS TESTS: $NEGATIVE/2"
echo "ALL TRANSPORT TESTS: PASS"

SH

echo
echo "=== HOST CLEANUP VERIFICATION ==="

test "$(readlink /proc/self/ns/mnt)" = "$HOST_MNT"
test "$(readlink /proc/self/ns/net)" = "$HOST_NET"
test "$(readlink /proc/self/ns/pid)" = "$HOST_PID"

test -z "$(pgrep -x named || true)"

for file in \
    /etc/bind/sandbox.key \
    /etc/bind/sandbox.crt \
    /etc/bind/db.sandbox.test \
    /var/cache/bind/runtime.log \
    /var/cache/bind/certificate.log
do
    test ! -e "$file"
    test ! -L "$file"
done

test -z "$(ss -H -lntu \
    '( sport = :53 or sport = :853 or sport = :18080 )')"

test "$(systemctl is-enabled named.service)" = masked
test "$(systemctl show named.service -p ActiveState --value)" = inactive

grep -Fx 'named (enforce)' \
    /sys/kernel/security/apparmor/profiles

named-checkconf /etc/bind/named.conf

apache2ctl configtest
systemctl is-active apache2

echo "SANDBOX CLEANUP: PASS"
echo "PRODUCTION SAFETY: PASS"

echo
echo "=== RELEASE CANDIDATE RUNTIME: PASS ==="
echo "NO PRODUCTION CERTIFICATE CHANGES"
echo "NO PRODUCTION CONFIGURATION CHANGES"
echo "NO PRODUCTION SERVICE RESTARTS"
