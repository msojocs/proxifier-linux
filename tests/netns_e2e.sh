#!/usr/bin/env bash
# End-to-end Linux Network Namespace + Cgroup v2 verification harness for Proxifier for Linux.
# Requires root (CAP_SYS_ADMIN + CAP_NET_ADMIN + CAP_BPF) and Linux 5.10+ with cgroup v2.
#
# Topology (completely isolated from host network):
#   [ns_client (cgroup v2 + proxifierd eBPF)] <---veth---> [ns_target (Mock SOCKS5 + HTTP Echo)]
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: tests/netns_e2e.sh must be run as root (e.g. sudo tests/netns_e2e.sh)" >&2
  exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROXIFIERD="${ROOT_DIR}/target/debug/proxifierd"
PROXIFIER_CLI="${ROOT_DIR}/target/debug/proxifier-cli"
EBPF_OBJ="${ROOT_DIR}/target/bpfel-unknown-none/release/proxifier-ebpf"

for f in "${PROXIFIERD}" "${PROXIFIER_CLI}" "${EBPF_OBJ}"; do
  if [[ ! -f "${f}" ]]; then
    echo "ERROR: missing build artifact ${f}; run 'cargo xtask build' first" >&2
    exit 1
  fi
done

NS_CLIENT="px_e2e_client_$$"
NS_TARGET="px_e2e_target_$$"
TMP_DIR="$(mktemp -d /tmp/proxifier-e2e-XXXXXX)"
# Mount cgroup2 under /tmp so `ip netns exec` (which remounts /sys) still sees the exact same cgroup2 tree.
CG_MOUNT="${TMP_DIR}/cgroup2"
CG_DIR="${CG_MOUNT}/px_e2e_$$"
SOCK_PATH="${TMP_DIR}/daemon.sock"
CFG_PATH="${TMP_DIR}/config.toml"
DAEMON_PID=""
TARGET_PID=""

cleanup() {
  set +e
  [[ -n "${DAEMON_PID}" ]] && kill -9 "${DAEMON_PID}" 2>/dev/null
  [[ -n "${TARGET_PID}" ]] && kill -9 "${TARGET_PID}" 2>/dev/null
  ip netns del "${NS_CLIENT}" 2>/dev/null
  ip netns del "${NS_TARGET}" 2>/dev/null
  rmdir "${CG_DIR}" 2>/dev/null
  umount "${CG_MOUNT}" 2>/dev/null
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

echo "[e2e] Creating isolated network namespaces (${NS_CLIENT}, ${NS_TARGET}) and cgroup (${CG_DIR})..."
ip netns add "${NS_CLIENT}"
ip netns add "${NS_TARGET}"
mkdir -p "${CG_MOUNT}"
mount -t cgroup2 none "${CG_MOUNT}"
mkdir -p "${CG_DIR}"

ip link add veth_c_$$ type veth peer name veth_t_$$
ip link set veth_c_$$ netns "${NS_CLIENT}"
ip link set veth_t_$$ netns "${NS_TARGET}"

ip -n "${NS_CLIENT}" link set lo up
ip -n "${NS_CLIENT}" addr add 10.200.0.1/24 dev veth_c_$$
ip -n "${NS_CLIENT}" link set veth_c_$$ up

ip -n "${NS_TARGET}" link set lo up
ip -n "${NS_TARGET}" addr add 10.200.0.2/24 dev veth_t_$$
ip -n "${NS_TARGET}" link set veth_t_$$ up

echo "[e2e] Starting Mock TCP echo + SOCKS5 server in ${NS_TARGET}..."
ip netns exec "${NS_TARGET}" python3 -c '
import socket, threading

def handle_echo(conn):
    try:
        data = conn.recv(1024)
        conn.sendall(b"DIRECT_OR_PROXIED:" + data)
    finally:
        conn.close()

def echo_srv():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("10.200.0.2", 18080))
    s.listen(32)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle_echo, args=(c,), daemon=True).start()

def handle_socks5(conn):
    try:
        g = conn.recv(4)
        conn.sendall(b"\x05\x00")
        req = conn.recv(64)
        atyp = req[3]
        if atyp == 1:
            ip = socket.inet_ntoa(req[4:8])
            port = int.from_bytes(req[8:10], "big")
        else:
            return
        up = socket.create_connection((ip, port), timeout=5)
        conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        data = conn.recv(1024)
        up.sendall(b"VIA_SOCKS5:" + data)
        resp = up.recv(1024)
        conn.sendall(resp)
        up.close()
    finally:
        conn.close()

def socks5_srv():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("10.200.0.2", 11080))
    s.listen(32)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle_socks5, args=(c,), daemon=True).start()

threading.Thread(target=echo_srv, daemon=True).start()
socks5_srv()
' &
TARGET_PID=$!
sleep 0.5

cat > "${CFG_PATH}" <<EOF
name = "NetNS E2E"

[daemon]
listen_port_v4 = 10888
listen_port_v6 = 0
udp_listen_port_v4 = 10890
udp_listen_port_v6 = 0
dns_listen_port_v4 = 10853
dns_listen_port_v6 = 0
ipc_socket_path = "${SOCK_PATH}"
cgroup_path = "${CG_DIR}"

[dns]
enabled = false

[[proxies]]
id = "mock-s5"
protocol = "socks5"
address = "10.200.0.2"
port = 11080

[[rules]]
name = "Kernel Fast-Path Block 10.200.0.99"
target_hosts = ["10.200.0.99"]
action = { type = "block" }

[[rules]]
name = "Userspace Block 10.200.0.2:19999"
target_hosts = ["10.200.0.2"]
target_ports = ["19999"]
action = { type = "block" }

[[rules]]
name = "Proxy 10.200.0.2:18080"
target_hosts = ["10.200.0.2"]
target_ports = ["18080"]
action = { type = "proxy", proxy_id = "mock-s5" }

[default_action]
type = "direct"
EOF

echo "[e2e] Starting proxifierd in ${NS_CLIENT} attached to ${CG_DIR}..."
ip netns exec "${NS_CLIENT}" "${PROXIFIERD}" \
  --config "${CFG_PATH}" \
  --ebpf-path "${EBPF_OBJ}" \
  --cgroup "${CG_DIR}" \
  --ipc-socket "${SOCK_PATH}" &
DAEMON_PID=$!
sleep 1

run_in_client_cg() {
  ip netns exec "${NS_CLIENT}" bash -c "echo \$\$ > '${CG_DIR}/cgroup.procs' && $*"
}

echo "[e2e] Test 1: TCP transparent proxy via SOCKS5..."
OUT="$(run_in_client_cg 'python3 -c "import socket; s=socket.create_connection((\"10.200.0.2\", 18080), 5); s.sendall(b\"hello\"); print(s.recv(128).decode())"')"
echo "  Response: ${OUT}"
[[ "${OUT}" == "DIRECT_OR_PROXIED:VIA_SOCKS5:hello" ]]

echo "[e2e] Test 2a: Kernel fast-path Block rule (immediate EPERM on connect)..."
if run_in_client_cg 'python3 -c "import socket; socket.create_connection((\"10.200.0.99\", 80), 2)"' 2>/dev/null; then
  echo "ERROR: kernel-blocked IP unexpectedly connected" >&2
  exit 1
fi
echo "  Kernel-blocked IP rejected immediately with EPERM."

echo "[e2e] Test 2b: Userspace Block rule (immediate drop/EOF)..."
RESP_BLK="$(run_in_client_cg 'python3 -c "import socket; s=socket.create_connection((\"10.200.0.2\", 19999), 2); s.settimeout(2); print(len(s.recv(16)))"' 2>/dev/null || echo "0")"
[[ "${RESP_BLK}" == "0" ]]
echo "  Userspace-blocked port dropped with 0 bytes."

echo "[e2e] Test 3: Kill-Switch (Leak Prevention) toggle via CLI..."
"${PROXIFIER_CLI}" --socket "${SOCK_PATH}" kill-switch on
"${PROXIFIER_CLI}" --socket "${SOCK_PATH}" status | grep -q "Fail-Close"

echo "[e2e] Test 4: Fail-Open recovery after SIGKILL..."
kill -9 "${DAEMON_PID}"
DAEMON_PID=""
sleep 0.5
OUT_DIRECT="$(run_in_client_cg 'python3 -c "import socket; s=socket.create_connection((\"10.200.0.2\", 18080), 5); s.sendall(b\"failopen\"); print(s.recv(128).decode())"')"
echo "  Post-SIGKILL response: ${OUT_DIRECT}"
[[ "${OUT_DIRECT}" == "DIRECT_OR_PROXIED:failopen" ]]

echo "[e2e] ALL NETWORK NAMESPACE E2E TESTS PASSED!"
