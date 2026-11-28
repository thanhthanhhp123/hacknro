#!/usr/bin/env python3
"""
Test dau-cuoi khong can game, khong can server thuc: dung lai socket + luoc
do handshake/encode da xac nhan (tai dung Cipher tu nro_mitm_proxy.py, khong
viet lai) de dung mot "server gia" va "client gia", roi chay proxy that
giua chung. Neu proxy log dung nhung gi server gia gui/client gia gui thi
duong ong proxy (accept/connect/threading/partial recv) chay dung, khong chi
logic XOR/framing (cai do --selftest da kiem roi).

Chay: python3 test_e2e_mock.py
"""
import secrets
import socket
import struct
import subprocess
import sys
import time

from nro_mitm_proxy import Cipher

PROXY_PORT = 23460
FAKE_SERVER_PORT = 23461


def build_message(cipher: Cipher, direction: str, cmd: int, payload: bytes) -> bytes:
    plain = bytes([cmd, (len(payload) >> 8) & 0xFF, len(payload) & 0xFF]) + payload
    return cipher.xor_stream(plain, direction)


def fake_server(seed: bytes) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", FAKE_SERVER_PORT))
    srv.listen(1)
    conn, _ = srv.accept()

    # handshake tho, dung format da xac nhan: N, seed[N], int32, byte, bool
    handshake = bytes([len(seed)]) + seed + struct.pack(">i", 1) + bytes([0]) + bytes([1])
    conn.sendall(handshake)

    cipher = Cipher()
    cipher.set_key_from_seed(seed)

    # gui 1 message "buyItem" da ma hoa, giong client thuc se nhan duoc
    conn.sendall(build_message(cipher, "s2c:encode", 0x06, bytes([0x01, 0x00, 0x2A])))

    # doc 1 message tu client (qua proxy) va decode bang counter "c2s"
    raw = conn.recv(4096)
    plain = cipher.xor_stream(raw, "c2s:decode")
    cmd, length = plain[0], (plain[1] << 8) | plain[2]
    payload = plain[3 : 3 + length]
    print(f"[fake_server] nhan cmd=0x{cmd:02x} payload={payload.hex()}")
    assert cmd == 0xEC and struct.unpack(">h", payload)[0] == 1234, "fake_server nhan sai du lieu qua proxy"
    print("[fake_server] OK")

    conn.close()
    srv.close()


def fake_client() -> None:
    import threading

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect(("127.0.0.1", PROXY_PORT))

    handshake = sock.recv(4096)
    n = handshake[0]
    seed = handshake[1 : 1 + n]
    cipher = Cipher()
    cipher.set_key_from_seed(seed)

    # doc message buyItem tu server (qua proxy)
    raw = sock.recv(4096)
    plain = cipher.xor_stream(raw, "s2c:decode")
    cmd, length = plain[0], (plain[1] << 8) | plain[2]
    payload = plain[3 : 3 + length]
    print(f"[fake_client] nhan cmd=0x{cmd:02x} payload={payload.hex()}")
    assert cmd == 0x06 and payload == bytes([0x01, 0x00, 0x2A]), "fake_client nhan sai du lieu qua proxy"
    print("[fake_client] OK")

    # gui pickItem(itemMapId=1234) cho server (qua proxy)
    sock.sendall(build_message(cipher, "c2s:encode", 0xEC, struct.pack(">h", 1234)))
    time.sleep(0.3)
    sock.close()


def main() -> None:
    seed = secrets.token_bytes(6)
    import threading

    srv_thread = threading.Thread(target=fake_server, args=(seed,), daemon=True)
    srv_thread.start()
    time.sleep(0.2)

    proxy = subprocess.Popen(
        [
            sys.executable,
            "nro_mitm_proxy.py",
            "--listen-port",
            str(PROXY_PORT),
            "--target-host",
            "127.0.0.1",
            "--target-port",
            str(FAKE_SERVER_PORT),
        ],
        cwd=__file__.rsplit("/", 1)[0],
    )
    time.sleep(0.3)

    try:
        fake_client()
        srv_thread.join(timeout=5)
        print("[test_e2e_mock] TOAN BO OK: proxy forward + decode dung ca hai chieu qua socket thuc")
    finally:
        proxy.terminate()
        proxy.wait(timeout=5)


if __name__ == "__main__":
    main()
