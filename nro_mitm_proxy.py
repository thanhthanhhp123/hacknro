#!/usr/bin/env python3
"""
MITM proxy cho Dragonboy252 (NRO-clone, giao thuc tu che trong GameAssembly.dll).

Toan bo logic duoi day la QUAN SAT truc tiep tu dich nguoc (rizin `af`/`pdf`,
khong dung `aaa` toan file nen khong bi treo nhu Ghidra) cac ham sau trong
GameAssembly.dll (xem REPORT-dragonboy252.md muc 3bis/3ter):

  Session_ME.getKey        VA 0x180274d20  -> cach key duoc tao tu handshake
  Session_ME.readKey       VA 0x18027ac20  -> cong thuc decode 1 byte
  Session_ME.writeKey      VA 0x18027b0f0  -> cong thuc encode 1 byte (doi xung)
  Session_ME.doSendMessage VA 0x18027a3b0  -> khung goi tin phia gui
  MessageCollector.readMessage VA 0x1802759a0 -> khung goi tin phia nhan

Giao thuc xac nhan duoc:

  1. HANDSHAKE (server -> client, 1 lan/ket noi TCP, CLEARTEXT, khong XOR):
         byte  N            so byte key goc
         byte  seed[N]      hat giong key
         int32 BE           field chua ro y nghia -> chuyen tiep nguyen van
         byte               field chua ro y nghia -> chuyen tiep nguyen van
         byte  (bool)        field chua ro y nghia -> chuyen tiep nguyen van
     Key thuc dung de XOR duoc gap tu seed (khong phai seed tho):
         key[0] = seed[0]
         key[i] = seed[i] ^ key[i-1]      (i = 1..N-1)

  2. Sau handshake, MOI byte ca hai chieu deu bi XOR theo dong lien tuc (KHONG
     reset theo tung message): plain = cipher ^ key[counter % N]; moi chieu
     (doc/viet) co counter rieng, tang dan tu 0 ngay khi key san sang.

  3. Khung message (ca hai chieu, sau khi decode): cmd(1 byte) + len(2 byte,
     big-endian) + payload(len byte). len la do dai payload, KHONG tinh cmd/len.

  Opcode item da xac nhan (REPORT-dragonboy252.md muc 3bis):
    0x06 buyItem:      byte f1, short f2, [short f3 neu f3>1]  (f1/f2/f3 =
                        vai tro tham so dang ky duoc tu register, CHUA xac
                        nhan ten tham so C# thuc su -> khong doan "itemId"/
                        "gia" cu the trong log, tranh bay dat)
    0xEC pickItem:      short itemMapId  (khop field ItemMap.itemMapID)
    0x0E upgradeItem:   byte flag, byte mainSlot(=Item.indexUI, kiem chung
                        cheo bang offset +0x34 trong layout field cua class
                        Item), byte[] materialSlots (indexUI cua tung item
                        lam nguyen lieu)

GIOI HAN DA BIET (khong gia vo hon muc do co):
  - Neu handshake bi chia lam nhieu lan recv() (hiem voi goi nho nhu the nay
    nhung khong loai tru), ban script nay doc sai o lan dau; chua xu ly noi
    (ghi log [desync] va dung decode kenh do, van forward tho).
  - Khong biet server co tin truc tiep cac field nay hay tu tinh lai (gia,
    khoang cach, loai nguyen lieu) - xem muc 3bis trong report. Script chi
    cho thay DUNG NHUNG GI CLIENT GUI/NHAN, khong gia dinh ket qua server.
  - Khong tu dong "cheat" gi ca. Moi sua doi payload phai go tay vao ham
    mutate() ben duoi - do la diem chen duy nhat.

Dung:
    python3 nro_mitm_proxy.py --listen-port 23456 --target-host <ip_server_thuc> --target-port <port_thuc>

Roi tro client vao 127.0.0.1:23456 bang cach ban tu chon (patch session.host/
port qua Frida/Cheat Engine voi offset da biet, port-forward o OS, v.v. - cai
nay tuy may/client, khong doan ho ban).
"""
import argparse
import datetime
import socket
import struct
import sys
import threading

DESYNC_LEN_LIMIT = 0x4000  # nguong canh bao mat dong bo; KHONG phai hang so giao thuc thuc


def log(msg: str) -> None:
    ts = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]
    print(f"[{ts}] {msg}", flush=True)


class Cipher:
    """Hoc key 1 lan tu handshake cua server; moi chieu giu counter rieng."""

    def __init__(self):
        self.key: bytes | None = None
        # 4 counter doc lap: moi chieu (c2s/s2c) co 1 counter cho luong THUC
        # SU DA DOC (decode) va 1 counter rieng cho luong DA GUI DI (encode).
        # Neu dung CHUNG 1 counter cho ca hai, goi decode-roi-encode tren cung
        # 1 doan byte se lam counter chay gap doi -> ben nhan thuc te lech
        # keystream va ra rac (da bat qua test_e2e_mock.py).
        self.ctr = {"c2s:decode": 0, "c2s:encode": 0, "s2c:decode": 0, "s2c:encode": 0}

    def set_key_from_seed(self, seed: bytes) -> None:
        n = len(seed)
        key = bytearray(n)
        key[0] = seed[0]
        for i in range(1, n):
            key[i] = seed[i] ^ key[i - 1]
        self.key = bytes(key)
        log(f"[key] N={n} key={self.key.hex()}")

    def xor_stream(self, data: bytes, direction: str) -> bytes:
        assert self.key is not None
        n = len(self.key)
        key = self.key
        c = self.ctr[direction]
        out = bytearray(len(data))
        for i, b in enumerate(data):
            out[i] = b ^ key[c % n]
            c += 1
        self.ctr[direction] = c
        return bytes(out)


class Framer:
    """Tach dong byte da decode thanh tung message cmd+len+payload."""

    def __init__(self):
        self.buf = bytearray()

    def feed(self, data: bytes):
        self.buf += data
        messages = []
        while len(self.buf) >= 3:
            cmd = self.buf[0]
            length = (self.buf[1] << 8) | self.buf[2]
            if length > DESYNC_LEN_LIMIT:
                log(f"[desync] do dai {length} bat thuong -> dung decode kenh nay, chuyen sang forward tho")
                return messages, True
            if len(self.buf) < 3 + length:
                break
            payload = bytes(self.buf[3 : 3 + length])
            del self.buf[: 3 + length]
            messages.append((cmd, payload))
        return messages, False


def describe(cmd: int, payload: bytes) -> str:
    if cmd == 0x06:
        f1 = payload[0] if len(payload) >= 1 else None
        f2 = struct.unpack_from(">h", payload, 1)[0] if len(payload) >= 3 else None
        rest = payload[3:].hex()
        return f"buyItem(0x06) f1={f1} f2(short)={f2} f3_hoac_du={rest}"
    if cmd == 0xEC:
        item_map_id = struct.unpack_from(">h", payload, 0)[0] if len(payload) >= 2 else None
        return f"pickItem(0xEC) itemMapId={item_map_id}"
    if cmd == 0x0E:
        flag = payload[0] if len(payload) >= 1 else None
        slot = payload[1] if len(payload) >= 2 else None
        mats = list(payload[2:])
        return f"upgradeItem(0x0E) flag={flag} mainSlot={slot} materialSlots={mats}"
    return f"cmd=0x{cmd:02x} len={len(payload)} raw={payload.hex()}"


def mutate(direction: str, cmd: int, payload: bytearray) -> bytearray:
    """DIEM CHEN DUY NHAT de sua payload truoc khi ma hoa lai va forward.

    Mac dinh khong sua gi. Vi du (bo comment de dung — CHUA BIET server co
    tin field nay hay tu tinh lai, xem muc 3bis report):

        if direction == "c2s" and cmd == 0x06 and len(payload) >= 3:
            struct.pack_into(">h", payload, 1, 9999)  # ep f2 (short) = 9999

        if direction == "c2s" and cmd == 0xEC and len(payload) >= 2:
            struct.pack_into(">h", payload, 0, 1234)  # ep itemMapId = 1234
    """
    return payload


def relay(src: socket.socket, dst: socket.socket, cipher: Cipher, direction: str) -> None:
    framer = Framer()
    try:
        while True:
            chunk = src.recv(4096)
            if not chunk:
                break

            if cipher.key is None:
                # Truoc khi co key: chi co the la handshake tho cua server (s2c).
                dst.sendall(chunk)
                if direction == "s2c" and chunk:
                    n = chunk[0]
                    if len(chunk) >= 1 + n and n > 0:
                        cipher.set_key_from_seed(chunk[1 : 1 + n])
                    else:
                        log("[handshake] chunk dau tien qua ngan de doc het seed - "
                            "xem gioi han 'handshake bi chia lam nhieu recv()' o dau file")
                continue

            plain = cipher.xor_stream(chunk, f"{direction}:decode")
            msgs, desynced = framer.feed(plain)

            rebuilt = bytearray()
            for cmd, payload in msgs:
                log(f"[{direction}] {describe(cmd, payload)}")
                new_payload = mutate(direction, cmd, bytearray(payload))
                rebuilt += bytes([cmd, (len(new_payload) >> 8) & 0xFF, len(new_payload) & 0xFF])
                rebuilt += new_payload

            if rebuilt:
                dst.sendall(cipher.xor_stream(bytes(rebuilt), f"{direction}:encode"))

            if desynced:
                # Phan con lai cua framer.buf khong parse duoc nua - forward tho,
                # khong doan tiep.
                leftover = bytes(framer.buf)
                framer.buf.clear()
                if leftover:
                    dst.sendall(cipher.xor_stream(leftover, f"{direction}:encode"))
    except (ConnectionResetError, BrokenPipeError, OSError):
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle_client(client_sock: socket.socket, target_host: str, target_port: int) -> None:
    addr = client_sock.getpeername()
    log(f"[+] client {addr} ket noi, forward toi {target_host}:{target_port}")
    try:
        server_sock = socket.create_connection((target_host, target_port))
    except OSError as e:
        log(f"[!] khong ket noi duoc server thuc: {e}")
        client_sock.close()
        return

    cipher = Cipher()
    t1 = threading.Thread(target=relay, args=(client_sock, server_sock, cipher, "c2s"), daemon=True)
    t2 = threading.Thread(target=relay, args=(server_sock, client_sock, cipher, "s2c"), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    client_sock.close()
    server_sock.close()
    log(f"[-] client {addr} dong ket noi")


def self_test() -> None:
    """Kiem tra khong can mang: key-fold tu seed, encode/decode doi xung,
    framing cmd+len+payload, va mutate() khong lam hong framing. Chay bang
    `python3 nro_mitm_proxy.py --selftest`."""
    # 1) key fold: key[0]=seed[0]; key[i]=seed[i]^key[i-1]
    seed = bytes([0x12, 0x34, 0x56, 0x78])
    enc = Cipher()
    enc.set_key_from_seed(seed)
    expected = bytearray(4)
    expected[0] = seed[0]
    for i in range(1, 4):
        expected[i] = seed[i] ^ expected[i - 1]
    assert enc.key == bytes(expected), "cong thuc gap key sai"

    # 2) encode roi decode bang cipher doc lap (cung key) phai ra lai ban ro,
    #    ca khi do dai message khong chia het cho do dai key (kiem tra wrap).
    dec = Cipher()
    dec.set_key_from_seed(seed)
    plain_msgs = [
        bytes([0x06, 0x00, 0x03]) + bytes([0x01, 0x00, 0x2A]),  # buyItem gia
        bytes([0xEC, 0x00, 0x02]) + struct.pack(">h", 1234),  # pickItem
        bytes([0x0E, 0x00, 0x04]) + bytes([0x01, 0x05, 0x07, 0x08]),  # upgradeItem
    ]
    stream = b"".join(plain_msgs)
    ciphertext = enc.xor_stream(stream, "c2s:encode")
    assert ciphertext != stream, "encode khong doi gi - sai"
    roundtrip = dec.xor_stream(ciphertext, "c2s:decode")
    assert roundtrip == stream, "decode khong khop voi ban ro goc"

    # 3) Framer phai tach dung 3 message tu dong byte da decode
    framer = Framer()
    msgs, desynced = framer.feed(roundtrip)
    assert not desynced
    assert [m[0] for m in msgs] == [0x06, 0xEC, 0x0E], "tach sai thu tu cmd"
    assert msgs[1][1] == struct.pack(">h", 1234), "payload pickItem sai sau decode"

    # 4) mutate() doi do dai payload van phai tao ra frame tu-parse-duoc
    def grow(direction, cmd, payload):
        if cmd == 0xEC:
            payload += b"\x99"  # them 1 byte rac, mo phong thay doi do dai payload
        return payload

    global mutate  # ghi de tam thoi cho test, khoi phuc lai ngay sau
    original_mutate = mutate
    mutate = grow
    try:
        rebuilt = bytearray()
        for cmd, payload in msgs:
            newp = mutate("c2s", cmd, bytearray(payload))
            rebuilt += bytes([cmd, (len(newp) >> 8) & 0xFF, len(newp) & 0xFF]) + newp
    finally:
        mutate = original_mutate
    framer2 = Framer()
    msgs2, desynced2 = framer2.feed(bytes(rebuilt))
    assert not desynced2
    assert msgs2[1][1] == struct.pack(">h", 1234) + b"\x99", "mutate lam hong frame"

    log("[selftest] OK — key fold, encode/decode doi xung, framing, mutate deu dung")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--listen-port", type=int)
    ap.add_argument("--target-host")
    ap.add_argument("--target-port", type=int)
    ap.add_argument("--selftest", action="store_true", help="chay kiem tra noi bo, khong can mang/khong can server")
    args = ap.parse_args()

    if args.selftest:
        self_test()
        return

    if not (args.listen_port and args.target_host and args.target_port):
        ap.error("can --listen-port --target-host --target-port (hoac dung --selftest)")

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", args.listen_port))
    srv.listen(8)
    log(f"[*] dang nghe 0.0.0.0:{args.listen_port} -> {args.target_host}:{args.target_port}")

    try:
        while True:
            client_sock, _ = srv.accept()
            threading.Thread(
                target=handle_client,
                args=(client_sock, args.target_host, args.target_port),
                daemon=True,
            ).start()
    except KeyboardInterrupt:
        log("[*] dung theo yeu cau")
    finally:
        srv.close()


if __name__ == "__main__":
    sys.exit(main())
