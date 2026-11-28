#!/usr/bin/env python3
"""
Decode offline 1 ban capture TCP that (Wireshark/tshark) giua Dragonboy252.exe
va server that (112.213.85.35:14445), dung lai Cipher/Framer tu nro_mitm_proxy.py
(khong viet lai logic). Khong can chay proxy/Frida gi ca - chi can file capture.

MO HINH DA XAC NHAN TUNG PHAN (xem REPORT-dragonboy252.md):
  - QUAN SAT (dich nguoc): key handshake la key[0]=seed[0]; key[i]=seed[i]^key[i-1];
    khung cmd(1)+len(2,BE)+payload sau khi decode.
  - MOI xac nhan tu test that voi server that (112.213.85.35:14445): server KHONG
    tu gui gi truoc - no cho client gui 1 byte "moi" (lenh kich hoat, KHONG qua
    khung cmd/len, ghi thang 1 byte theo nhanh "chua co key" trong doSendMessage)
    roi moi tra ve handshake. Script nay gia dinh:
      c2s byte dau tien   = 1 byte kich hoat, KHONG decode (chua co key luc do)
      s2c tu dau          = handshake (N, seed[N], int32, byte, bool) roi moi
                            toi cac message da ma hoa binh thuong
      c2s tu byte thu 2   = da ma hoa binh thuong (gia dinh CHUA KIEM CHUNG -
                            neu output ra toan rac thi bao lai, co the client
                            con gui them byte tho nua truoc khi vao che do ma hoa)

Cach lay file capture (khong can Frida, hoan toan thu dong, an toan voi anti-debug
cua vo Enigma/EVB vi khong dong goi gi vao process):
  1. Mo Wireshark, filter: host 112.213.85.35 && tcp.port == 14445
  2. Choi binh thuong 1 luc (du de co vai thao tac: nhat do, mua do, nang cap...)
  3. Click phai 1 goi -> Follow -> TCP Stream
  4. O o "Show and save data as" chon "Hex Dump", bam nut "..." 2 lan de luu
     RIENG 2 chieu: doi "Show data from" sang moi chieu, luu thanh
     capture_c2s.hexdump va capture_s2c.hexdump

Chay:
    python3 decode_capture.py capture_c2s.hexdump capture_s2c.hexdump
"""
import re
import sys

from nro_mitm_proxy import Cipher, Framer, describe


def parse_hexdump(path: str) -> bytes:
    """Doc dinh dang 'Hex Dump' cua Wireshark Follow TCP Stream:
    moi dong '0000  aa bb cc ...   ascii...'. Cung chap nhan hex thuan (khong offset)."""
    data = bytearray()
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            # bo cot offset dau dong neu co (vd "0000  ")
            m = re.match(r"^[0-9a-fA-F]{4,8}\s+(.*)$", line)
            body = m.group(1) if m else line
            # cat phan ascii o cuoi dong (2+ khoang trang) neu co
            body = re.split(r"\s{2,}", body)[0]
            hex_bytes = re.findall(r"[0-9a-fA-F]{2}", body)
            data += bytes(int(h, 16) for h in hex_bytes)
    return bytes(data)


def main() -> None:
    if len(sys.argv) != 3:
        print("Dung: python3 decode_capture.py capture_c2s.hexdump capture_s2c.hexdump")
        sys.exit(1)

    c2s_raw = parse_hexdump(sys.argv[1])
    s2c_raw = parse_hexdump(sys.argv[2])
    print(f"[*] doc {len(c2s_raw)} byte c2s, {len(s2c_raw)} byte s2c")

    if not c2s_raw or not s2c_raw:
        print("[!] 1 trong 2 file rong - kiem tra lai buoc 'Show data from' khi luu")
        sys.exit(1)

    trigger_byte = c2s_raw[0]
    print(f"[c2s] byte kich hoat dau tien (chua ma hoa) = 0x{trigger_byte:02x}")

    n = s2c_raw[0]
    if not (0 < n <= 64) or len(s2c_raw) < 1 + n + 6:
        print(f"[!] byte dau s2c (N={n}) khong hop le lam do dai key, hoac file qua ngan - "
              f"mo hinh handshake co the sai, dan 20 byte dau s2c de doi chieu tay: "
              f"{s2c_raw[:20].hex()}")
        sys.exit(1)

    seed = s2c_raw[1 : 1 + n]
    cipher = Cipher()
    cipher.set_key_from_seed(seed)
    handshake_tail = s2c_raw[1 + n : 1 + n + 6]
    print(f"[handshake] N={n} seed={seed.hex()} 6 byte sau (int32+byte+bool, chua ro y nghia)={handshake_tail.hex()}")

    s2c_body = s2c_raw[1 + n + 6 :]
    c2s_body = c2s_raw[1:]  # bo byte kich hoat dau

    for direction, body, ctrkey in (("s2c", s2c_body, "s2c:decode"), ("c2s", c2s_body, "c2s:decode")):
        print(f"\n=== giai ma chieu {direction}, {len(body)} byte ===")
        plain = cipher.xor_stream(body, ctrkey)
        framer = Framer()
        msgs, desynced = framer.feed(plain)
        for cmd, payload in msgs:
            print(f"  [{direction}] {describe(cmd, payload)}")
        if desynced or framer.buf:
            print(f"  [!] con {len(framer.buf)} byte khong parse duoc het thanh message - "
                  f"mo hinh khung/diem bat dau ma hoa co the chua dung, dan hex de doi chieu: "
                  f"{bytes(framer.buf)[:64].hex()}")


if __name__ == "__main__":
    main()
