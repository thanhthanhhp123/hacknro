// Hook System.Net.Sockets.TcpClient.Connect (ca hai overload pho bien) de:
//   1) log host/port THAT ma client dinh noi (chi lam 1 lan dau de biet,
//      dung gia tri nay cho --target-host/--target-port cua nro_mitm_proxy.py)
//   2) sau khi da biet, doi PROXY_HOST/PROXY_PORT phia duoi va bat REDIRECT=true
//      de client noi vao proxy thay vi server thuc.
//
// Chay: frida -f Dragonboy252.exe -l frida_redirect_connect.js --no-pause
// (hoac attach vao process dang chay). Can frida-il2cpp-bridge nếu muon resolve
// theo ten class/method chac chan hon offset; ban duoi dung Interceptor tren
// export System/WinSock de khong phu thuoc offset IL2CPP cu the (chua xac nhan
// tung offset nay trong report nen khong doan).

const REDIRECT = false; // doi thanh true sau khi da ghi nhan host/port thuc
const PROXY_HOST = "127.0.0.1";
const PROXY_PORT = 23456;

function ipToStr(buf) {
    return [buf.readU8(), buf.add(1).readU8(), buf.add(2).readU8(), buf.add(3).readU8()].join(".");
}

// Hook o tang thap nhat, khong phu thuoc managed signature: ws2_32.dll connect()
// day la noi cuoi cung moi duong (TcpClient managed, hay bat ky thu vien nao
// khac client dung) deu phai di qua tren Windows.
const connectPtr = Module.findExportByName("ws2_32.dll", "connect");
if (connectPtr) {
    Interceptor.attach(connectPtr, {
        onEnter(args) {
            // args[1] = const sockaddr*, args[2] = socklen_t
            const sockaddr = args[1];
            const family = sockaddr.add(0).readU16(); // AF_INET = 2 (little-endian trong struct nay van doc dung theo offset)
            if (family !== 2) return; // chi xu ly IPv4 cho don gian
            const portBE = sockaddr.add(2).readU16();
            const port = ((portBE & 0xff) << 8) | (portBE >> 8);
            const ip = ipToStr(sockaddr.add(4));
            console.log(`[connect] -> ${ip}:${port}`);

            if (REDIRECT) {
                // Ghi de sockaddr truoc khi ham connect() thuc su chay.
                const parts = PROXY_HOST.split(".").map(Number);
                sockaddr.add(4).writeU8(parts[0]);
                sockaddr.add(5).writeU8(parts[1]);
                sockaddr.add(6).writeU8(parts[2]);
                sockaddr.add(7).writeU8(parts[3]);
                const p = PROXY_PORT;
                sockaddr.add(2).writeU8((p >> 8) & 0xff);
                sockaddr.add(3).writeU8(p & 0xff);
                console.log(`[connect] REDIRECT -> ${PROXY_HOST}:${PROXY_PORT}`);
            }
        },
    });
    console.log("[*] hook connect() dat xong, cho client ket noi...");
} else {
    console.log("[!] khong tim thay ws2_32.dll!connect - kiem tra lai process/module da load");
}
