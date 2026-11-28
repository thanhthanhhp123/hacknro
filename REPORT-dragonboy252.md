# Phân tích tĩnh Dragonboy252.exe (Unity IL2CPP) — lỗ hổng & cách hack

> Phương pháp: dịch ngược tĩnh `GameAssembly.dll` (IL2CPP x86-64) + `global-metadata.dat` (v39)
> sau khi giải nén vỏ Enigma/EVB. Không chạy game, không có server thật.
> Mọi kết luận ghi rõ **QUAN SÁT** (đọc trực tiếp từ mã/byte) hay **SUY LUẬN**.
> Giới hạn: chưa map được vtable của lớp `Service` (Ghidra treo, REA không có provider),
> nên một số slot phương thức chỉ suy ra từ ngữ nghĩa tham số.

## 1. Định danh

| Mục | Giá trị |
|---|---|
| Vỏ | Enigma/EVB (đã unpack) |
| Nhị phân gốc | `Dragonboy252.exe` sha256 `454a4830…c02feb` |
| Thân | `GameAssembly.dll` 38.622.208 B, sha256 `d7ec9234…6fbde8` |
| Metadata | `il2cpp_data/Metadata/global-metadata.dat` v39, sha256 `a496c6c4…44ae3f` |
| Kiến trúc | PE32+ x86-64, IL2CPP (Unity) |
| Đoạn mã | `.text` @ 0x180001000, `il2cpp` @ 0x18026F000 |

## 2. Bề mặt tấn công

### 2.1 Giao thức: XOR lặp, không HMAC/checksum  (QUAN SÁT — mức CAO)

`Session.onRecieveMsg` @ `0x18027AAF0`:
1. Message bị XOR trước khi xử lý; byte mã hoá nằm tại `[msg+0x10]` sau giải mã là opcode.
2. `Controller.onMessage` @ `0x1803AB9F0` đọc opcode tại `[rax+0x10]`.
3. Khoá đọc: `key byte[]` @ `[session+0xB8]+0x70`, bộ đếm `[+0x78]`.
   `keyByte = byte[[keyObj]+0x20 + curR]`, `curR = (curR+1) % keyObj.Length`.

**Hệ quả:** thuật toán là *XOR một byte lặp lại* trên từng byte message. Không có
chữ ký, MAC, CRC hay chống replay. Bắt được traffic là khôi phục key ngay bằng
phân tích thống kê (opcode/độ dài cố định → khoá lộ dần), từ đó sửa mọi packet rồi
mã hoá lại.

### 2.2 Opcode cố định, bảng nhảy 63 nhánh  (QUAN SÁT)

Tại `0x1803ACB02`:
```
movsx eax, byte [rax+0x10]      ; opcode
add   eax, 0x70
cmp   eax, 0xE0                 ; hợp lệ 0x00–0x70 và 0x90–0xFF
movzx eax, byte [r12+rax+0x3CCE44]   ; chỉ số bảng (VA 0x1803CCE44)
mov   ecx, [r12+rax*4+0x3CCC80]      ; bảng offset (VA 0x1803CCC80)
add   rcx, r12
jmp   rcx
```
Không kiểm tra tham số theo schema — mỗi handler tự đọc tuần tự. Nhiều opcode dùng
chung nhánh, ví dụ `0x04,0x94,0xB0,0xCC,0xE8 → 0x1803ACB33`;
`0x0B,0x1D,0x9B,0xB7,0xD3,0xEF → 0x1803ACC43`;
`0x03,0x93,0xAF,0xCB,0xE7 → 0x1803ACCB3`;
`0x07,0x19,0x97,0xB3,0xCF,0xEB → 0x1803B09C6`.

### 2.3 Kênh "key-value" tách chuỗi bằng một câu tiếng Anh  (QUAN SÁT — mức CAO)

**Sửa lại so với bản trước:** địa chỉ `0x180375520` ghi ở bản cũ KHÔNG phải `Service` —
đối chiếu lại dump IL2CPP, đó là một overload `.ctor` của một class effect
(`EffectCharPaint`/tương tự). `Service` thật (TypeIndex 4207) có `.ctor` ở
`0x1803fc3c0`, singleton qua `Service.gI()` @ `0x180401af0`, và class này có ~140 hàm
gửi request (`buyItem`, `pickItem`, `upgradeItem`, `saleItem`, `useItem`, `getItem`,
`requestItem`, `tradeItemLock`, `boxSort`, `boxCoinOut`, `setLockInventory`,
`doConvertUpgrade`, v.v. — toàn bộ nằm trong `Assembly-CSharp_dump.cs` dòng 5910‑6249).

`Controller.keyValueAction` @ `0x1803CF610`:
- Nhận message class `[0x1821CC6F8]` hoặc `[0x1821B3BD8]`.
- Tách text bằng `0x1803195B0` (đệ quy `IndexOfAny`) với **bộ ký tự phân cách** lấy từ
  `[0x1821BA298]` = literal `0xA0000889` =
  `"The 'annotation' element cannot appear at this location."`.
  Vì là *tập ký tự*, các ký tự `space` `'` `.` `a c e h i l m n o p r s t` đều là dấu
  tách; `|` **không** phải dấu tách.
- Yêu cầu tối thiểu 4 phần (thiếu → `0x1801ABE50` abort), đọc part0..part3 kiểu int;
  part4/part5 tuỳ chọn (mặc định `-1`/`1`); gọi `Service` qua singleton `gI()`
  (đối tượng lấy từ class token `0x20006D29`).
- Sau lời gọi, nếu đủ part6/7/8 thì ghi thêm vào `+0x14/+0x18/+0x1C` của đối tượng
  Service; chỉ test null một lần tại `0x1803CF8B2` trước khi ghi `+0x14`, hai field sau
  ghi không kiểm tra lại.
- Hàm tách kiểm biên `count < array.Length` (`0x180319689`) nhưng đệ quy sâu theo số
  dấu tách; chuỗi toàn ký tự tách sẽ tạo mảng lớn.

### 2.4 Chuyển tiếp virtual không kiểm tra

`0x180295E80` lấy `rcx=[rcx+0x10]`, `rax=[rcx]`, rồi `jmp [rax+0x308]`
(`r8=[rax+0x310]`) — không kiểm tra null sau từng lần deref (null → `0x1801ABE60`).
Đây là helper riêng; nhánh key-value gọi thẳng `0x180375520` sau khi lấy singleton,
nên chưa cần vtable để khai thác kênh này.

## 3. Trạng thái tin cậy ở client

| Đối tượng | Field tin cậy | Vị trí ghi |
|---|---|---|
| `Char` | xu, lượng, cHP, cMP, cDam, cDef, cPower, clevel, isDie | field struct |
| `Service.setPosTo` | toạ độ X/Y (word) + 2 int, trả `+0x44` | `0x1803962E0` |
| `Session` | khoá, bộ đếm, buffer | `+0x70/+0x78/+0xA0` |

`setPosTo` ghi trực tiếp `+0x40/+0x42/+0x10/+0x14` từ tham số mạng, không xác minh
với server → teleport chỉ cần sửa packet.

## 3bis. Giao thức item — cấu trúc packet gửi đi (QUAN SÁT, rizin `af`/`pdf` trực tiếp từng hàm, không cần `aaa` toàn file)

Dữ liệu client giữ cho item (`Item` class, dump dòng 3700) không có cơ chế ký/băm gì
thêm ngoài field thường: `itemId`, `quantity`, `upgrade`, `isLock`, `buyCoin/buyGold/
buyRuby/buySpec`, `itemOption[]`. `ItemTemplate` (dòng 3955) chỉ có tên/icon/level/size
— giá và option thật do server gửi, không nằm sẵn để patch tĩnh. Ba hàm trong `Service`
đã decompile trực tiếp:

| Hàm | VA | cmd (byte opcode) | Payload ghi vào `myWriter` (theo thứ tự lệnh gọi) |
|---|---|---|---|
| `buyItem(sbyte a, int b, int c)` | `0x1803fda60` | `0x06` | `writeSByte(a)`; `writeShort(b)`; nếu `c>1` thì thêm `writeShort(c)` — field thứ 2 (quantity) **bị bỏ qua hoàn toàn khi mua số lượng ≤1** |
| `pickItem(int itemMapId)` | `0x180406f10` | `0xEC` (236) | chỉ `writeShort(itemMapId)` — **không có toạ độ, không có khoảng cách, không timestamp** |
| `upgradeItem(Item main, MyVector materials, bool flag)` | `0x18040f1f0` | `0x0E` (14) | `writeBool(flag)`; `writeByte(main.indexUI)` (slot, không phải itemId); lặp `materials` (độ dài đọc từ `[+0x18]`, có chặn biên) ghi `writeByte(mat.indexUI)` cho mỗi phần tử non-null |

Sau khi ghi xong, cả ba hàm đều gọi `session` qua lời gọi ảo giống nhau
(`ecx=3` — slot 3 trên interface token `0x20007ded` = `ISession`) rồi `Message.cleanup()`
tại `0x1802746d0`. Đây đúng là cùng cơ chế gửi mà report gốc đã mô tả cho `charMove`.

**Hệ quả suy ra (SUY LUẬN — cần test với server thật để xác nhận)**:
- `pickItem` không mang theo vị trí người chơi hay vị trí vật phẩm trong payload — nếu
  server xác thực khoảng cách bằng toạ độ đã lưu phía server (không phải do client gửi
  kèm) thì nhặt xa vẫn bị chặn; nhưng nếu server tin ngay `itemMapId` do client gửi để
  trả item, thì gửi `pickItem` cho bất kỳ id vật phẩm nào đang tồn tại trên map (kể cả
  map khác/xa) sẽ lấy được nó — chỉ cần biết `itemMapId`, thứ có thể dò bằng cách gửi
  tuần tự các giá trị short và xem phản hồi.
- `upgradeItem` tham chiếu vật phẩm theo **slot trong túi (`indexUI`)**, không theo
  `itemId`/giá trị — khó giả mạo "nâng item nào" hơn `buyItem`, nhưng phần nguyên liệu
  (`materials`) chỉ gửi slot, không gửi loại đá/ngọc yêu cầu, nên nếu server không so
  khớp loại nguyên liệu với slot đã nhận, có thể gửi slot của nguyên liệu rẻ thay nguyên
  liệu đắt mà vẫn qua được bước "đủ số lượng".
- `buyItem` field quantity bị bỏ khi `c<=1`: một client/proxy gửi trực tiếp gói giả có
  thể đặt `c` bất kỳ giá trị gửi được qua `writeShort` (tối đa 32767) miễn server không
  tính lại tiền từ `ItemTemplate` của chính nó.

**Điểm mù còn lại**: chưa xem được code phía server (không có), nên "lấy được" hay
"mua được" ở trên là có điều kiện — tuỳ server có tính lại giá/khoảng cách/loại nguyên
liệu từ state của chính nó hay tin thẳng số client gửi. Test thực tế qua MITM + log
phản hồi server là cách duy nhất để biến đây từ SUY LUẬN thành QUAN SÁT.

## 4. Kênh AutoTrain / PlayerPrefs

`AutoTrainMenu` @ `0x1803F3710` dựng khoá `auto_train_{map}_{charId}` từ
`PlayerPrefs`; map/char đọc từ trạng thái `Char`. Ghi đè PlayerPrefs có thể bật
AutoTrain không cần UI.

## 5. Tốc độ game

`PlayerPrefs.GetInt("gameSpeed")` @ `0x18039D6B0` giới hạn 0..2;
`applyGameSpeed` @ `0x1802746D0` gọi `Application.set_targetFrameRate(37)` và chỉnh
`Time.timeScale` — cả hai phía client, không thương lượng server.

## 6. Cách hack

### 6.1 MITM + packet editor (QUAN SÁT cơ chế)
1. Chặn kết nối TCP tới server, log luồng byte.
2. Khôi phục key: XOR ciphertext với byte đã biết (`cmd` nằm ở offset logic +0x10) để lộ chu kỳ khoá.
3. Sửa packet: teleport (đổi toạ độ trong payload `charMove` cmd `0xF9`), tăng
   xu/lượng, đổi chỉ số, gửi kèm key đúng bộ đếm.
4. Kênh key-value: gửi text mà các phần cách nhau bằng ký tự nằm trong câu
   `"The 'annotation' element cannot appear at this location."` (space/`'`/`.`/các
   chữ cái trong câu) để gọi thẳng `Service`, bỏ qua UI.

### 6.2 Patch bộ nhớ / DLL (SUY LUẬN)
- Dùng Il2CppDumper + `global-metadata.dat` lấy tên lớp/hàm.
- BepInEx/MelonLoader (IL2CPP x64) hook `Char` getter, `setPosTo`, `onRecieveMsg`.
- Patch tĩnh: NOP kiểm tra `Time.timeScale`, sửa hằng frame rate `0x25`.

### 6.3 Sửa asset/prefab
`Dragonboy252_Data` chứa `resources.assets`, `sharedassets*`, `level0`. Chỉnh giá trị
cấu hình bằng UABE/AssetStudio.

## 7. Lưu ý
- Vỏ Enigma/EVB: phải unpack trước khi patch; đóng gói lại đúng checksum vỏ.
- Server có thể kiểm tra chéo (vị trí, tốc độ) chưa quan sát được — cần test live.

## 8. Điểm mù
- Slot `+0x308` của lớp được gọi qua `0x180295E80` chưa map được vtable; riêng kênh
  key-value đã xác định đích trực tiếp `0x180375520`.
- Ghidra treo; toàn bộ disassembly bằng rizin.
- Chưa chạy game nên "hack hiệu lực" mới ở mức cơ chế.
