# Demo trực tiếp (3 màn, ~4 phút)

Cùng một kẻ tấn công giả lập (`demo_attacker`) chạy vào Cowrie **thích ứng** rồi Cowrie **tĩnh**; cửa sổ `decision_watch` hiện quyết định của sidecar cho từng lệnh. Toàn bộ nằm trong mạng host-only `192.168.56.0/24` (kiểm tra bằng mã); tệp tải về là tệp giả vô hại của lab.

**Lưu ý:** `prepare_demo.ps1` khôi phục snapshot nên **ghi đè trạng thái VM `t15-lab`**.

## Trước giờ demo (làm ở PowerShell **Administrator**, từ thư mục gốc repo)
```powershell
.\sandbox\demo\prepare_demo.ps1                 # adaptive: restore s3, cài hook mới, restart Cowrie, tắt rule Block, bật sidecar
```
Nếu không có quyền Administrator, script in sẵn lệnh tắt rule để bạn chạy ở cửa sổ khác. Trong cửa sổ sidecar phải thấy `model mode: OFFICIAL_EVALUATION`.

## Trình diễn (hai cửa sổ cạnh nhau)
```powershell
# Cửa sổ A: quyết định của sidecar
.venv\Scripts\python.exe -m sandbox.demo.decision_watch
# Cửa sổ B: kẻ tấn công, nhấn Enter để bắt đầu từng màn
.venv\Scripts\python.exe -m sandbox.demo.demo_attacker --act all
```
| Màn | Kỳ vọng | Điều cần chỉ ra |
|---|---|---|
| 1. bot (Mirai) | `automated_bot` -> `tarpit_delay` | mỗi lệnh chậm ~1500 ms (cột ms ở cửa sổ B) |
| 2. người gõ tay | `human_interactive` -> `mock_rich_output` | đầu ra phong phú hơn; gõ từng phím |
| 3. tải tệp | `malware_delivery` | lệnh `wget` tới tệp giả của lab bị nhận diện |

Lệnh đầu phiên thường bị đoán `recon_scan` (prefix 1-2 lệnh): đó là lý do có guard `early_terminate` từ lệnh thứ 3. Nếu hỏi, trả lời bằng cột `guard` ở cửa sổ A.

## So sánh với bản tĩnh
```powershell
.\sandbox\demo\prepare_demo.ps1 -Mode static     # restore s2, không sidecar
.venv\Scripts\python.exe -m sandbox.demo.demo_attacker --act bot --no-pause
```
Màn bot ở bản tĩnh trả lời tức thì (vài ms), không có độ trễ 1,5 s.

## Sau demo
```powershell
.\sandbox\demo\teardown_demo.ps1       # dừng sidecar, bật lại rule Block, tắt VM (-KeepVm để giữ VM)
```

## Phương án dự phòng
Quay màn hình toàn bộ buổi chạy thử bằng đúng các lệnh trên; nếu live lỗi thì chiếu video. Chạy thử trọn vẹn một lần trước buổi thuyết trình. Lệnh `--speed 0` bỏ các quãng nghỉ giữa lệnh để chạy nhanh khi kiểm tra.
