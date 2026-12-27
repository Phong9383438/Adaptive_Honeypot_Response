# Demo trực tiếp (3 màn, ~4 phút)

Cùng một kẻ tấn công giả lập (`demo_attacker`) chạy vào Cowrie **thích ứng** rồi Cowrie **tĩnh**; cửa sổ `decision_watch` hiện quyết định của sidecar cho từng lệnh. Toàn bộ nằm trong mạng host-only `192.168.56.0/24` (kiểm tra bằng mã); tệp tải về là tệp giả vô hại của lab.

**Lưu ý:** `prepare_demo.ps1` khôi phục snapshot nên **ghi đè trạng thái VM `t15-lab`**.

## Trước giờ demo (làm ở PowerShell **Administrator**, từ thư mục gốc repo)
```powershell
.\sandbox\demo\prepare_demo.ps1                 # adaptive: restore s3, cài hook mới, restart Cowrie, tắt rule Block, bật sidecar
```
Nếu PowerShell báo `running scripts is disabled on this system`, chạy một lần trong cửa sổ đó `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` (chỉ có hiệu lực tới khi đóng cửa sổ), hoặc gọi `powershell -ExecutionPolicy Bypass -File .\sandbox\demo\prepare_demo.ps1`; làm tương tự với `teardown_demo.ps1`.

Nếu không có quyền Administrator, script in sẵn lệnh tắt rule để bạn chạy ở cửa sổ khác. Trong cửa sổ sidecar phải thấy `model mode: OFFICIAL_EVALUATION`.

## Trình diễn (hai cửa sổ cạnh nhau)
Cách nhanh: `powershell -ExecutionPolicy Bypass -File .\sandbox\demo\open_windows.ps1` mở sẵn A (trái) và B (phải). Cửa sổ B chờ Enter, nên bật quay màn hình trước rồi mới nhấn Enter. Cách thủ công ở dưới.
```powershell
# Cửa sổ A: quyết định của sidecar
.venv\Scripts\python.exe -m sandbox.demo.decision_watch
# Cửa sổ B: kẻ tấn công, nhấn Enter để bắt đầu từng màn
.venv\Scripts\python.exe -m sandbox.demo.demo_attacker --act all
```
| Màn | Kỳ vọng | Điều cần chỉ ra |
|---|---|---|
| 1. bot (lệnh do thám theo kịch bản) | `automated_bot` -> `tarpit_delay` | một lệnh chậm ~1500 ms (cột ms ở cửa sổ B), thường là lệnh thứ 3 |
| 2. người gõ tay | `human_interactive` -> `mock_rich_output` | đầu ra phong phú hơn; gõ từng phím |
| 3. tải tệp | `malware_delivery` | lệnh `wget` tới tệp giả của lab bị nhận diện |

**Kết quả chạy thử (2026-12-25, model v2):** màn 2 đúng kỳ vọng (`human_interactive` từ lệnh thứ 3-4, `mock_rich_output` hầu hết lệnh); màn 3 nhận `malware_delivery` từ lệnh `wget` (hành động `static_default` theo chính sách, không phải lỗi); màn 1 chỉ bị `tarpit_delay` **một lần** rồi bộ phân loại đổi sang `human_interactive`. Nguyên nhân: độ trễ 1,5 s của tarpit làm giãn nhịp phiên nên đặc trưng thời gian trông giống người. Đây là hạn chế của chính sách hiện tại (không "nhớ" quyết định bot trước đó); nên nói thẳng khi trình bày, hướng sửa là giữ trạng thái "đã nhận bot" trong phiên. Nhịp nghỉ của các màn được chọn khớp với dữ liệu lab (`--time-scale 0.2`): nhịp người chậm hơn (1,5-4,5 s) bị đoán là `llm_agent`.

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
