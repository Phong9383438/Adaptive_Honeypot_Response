# Cowrie thích ứng (`s3-adaptive-hook`)

Cowrie **cùng commit `d203e8e5`** với bản tĩnh, thêm đúng một tệp **chưa theo dõi bởi git** (`src/cowrie/output/t15adaptive.py`) và một mục cấu hình. Không sửa tệp nào của Cowrie; gỡ hook = đặt `enabled = false` hoặc xóa mục `[output_t15adaptive]`.

| Thành phần | Chạy ở | Tệp |
|---|---|---|
| Hook (output plugin, bọc `HoneyPotBaseProtocol.lineReceived`) | VM `t15-lab`, trong Cowrie | [`t15adaptive.py`](t15adaptive.py) |
| Sidecar quyết định (`DecisionEngine`: M1→M4) | **Host**, bind `192.168.56.1:7070` | [`decision_sidecar.py`](decision_sidecar.py) |

Vì sao sidecar ở host: VM đã gỡ NAT (không cài được Python 3.14 + sklearn ghim phiên bản) nên model chạy trên host; hook chỉ gửi JSON qua mạng host-only. Cả hai đầu đều từ chối địa chỉ ngoài `lab.network_cidr`.

## Hành vi
- Mỗi dòng gõ ở prompt shell tương tác: hook gửi sự kiện của phiên (+ lệnh hiện tại) cho sidecar, chờ tối đa `timeout_ms` (50 ms). Lỗi/timeout/hành động lạ -> `static_default` (fail-open) và ghi `failopen` trong sự kiện. Mất kết nối thì hook tự kết nối lại; timeout thì bỏ kết nối chết (cần sau khi restore snapshot).
- Mỗi quyết định ghi sự kiện `t15.decision` vào `cowrie.json` (`action`, `applied`, `failopen`, `rtt_ms`, `engine_ms`, `predicted_label`, `confidence`, `tarpit_delay_sec`, `command`). Dùng để tách latency suy luận khỏi độ trễ chủ ý.
- `tarpit_delay`: `reactor.callLater` 1,5 s (không chặn). `mock_rich_output`: đầu ra giả cho các lệnh trong `MOCK_OUTPUTS`, lệnh khác chạy bình thường (`applied=static_default`). `early_terminate`: ghi lệnh rồi kết thúc phiên hiện tại.
- Hạn chế đã biết: chỉ lệnh gõ trong shell tương tác (kịch bản SSH của lab) được quyết định; `ssh host cmd` (exec) không qua hook.

## Đã kiểm chứng trong VM (2026-12-24)
Với `--force-action` (chỉ smoke test) từng hành động chạy đúng: `static_default` như Cowrie mặc định; `mock_rich_output` trả đầu ra giả cho `uname -a`/`ps`/`id`, `echo hi` chạy bình thường; `tarpit_delay` thêm ≈1,5 s mỗi lệnh; `early_terminate` đóng phiên. Sidecar tắt: mọi lệnh vẫn chạy (fail-open, `failopen=ConnectionError`). Sidecar khởi động lại giữa chừng: hook tự nối lại, lệnh đầu của phiên kế tiếp vẫn được quyết định.

## Cài đặt (đã làm trong VM)
```bash
sudo install -o cowrie -g cowrie -m 644 t15adaptive.py /home/cowrie/cowrie/src/cowrie/output/t15adaptive.py
# thêm vào etc/cowrie.cfg:
# [output_t15adaptive]
# enabled = true
# sidecar_host = 192.168.56.1
# sidecar_port = 7070
# timeout_ms = 50
# tarpit_delay_sec = 1.5
```
Bản cấu hình cũ: `/root/cowrie.cfg.s2.bak` trong VM.

## Chạy một đợt adaptive
1. Windows Firewall: cho phép TCP 7070 từ `192.168.56.0/24` (rule đã tạo). Nếu có rule `python.exe` Block trên profile Public của Python 3.14 (VMnet1 là Public), tắt tạm rồi **bật lại sau thực nghiệm**.
2. Restore `s3-adaptive-hook`; trên host: `.venv\Scripts\python.exe -m sandbox.cowrie_adaptive.decision_sidecar --policy rule` (không dùng `--force-action`).
3. Trong VM dọn log và khởi động lại Cowrie (kết nối mới tới sidecar): `cowrie stop; rm -f var/log/cowrie/cowrie.json* var/log/cowrie/cowrie.log* var/lib/cowrie/downloads/*; cowrie start`.
4. `generator --ssh --per-scenario 40 --seed 42 --time-scale 0.2 --out data\raw\lab_labeled\run02_adaptive`, rồi lấy `cowrie.json` và `--join` như `run01_static`.

**Model:** sidecar in `model mode`. Với model `_dev` (`DEV_SMOKE_ONLY_DO_NOT_REPORT_AS_FINAL`) số liệu chỉ để kiểm chứng pipeline, không báo cáo. Trên prefix 1-2 lệnh của `run01_static`, `rule` + `_dev` dự đoán `recon_scan` và chọn `early_terminate`, nên phiên bị cắt sau lệnh đầu.

## Cập nhật 2026-12-25 (sau `run02_adaptive` chính thức đầu tiên)
- **Guard `early_terminate`:** sidecar chỉ cho `early_terminate` khi phiên đã có >= 3 lệnh (`--min-terminate-commands`, mặc định 3; tính cả lệnh hiện tại). Ít hơn thì hạ xuống `static_default` và gắn `guard` vào quyết định (ghi trong `t15.decision`). Lý do: lần chạy đầu với model chính thức cắt nhầm 80 phiên `malware_download`/`bot_script` ở lệnh đầu vì ở 1-2 lệnh chúng giống `recon_scan`.
- **Điều tra latency ~46 ms phía client (human_typing):** hook ghi thêm sự kiện `t15.timing` mỗi lệnh (`queue_ms`, `sidecar_rtt_ms`, `orig_ms`, `hook_total_ms`, `nodelay_ssh`) và bật `TCP_NODELAY` ở socket tới sidecar và socket SSH của kẻ tấn công (`tcp_nodelay`, `timing_log`, mặc định bật). Twisted mặc định để Nagle bật. Phải cài lại `t15adaptive.py` sau khi restore `s3-adaptive-hook` (snapshot chứa bản cũ).
