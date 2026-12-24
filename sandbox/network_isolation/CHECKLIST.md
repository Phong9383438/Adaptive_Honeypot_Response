# Checklist cô lập mạng & snapshot `t15-lab`

Đánh dấu `[x]` và ghi ngày/người làm khi hoàn thành. Một mục FAIL = **dừng**, không chạy thực nghiệm.

## A. Cấu hình hypervisor (trước khi chạy)
- [x] VMnet1 (host-only) = `192.168.56.0/255.255.255.0`, DHCP tắt, host adapter = `192.168.56.1`
- [x] VM chỉ có **một** card mạng (VMnet1); card NAT đã xóa khỏi Settings (không chỉ "disconnect")
- [x] Shared Folders, drag-drop, copy-paste, USB, sound, printer đều tắt/gỡ
- [x] Windows: ICS (`SharedAccess`) không chạy; adapter VMnet1 không bridge, không IP forwarding (`verify_host.ps1` PASS)

## B. Kiểm tra trong VM (`verify_isolation.sh` tự động hóa các mục này)
- [x] B1. Chỉ có 1 interface ngoài `lo`, IP `192.168.56.10/24`
- [x] B2. Bảng route chỉ có `192.168.56.0/24`, **không có** default route
- [x] B3. `ping 192.168.56.1` (host) **thành công**
- [x] B4. `ping 8.8.8.8` và `ping 1.1.1.1` **thất bại**
- [x] B5. Phân giải DNS (`example.com`) **thất bại**
- [x] B6. `curl https://example.com` **thất bại** (timeout)
- [x] B7. `ping <IP LAN thật của máy Windows>` **thất bại** (host có IP LAN, nhưng VM không có route tới đó)
- [x] B8. `ping <gateway/router LAN>` **thất bại**
- [x] B9. Cowrie lắng nghe `0.0.0.0:2222`, sshd quản trị trên `:22`

Kiểm tra bổ sung bằng tay (nên làm một lần):
- [x] Từ máy khác trong LAN thật (điện thoại/laptop), `ping 192.168.56.10` **không** thông
- [x] `ip neigh` trong VM chỉ thấy `192.168.56.1`

## C. Cowrie sạch
- [x] Commit Cowrie ghi lại: `d203e8e53fc8f3784f6efd7659b08af4093b5eca` (`git rev-parse HEAD`, cowrie 3.1.14.dev11, Python 3.12.3, Ubuntu 24.04.5)
- [x] `userdb.txt` của lab đã cài (đã thử: `bf-*` bị từ chối, mật khẩu khác vào được) (`sandbox/cowrie_static/userdb.txt`)
- [x] `var/log/cowrie/cowrie.json` rỗng, `var/lib/cowrie/downloads/` rỗng
- [x] Đăng nhập thử từ host bằng ssh vào `:2222` thấy prompt `root@svr04:~# ` (thử bằng paramiko trước khi dọn log; không thử lại sau khi dọn)

## D. Snapshot

| Tên | Thời điểm | Mục đích |
|---|---|---|
| `s0-ubuntu-clean` | Ubuntu cài xong + updates, **chưa** có Cowrie | Làm lại từ đầu nếu hỏng |
| `s2-lab-clean-isolated` | Cowrie sạch + đã gỡ NAT + mục A, B, C đều PASS | **Gốc cho mọi đợt thực nghiệm** (static & adaptive) |
| `s3-adaptive-hook` *(sau)* | Hook `DecisionEngine` đã gắn (xem `../cowrie_adaptive/HOOK_DESIGN.md`) | Chạy bản thích ứng |

- [x] `s0-ubuntu-clean` đã chụp
- [x] `s2-lab-clean-isolated` đã chụp **sau khi** B1-B9 PASS
- [ ] Mỗi đợt chạy: restore `s2` trước, ghi tên đợt + giờ vào bảng dưới

| Đợt | Điều kiện (static/adaptive) | Restore snapshot lúc | Seed | Ghi chú |
|---|---|---|---|---|
| `run01_static` | static, 40 phiên/kịch bản (200 phiên), `--time-scale 0.2` | 2026-12-24 ~17:58 UTC (restore `s2`) | 42 | 200/200 phiên khớp nhãn, 0 không khớp, 0 mismatch đăng nhập; `malware_download` có `file_download.failed` (mục G). Dữ liệu: `data/raw/lab_labeled/run01_static/` (gitignore) |
| `run02_adaptive` | adaptive (hook `t15adaptive` + sidecar `rule`, model `_dev`), 200 phiên, `--time-scale 0.2` | 2026-12-24 ~18:44 UTC (snapshot `s3-adaptive-hook`, Cowrie dọn log + restart) | 42 | 200/200 khớp nhãn, 0 mismatch; 160 quyết định, **100% `early_terminate`** (dự đoán `recon_scan`), 0 fail-open. Dữ liệu: `data/raw/lab_labeled/run02_adaptive/` (gitignore) |
| | | | | |

## E. Ghi chú lệch so với tài liệu (Cowrie `d203e8e5`)
- `etc/cowrie.cfg.dist` không còn ở `etc/`: file nằm ở `src/cowrie/data/etc/cowrie.cfg.dist`, `etc/` ban đầu trống.
- `pip install -r requirements.txt` chỉ cài thư viện; phải chạy thêm `python -m pip install -e .` để có lệnh `cowrie`.
- Khởi động/dừng bằng `cowrie start|stop|status` (trong venv), không có `bin/cowrie`.
- `/home/cowrie` có quyền 750: `labadmin` không đọc được, mọi thao tác trong đó dùng `sudo -u cowrie`.

## F. Nhật ký hoàn tất (2026-12-24/25)
- `verify_isolation.sh --host-lan-ip 192.168.1.22 --lan-gateway 192.168.1.1`: ALL CHECKS PASSED (B1-B9). B3 ban đầu FAIL do Windows Firewall chặn ICMP echo vào từ VMnet1; đã thêm rule inbound ICMPv4 echo chỉ từ `192.168.56.0/24`.
- `verify_host.ps1`: PASS (cảnh báo ICS `SharedAccess` đang chạy là do WSL2/Hyper-V; đã xác nhận tab Sharing của VMnet1 = OFF).
- `.vmx`: chỉ còn `ethernet0` (VMnet1); sound, USB controller, CD/DVD, shared folders, drag-drop/copy-paste đã gỡ/tắt.
- `50-cloud-init.yaml` chỉ còn `ens33` (`dhcp4: false`); `99-temp-nat.yaml` đã xóa (bản sao lưu `/root/50-cloud-init.yaml.bak` trong VM).
- Snapshot `s2-lab-clean-isolated` chụp khi VM đang chạy, Cowrie đang chạy (không tự khởi động sau khi bật VM tắt máy: nếu restore bản tắt máy thì phải `cowrie start`).
- Ping `192.168.56.10` từ thiết bị khác trong LAN thật: không thông. `ip neigh` trong VM chỉ có `192.168.56.1`.

## G. Phát hiện từ smoke test (2026-12-24, `--per-scenario 2 --time-scale 0 --seed 1`)
- 10 phiên SSH thật, 10 phiên Cowrie được gán nhãn, 0 phiên không khớp, không có mismatch đăng nhập (brute-force thất bại thật).
- **`malware_download` không tải được payload:** Cowrie `d203e8e5` chặn cứng địa chỉ riêng cho `wget`/`curl` (`BLOCKED_IPS` trong `core/network.py`), log `file_download.failed: address not allowed`, máy chủ HTTP trên host không nhận request. **Quyết định: giữ nguyên Cowrie mặc định, không vá**; áp dụng như nhau cho static và adaptive. Chi tiết ở `sandbox/cowrie_static/README.md` mục 4.
- Tác động lên số liệu: `analyst_utility.session_iocs` vẫn tính IoC URL từ văn bản lệnh (regex `URL_RE`) nên `unique_iocs` mất tối đa 1 IoC `sha256` (hash của `dummy.sh`, hằng số) và sự kiện `file_download` thành công; `cowrie_parser` vẫn gán gợi ý `malware_delivery` nhờ `PAYLOAD_CMD_PATTERN` (`wget`, `chmod +x`).
- Máy chủ HTTP payload (`http.server 8000`) không còn bắt buộc cho mỗi đợt.
- Smoke test làm bẩn log: **restore `s2-lab-clean-isolated` trước đợt chính**.

## H. Baseline bản tĩnh `run01_static` (số liệu ở `artifacts/metrics/run01_static/`)
- Latency SSH (client, từng lệnh, n=673): median 4,01 ms, p95 11,79 ms, p99 13,48 ms, max 31,9 ms (`baseline_static_summary.json`).
- Suy luận offline (model `_dev`, KHÔNG báo cáo): `static` p50 1,13 / p95 1,26 / p99 1,37 ms; `rule` p50 1,14 / p95 1,30 / p99 1,50 ms; `bandit` p50 1,22 / p95 1,44 / p99 1,86 ms (n=793 lệnh, `latency_benchmark_dev.json`).
- Analyst Utility trên 200 phiên bản tĩnh: thời lượng TB 4,57 s; lệnh hợp lệ TB 6,11; `unique_iocs` 292; MITRE 11 kỹ thuật; replay offline cho `sessions_needing_review` 200 -> 134 (chỉ chỉ số này khác khi cùng một log; 3 chỉ số kia cần 2 lần chạy thật, xem `analyst_utility.py`).

## I. So sánh `run01_static` vs `run02_adaptive` (model `_dev`: KHÔNG báo cáo; chỉ kiểm chứng pipeline)
Số liệu ở `artifacts/metrics/run02_adaptive/` (`analyst_utility.json`, `adaptive_summary.json`).

| Chỉ số (200 phiên mỗi bên) | static | adaptive | delta |
|---|---|---|---|
| Thời lượng phiên TB (s) | 4,567 | 1,074 | -3,493 |
| Lệnh hợp lệ TB / phiên | 6,112 | 1,000 | -5,112 |
| IoC duy nhất | 292 | 286 | -6 |
| Kỹ thuật MITRE khác nhau | 11 | 7 | -4 |
| Phiên cần analyst xem lại | 200 | 40 | -160 |

- Hook: 160 quyết định (mọi phiên có shell), tất cả `early_terminate` vì model `_dev` dự đoán `recon_scan` ở lệnh đầu; 0 fail-open. Chi phí hook: RTT sidecar p50 3,11 ms / p95 3,51 / p99 3,79; riêng suy luận p50 1,83 ms. Lệnh đầu của bản tĩnh: p50 3,65 / p95 10,23 / p99 12,39 ms (n=160).
- Latency SSH phía client của bản adaptive **không đo được** (`ms = None`: phiên bị đóng thay vì trả prompt), nên `latency_benchmark --e2e-adaptive` không chạy; dùng `t15.decision` thay thế.
- Ý nghĩa: cắt phiên sớm làm cả 5 loại phiên trông giống nhau về mặt "đã bị lọc" nên chỉ số engagement/IoC giảm; không kết luận gì về chính sách thật cho đến khi có model chính thức.
- Nhắc: bật lại rule Block `python.exe` (Python 3.14, Public) đã tắt để mở cổng 7070.
