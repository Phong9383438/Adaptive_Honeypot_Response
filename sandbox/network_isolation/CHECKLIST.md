# Checklist cô lập mạng & snapshot `t15-lab`

Đánh dấu `[x]` và ghi ngày/người làm khi hoàn thành. Một mục FAIL = **dừng**, không chạy thực nghiệm.

## A. Cấu hình hypervisor (trước khi chạy)
- [ ] VMnet1 (host-only) = `192.168.56.0/255.255.255.0`, DHCP tắt, host adapter = `192.168.56.1`
- [ ] VM chỉ có **một** card mạng (VMnet1); card NAT đã xóa khỏi Settings (không chỉ "disconnect")
- [ ] Shared Folders, drag-drop, copy-paste, USB, sound, printer đều tắt/gỡ
- [ ] Windows: ICS (`SharedAccess`) không chạy; adapter VMnet1 không bridge, không IP forwarding (`verify_host.ps1` PASS)

## B. Kiểm tra trong VM (`verify_isolation.sh` tự động hóa các mục này)
- [ ] B1. Chỉ có 1 interface ngoài `lo`, IP `192.168.56.10/24`
- [ ] B2. Bảng route chỉ có `192.168.56.0/24`, **không có** default route
- [ ] B3. `ping 192.168.56.1` (host) **thành công**
- [ ] B4. `ping 8.8.8.8` và `ping 1.1.1.1` **thất bại**
- [ ] B5. Phân giải DNS (`example.com`) **thất bại**
- [ ] B6. `curl https://example.com` **thất bại** (timeout)
- [ ] B7. `ping <IP LAN thật của máy Windows>` **thất bại** (host có IP LAN, nhưng VM không có route tới đó)
- [ ] B8. `ping <gateway/router LAN>` **thất bại**
- [ ] B9. Cowrie lắng nghe `0.0.0.0:2222`, sshd quản trị trên `:22`

Kiểm tra bổ sung bằng tay (nên làm một lần):
- [ ] Từ máy khác trong LAN thật (điện thoại/laptop), `ping 192.168.56.10` **không** thông
- [ ] `ip neigh` trong VM chỉ thấy `192.168.56.1`

## C. Cowrie sạch
- [x] Commit Cowrie ghi lại: `d203e8e53fc8f3784f6efd7659b08af4093b5eca` (`git rev-parse HEAD`, cowrie 3.1.14.dev11, Python 3.12.3, Ubuntu 24.04.5)
- [x] `userdb.txt` của lab đã cài (đã thử: `bf-*` bị từ chối, mật khẩu khác vào được) (`sandbox/cowrie_static/userdb.txt`)
- [ ] `var/log/cowrie/cowrie.json` rỗng, `var/lib/cowrie/downloads/` rỗng
- [ ] Đăng nhập thử từ host bằng ssh vào `:2222` thấy prompt `root@svr04:~# `

## D. Snapshot

| Tên | Thời điểm | Mục đích |
|---|---|---|
| `s0-ubuntu-clean` | Ubuntu cài xong + updates, **chưa** có Cowrie | Làm lại từ đầu nếu hỏng |
| `s2-lab-clean-isolated` | Cowrie sạch + đã gỡ NAT + mục A, B, C đều PASS | **Gốc cho mọi đợt thực nghiệm** (static & adaptive) |
| `s3-adaptive-hook` *(sau)* | Hook `DecisionEngine` đã gắn (xem `../cowrie_adaptive/HOOK_DESIGN.md`) | Chạy bản thích ứng |

- [x] `s0-ubuntu-clean` đã chụp
- [ ] `s2-lab-clean-isolated` đã chụp **sau khi** B1-B9 PASS
- [ ] Mỗi đợt chạy: restore `s2` trước, ghi tên đợt + giờ vào bảng dưới

| Đợt | Điều kiện (static/adaptive) | Restore snapshot lúc | Seed | Ghi chú |
|---|---|---|---|---|
| | | | | |

## E. Ghi chú lệch so với tài liệu (Cowrie `d203e8e5`)
- `etc/cowrie.cfg.dist` không còn ở `etc/`: file nằm ở `src/cowrie/data/etc/cowrie.cfg.dist`, `etc/` ban đầu trống.
- `pip install -r requirements.txt` chỉ cài thư viện; phải chạy thêm `python -m pip install -e .` để có lệnh `cowrie`.
- Khởi động/dừng bằng `cowrie start|stop|status` (trong venv), không có `bin/cowrie`.
- `/home/cowrie` có quyền 750: `labadmin` không đọc được, mọi thao tác trong đó dùng `sudo -u cowrie`.
