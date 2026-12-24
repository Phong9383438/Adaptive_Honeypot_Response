# Cowrie tĩnh (baseline) trong VM `t15-lab`

Bản **tĩnh** = Cowrie cấu hình mặc định, không hook. Đây là điều kiện đối chứng cho mọi đo đạc (latency, Analyst Utility). Cài trong giai đoạn 1 của [`../network_isolation/README.md`](../network_isolation/README.md) (khi VM còn card NAT tạm thời).

> Các lệnh dưới đây đã chạy thật trong VM `t15-lab` (Ubuntu 24.04.5, Python 3.12.3, Cowrie commit `d203e8e5`, xem `CHECKLIST.md` mục C/E). Với phiên bản khác, nếu lệnh nào báo lỗi thì đối chiếu <https://docs.cowrie.org> rồi ghi chỗ khác vào `CHECKLIST.md`.

## 1. Cài đặt

```bash
sudo apt-get install -y git python3-venv libssl-dev libffi-dev build-essential libpython3-dev python3-minimal
sudo adduser --disabled-password --gecos "" cowrie
sudo su - cowrie
git clone https://github.com/cowrie/cowrie && cd cowrie
python3 -m venv cowrie-env && source cowrie-env/bin/activate
python -m pip install --upgrade pip
python -m pip install --upgrade -r requirements.txt
python -m pip install -e .                               # bắt buộc ở bản mới: tạo lệnh `cowrie` trong venv
cp src/cowrie/data/etc/cowrie.cfg.dist etc/cowrie.cfg    # bản mới: file .dist nằm trong src/, không còn ở etc/
git rev-parse HEAD                                       # GHI LẠI commit này vào CHECKLIST.md
```

Không cần `authbind`: Cowrie nghe cổng `2222` (không cần root), còn `sshd` thật của VM giữ cổng `22` cho quản trị.

## 2. Cấu hình lab (chỉ những gì cần cho thí nghiệm)

1. **Tài khoản chấp nhận/từ chối**: chép `userdb.txt` của thư mục này vào `etc/userdb.txt`.
   Lý do: mặc định Cowrie *từ chối* `root/root`, `root/123456` và *chấp nhận* mọi mật khẩu còn lại. Kịch bản brute-force của `lab_traffic_gen` dùng mật khẩu có tiền tố `bf-` và **phải thất bại thật**, nên file lab từ chối tiền tố đó.
2. Kiểm tra trong `etc/cowrie.cfg` (giữ mặc định nếu đã đúng):
   - `[ssh] enabled = true`, `listen_endpoints = tcp:2222:interface=0.0.0.0`
   - `[output_jsonlog] enabled = true` (log tại `var/log/cowrie/cowrie.json`: đây là nguồn dữ liệu cho `cowrie_parser`)
   - `[honeypot] hostname = svr04` (prompt `root@svr04:~# `, `SSHTransport` nhận ra prompt qua ký tự `#`/`$` cuối dòng)
   - Telnet giữ **tắt**.
3. Không thêm output plugin nào gửi dữ liệu ra ngoài (VirusTotal, mysql, ...): VM không có Internet và phải giữ vậy.

## 3. Chạy & kiểm tra

```bash
source cowrie-env/bin/activate && cowrie start
ss -ltn | grep 2222                 # phải thấy 0.0.0.0:2222
cowrie status
```
Thử từ host (sau giai đoạn 2): `ssh -p 2222 root@192.168.56.10` (mật khẩu bất kỳ không bắt đầu bằng `bf-`) → thấy prompt `root@svr04:~# `.

## 4. Payload giả cho kịch bản `malware_download`

Kịch bản chạy `wget http://192.168.56.1:8000/dummy.sh` bên trong honeypot. Tệp ở [`payload/dummy.sh`](payload/dummy.sh) chỉ `echo` một dòng, vô hại. Không đặt mẫu mã độc thật vào thư mục `payload/`.

> **Giới hạn đã kiểm chứng (smoke test 2026-12-24, Cowrie `d203e8e5`):** Cowrie bản này **chặn cứng** `wget`/`curl` tới địa chỉ riêng (`10/8`, `172.16/12`, `192.168/16`, loopback...) bằng danh sách `BLOCKED_IPS` trong `src/cowrie/core/network.py` (chống SSRF), không có khóa cấu hình để tắt. Hệ quả: `wget` tới `192.168.56.1` luôn thất bại với `cowrie.session.file_download.failed: address not allowed`, **host không nhận được request nào**, không có tệp trong `var/lib/cowrie/downloads/`, và `./dummy.sh` báo `command not found`. Ta **giữ nguyên hành vi này** (bản tĩnh = mặc định, không vá mã) và áp dụng như nhau cho bản adaptive.
>
> Phiên `malware_download` vẫn hợp lệ và có nhãn: có lệnh `wget`, `chmod +x`, URL trong lệnh và sự kiện `file_download.failed`. Vì vậy máy chủ HTTP trên host **không bắt buộc**; nếu muốn bật (không có tác dụng với Cowrie mặc định), chỉ bind vào IP host-only:
> ```powershell
> python -m http.server 8000 --bind 192.168.56.1 --directory sandbox\cowrie_static\payload
> ```

## 5. Trước khi chụp snapshot `s2-lab-clean-isolated`

```bash
cowrie stop && rm -f var/log/cowrie/cowrie.json* var/log/cowrie/cowrie.log* var/lib/cowrie/downloads/* && cowrie start
```
 