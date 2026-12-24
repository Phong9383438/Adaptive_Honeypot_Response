# Dựng VM `t15-lab` cô lập mạng (host-only `192.168.56.0/24`)

Mục tiêu: một VM Ubuntu Server chạy Cowrie, **chỉ** nói chuyện được với máy host qua mạng host-only. Không Internet, không LAN/trường. Dải mạng khai báo ở `lab.network_cidr` trong `configs/project_config.yaml`; code sinh traffic từ chối mọi địa chỉ ngoài dải này.

> Hướng dẫn viết cho **VMware Workstation** (máy bạn có thư mục `D:\VMware`). Ghi chú VirtualBox nằm ở cuối. Chưa chạy thử trên máy thật: nếu menu khác phiên bản của bạn thì làm theo ý, rồi **chạy `verify_isolation.sh`**: đó mới là thước đo.

| Thành phần | Giá trị |
|---|---|
| Tên VM | `t15-lab` |
| OS | Ubuntu Server 22.04 hoặc 24.04 LTS (ISO bản server, không cần desktop) |
| Tài nguyên | 2 vCPU, 2 GB RAM, 20 GB đĩa |
| IP VM (tĩnh) | `192.168.56.10` (= `lab.honeypot_host`) |
| IP host (adapter VMnet1) | `192.168.56.1` |
| SSH quản trị (sshd thật) | cổng `22` |
| Cowrie (honeypot) | cổng `2222` (= `lab.honeypot_ssh_port`) |

## Nguyên tắc: cài đặt cần Internet, chạy thực nghiệm thì không

Cài Ubuntu/Cowrie cần tải gói, nên có **hai giai đoạn**. Giai đoạn 1 tạm gắn thêm card NAT; sang giai đoạn 2 gỡ hẳn card NAT, rồi mới kiểm tra cô lập và chụp snapshot baseline. **Không chạy bất kỳ kịch bản tấn công nào khi card NAT còn gắn.**

## Giai đoạn 0: Cấu hình mạng host-only trên Windows

1. Mở **Virtual Network Editor** (Run as administrator) → *Change Settings*.
2. Chọn **VMnet1** (kiểu *Host-only*):
   - Subnet IP: `192.168.56.0`, Subnet mask: `255.255.255.0`.
   - Bật **Connect a host virtual adapter to this network**.
   - **Tắt** *Use local DHCP service* (VM dùng IP tĩnh).
3. Kiểm tra trên Windows: adapter *VMware Network Adapter VMnet1* phải có IPv4 `192.168.56.1/24` (nếu VMware gán số khác, đặt tay trong *Network Connections → Properties → IPv4*).
4. Không bật **Internet Connection Sharing** và không bridge adapter này với card mạng thật (script `verify_host.ps1` kiểm tra).

## Giai đoạn 1: Cài OS và Cowrie (có Internet tạm thời)

1. Tạo VM mới: Typical → ISO Ubuntu Server → tên `t15-lab`.
2. Settings → **Network Adapter**: *NAT* (tạm thời, chỉ để cài đặt). Thêm card thứ hai **Custom: VMnet1**.
3. Cài Ubuntu Server: user `labadmin`, bật *OpenSSH server*, không chọn snap nào.
4. Sau khi vào được hệ thống: `sudo apt update && sudo apt -y upgrade`.
5. **Snapshot `s0-ubuntu-clean`** (OS sạch, chưa có Cowrie).
6. Cài Cowrie theo [`../cowrie_static/README.md`](../cowrie_static/README.md) (bản tĩnh, cấu hình mặc định + `userdb.txt` của lab).

## Giai đoạn 2: Cô lập hoàn toàn

1. Tắt VM. Settings:
   - **Xóa card NAT**, chỉ giữ một card *Custom: VMnet1*.
   - Remove: USB Controller, Sound Card, Printer, CD/DVD (sau khi cài xong), Floppy.
   - Options → **Shared Folders: Disabled**.
   - Options → **Guest Isolation**: tắt *Enable drag and drop* và *Enable copy and paste*.
2. Bật VM, đặt IP tĩnh, **không** có `gateway`/`routes` (xem tên card bằng `ip -br a`, thường là `ens33`):
   ```yaml
   # /etc/netplan/50-t15-lab.yaml   (xóa/đổi tên file netplan cũ dùng DHCP)
   network:
     version: 2
     ethernets:
       ens33:
         dhcp4: false
         addresses: [192.168.56.10/24]
   ```
   `sudo chmod 600 /etc/netplan/*.yaml && sudo netplan apply`
3. Chạy kiểm tra cô lập (mục dưới). **Tất cả phải PASS** trước khi chụp snapshot.
4. Khởi động Cowrie, xác nhận lắng nghe cổng 2222, xóa log cũ (`var/log/cowrie/*`, `var/lib/cowrie/downloads/*`).
5. **Snapshot `s2-lab-clean-isolated`**: đây là **trạng thái gốc** mọi lần chạy thực nghiệm. Ghi lại commit Cowrie (`git rev-parse HEAD`) vào `CHECKLIST.md`.

## Kiểm tra cô lập

Trong VM (đã `scp` file vào, hoặc dán nội dung):
```bash
bash verify_isolation.sh --host-lan-ip <IP LAN thật của máy Windows> [--lan-gateway <IP router>]
```
Trên Windows (PowerShell, Run as administrator):
```powershell
.\sandbox\network_isolation\verify_host.ps1
```
Chi tiết từng mục xem [`CHECKLIST.md`](CHECKLIST.md).

## Quy trình mỗi đợt thực nghiệm

1. Restore **`s2-lab-clean-isolated`**.
2. (Tùy chọn) máy chủ payload trên host, **chỉ gắn vào IP host-only**: Cowrie mặc định chặn `wget` tới IP riêng nên không cần cho kết quả (xem `sandbox/cowrie_static/README.md` mục 4):
   `python -m http.server 8000 --bind 192.168.56.1 --directory sandbox\cowrie_static\payload`
3. Chạy `python -m src.m5_sandbox_eval.lab_traffic_gen.generator --ssh` (xem README M5).
4. Copy `var/log/cowrie/cowrie.json` ra host (`scp -P 22 labadmin@192.168.56.10:...`), chạy `--join` để gán nhãn.
5. Restore lại `s2-lab-clean-isolated` trước khi chạy bản còn lại (static ↔ adaptive) để hai điều kiện xuất phát từ cùng một trạng thái.

## Ghi chú VirtualBox

- Host-only mặc định đã là `192.168.56.0/24` (host `.1`); dùng *File → Tools → Network Manager*, tắt DHCP server của adapter.
- VM: Adapter 1 = *Host-only Adapter*; adapter NAT chỉ bật ở giai đoạn 1. Tắt Shared Clipboard / Drag'n'Drop, không dùng Shared Folders.
- Tên card trong VM thường là `enp0s3`/`enp0s8` thay vì `ens33`.
