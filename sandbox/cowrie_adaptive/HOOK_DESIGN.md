# Đề xuất gắn `DecisionEngine` vào Cowrie (bản thích ứng)

**Trạng thái:** đã triển khai phương án này (2026-12-24, không chờ A xác nhận): xem [`README.md`](README.md), `t15adaptive.py`, `decision_sidecar.py`. Khác đề xuất ban đầu: hook là output plugin của Cowrie (không sửa mã Cowrie), sidecar chạy trên **host** qua TCP host-only (VM không có Internet), quyết định ở **mỗi lệnh** (phương án (a)), `tarpit_delay_sec = 1.5`, timeout 50 ms. Mã Cowrie đã đối chiếu với commit `d203e8e5` (`protocol.py`, `events.py`).
**Cảnh báo kiểm chứng:** tên lớp/hàm của Cowrie bên dưới là theo hiểu biết về cấu trúc Cowrie (Twisted), **chưa đối chiếu với bản đã cài trong VM**. Việc đầu tiên khi có VM là đọc `src/cowrie/shell/protocol.py` và `command.py` của đúng commit đã chọn.

## 1. Ràng buộc

- Cowrie chạy trên **Twisted**: một reactor đơn luồng. Hook **không được chặn** (`time.sleep`, gọi mạng đồng bộ lâu): chặn là đứng cả honeypot, và làm sai số đo latency.
- `DecisionEngine` cần Python 3.14 + scikit-learn/xgboost/pandas đã ghim phiên bản; venv của Cowrie là Python hệ thống Ubuntu. Nhét sklearn vào venv Cowrie dễ lệch phiên bản và làm `joblib` model không tải được.
- Mỗi hành động chỉ được tác động lên **phiên hiện tại** (`action_scope = sandbox_session`, `ensure_sandbox_only` đã kiểm tra trong `DecisionEngine`).
- Hook hỏng/chậm không được làm honeypot hỏng: phải **fail-open** về `static_default`.

## 2. Phương án đề xuất: hook mỏng trong Cowrie + sidecar quyết định

```
 attacker ──SSH──► Cowrie (venv Cowrie)                      sidecar (venv dự án, Py 3.14)
                   hook mỏng ──JSON qua Unix socket──────────► DecisionEngine
                   (Twisted, không chặn)  ◄── {"action": ...} ─ (rule | bandit | static)
```

- **Sidecar** (`sandbox/cowrie_adaptive/decision_sidecar.py`, dự kiến): tiến trình riêng, nạp `ClassifierBundle` + chính sách một lần, lắng nghe Unix socket `/run/t15/decision.sock` (hoặc `127.0.0.1` cổng cố định trong VM). Nhận `{session_id, events_so_far}`, trả về `decide_from_events(...)` (đã có sẵn, đo `parse_ms/classifier_ms/policy_ms`).
- **Hook trong Cowrie** (`sandbox/cowrie_adaptive/t15_hook.py`, dự kiến): một lớp kế thừa/bao quanh phần xử lý lệnh của shell. Trước khi thực thi mỗi lệnh: gom các sự kiện của phiên → hỏi sidecar bằng `twisted` client không chặn, **timeout cứng** (đề xuất 50 ms) → hết giờ hoặc lỗi thì dùng `static_default`.
- Vì sao không đọc `cowrie.json` rồi quyết định sau (log-tail): chỉ ngắt được phiên, không làm được delay hay đổi nội dung phản hồi theo từng lệnh. Loại.
- Vì sao không nhúng thẳng sklearn vào Cowrie: xung đột phiên bản như trên. Đổi lại sidecar thêm ~0.1-0.3 ms qua socket cục bộ (sẽ đo, ghi vào `latency_benchmark`).

## 3. Ba hành động

| Hành động | Cách thực hiện trong hook (đề xuất) | Lưu ý |
|---|---|---|
| `static_default` | Không làm gì: chạy lệnh như Cowrie mặc định | Mặc định khi lỗi/timeout |
| `tarpit_delay` | Trì hoãn **không chặn**: `reactor.callLater(d, chạy_lệnh_tiếp)` thay vì `sleep`; `d` lấy từ config (đề xuất mới `policy.tarpit_delay_sec`, ví dụ 1.5 s, có chút ngẫu nhiên) | Delay cộng thẳng vào latency SSH: báo cáo **tách riêng** latency suy luận và delay chủ ý |
| `mock_rich_output` | Với một tập lệnh dò hệ thống (`uname -a`, `ps`, `ls`, `cat /etc/passwd`, `ip a`, ...) trả đầu ra giàu/giống thật hơn bản mặc định, lấy từ tệp tĩnh trong `honeyfs`/`txtcmds` của Cowrie | Cần chốt danh sách lệnh và nội dung. Chỉ là **dữ liệu giả**, không chứa gì từ máy thật |
| `early_terminate` | Đóng phiên hiện tại: `protocol.terminal.loseConnection()` (hoặc cách thoát chuẩn của Cowrie) | Chỉ phiên hiện tại. Log `cowrie.session.closed` vẫn được ghi: `analyst_utility` đếm được phiên bị lọc |

Điều kiện kích hoạt giữ nguyên chính sách M4: `confidence < 0.6` hoặc đã có tải file → `static_default` (đã nằm trong `rule_policy`/`bandit`).

## 4. Câu hỏi cần chốt với Phong (A)

1. **Thời điểm quyết định.** Bộ phân loại huấn luyện trên **phiên đầy đủ**, nhưng hook phải quyết định khi phiên mới có 0, 1, 2... lệnh. Đây là lệch phân phối (`n_commands` trong `State` đã phản ánh một phần). Phương án: (a) quyết định ở **mỗi lệnh** với phiên-đến-hiện-tại, như `latency_benchmark` đang đo; (b) chỉ quyết định tại mốc cố định (ví dụ sau lệnh thứ 1 và thứ 3). Đề xuất (a), kèm đo độ chính xác theo độ dài tiền tố.
2. **Hành động áp dụng cho lệnh nào.** Một quyết định có hiệu lực cho lệnh kế tiếp hay giữ cho cả phần còn lại của phiên? Đề xuất: quyết định lại ở mỗi lệnh; `early_terminate` thì kết thúc luôn.
3. **Giá trị delay** của `tarpit_delay` và danh sách lệnh/nội dung cho `mock_rich_output`: ai soạn, đặt ở đâu trong config.
4. **Ngưỡng timeout sidecar** (50 ms?) và việc ghi lại mỗi lần fail-open vào log để loại khỏi phân tích.
5. **Sidecar chạy trong VM** (đề xuất) hay trên host? Trong VM thì cần cài Python 3.14 + `requirements.txt` ghim phiên bản vào VM: cần Internet ở giai đoạn 1, trước khi gỡ card NAT.
6. **Tập con model** dùng trong VM: model chính thức (cần dữ liệu nhãn thật) hay `_dev`. Bản dev chỉ để kiểm tra đường ống, không đo kết quả.

## 5. Các bước làm (sau khi chốt)

1. Có VM + Cowrie tĩnh chạy; đọc mã Cowrie đúng commit, chọn điểm chèn hook thật (không đoán).
2. Viết `decision_sidecar.py` (có test độc lập, không cần Cowrie).
3. Viết `t15_hook.py` với 3 hành động; thử từng hành động bằng một phiên SSH tay.
4. Chụp snapshot `s3-adaptive-hook`; chạy lại bộ kịch bản `--ssh` như bản tĩnh; so sánh bằng `latency_benchmark` và `analyst_utility`.
