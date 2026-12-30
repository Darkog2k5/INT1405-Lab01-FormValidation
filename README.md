# INT1405 — Bài tập Chương 01: Client-Server Form-Validation Split Layout

## Thông tin chung (Nhóm A)
- **Trường:** Khoa Công nghệ Thông tin 2, Học viện Công nghệ Bưu chính Viễn thông - Phân viện Thành phố Hồ Chí Minh
- **Môn học phần:** INT1405 — Hệ thống Phân tán (Distributed Systems)
- **Họ và tên sinh viên:** Phạm Tuấn Kiệt
- **Mã sinh viên:** N23DCCN034
- **Email trường cung cấp:** n23dccn034@student.ptithcm.edu.vn
- **Lưu ý tài khoản Git:** Repo được tạo bằng email cá nhân; mọi liên lạc học vụ sử dụng email trường nêu trên theo đúng quy định.

---

## Mô tả bài tập (Nhóm B)

- **Bài giảng / Chương:** Lecture 01 (Chương 1 — Tổng quan về Hệ thống Phân tán).
- **Tên bài tập chính thức (`Group 1 - Attendance Labs`):** *Client-Server Form-Validation Split Layout*.
- **Yêu cầu cốt lõi:** Thiết kế và cài đặt kiến trúc ứng dụng Web tách tầng Client–Server cho biểu mẫu đăng ký người dùng nhằm **ẩn độ trễ mạng WAN (Latency Hiding)**, duy trì trải nghiệm mượt mà (*The Illusion of One*) đồng thời đảm bảo tính bảo mật tuyệt đối ở phía Server.

### Đối chiếu tiêu chí chấm điểm (Rubric chính thức)
| Tiêu chí | Trọng số | Cách triển khai trong bài nộp |
| :--- | :---: | :--- |
| **Architecture & Latency-Hiding Rationale** | **40%** | Chuyển logic kiểm tra cú pháp (username, email, password, confirm password, tuổi, SĐT) về trình duyệt (`static/validator.js`) để phản hồi lỗi trong `< 1 ms`, triệt tiêu hoàn toàn các lượt synchronous WAN RTT vô ích. Kèm script `benchmark.py` đo định lượng độ chênh lệch $\Delta t$. |
| **Client-Server Split & Interface Design** | **35%** | Tách bạch rõ tầng giao diện (`static/`) và tầng backend (`server.py`, `validation.py`), giao tiếp qua HTTP/JSON API rõ ràng (`/api/v1/register/server-only`, `/api/v1/register/split-layout`, `/api/v1/users`, `/api/v1/reset`). |
| **Edge-Case & Security Considerations** | **25%** | Backend **bắt buộc re-validate** mọi payload dù Client đã kiểm tra hay chưa; chặn payload quá cỡ (`413`), JSON hỏng (`400`), sai kiểu dữ liệu/ký tự điều khiển (`422`), kiểm tra trùng lặp trạng thái (`409`); tích hợp nút **Giả lập Bypass Client JS** trên giao diện và test tự động. |

---

## Kiến trúc Hệ thống & Phân tách Client–Server

### Sơ đồ Kiến trúc (Component & Boundary)

```mermaid
flowchart LR
    subgraph Client ["Tầng Client — Trình duyệt (Local < 1 ms)"]
        UI["Form Đăng ký & Bảng Metrics<br/>(index.html, app.js)"]
        JS["validator.js<br/>Syntactic Validation"]
    end

    subgraph WAN ["Mạng WAN mô phỏng (800 ms RTT)"]
        HTTP["HTTP / JSON API"]
    end

    subgraph Server ["Tầng Server — Python 3 ThreadingHTTPServer"]
        S1["POST /api/v1/register/server-only<br/>(Truyền thống)"]
        S2["POST /api/v1/register/split-layout<br/>(Tách tầng + Re-validation)"]
        VAL["validation.py<br/>Authoritative Rules & Sanitization"]
        DB["UserStore (In-Memory)<br/>Uniqueness Check (409)"]
    end

    UI -- "Server-Only" --> HTTP --> S1 --> VAL --> DB
    UI -- "Split Layout" --> JS
    JS -- "Lỗi cú pháp: Chặn tại chỗ<br/>(0 WAN RTT, 0 bytes)" --> UI
    JS -- "Hợp lệ: Gửi qua WAN" --> HTTP --> S2 --> VAL --> DB
    UI -. "Bypass Client JS (Tampering)" .-> HTTP -. "422 Blocked" .-> S2
```

### Ranh giới Trách nhiệm (Separation of Concerns)

| Tầng | File nguồn | Trách nhiệm | Ghi chú |
| :--- | :--- | :--- | :--- |
| **Client Presentation** | `static/index.html`, `static/styles.css`, `static/app.js` | Hiển thị form, đo thời gian bằng `performance.now()`, hiển thị lịch sử & chỉ số $\Delta t$. | Không chứa bí mật hay trạng thái toàn cục. |
| **Client Validation** | `static/validator.js` | Kiểm tra cú pháp cục bộ (rỗng, regex, độ dài, khớp mật khẩu, khoảng tuổi, SĐT). | Mục tiêu: **Latency Hiding** (UX tức thì, tiết kiệm băng thông). |
| **Server API & WAN Sim** | `server.py` | Định tuyến HTTP, mô phỏng độ trễ WAN (`--latency-ms`, mặc định `800 ms`), kiểm tra kích thước payload (`<= 4096 B`) và cú pháp JSON. | Dùng chuẩn `http.server.ThreadingHTTPServer`. |
| **Server Authoritative Validation** | `validation.py` | Kiểm tra lại toàn bộ quy tắc + chặn ký tự điều khiển (`\x00-\x1f`), chặn sai kiểu JSON, chuẩn hóa dữ liệu. | **Bắt buộc thực thi trên mọi request** để chống client tampering. |
| **Server Stateful Check** | `UserStore` trong `server.py` | Kiểm tra trùng lặp `username` / `email` (`409 Conflict`). | Chỉ Server nắm giữ *Single Source of Truth*. |

---

## Phân tích Latency Hiding, Bảo mật & 8 Giả định Sai lầm

### 1. Cơ sở của Latency Hiding (Ẩn độ trễ mạng WAN)
Trong mô hình truyền thống (*Server-Only*), mỗi lần người dùng gõ sai email hoặc mật khẩu ngắn, trình duyệt vẫn phải thực hiện một chu kỳ gửi–nhận đồng bộ qua mạng WAN (synchronous RTT, ví dụ `800 ms`). Bằng kỹ thuật **Shipping Code to the Client** (gửi `validator.js` xuống trình duyệt một lần duy nhất), mọi lỗi cú pháp được phát hiện cục bộ trong `< 1 ms`, giảm `> 99.9%` thời gian chờ cho dữ liệu lỗi và giảm `100%` gói tin vô ích truyền qua mạng.

### 2. Tại sao vẫn bắt buộc Server-side Re-Validation?
Client nằm trong môi trường **không đáng tin cậy** (*untrusted environment*): kẻ tấn công có thể tắt JavaScript, sửa mã nguồn trong DevTools, hoặc dùng `curl` / Python gửi thẳng JSON độc hại tới `/api/v1/register/split-layout`. Do đó:
- Client validation chỉ nhằm tối ưu hiệu năng/UX (**Latency Hiding**).
- Server validation (`validation.py`) là lớp bảo vệ có thẩm quyền (**Authoritative Security Gate**) bắt buộc chạy lại toàn bộ kiểm tra, cộng thêm kiểm tra kích thước body (`413`), kiểm tra kiểu dữ liệu/ký tự điều khiển (`422`), và kiểm tra trùng lặp (`409`).

### 3. Đối chiếu 8 Giả định Sai lầm của Peter Deutsch (8 Fallacies of Distributed Computing)
| # | Giả định sai lầm | Mức độ khắc phục bởi kiến trúc Split Layout |
| :-: | :--- | :--- |
| **1** | *The network is reliable* | Giảm số lần phải phụ thuộc vào mạng cho các thao tác nhập lỗi; nếu mạng chập chờn, người dùng vẫn sửa lỗi form cục bộ mà không bị mất kết nối giữa chừng. |
| **2** | *The network is secure* | **Không bao giờ tin dữ liệu qua mạng:** Server luôn thực hiện Re-Validation & Sanitization để chống giả mạo request (tampering / bypass JS). |
| **5** | *Latency is zero* | **Trực tiếp khắc phục:** Chặn dữ liệu lỗi tại Client trong `< 1 ms` thay vì chịu phạt độ trễ WAN (`~800 ms`/lượt). |
| **6** | *Bandwidth is infinite* | **Trực tiếp khắc phục:** Triệt tiêu `100%` dung lượng payload của các request chứa dữ liệu sai, không lãng phí băng thông mạng và CPU của Server. |
| **7** | *Transport cost is zero* | Giảm chi phí đóng gói/giải gói HTTP/TLS và chi phí truyền tải dữ liệu trên hạ tầng mạng đám mây. |

---

## Cấu trúc Thư mục

```text
INT1405-Lab01-FormValidation/
├── README.md                      # Tài liệu nộp bài chuẩn Nhóm (A) + Nhóm (B)
├── .gitignore
├── server.py                      # HTTP Server (Python 3 stdlib) + mô phỏng WAN latency
├── validation.py                  # Module kiểm tra authoritative phía Server
├── benchmark.py                   # Script đo hiệu năng Δt & kiểm chứng chống Bypass JS
├── static/
│   ├── index.html                 # Giao diện Web so sánh trực quan 3 chế độ
│   ├── styles.css                 # Giao diện CSS thuần
│   ├── validator.js               # Mã kiểm tra cục bộ phía Client (Latency Hiding)
│   └── app.js                     # Logic đo performance.now() & gọi REST API
├── sample_data/
│   ├── test_payloads.json         # Bộ dữ liệu mẫu (lỗi, hợp lệ, tampering)
│   └── benchmark_results.json     # Kết quả đo hiệu năng xuất tự động từ benchmark.py
├── tests/
│   └── test_validation.py         # Bộ unit & integration tests (unittest)
└── screenshots/
    ├── 01_client_validation.png
    ├── 02_server_revalidation_bypass.png
    └── 03_valid_submit_and_benchmark.png
```

---

## Hướng dẫn Cài đặt & Thực thi

### Yêu cầu môi trường
- **Python 3.10+** (chỉ sử dụng thư viện chuẩn, **không cần `pip install`**).
- Trình duyệt Web bất kỳ (Chrome, Edge, Firefox...).

### 1. Chạy ứng dụng Web (Demo trực quan)
Mở PowerShell / Terminal tại thư mục dự án và chạy:
```powershell
python server.py
```
*(Tùy chọn đổi cổng hoặc độ trễ WAN mặc định: `python server.py --port 8080 --latency-ms 800`)*

Sau đó mở trình duyệt truy cập: **http://127.0.0.1:8080**

### Kịch bản Demo thủ công từng bước (Step-by-Step Walkthrough)
Sau khi mở **http://127.0.0.1:8080**, thực hiện lần lượt 4 bước sau để kiểm chứng đầy đủ 3 tiêu chí chấm điểm:

1. **Bước 1 — Kiểm chứng Latency Hiding phía Client (Rubric: Architecture & Latency-Hiding Rationale — 40%):**
   - Bấm nút **"Điền dữ liệu lỗi"** (hệ thống tự điền sẵn username, email, mật khẩu, tuổi, SĐT không hợp lệ).
   - Bấm nút **"1. Gửi Split Layout (Client JS → Server)"**.
   - **Quan sát:** Các thông báo lỗi hiện lên **tức thì (`< 1 ms`)**, khung kết quả màu xanh dương báo *"Chặn lỗi tức thì tại Client (Latency Hiding — 0 WAN RTT)"*, và bảng *Nhật ký Kiểm thử* ghi nhận `Network RTT = 0.00 ms` (không gửi gói tin nào qua mạng WAN).
2. **Bước 2 — So sánh với kiến trúc truyền thống Server-Only:**
   - Giữ nguyên dữ liệu lỗi vừa điền, bấm nút **"2. Gửi Server-Only (Không có Client JS)"**.
   - **Quan sát:** Phải chờ khoảng `~800 ms` (độ trễ WAN mô phỏng) mới nhận về `HTTP 422`. Khung *Chỉ số Hiệu năng* tự động tính ra độ chênh lệch **$\Delta t \approx 800\text{ ms}$ (giảm $>99\%$ thời gian chờ)**.
3. **Bước 3 — Kiểm chứng bảo mật Server Re-Validation khi Bypass JS (Rubric: Edge-Case & Security — 25%):**
   - Giữ nguyên dữ liệu lỗi, bấm nút **"3. Giả lập Bypass Client JS (Security Tampering)"**.
   - **Quan sát:** Nút này cố tình bỏ qua `validator.js` và gửi thẳng JSON lỗi tới endpoint `/api/v1/register/split-layout`. Server vẫn phát hiện và chặn với `HTTP 422`, kèm cờ `revalidated_on_server=true` và `client_bypass_detected=true`.
4. **Bước 4 — Đăng ký hợp lệ & Kiểm tra trạng thái trên Server (Rubric: Client-Server Split — 35%):**
   - Bấm nút **"Điền dữ liệu hợp lệ"** → bấm **"1. Gửi Split Layout (Client JS → Server)"**.
   - **Quan sát:** Dữ liệu qua được Client JS, gửi lên Server để kiểm tra lại lần 2 và lưu thành công (`HTTP 201 Created`). Tài khoản mới xuất hiện ở mục **Tài khoản trên Server**. Nếu bấm gửi lại đúng tài khoản đó lần nữa, Server sẽ trả `HTTP 409 Conflict` (kiểm tra trùng lặp chỉ Server mới làm được).

### 2. Chạy Benchmark đo hiệu năng ($\Delta t$) & Kiểm chứng Bypass JS
```powershell
python benchmark.py
```
*(Hoặc thử với độ trễ WAN 250 ms: `python benchmark.py --latency-ms 250`)*

### 3. Chạy bộ kiểm thử tự động (Unit & Integration Tests)
```powershell
python -m unittest discover -s tests -v
```

### 4. Kiểm chứng thủ công Bypass Client JS bằng `curl` (tùy chọn)
Khi `server.py` đang chạy, mở terminal khác để gửi trực tiếp payload sai bỏ qua trình duyệt:
```powershell
curl.exe -i -X POST http://127.0.0.1:8080/api/v1/register/split-layout `
  -H "Content-Type: application/json" `
  -d "{\"username\":\"a!\",\"email\":\"bad\",\"password\":\"123\",\"confirm_password\":\"456\",\"age\":\"-5\",\"phone\":\"000\"}"
```
Server sẽ trả về `HTTP/1.0 422 Unprocessable Entity` kèm `"revalidated_on_server": true` và `"client_bypass_detected": true`.

---

## Ảnh chụp Màn hình Minh chứng

### 1. Kiểm tra phía Client tức thì (~0 ms, 0 WAN RTT)
![Client-side Validation tức thì](screenshots/01_client_validation.png)

### 2. Server Re-Validation chặn request Bypass Client JS (Security Tampering)
![Server chặn request Bypass Client JS](screenshots/02_server_revalidation_bypass.png)

### 3. Đăng ký hợp lệ & Kết quả Benchmark so sánh độ trễ ($\Delta t$)
![Đăng ký hợp lệ và Benchmark độ trễ](screenshots/03_valid_submit_and_benchmark.png)
