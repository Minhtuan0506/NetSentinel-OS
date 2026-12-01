# NetSentinel OS — Enterprise LAN / WAN SOC & AI Network Manager (Android HyperOS 4)

Ứng dụng Android quản trị, giám sát và bảo mật toàn diện hệ thống mạng LAN & WAN doanh nghiệp, tích hợp AI chẩn đoán SOC, Deep Packet Inspection (DPI), đa giao thức quản trị thiết bị và cập nhật Online OTA qua `https://soc.tuannguyenminh.com`.

## Tính năng cốt lõi (v1.9.1)
- **Kiểm định & Gia cố toàn bộ nhánh mô-đun (v1.9.1)**: Khóa chặt mọi nhánh xử lý từ LAN (`ip neigh` lọc `FAILED/INCOMPLETE`, cô lập ARP/mDNS/SSDP/ONVIF đúng subnet, bộ đếm `AtomicInteger`, duyệt subnet unsigned `Long`), DPI/Firewall (quét DLP bí mật AWS/Private Key ngay cả trên thân gói HTTP cleartext, danh sách cổng `80,443` và dải ngược, chặn wildcard rỗng `*.`, chống vòng lặp con trỏ nén DNS & loại bỏ nhãn RFC 1035 không hợp lệ, nhận diện chính xác AWS Key `AKIA`), Router Automation (giữ nguyên ngoặc lồng `[find ...]` khi rollback và làm sạch thẻ AI, sanitize tham số toàn bộ 9 nhánh SSH fallback, chống path traversal `..`/`%2e` & khóa TLS tự ký đúng LAN trên REST/Enterprise, giới hạn kích thước gói MikroTik Binary API / SNMP BER / ONVIF Snapshot 5MB, chuẩn hóa TLS SNI & chống flag-injection trên Ping/Traceroute), Tương quan Brute-force chuẩn xác hơn, lưu nguyên tử chịu lỗi trên OEM Android, và chống Stored XSS trên cổng Web VPS SOC.
- **Cô lập ngữ cảnh theo từng mạng & Tự động phát hiện đổi mạng (`NetworkContextManager`)**: Nghe `ConnectivityManager.NetworkCallback` thời gian thực; khi đổi sang Wi-Fi/Subnet/Ethernet/4G khác, ứng dụng tự lưu kho dữ liệu mạng cũ (quay lại vẫn giữ danh sách tin cậy) và làm sạch tức thì thiết bị, cảnh báo, `knownGatewayMac` (tránh báo giả ARP Spoof), báo cáo AI, Router snapshot, mục tiêu Ping Gateway và URL trình duyệt cho mạng mới; tự khớp đúng Router thuộc subnet hiện tại và có nút 1 chạm **Làm sạch** mạng hiện tại.
- **Trợ lý Mạng AI Tự động 1 chạm (`Trợ lý AI`)**: Người dùng phổ thông chỉ cần nhập yêu cầu hoặc chọn nhanh 1 chạm — AI tự quét toàn bộ thiết bị LAN, Wi-Fi RF, WAN/DNS và Router, tự xử lý lỗi an toàn theo mức quyền hạn và trả về đúng 1 thẻ kết quả tiếng Việt dễ hiểu (kèm phần chi tiết kỹ thuật gập gọn cho IT).
- **Trình duyệt Quản trị AI nội bộ (`Trình duyệt`)**: Trình duyệt chuyên dụng cho trang quản trị Router, Modem, Camera IP và NAS hỗ trợ PC Mode, HTTPS tự ký giới hạn trong IP mạng nội bộ LAN, lưu cookie phiên đăng nhập, tự điền mật khẩu mã hóa từ Android Keystore (tương thích cả SPA React/Vue) và **Cầu nối AI Co-Pilot (`WebViewAiBridge`)** đọc DOM ẩn mật khẩu + trực tiếp điều khiển điền/chọn/gạt/bấm nút cấu hình.
- **Toàn quyền AI cấu hình Router & Trung tâm Tùy chỉnh AI (`Cài đặt`)**: Hỗ trợ 12 nhóm lệnh Router (chặn IP, cô lập WAN, giới hạn băng thông QoS, NAT Port Forward, Wi-Fi, DHCP tĩnh, tắt dịch vụ cleartext, đổi DNS, REST API, SSH CLI, tường lửa DPI) với 3 mức quyền (`ADVISORY_ONLY` / `SAFE_AUTO` / `FULL_AUTOPILOT`), tự sao lưu trước khi ghi, chặn cứng lệnh phá hủy và cho phép tùy chỉnh URL API (`https://9r.nobihome.vn/v1`), quét/chọn model, độ sâu suy luận, Temperature, Max Tokens, số lượt nhớ và System Prompt riêng.
- **DPI Firewall, DLP & Wireshark `.pcap`**: Kiểm tra lưu lượng TCP/UDP/DNS/TLS SNI/HTTP thời gian thực qua Android `VpnService` (không cần root), phát hiện DNS Tunneling (Shannon Entropy), lộ mật khẩu HTTP, cảnh báo tuồn dữ liệu ra WAN (DLP) và ghi gói tin `.pcap`.
- **Quét LAN 7 giao thức & Gộp tài sản Router**: Subnet Sweep, ARP/Neighbor, mDNS, NetBIOS UDP 137, SSDP/UPnP XML, ONVIF Scopes, HTTP Title/Auth, TLS Cert CN, SSH/RTSP, SNMPv2c, OUI Database offline, tự động gộp bảng DHCP MAC/Hostname từ MikroTik / UniFi / OpenWrt.
- **Lõi Tương quan Mối đe dọa Đa tầng & AI Guardian 24/7**: Phát hiện Evil Twin Wi-Fi AP, thiết bị lỗ hổng đang đẩy dữ liệu ra WAN, ARP Spoof / DNS Hijack, lịch sử Wi-Fi Roaming và Sơ đồ Topology LAN ↔ WAN trực quan.
- **Bảo mật Zero-Secret & Cập nhật Online OTA (`https://soc.tuannguyenminh.com`)**: Toàn bộ khóa và mật khẩu lưu mã hóa **Android Keystore AES-256-GCM** (`noBackupFilesDir`), bật sẵn `FLAG_SECURE`, khóa Vân tay/PIN và cập nhật OTA kiểm tra SHA-256 ngay trong ứng dụng.

## Build từ mã nguồn
```bash
./gradlew testDebugUnitTest assembleDebug assembleRelease
```

## Triển khai VPS SOC & OTA Hub
Xem hướng dẫn chi tiết tại [vps-server/DEPLOY_VPS.md](vps-server/DEPLOY_VPS.md).
