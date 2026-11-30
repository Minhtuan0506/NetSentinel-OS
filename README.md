# NetSentinel OS — Enterprise LAN / WAN SOC & AI Network Manager (Android HyperOS 4)

Ứng dụng Android quản trị, giám sát và bảo mật toàn diện hệ thống mạng LAN & WAN doanh nghiệp, tích hợp AI chẩn đoán SOC, Deep Packet Inspection (DPI), đa giao thức quản trị thiết bị và cập nhật Online OTA qua `https://soc.tuannguyenminh.com`.

## Tính năng cốt lõi
- **DPI Firewall, DLP & Wireshark `.pcap`**: Kiểm tra lưu lượng TCP/UDP/DNS/TLS SNI/HTTP thời gian thực qua Android `VpnService` (không cần root), phát hiện DNS Tunneling (Shannon Entropy), lộ mật khẩu HTTP, cảnh báo tuồn dữ liệu ra WAN (DLP) và ghi gói tin `.pcap`.
- **Quét LAN đa giao thức & Gộp tài sản Router**: Subnet Sweep, ARP/Neighbor, NetBIOS UDP 137, SSDP/UPnP, ONVIF WS-Discovery, OUI Database offline, tự động gộp bảng DHCP MAC/Hostname từ MikroTik / UniFi / OpenWrt.
- **Lõi Tương quan Mối đe dọa Đa tầng**: Phát hiện Evil Twin Wi-Fi AP, thiết bị lỗ hổng đang đẩy dữ liệu ra WAN, ARP Spoof / DNS Hijack, lịch sử Wi-Fi Roaming và Sơ đồ Topology LAN ↔ WAN trực quan.
- **Quản trị & Cấu hình Thiết bị Trực tiếp**: MikroTik RouterOS REST HTTPS & Binary API (8728/8729), UniFi OS/Controller HTTPS, OpenWrt SSH, SSHv2 đa hãng (Cisco/Aruba/Ruijie/Linux), SNMPv2c ASN.1 BER Walker, ONVIF Camera + RTSP Audit + Snapshot, Web Admin nội bộ, Sao lưu & So sánh Config Diff, Wake-on-LAN.
- **AI SOC V2 (`https://9r.nobihome.vn/v1`)**: Quét danh sách model trực tiếp từ `/models`, nhớ ngữ cảnh hội thoại đa lượt, 6 chế độ phân tích chuyên sâu, trích xuất luật tường lửa duyệt 1 chạm. Toàn bộ khóa lưu mã hóa **Android Keystore AES-256-GCM** (`noBackupFilesDir`), bật sẵn `FLAG_SECURE` và khóa Vân tay/PIN.
- **Đồng bộ VPS & Cập nhật Online OTA (`https://soc.tuannguyenminh.com`)**: Đẩy snapshot đã lọc mật khẩu lên VPS SOC, kéo chính sách tường lửa tập trung và tự động kiểm tra/tải/xác thực SHA-256 bản cập nhật APK ngay trong ứng dụng.

## Build từ mã nguồn
```bash
./gradlew testDebugUnitTest assembleDebug assembleRelease
```

## Triển khai VPS SOC & OTA Hub
Xem hướng dẫn chi tiết tại [vps-server/DEPLOY_VPS.md](vps-server/DEPLOY_VPS.md).
