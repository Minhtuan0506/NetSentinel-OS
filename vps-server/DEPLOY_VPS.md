# Hướng dẫn Deploy NetSentinel OS SOC Server + APK lên VPS `tuannguyenminh.com`

## 1. Upload thư mục `vps-server` và file APK lên VPS
Chạy từ PowerShell trên máy Windows này (thay `root` bằng user SSH VPS của anh):
```powershell
scp -r d:\APKKKKKKKKK\Lan_Wan\vps-server root@tuannguyenminh.com:/opt/netsentinel-soc
ssh root@tuannguyenminh.com "mkdir -p /opt/netsentinel-soc/data"
scp d:\APKKKKKKKKK\Lan_Wan\NetSentinelOS-v1.2-HyperOS4-AI.apk root@tuannguyenminh.com:/opt/netsentinel-soc/data/NetSentinelOS.apk
```

## 2. Tạo Bearer Token bảo mật & khởi chạy Docker trên VPS
```bash
ssh root@tuannguyenminh.com
cd /opt/netsentinel-soc
echo "SENTINEL_API_TOKEN=$(openssl rand -hex 32)" > .env
cat .env   # Lưu lại token này để dán vào App -> AI SOC -> Đồng bộ VPS
docker compose up -d --build
```

## 3. Nối Nginx HTTPS cho `tuannguyenminh.com`
Copy nội dung file `nginx-tuannguyenminh.conf` vào block `server { listen 443 ssl; server_name tuannguyenminh.com; ... }` rồi chạy:
```bash
nginx -t && systemctl reload nginx
```

## 4. Kiểm tra
- Health check: `https://tuannguyenminh.com/api/v1/sentinel/health`
- Tải APK trực tiếp trên điện thoại: `https://tuannguyenminh.com/downloads/NetSentinelOS.apk`
- Trong app **NetSentinel OS** → **AI SOC → API Key & Kho Bảo mật → Đồng bộ VPS**: URL `https://tuannguyenminh.com` đã điền sẵn, dán `SENTINEL_API_TOKEN` vào rồi bấm **Test VPS** và **Đẩy Snapshot**.
