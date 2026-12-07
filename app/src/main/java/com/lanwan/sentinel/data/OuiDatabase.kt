package com.lanwan.sentinel.data

import com.lanwan.sentinel.model.DeviceCategory

/**
 * Offline enterprise MAC OUI vendor lookup table & device category classifier.
 * Covers major router, modem, switch, IP camera/NVR, PC, server, NAS, printer, and mobile OUIs.
 */
object OuiDatabase {

    private val ouiMap: Map<String, Pair<String, DeviceCategory>> = mapOf(
        // MikroTik
        "00:0C:42" to ("MikroTik" to DeviceCategory.ROUTER),
        "08:55:31" to ("MikroTik" to DeviceCategory.ROUTER),
        "18:FD:74" to ("MikroTik" to DeviceCategory.ROUTER),
        "2C:C8:1B" to ("MikroTik" to DeviceCategory.ROUTER),
        "48:8F:5A" to ("MikroTik" to DeviceCategory.ROUTER),
        "48:A9:8A" to ("MikroTik" to DeviceCategory.ROUTER),
        "4C:5E:0C" to ("MikroTik" to DeviceCategory.ROUTER),
        "64:D1:54" to ("MikroTik" to DeviceCategory.ROUTER),
        "6C:3B:6B" to ("MikroTik" to DeviceCategory.ROUTER),
        "74:4D:28" to ("MikroTik" to DeviceCategory.ROUTER),
        "B8:69:F4" to ("MikroTik" to DeviceCategory.ROUTER),
        "C4:AD:34" to ("MikroTik" to DeviceCategory.ROUTER),
        "CC:2D:E0" to ("MikroTik" to DeviceCategory.ROUTER),
        "D4:01:C3" to ("MikroTik" to DeviceCategory.ROUTER),
        "D4:CA:6D" to ("MikroTik" to DeviceCategory.ROUTER),
        "DC:2C:6E" to ("MikroTik" to DeviceCategory.ROUTER),
        "E4:8D:8C" to ("MikroTik" to DeviceCategory.ROUTER),

        // Cisco / Meraki / Linksys
        "00:00:0C" to ("Cisco Systems" to DeviceCategory.ROUTER),
        "00:1B:D5" to ("Cisco Systems" to DeviceCategory.SWITCH_AP),
        "00:26:CB" to ("Cisco Systems" to DeviceCategory.SWITCH_AP),
        "0C:85:25" to ("Cisco Systems" to DeviceCategory.ROUTER),
        "38:ED:18" to ("Cisco Systems" to DeviceCategory.SWITCH_AP),
        "58:AC:78" to ("Cisco Systems" to DeviceCategory.SWITCH_AP),
        "88:15:44" to ("Cisco Meraki" to DeviceCategory.SWITCH_AP),
        "E0:55:3D" to ("Cisco Meraki" to DeviceCategory.SWITCH_AP),

        // Ubiquiti UniFi / EdgeMAX
        "04:18:D6" to ("Ubiquiti Networks" to DeviceCategory.SWITCH_AP),
        "18:E8:29" to ("Ubiquiti Networks" to DeviceCategory.SWITCH_AP),
        "24:5A:4C" to ("Ubiquiti Networks" to DeviceCategory.SWITCH_AP),
        "44:D9:E7" to ("Ubiquiti Networks" to DeviceCategory.SWITCH_AP),
        "68:72:51" to ("Ubiquiti Networks" to DeviceCategory.SWITCH_AP),
        "74:83:C2" to ("Ubiquiti Networks" to DeviceCategory.SWITCH_AP),
        "78:8A:20" to ("Ubiquiti Networks" to DeviceCategory.SWITCH_AP),
        "80:2A:A8" to ("Ubiquiti Networks" to DeviceCategory.SWITCH_AP),
        "B4:FB:E4" to ("Ubiquiti Networks" to DeviceCategory.SWITCH_AP),
        "DC:9F:DB" to ("Ubiquiti Networks" to DeviceCategory.ROUTER),
        "E0:63:DA" to ("Ubiquiti Networks" to DeviceCategory.SWITCH_AP),
        "F0:9F:C2" to ("Ubiquiti Networks" to DeviceCategory.SWITCH_AP),
        "FC:EC:DA" to ("Ubiquiti Networks" to DeviceCategory.SWITCH_AP),

        // DrayTek / Fortinet / Juniper / Ruijie / Aruba
        "00:1D:AA" to ("DrayTek" to DeviceCategory.ROUTER),
        "00:50:7F" to ("DrayTek" to DeviceCategory.ROUTER),
        "14:49:BC" to ("DrayTek" to DeviceCategory.ROUTER),
        "00:09:0F" to ("Fortinet" to DeviceCategory.ROUTER),
        "08:5B:0E" to ("Fortinet" to DeviceCategory.ROUTER),
        "70:4C:A5" to ("Fortinet" to DeviceCategory.ROUTER),
        "90:6C:AC" to ("Fortinet" to DeviceCategory.ROUTER),
        "00:05:85" to ("Juniper Networks" to DeviceCategory.ROUTER),
        "00:1A:1E" to ("Aruba / HPE" to DeviceCategory.SWITCH_AP),
        "24:DE:C6" to ("Aruba / HPE" to DeviceCategory.SWITCH_AP),
        "9C:1C:12" to ("Aruba / HPE" to DeviceCategory.SWITCH_AP),
        "00:D0:F8" to ("Ruijie Networks" to DeviceCategory.SWITCH_AP),
        "14:14:4B" to ("Ruijie Networks" to DeviceCategory.SWITCH_AP),
        "58:69:6C" to ("Ruijie Networks" to DeviceCategory.SWITCH_AP),
        "80:05:88" to ("Ruijie Networks" to DeviceCategory.SWITCH_AP),

        // TP-Link / Asus / Netgear / D-Link / Huawei / ZTE / VNPT / Viettel ONT
        "14:CC:20" to ("TP-Link" to DeviceCategory.ROUTER),
        "1C:3B:F3" to ("TP-Link" to DeviceCategory.ROUTER),
        "30:B5:C2" to ("TP-Link" to DeviceCategory.ROUTER),
        "50:C7:BF" to ("TP-Link" to DeviceCategory.ROUTER),
        "54:AF:97" to ("TP-Link" to DeviceCategory.ROUTER),
        "60:E3:27" to ("TP-Link" to DeviceCategory.ROUTER),
        "98:DA:C4" to ("TP-Link" to DeviceCategory.ROUTER),
        "B0:BE:76" to ("TP-Link" to DeviceCategory.ROUTER),
        "C0:06:C3" to ("TP-Link" to DeviceCategory.ROUTER),
        "D8:0D:17" to ("TP-Link" to DeviceCategory.ROUTER),
        "E8:48:B8" to ("TP-Link" to DeviceCategory.ROUTER),
        "F4:F2:6D" to ("TP-Link" to DeviceCategory.ROUTER),
        "04:92:26" to ("ASUSTek Router" to DeviceCategory.ROUTER),
        "08:60:6E" to ("ASUSTek" to DeviceCategory.ROUTER),
        "1C:87:2C" to ("ASUSTek" to DeviceCategory.ROUTER),
        "2C:FD:A1" to ("ASUSTek" to DeviceCategory.ROUTER),
        "38:D5:47" to ("ASUSTek" to DeviceCategory.ROUTER),
        "50:46:5D" to ("ASUSTek" to DeviceCategory.ROUTER),
        "B0:6E:BF" to ("ASUSTek" to DeviceCategory.ROUTER),
        "00:14:6C" to ("NETGEAR" to DeviceCategory.ROUTER),
        "28:C6:8E" to ("NETGEAR" to DeviceCategory.ROUTER),
        "A0:04:60" to ("NETGEAR" to DeviceCategory.ROUTER),
        "00:17:9A" to ("D-Link" to DeviceCategory.ROUTER),
        "1C:7E:E5" to ("D-Link" to DeviceCategory.ROUTER),
        "00:E0:FC" to ("Huawei" to DeviceCategory.MODEM),
        "20:08:ED" to ("Huawei" to DeviceCategory.MODEM),
        "48:46:FB" to ("Huawei" to DeviceCategory.MODEM),
        "70:72:3C" to ("Huawei" to DeviceCategory.MODEM),
        "88:CF:98" to ("Huawei" to DeviceCategory.MODEM),
        "00:19:C6" to ("ZTE Modem/ONT" to DeviceCategory.MODEM),
        "34:E0:CF" to ("ZTE Modem/ONT" to DeviceCategory.MODEM),
        "54:22:F8" to ("ZTE Modem/ONT" to DeviceCategory.MODEM),
        "78:96:82" to ("ZTE Modem/ONT" to DeviceCategory.MODEM),
        "D4:72:26" to ("ZTE Modem/ONT" to DeviceCategory.MODEM),
        "A4:F4:C2" to ("VNPT Technology" to DeviceCategory.MODEM),
        "D4:9A:A0" to ("VNPT Technology" to DeviceCategory.MODEM),
        "00:1E:42" to ("Viettel / Teltonika" to DeviceCategory.MODEM),
        "28:9E:97" to ("Viettel ONT/Router" to DeviceCategory.MODEM),
        "50:0F:80" to ("FPT Telecom ONT" to DeviceCategory.MODEM),
        "78:44:76" to ("FPT Telecom ONT" to DeviceCategory.MODEM),
        "78:44:FD" to ("TOTOLINK" to DeviceCategory.ROUTER),
        "F4:28:53" to ("TOTOLINK" to DeviceCategory.ROUTER),
        "00:13:49" to ("Zyxel" to DeviceCategory.ROUTER),
        "00:1B:17" to ("Palo Alto Networks" to DeviceCategory.ROUTER),
        "00:17:C5" to ("SonicWall" to DeviceCategory.ROUTER),
        "00:0C:E7" to ("MediaTek / OpenWrt" to DeviceCategory.ROUTER),
        "C0:A0:BB" to ("D-Link" to DeviceCategory.SWITCH_AP),
        "EC:08:6B" to ("TP-Link Omada" to DeviceCategory.SWITCH_AP),
        "3C:84:6A" to ("TP-Link Omada" to DeviceCategory.SWITCH_AP),
        "00:15:65" to ("Yealink IP Phone" to DeviceCategory.IOT),
        "80:5E:C0" to ("Yealink IP Phone" to DeviceCategory.IOT),
        "00:0B:82" to ("Grandstream VoIP" to DeviceCategory.IOT),
        "C0:74:AD" to ("Grandstream VoIP" to DeviceCategory.IOT),
        "00:25:90" to ("Supermicro Server" to DeviceCategory.SERVER_NAS),
        "AC:1F:6B" to ("Supermicro Server" to DeviceCategory.SERVER_NAS),

        // Hikvision / Ezviz / Dahua / Imou / KBVision / Axis / Reolink / Uniview / Bosch
        "00:BC:00" to ("Hikvision" to DeviceCategory.CAMERA_NVR),
        "18:68:CB" to ("Hikvision" to DeviceCategory.CAMERA_NVR),
        "28:57:BE" to ("Hikvision" to DeviceCategory.CAMERA_NVR),
        "44:19:B6" to ("Hikvision" to DeviceCategory.CAMERA_NVR),
        "4C:BD:8F" to ("Hikvision" to DeviceCategory.CAMERA_NVR),
        "54:C4:15" to ("Hikvision" to DeviceCategory.CAMERA_NVR),
        "64:DB:8B" to ("Hikvision" to DeviceCategory.CAMERA_NVR),
        "80:7C:62" to ("Hikvision" to DeviceCategory.CAMERA_NVR),
        "A4:14:37" to ("Hikvision" to DeviceCategory.CAMERA_NVR),
        "B4:A3:82" to ("Hikvision" to DeviceCategory.CAMERA_NVR),
        "BC:AD:28" to ("Hikvision" to DeviceCategory.CAMERA_NVR),
        "C0:56:E3" to ("Hikvision" to DeviceCategory.CAMERA_NVR),
        "C4:2F:90" to ("Hikvision" to DeviceCategory.CAMERA_NVR),
        "D4:E8:53" to ("Hikvision" to DeviceCategory.CAMERA_NVR),
        "E0:BA:AD" to ("Hikvision" to DeviceCategory.CAMERA_NVR),
        "EC:A9:71" to ("Ezviz / Hikvision" to DeviceCategory.CAMERA_NVR),
        "14:A7:8B" to ("Dahua Technology" to DeviceCategory.CAMERA_NVR),
        "38:AF:29" to ("Dahua Technology" to DeviceCategory.CAMERA_NVR),
        "3C:EF:8C" to ("Dahua Technology" to DeviceCategory.CAMERA_NVR),
        "4C:11:BF" to ("Dahua Technology" to DeviceCategory.CAMERA_NVR),
        "6C:1C:71" to ("Dahua Technology" to DeviceCategory.CAMERA_NVR),
        "90:02:A9" to ("Dahua Technology" to DeviceCategory.CAMERA_NVR),
        "A0:BD:1D" to ("Dahua Technology" to DeviceCategory.CAMERA_NVR),
        "BC:32:5F" to ("Dahua / Imou" to DeviceCategory.CAMERA_NVR),
        "E0:50:8B" to ("Dahua Technology" to DeviceCategory.CAMERA_NVR),
        "F8:CE:07" to ("Dahua Technology" to DeviceCategory.CAMERA_NVR),
        "00:40:8C" to ("Axis Communications" to DeviceCategory.CAMERA_NVR),
        "AC:CC:8E" to ("Axis Communications" to DeviceCategory.CAMERA_NVR),
        "B8:A4:4F" to ("Axis Communications" to DeviceCategory.CAMERA_NVR),
        "EC:71:DB" to ("Reolink" to DeviceCategory.CAMERA_NVR),
        "48:EA:63" to ("Uniview (UNV)" to DeviceCategory.CAMERA_NVR),
        "6C:F1:7E" to ("Uniview (UNV)" to DeviceCategory.CAMERA_NVR),

        // PC / Workstation / Server / NAS / Virtualization
        "00:0C:29" to ("VMware ESXi/VM" to DeviceCategory.SERVER_NAS),
        "00:50:56" to ("VMware Virtual" to DeviceCategory.SERVER_NAS),
        "00:15:5D" to ("Microsoft Hyper-V" to DeviceCategory.SERVER_NAS),
        "08:00:27" to ("Oracle VirtualBox" to DeviceCategory.PC_WORKSTATION),
        "52:54:00" to ("QEMU / KVM / Proxmox" to DeviceCategory.SERVER_NAS),
        "00:11:32" to ("Synology NAS" to DeviceCategory.SERVER_NAS),
        "90:09:D0" to ("Synology NAS" to DeviceCategory.SERVER_NAS),
        "00:08:9B" to ("QNAP NAS" to DeviceCategory.SERVER_NAS),
        "24:5E:BE" to ("QNAP NAS" to DeviceCategory.SERVER_NAS),
        "B8:27:EB" to ("Raspberry Pi" to DeviceCategory.SERVER_NAS),
        "DC:A6:32" to ("Raspberry Pi" to DeviceCategory.SERVER_NAS),
        "E4:5F:01" to ("Raspberry Pi" to DeviceCategory.SERVER_NAS),
        "2C:CF:67" to ("Raspberry Pi" to DeviceCategory.SERVER_NAS),
        "00:14:22" to ("Dell" to DeviceCategory.PC_WORKSTATION),
        "14:FE:B5" to ("Dell" to DeviceCategory.PC_WORKSTATION),
        "18:03:73" to ("Dell" to DeviceCategory.PC_WORKSTATION),
        "54:BF:64" to ("Dell" to DeviceCategory.PC_WORKSTATION),
        "B0:83:FE" to ("Dell Server/PC" to DeviceCategory.SERVER_NAS),
        "D4:BE:D9" to ("Dell" to DeviceCategory.PC_WORKSTATION),
        "F8:B1:56" to ("Dell" to DeviceCategory.PC_WORKSTATION),
        "00:1A:4B" to ("HP / HPE" to DeviceCategory.PC_WORKSTATION),
        "3C:D9:2B" to ("HP / HPE" to DeviceCategory.SERVER_NAS),
        "9C:8E:99" to ("HP / HPE" to DeviceCategory.SERVER_NAS),
        "00:21:CC" to ("Lenovo / ThinkPad" to DeviceCategory.PC_WORKSTATION),
        "28:D2:44" to ("Lenovo" to DeviceCategory.PC_WORKSTATION),
        "50:7B:9D" to ("Lenovo" to DeviceCategory.PC_WORKSTATION),
        "98:FA:9B" to ("Lenovo" to DeviceCategory.PC_WORKSTATION),
        "00:1B:21" to ("Intel NIC" to DeviceCategory.PC_WORKSTATION),
        "3C:A9:F4" to ("Intel Corporate" to DeviceCategory.PC_WORKSTATION),
        "68:05:CA" to ("Intel Ethernet" to DeviceCategory.SERVER_NAS),
        "A4:BF:01" to ("Intel Server/NUC" to DeviceCategory.SERVER_NAS),
        "00:E0:4C" to ("Realtek NIC" to DeviceCategory.PC_WORKSTATION),
        "52:54:4C" to ("Realtek NIC" to DeviceCategory.PC_WORKSTATION),
        "70:85:C2" to ("ASRock PC" to DeviceCategory.PC_WORKSTATION),
        "B4:2E:99" to ("Giga-Byte PC" to DeviceCategory.PC_WORKSTATION),
        "D8:CB:8A" to ("MSI PC" to DeviceCategory.PC_WORKSTATION),

        // Printers
        "00:00:48" to ("Epson Printer" to DeviceCategory.PRINTER),
        "00:1E:8F" to ("Canon Printer" to DeviceCategory.PRINTER),
        "00:80:77" to ("Brother Printer" to DeviceCategory.PRINTER),
        "30:05:5C" to ("Brother Printer" to DeviceCategory.PRINTER),
        "00:17:C8" to ("Kyocera Printer" to DeviceCategory.PRINTER),
        "00:26:73" to ("Ricoh Printer" to DeviceCategory.PRINTER),
        "A0:8C:FD" to ("HP Printer" to DeviceCategory.PRINTER),

        // Mobile / Apple / Samsung / Xiaomi / Espressif IoT
        "00:1C:B3" to ("Apple" to DeviceCategory.MOBILE),
        "3C:22:FB" to ("Apple" to DeviceCategory.MOBILE),
        "A4:83:E7" to ("Apple" to DeviceCategory.MOBILE),
        "D0:81:7A" to ("Apple" to DeviceCategory.MOBILE),
        "F0:18:98" to ("Apple" to DeviceCategory.MOBILE),
        "28:6C:07" to ("Xiaomi" to DeviceCategory.MOBILE),
        "64:CC:2E" to ("Xiaomi" to DeviceCategory.MOBILE),
        "78:11:DC" to ("Xiaomi" to DeviceCategory.IOT),
        "AC:C1:EE" to ("Xiaomi" to DeviceCategory.MOBILE),
        "00:1A:8A" to ("Samsung" to DeviceCategory.MOBILE),
        "50:01:BB" to ("Samsung" to DeviceCategory.MOBILE),
        "8C:F5:A3" to ("Samsung" to DeviceCategory.MOBILE),
        "24:0A:C4" to ("Espressif IoT" to DeviceCategory.IOT),
        "30:AE:A4" to ("Espressif IoT" to DeviceCategory.IOT),
        "A4:CF:12" to ("Espressif IoT" to DeviceCategory.IOT),
        "DC:4F:22" to ("Espressif IoT" to DeviceCategory.IOT),
        "50:02:91" to ("Tuya / Espressif IoT" to DeviceCategory.IOT),

        // Wi-Fi Mesh Systems (TP-Link Deco, ASUS ZenWiFi/AiMesh, Netgear Orbi, Linksys Velop, Tenda Nova, Mercusys Halo, Nest WiFi, Viettel/VNPT/FPT Mesh)
        "1C:61:B4" to ("TP-Link Deco Mesh" to DeviceCategory.MESH_NODE),
        "34:60:F9" to ("TP-Link Deco Mesh" to DeviceCategory.MESH_NODE),
        "5C:A6:E6" to ("TP-Link Deco Mesh" to DeviceCategory.MESH_NODE),
        "68:FF:7B" to ("TP-Link Deco Mesh" to DeviceCategory.MESH_NODE),
        "74:DA:88" to ("TP-Link Deco Mesh" to DeviceCategory.MESH_NODE),
        "9C:A2:F4" to ("TP-Link Deco Mesh" to DeviceCategory.MESH_NODE),
        "B0:A7:B9" to ("TP-Link Deco Mesh" to DeviceCategory.MESH_NODE),
        "D8:47:32" to ("TP-Link Deco Mesh" to DeviceCategory.MESH_NODE),
        "10:0C:6B" to ("NETGEAR Orbi Mesh" to DeviceCategory.MESH_NODE),
        "3C:37:86" to ("NETGEAR Orbi Mesh" to DeviceCategory.MESH_NODE),
        "9C:3D:CF" to ("NETGEAR Orbi Mesh" to DeviceCategory.MESH_NODE),
        "B0:39:56" to ("NETGEAR Orbi Mesh" to DeviceCategory.MESH_NODE),
        "24:F5:A2" to ("Linksys Velop Mesh" to DeviceCategory.MESH_NODE),
        "30:23:03" to ("Linksys Velop Mesh" to DeviceCategory.MESH_NODE),
        "60:38:E0" to ("Linksys Velop Mesh" to DeviceCategory.MESH_NODE),
        "24:4B:FE" to ("ASUS ZenWiFi / AiMesh" to DeviceCategory.MESH_NODE),
        "7C:10:C9" to ("ASUS ZenWiFi / AiMesh" to DeviceCategory.MESH_NODE),
        "F0:2F:74" to ("ASUS ZenWiFi / AiMesh" to DeviceCategory.MESH_NODE),
        "30:FD:38" to ("Google Nest WiFi Mesh" to DeviceCategory.MESH_NODE),
        "70:3A:CB" to ("Google Nest WiFi Mesh" to DeviceCategory.MESH_NODE),
        "F4:F5:E8" to ("Google Nest WiFi Mesh" to DeviceCategory.MESH_NODE),
        "40:A3:6B" to ("Amazon eero Mesh" to DeviceCategory.MESH_NODE),
        "04:95:E6" to ("Tenda Nova Mesh" to DeviceCategory.MESH_NODE),
        "B4:EE:B4" to ("Tenda Nova Mesh" to DeviceCategory.MESH_NODE),
        "2C:AB:00" to ("Mercusys Halo Mesh" to DeviceCategory.MESH_NODE),
        "8C:68:C8" to ("Viettel Home Wi-Fi Mesh" to DeviceCategory.MESH_NODE),
        "C4:E9:0A" to ("Viettel Home Wi-Fi Mesh" to DeviceCategory.MESH_NODE),
        "38:94:ED" to ("VNPT iGate EW12 Mesh" to DeviceCategory.MESH_NODE),
        "68:D4:82" to ("VNPT iGate EW12 Mesh" to DeviceCategory.MESH_NODE),
        "84:D8:1B" to ("FPT Access Point Mesh" to DeviceCategory.MESH_NODE),
        "74:AC:B9" to ("Ubiquiti UniFi Mesh" to DeviceCategory.MESH_NODE),

        // Smart TV, TV Box, Streaming & Smart Speakers (Samsung Tizen, LG webOS, Sony Bravia, TCL, Hisense, Xiaomi TV, Chromecast, Apple TV, Roku, Sonos)
        "00:12:FB" to ("Samsung Smart TV" to DeviceCategory.SMART_TV_MEDIA),
        "00:15:B9" to ("Samsung Smart TV" to DeviceCategory.SMART_TV_MEDIA),
        "24:4B:03" to ("Samsung Smart TV" to DeviceCategory.SMART_TV_MEDIA),
        "48:44:F7" to ("Samsung Smart TV" to DeviceCategory.SMART_TV_MEDIA),
        "64:1C:AE" to ("Samsung Smart TV" to DeviceCategory.SMART_TV_MEDIA),
        "84:A4:66" to ("Samsung Smart TV" to DeviceCategory.SMART_TV_MEDIA),
        "CC:6E:A4" to ("Samsung Smart TV" to DeviceCategory.SMART_TV_MEDIA),
        "D0:66:7B" to ("Samsung Smart TV" to DeviceCategory.SMART_TV_MEDIA),
        "00:1C:62" to ("LG Smart TV" to DeviceCategory.SMART_TV_MEDIA),
        "00:E0:91" to ("LG Smart TV" to DeviceCategory.SMART_TV_MEDIA),
        "10:68:3F" to ("LG Smart TV" to DeviceCategory.SMART_TV_MEDIA),
        "34:4D:F7" to ("LG Smart TV" to DeviceCategory.SMART_TV_MEDIA),
        "3C:BD:D8" to ("LG Smart TV" to DeviceCategory.SMART_TV_MEDIA),
        "64:99:5D" to ("LG Smart TV" to DeviceCategory.SMART_TV_MEDIA),
        "A8:23:FE" to ("LG Smart TV" to DeviceCategory.SMART_TV_MEDIA),
        "C8:02:10" to ("LG Smart TV" to DeviceCategory.SMART_TV_MEDIA),
        "00:01:4A" to ("Sony Bravia TV" to DeviceCategory.SMART_TV_MEDIA),
        "00:13:A9" to ("Sony Bravia TV" to DeviceCategory.SMART_TV_MEDIA),
        "04:5D:4B" to ("Sony Bravia TV" to DeviceCategory.SMART_TV_MEDIA),
        "10:4F:A8" to ("Sony Bravia TV" to DeviceCategory.SMART_TV_MEDIA),
        "30:F9:ED" to ("Sony Bravia TV" to DeviceCategory.SMART_TV_MEDIA),
        "54:42:49" to ("Sony Bravia TV" to DeviceCategory.SMART_TV_MEDIA),
        "AC:9B:0A" to ("Sony Bravia TV" to DeviceCategory.SMART_TV_MEDIA),
        "28:76:CD" to ("TCL Smart TV" to DeviceCategory.SMART_TV_MEDIA),
        "40:8B:F6" to ("TCL / Android TV" to DeviceCategory.SMART_TV_MEDIA),
        "8C:1D:96" to ("Hisense Smart TV" to DeviceCategory.SMART_TV_MEDIA),
        "BC:6E:E2" to ("Skyworth / Casper TV" to DeviceCategory.SMART_TV_MEDIA),
        "58:7E:61" to ("Xiaomi Smart TV / Mi Box" to DeviceCategory.SMART_TV_MEDIA),
        "7C:49:EB" to ("Xiaomi Smart TV / Mi Box" to DeviceCategory.SMART_TV_MEDIA),
        "54:60:09" to ("Google Chromecast / TV" to DeviceCategory.SMART_TV_MEDIA),
        "6C:AD:F8" to ("Google Chromecast / TV" to DeviceCategory.SMART_TV_MEDIA),
        "A4:77:33" to ("Google Chromecast / Nest" to DeviceCategory.SMART_TV_MEDIA),
        "D8:EB:46" to ("Google TV / Android TV" to DeviceCategory.SMART_TV_MEDIA),
        "F4:F5:D8" to ("Google TV / Chromecast" to DeviceCategory.SMART_TV_MEDIA),
        "28:CF:DA" to ("Apple TV / AirPlay" to DeviceCategory.SMART_TV_MEDIA),
        "70:56:81" to ("Apple TV / AirPlay" to DeviceCategory.SMART_TV_MEDIA),
        "C8:69:CD" to ("Apple TV / HomePod" to DeviceCategory.SMART_TV_MEDIA),
        "00:0D:4B" to ("Roku TV / Box" to DeviceCategory.SMART_TV_MEDIA),
        "B0:A7:37" to ("Roku TV / Box" to DeviceCategory.SMART_TV_MEDIA),
        "DC:3A:5E" to ("Roku TV / Box" to DeviceCategory.SMART_TV_MEDIA),
        "00:0E:58" to ("Sonos Smart Speaker" to DeviceCategory.SMART_TV_MEDIA),
        "5C:AA:FD" to ("Sonos Smart Speaker" to DeviceCategory.SMART_TV_MEDIA),
        "94:9F:3E" to ("Sonos Smart Speaker" to DeviceCategory.SMART_TV_MEDIA)
    )

    fun isUnknownOrRandomVendor(vendor: String): Boolean {
        val v = vendor.trim()
        return v.isEmpty() || v.startsWith("Không xác định") || v.startsWith("MAC Ngẫu nhiên")
    }

    fun lookup(mac: String): Pair<String, DeviceCategory> {
        val cleaned = normalizeMac(mac)
        if (cleaned.length < 8) return "Không xác định" to DeviceCategory.UNKNOWN
        val prefix = cleaned.substring(0, 8)
        ouiMap[prefix]?.let { return it }

        // Check locally administered bit (0x02): APs/Routers/Mesh often set LAA on virtual BSSIDs;
        // try clearing bit 0x02 to recover infrastructure vendor before labeling generic random mobile MAC.
        val firstOctet = prefix.substring(0, 2).toIntOrNull(16) ?: 0
        if ((firstOctet and 0x02) != 0 && (firstOctet and 0x01) == 0) {
            val baseFirst = firstOctet and 0xFD
            val basePrefix = "%02X%s".format(baseFirst, prefix.substring(2))
            val baseMatch = ouiMap[basePrefix]
            if (baseMatch != null && baseMatch.second in setOf(
                    DeviceCategory.ROUTER,
                    DeviceCategory.SWITCH_AP,
                    DeviceCategory.MESH_NODE,
                    DeviceCategory.MODEM
                )
            ) {
                return baseMatch
            }
            return "MAC Ngẫu nhiên (Private/Random)" to DeviceCategory.MOBILE
        }
        return "Không xác định ($prefix)" to DeviceCategory.UNKNOWN
    }

    fun normalizeMac(mac: String): String {
        val trimmed = mac.trim().uppercase()
        if (trimmed.isEmpty()) return ""
        // Cisco dot notation: 000c.4211.2233 -> 00:0C:42:11:22:33
        if (trimmed.contains('.') && !trimmed.contains(':') && !trimmed.contains('-')) {
            val dotParts = trimmed.split('.')
            if (dotParts.size == 3 && dotParts.all { p -> p.length in 1..4 && p.all { it in "0123456789ABCDEF" } }) {
                val hex12 = dotParts.joinToString("") { it.padStart(4, '0') }
                return hex12.chunked(2).joinToString(":")
            }
        }
        val colonForm = trimmed.replace('-', ':')
        if (colonForm.contains(':')) {
            val octets = colonForm.split(':')
            if (octets.size == 6 && octets.all { o -> o.length in 1..2 && o.all { it in "0123456789ABCDEF" } }) {
                return octets.joinToString(":") { it.padStart(2, '0') }
            }
            return colonForm
        }
        if (colonForm.length == 12 && colonForm.all { it in "0123456789ABCDEF" }) {
            return colonForm.chunked(2).joinToString(":")
        }
        return colonForm
    }

    private val HTTP_SERVER_LABEL_REGEX = Regex("""(?i)\bserver\s*:""")
    private val EXPLICIT_SERVER_KEYWORD_REGEX = Regex(
        """(?i)\b(synology|qnap|proxmox|esxi|truenas|unraid|supermicro|poweredge|proliant|nas|(?:windows|ubuntu|debian|linux|file|db|mail|app|media|home)\s+server)\b"""
    )
    private val SERVER_HOSTNAME_REGEX = Regex("""(?i)(?:^|[-_.])(srv|server|nas)(?:[-_.0-9]|$)""")

    fun inferCategoryFromSignals(
        vendorCategory: DeviceCategory,
        openPorts: Set<Int>,
        services: List<String>,
        hostname: String,
        isGateway: Boolean,
        modelName: String = ""
    ): DeviceCategory {
        if (isGateway) return DeviceCategory.ROUTER
        val cleanedServices = services.map { HTTP_SERVER_LABEL_REGEX.replace(it, "httphdr:") }
        val svcJoined = (cleanedServices.joinToString(" ") + " " + hostname + " " + modelName).lowercase()

        if (554 in openPorts || 37777 in openPorts ||
            34567 in openPorts || svcJoined.contains("onvif") ||
            svcJoined.contains("hikvision") || svcJoined.contains("dahua") ||
            svcJoined.contains("ezviz") || svcJoined.contains("imou") ||
            svcJoined.contains("kbvision") || svcJoined.contains("uniview") ||
            svcJoined.contains("reolink") || svcJoined.contains("camera") ||
            svcJoined.contains("nvr") || svcJoined.contains("dvr") ||
            svcJoined.contains("ipcam") || svcJoined.contains("rtsp")
        ) {
            return DeviceCategory.CAMERA_NVR
        }

        if (8728 in openPorts || 8291 in openPorts || 179 in openPorts ||
            svcJoined.contains("mikrotik") || svcJoined.contains("routeros") ||
            svcJoined.contains("openwrt") || svcJoined.contains("pfsense") ||
            svcJoined.contains("opnsense") || svcJoined.contains("draytek") ||
            svcJoined.contains("fortigate") || svcJoined.contains("vigor") ||
            svcJoined.contains("igate") || svcJoined.contains("gateway")
        ) {
            return DeviceCategory.ROUTER
        }

        if (8001 in openPorts || 8002 in openPorts || 8008 in openPorts || 8009 in openPorts ||
            8060 in openPorts || 6466 in openPorts || 6467 in openPorts || 9197 in openPorts ||
            1400 in openPorts || 55000 in openPorts ||
            svcJoined.contains("smart tv") || svcJoined.contains("smarttv") ||
            svcJoined.contains("bravia") || svcJoined.contains("webos") ||
            svcJoined.contains("tizen") || svcJoined.contains("chromecast") ||
            svcJoined.contains("googlecast") || svcJoined.contains("android tv") ||
            svcJoined.contains("androidtv") || svcJoined.contains("google tv") ||
            svcJoined.contains("apple tv") || svcJoined.contains("appletv") ||
            svcJoined.contains("mediarenderer") ||
            svcJoined.contains("dial-multiscreen") || svcJoined.contains("dlna") ||
            svcJoined.contains("roku") || svcJoined.contains("firetv") ||
            svcJoined.contains("mibox") || svcJoined.contains("mitv") ||
            svcJoined.contains("sonos") || svcJoined.contains("hisense") ||
            svcJoined.contains("casper") || svcJoined.contains("skyworth") ||
            svcJoined.contains("fpt play") || svcJoined.contains("tv360") ||
            svcJoined.contains("nvidia shield") ||
            Regex("""\btv\b""").containsMatchIn(svcJoined)
        ) {
            return DeviceCategory.SMART_TV_MEDIA
        }

        if (svcJoined.contains("mesh") || svcJoined.contains("deco") ||
            svcJoined.contains("orbi") || svcJoined.contains("velop") ||
            svcJoined.contains("zenwifi") || svcJoined.contains("aimesh") ||
            svcJoined.contains("eero") || svcJoined.contains("nest wifi") ||
            svcJoined.contains("halo") || svcJoined.contains("tenda nova") ||
            svcJoined.contains("ew12") || svcJoined.contains("h196a") ||
            svcJoined.contains("h3601p") || svcJoined.contains("satellite") ||
            svcJoined.contains("repeater") || svcJoined.contains("extender")
        ) {
            return DeviceCategory.MESH_NODE
        }

        if (svcJoined.contains("unifi") || svcJoined.contains("omada") ||
            svcJoined.contains("ruijie") || svcJoined.contains("reyee") ||
            svcJoined.contains("aruba") || svcJoined.contains("switch") ||
            svcJoined.contains("access point")
        ) {
            return DeviceCategory.SWITCH_AP
        }

        if (9100 in openPorts || 631 in openPorts || 515 in openPorts ||
            svcJoined.contains("printer") || svcJoined.contains("ipp") ||
            svcJoined.contains("laserjet") || svcJoined.contains("officejet") ||
            svcJoined.contains("epson") || svcJoined.contains("canon") || svcJoined.contains("brother")
        ) {
            return DeviceCategory.PRINTER
        }

        if (svcJoined.contains("iphone") || svcJoined.contains("ipad") ||
            svcJoined.contains("android") || svcJoined.contains("galaxy") ||
            svcJoined.contains("xiaomi") || svcJoined.contains("redmi")
        ) {
            return DeviceCategory.MOBILE
        }

        if (3389 in openPorts || 445 in openPorts || 135 in openPorts || 139 in openPorts ||
            svcJoined.contains("macbook") || svcJoined.contains("imac") ||
            svcJoined.contains("desktop-") || svcJoined.contains("laptop-") ||
            svcJoined.contains("workstation")
        ) {
            if (5000 in openPorts || 5001 in openPorts || 8006 in openPorts || 9090 in openPorts ||
                svcJoined.contains("synology") || svcJoined.contains("qnap") || svcJoined.contains("proxmox")
            ) {
                return DeviceCategory.SERVER_NAS
            }
            return DeviceCategory.PC_WORKSTATION
        }

        if (3306 in openPorts || 5432 in openPorts || 6379 in openPorts ||
            8006 in openPorts || 5000 in openPorts || 2049 in openPorts ||
            EXPLICIT_SERVER_KEYWORD_REGEX.containsMatchIn(svcJoined) ||
            SERVER_HOSTNAME_REGEX.containsMatchIn(hostname)
        ) {
            return DeviceCategory.SERVER_NAS
        }

        if (161 in openPorts && (22 in openPorts || 23 in openPorts || 80 in openPorts)) {
            return if (vendorCategory != DeviceCategory.UNKNOWN) vendorCategory else DeviceCategory.SWITCH_AP
        }

        return vendorCategory
    }

    fun allVendors(): List<Pair<String, String>> =
        ouiMap.entries.map { it.key to "${it.value.first} (${it.value.second.labelVi})" }
            .sortedBy { it.second }
}
