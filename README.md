# Nearo

UI shell และ Rust networking core สำหรับแอปส่งไฟล์ข้าม macOS, Windows, iOS และ Android แบบ peer-to-peer

## ตรวจ UI shell

```bash
python3 -m http.server 4173
```

จากนั้นเปิด `http://localhost:4173`

หน้า UI ไม่มี mock device, pairing token, transfer progress หรือผลสำเร็จจำลอง การค้นหาอุปกรณ์ เลือกไฟล์ สร้าง SHA-256, QR, ส่งไฟล์ รับไฟล์ และรายงาน progress ต้องมาจาก native runtime เท่านั้น เมื่อเปิดด้วยเว็บเบราว์เซอร์ธรรมดา UI จะปิด action และแจ้งว่าต้องเปิดผ่านแอป Nearo

สัญญาระหว่าง UI กับ desktop/mobile shell อยู่ใน `docs/NATIVE_BRIDGE.md` ส่วนสถาปัตยกรรม production อยู่ใน `ARCHITECTURE.md` และ release gates ที่ยังต้องผ่านอยู่ใน `docs/PRODUCTION_READINESS.md`

## Native hybrid transport foundation

โค้ด networking foundation อยู่ใน `native/` และมี protocol manifest, streaming checksum, transfer state machine, route planner, mDNS discovery, certificate-pinned QUIC, manual pairing payload และ hybrid connector

```bash
cd native
cargo test --workspace
```

ดูแผนดำเนินงานครบทุก transport และทุกแพลตฟอร์มใน `docs/HYBRID_TRANSPORT_PLAN.md`
