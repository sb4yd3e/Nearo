# Nearo

Nearo คือแอปส่งไฟล์แบบ peer-to-peer สำหรับ macOS, Windows, iOS และ Android ออกแบบให้ส่งตรงระหว่างอุปกรณ์ รวดเร็ว น้ำหนักเบา ปลอดภัย และใช้งานได้โดยไม่ต้องอัปโหลดไฟล์ขึ้นเซิร์ฟเวอร์

> สถานะปัจจุบัน: macOS และ Windows รัน transfer engine จริงแล้ว (จับคู่ด้วย QR/ลิงก์, mDNS, QUIC แบบ pin certificate, ตรวจ SHA-256 ก่อนบันทึก) ส่วน Android/iOS ยังปิดการส่งไฟล์ไว้จนกว่า mobile shell จะเสร็จ ยังไม่ได้ทดสอบข้ามเครื่องจริงและยังไม่มี code signing/notarization ดูรายการที่ยังต้องทำใน [Production readiness](docs/PRODUCTION_READINESS.md)

## แนวคิดหลัก

- **Native-first:** ตัวแอปหลักติดตั้งลงเครื่อง เพื่อเข้าถึง mDNS, QUIC, file system, keychain และ background transfer ได้อย่างถูกต้อง
- **Direct-first:** เลือกเส้นทาง LAN หรือ peer-to-peer ที่เร็วที่สุดก่อน และใช้ relay เฉพาะเมื่อผู้ใช้อนุญาต
- **No file server:** ไฟล์ไม่ถูกพักไว้บนเซิร์ฟเวอร์ ส่วน rendezvous/STUN เป็นเพียงตัวช่วยจับคู่เมื่อเชื่อมต่อข้ามเครือข่าย
- **Authenticated pairing:** จับคู่ด้วย QR, payload หรือลิงก์อายุสั้น พร้อมตรวจ identity และ certificate fingerprint
- **Verified delivery:** ตรวจ SHA-256 ทั้งไฟล์และ BLAKE3 ราย chunk ก่อนยืนยันว่าได้รับสำเร็จ

## สถาปัตยกรรม

```text
Web UI shell
     │
Native bridge (typed state + commands)
     │
Rust protocol / transfer state / route planner
     │
LAN QUIC ─ P2P Wi-Fi ─ ICE/WebRTC ─ optional relay
```

แอปจริงจะใช้ Tauri 2 สำหรับ macOS/Windows และ native Swift/Kotlin shell สำหรับ iOS/Android โดยใช้ Rust protocol และ networking core ร่วมกัน

## สิ่งที่มีแล้ว

- Manifest และ control messages ที่กำหนดเวอร์ชัน
- Streaming SHA-256 ทั้งไฟล์และ BLAKE3 ราย chunk
- ตรวจ path traversal, frame size และ pairing payload expiry
- Transfer state machine ที่ห้าม complete ก่อน checksum ผ่าน
- Route planner และ direct-first relay fallback
- mDNS discovery wrapper
- Certificate-pinned QUIC และ framed control/chunk transport
- Persistent Ed25519 device identity พร้อม signed pairing bundle และ signed transfer manifest
- Disk-backed receiver: `.part`, committed-chunk bitmap ที่ resume ได้ และ atomic rename หลัง SHA-256 ตรง
- Transfer session ส่ง/รับ chunk จริงบน QUIC พร้อม resume (ทดสอบ end-to-end บน loopback)
- Desktop runtime จริง: persistent device + QUIC identity, trusted-peer store, pairing window ใช้ได้ครั้งเดียว, mDNS presence, ถามก่อนรับ, ยกเลิกได้
- Tauri command + `nearo://state` event ต่อกับ runtime นั้น พร้อม native file picker
- ยกเลิกการจับคู่ได้ พร้อมรหัสยืนยันอุปกรณ์ที่ตรงกันทั้งสองเครื่อง
- ยกเลิกกลางคันแล้วส่งใหม่ resume ต่อจากเดิม, ตรวจพื้นที่ว่างก่อนรับ, ไฟล์ชื่อซ้ำไม่ทับของเดิม
- Typed Rust bridge contract สำหรับ platform shell
- UI ส่ง/รับแบบ flat minimal รองรับ QR scanner และ manual pairing
- UI fail closed: ไม่มีอุปกรณ์, token, progress, speed หรือผลสำเร็จจำลอง
- CSP, same-origin service worker, bounded state validation และ opaque file handles

## Hybrid transport

ลำดับเส้นทางเริ่มต้น:

1. LAN QUIC ผ่าน mDNS
2. Peer-to-peer Wi-Fi ของแต่ละแพลตฟอร์ม
3. Direct IPv6 หรือ UDP hole punching
4. WebRTC DataChannel สำหรับ compatibility fallback
5. Relay ที่เข้ารหัสแบบ end-to-end เมื่อ direct path ใช้งานไม่ได้และผู้ใช้อนุญาต

การทำงานแบบไม่พึ่งเซิร์ฟเวอร์ทำได้เต็มรูปแบบเมื่ออยู่ใน LAN เดียวกัน หรือแลก pairing payload ผ่าน QR/ช่องทางภายนอก ส่วนการเชื่อมต่อข้ามอินเทอร์เน็ตทุกสภาพ NAT ไม่สามารถรับประกันได้หากไม่มี rendezvous, STUN หรือ relay

## File integrity

1. ฝั่งส่งอ่านไฟล์แบบ streaming และสร้าง authenticated manifest
2. SHA-256 ใช้ยืนยันไฟล์ทั้งไฟล์
3. BLAKE3 ใช้ตรวจแต่ละ chunk และส่งซ้ำเฉพาะส่วนที่เสียหาย
4. ฝั่งรับเขียนลงไฟล์ `.part` ภายในพื้นที่ของแอป
5. เปลี่ยนเป็นชื่อปลายทางแบบ atomic เฉพาะเมื่อ SHA-256 ตรงกัน

ไม่ใช้ MD5 เพราะไม่เหมาะกับ integrity check ที่เกี่ยวข้องกับความปลอดภัย

## โครงสร้างโปรเจกต์

```text
.
├── index.html                 # Native-shell UI
├── app.js                     # Native bridge consumer และ UI state
├── styles.css                 # Flat minimal interface
├── sw.js                      # Same-origin UI asset cache
├── package.json               # UI build และ Tauri CLI
├── src-tauri/                 # macOS, Windows และ Android app shell
├── ARCHITECTURE.md            # Product และ technical architecture
├── docs/
│   ├── HYBRID_TRANSPORT_PLAN.md
│   ├── NATIVE_BRIDGE.md
│   └── PRODUCTION_READINESS.md
└── native/
    └── crates/
        ├── nearo-bridge/      # Typed platform bridge contract
        ├── nearo-core/        # Route planner และ transfer state
        ├── nearo-protocol/    # Manifest, checksum, pairing และ wire format
        └── nearo-transport/   # Discovery, QUIC, framing และ orchestration
```

## ตรวจ UI shell

ต้องการ Python 3 หรือ static file server ที่เทียบเท่า:

```bash
python3 -m http.server 4173
```

จากนั้นเปิด `http://127.0.0.1:4173`

การเปิดผ่าน browser ใช้ตรวจ layout และ accessibility เท่านั้น ปุ่มรับส่งไฟล์จะถูกปิดเพราะไม่มี native runtime และหน้าเว็บจะไม่จำลองผลลัพธ์ให้ดูเหมือนทำงานจริง

## ทดสอบ Rust workspace

ต้องการ Rust 1.88 ขึ้นไป:

```bash
cd native
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

ชุดทดสอบครอบคลุม hashing, damaged chunk detection, path validation, wire framing, pairing expiry, route selection, state transitions และ pinned QUIC loopback

## Build alpha packages

```bash
# macOS Apple Silicon (.app + .dmg)
npm ci
npx tauri build --bundles app,dmg

# Android ARM64 debug APK
npx tauri android build --debug --apk --target aarch64 --ci
```

Windows NSIS installer และ macOS Intel build ถูกสร้างบน GitHub Actions เมื่อ push tag ที่ขึ้นต้นด้วย `v` ดู workflow ที่ `.github/workflows/release.yml`

## Native bridge

Platform shell ต้อง inject `window.__NEARO_NATIVE__` ก่อนโหลด `app.js` หรือเปิด Tauri commands ตามชื่อที่กำหนดไว้ UI รับเฉพาะ opaque file IDs และไม่รับ absolute file paths, private keys หรือ file bytes ผ่าน DOM bridge

อ่าน interface, state schema, command mapping และ security requirements ได้ที่ [Native bridge contract](docs/NATIVE_BRIDGE.md)

## การกระจายแอป

- **macOS:** signed และ notarized DMG หรือ Mac App Store
- **Windows:** signed MSI/NSIS หรือ Microsoft Store
- **iOS:** TestFlight และ App Store
- **Android:** Play Internal Testing และ Google Play
- **เว็บไซต์:** landing page และหน้าดาวน์โหลดเท่านั้น
- **Desktop updates:** signed Tauri updater artifacts ผ่าน GitHub Releases หรือ CDN

อย่า deploy static UI แล้วนำเสนอว่าเป็นตัวส่งไฟล์ production เพราะ browser ไม่สามารถให้ native transport และ lifecycle guarantees ที่ Nearo ต้องใช้ได้

## เอกสาร

- [Product & technical architecture](ARCHITECTURE.md)
- [Hybrid transport implementation plan](docs/HYBRID_TRANSPORT_PLAN.md)
- [Native bridge contract](docs/NATIVE_BRIDGE.md)
- [Production readiness and release gates](docs/PRODUCTION_READINESS.md)

## Security

หากพบช่องโหว่ อย่าเผยแพร่ pairing secrets, private keys, certificate material, filenames หรือ IP addresses ใน public issue ควรส่งรายงานผ่านช่องทางส่วนตัวของผู้ดูแลโครงการเมื่อมีการกำหนดช่องทางดังกล่าว
