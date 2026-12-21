# SwitchBackup Portable

Kurulum gerektirmeyen, tek `.exe` dosyası olarak çalışan ve sıfır iz bırakan (zero-footprint), Windows için geliştirilmiş switch yedekleme ve envanter dokümantasyon aracı.

## Özellikler

- **Tek Dosya Portable Windows EXE:** Harici runtime (Go, .NET, Python vb.) veya kurulum gerekmez; çift tıklayıp çalıştırın, işiniz bitince silin.
- **Sıfır İz & RAM İçi AES-256-GCM Şifreleme:** Girilen kullanıcı adı/şifreler diske, Registry'ye, `%AppData%` veya `%Temp%` klasörlerine kesinlikle yazılmaz. Yalnızca RAM'de tek kullanımlık rastgele anahtarla şifrelenerek tutulur; pencere kapandığında (< 1 sn) bellek sıfırlanır ve süreç sonlanır.
- **Otomatik Protokol & Marka/Model Tespiti:** Yalnızca IP, kullanıcı adı ve şifre girmeniz yeterlidir. Güvenlik duvarı/IPS dostu sıralı tarama (`SSH → HTTPS → HTTP → Telnet`) ile en uygun yöntemi seçer.
- **3 Katmanlı Yedekleme Mimarisi:**
  1. **SSH & Telnet (Otomatik):** Huawei S/CE serisi (VRP V5 & VRP V8 / V600R02x), HPE Comware (5130/5510/5900 vb.), HP ProCurve / ArubaOS-Switch (2530/2540/2930F vb.), ArubaOS-CX (6000/6001/6100/6200/6300), Cisco IOS/Catalyst/CBS, MikroTik, Juniper, Ruijie.
  2. **Otomatik Web API/HTTP:** Aruba Instant On 1930 / 1830 / 1960 (RSA + WCD giriş, `http_download` ve otomatik `logout`), HPE OfficeConnect 1920S, HPE 1910 / 1920.
  3. **RAM İzole Web Yakalayıcı (Fallback):** Profili bulunmayan veya farklı firmware kullanan web-only cihazlarda geçici yerel proxy üzerinden giriş bilgilerini otomatik doldurur ve Export/Backup dosyasını yakalayıp kaydeder.
- **Hızlı Giriş (Duplicate & Toplu IP Ekleme):** Satır çoğaltma ve aralık desteği (`192.168.1.10-20`).
- **Standart Yedek Klasörü & İsimlendirme:** Windows `İndirilenler\Switch Yedek` klasörüne `<SWITCH_ADI>-<GG-AA-YYYY>backup.<uzantı>` formatında kaydeder.
- **Envanter Dokümanı (Excel Tablosu):** `Doküman Çıkart` ile tüm switch'lerden `Model | Hostname | Vlan | Mngm Vlan | IP | Username | Password | Serial Number | MAC Address` tablosunu oluşturur ve tek tıkla Excel'e kopyalamaya hazırlar.

## Derleme (Windows x64)

```powershell
$env:GOOS = "windows"
$env:GOARCH = "amd64"
$env:CGO_ENABLED = "0"
go build -trimpath -ldflags="-H windowsgui" -o SwitchBackup.exe ./cmd/switchbackup
```

## Testler

```powershell
go vet ./...
go test -v ./...
```
