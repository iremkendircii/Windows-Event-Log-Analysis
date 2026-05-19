# Windows-Event-Log-Analysis: Authentication & Process Auditing

Bu depo, Windows işletim sistemlerindeki güvenlik olay günlüklerinin (**Event Logs**) mimarisini, kimlik doğrulama mekanizmalarını ve süreç takibini analiz etmek; kaba kuvvet (Brute-Force) ile yatay hareket (Lateral Movement) izlerini saptamak amacıyla oluşturulmuş bir **SOC / Blue Team** başvuru dökümanıdır.

---

## 🏛️ 1. Windows Olay Günlüğü Mimarisi ve Kritik Kanallar

Windows, sistemde meydana gelen tüm majör olayları ikili (**binary**) formatta (`.evtx`) saklar. Tehdit avcılığı (Threat Hunting) ve adli bilişim (Forensics) süreçlerinde ilk incelenen üç ana kanal şunlardır:

* **`Security.evtx` (Güvenlik Günlüğü):** Kimlik doğrulama, yetki yükseltme, nesne erişimleri ve güvenlik politikası değişikliklerini kaydeder. Saldırgan izlerini tespit etmek için en kritik kanaldır. *Yalnızca Administrator yetkisiyle okunabilir.*
* **`System.evtx` (Sistem Günlüğü):** Sürücü yükleme hataları, donanım arızaları, Windows servislerinin (Service Control Manager) durumu ve sistem çökmelerini barındırır.
* **`Application.evtx` (Uygulama Günlüğü):** İşletim sistemi üzerinde koşan 3. parti yazılımların ve yerel uygulamaların (SQL, Antivirüs vb.) ürettiği spesifik hata ve durum kodlarını içerir.

---

## 🔍 2. Kimlik Doğrulama Analizi: Event ID 4624 vs 4625

Siber saldırılarda ilk aşama genellikle sızma ve yetkisiz erişim denemeleridir. Güvenlik analizinde **Event ID 4624** (Başarılı Giriş) ve **Event ID 4625** (Başarısız Giriş) günlüklerinin yapısal analizi hayati önem taşır.

### 🟢 Event ID 4624 — Başarılı Oturum Açma (Successful Logon)
Bir kullanıcının kimlik bilgilerinin sistem veya Active Directory tarafından başarıyla doğrulandığını gösterir.

* **Kritik Alan — Logon Type (Oturum Açma Tipi):**
    * **`Logon Type 2` (Interactive):** Kullanıcının cihazın başında fiziksel olarak klavye ve ekran kullanarak (yerel konsol) oturum açmasıdır.
    * **`Logon Type 3` (Network):** Ağ paylaşımlarına (SMB), paylaşılan klasörlere veya IIS web servislerine yapılan bağlantılardır. *(Not: Standart RDP bağlantısı Tip 3 değildir).*
    * **`Logon Type 10` (RemoteInteractive):** **Remote Desktop Protocol (RDP)** veya Terminal Services kullanılarak uzaktan grafik arayüz ile yapılan bağlantılardır. Dışarıdan gelen sızmaları tespit etmek için önceliklidir.

### 🔴 Event ID 4625 — Başarısız Oturum Açma (Failed Logon)
Kimlik doğrulama girişiminin başarısızlıkla sonuçlandığını belirtir. Potansiyel saldırıların en net erken uyarı mekanizmasıdır.

* **Kritik Alan — Failure Information & Status Codes:**
    * `0xC000006A`: Girilen şifre yanlış. (Kaba kuvvet / Brute-Force belirtisi)
    * `0xC0000072`: Hesap şu anda devre dışı bırakılmış.
    * `0xC0000234`: Çok sayıda yanlış deneme nedeniyle hesap kilitlenmiş (Account Locked Out).
* **Kritik Alan — Source Network Address:** Giriş denemesinin yapıldığı saldırgan cihazına ait **Kaynak IP Adresini** doğrudan verir.

---

## 📊 3. Yapısal Karşılaştırma Matrisi

| Güvenlik Özniteliği | Event ID 4624 (Başarılı) | Event ID 4625 (Başarısız) |
| :--- | :--- | :--- |
| **Operasyonel Odak** | Erişim kazanan aktörü ve içerideki yatay hareket metodunu saptamak. | Saldırı kaynağını (IP) ve hedeflenen kullanıcı adını tespit etmek. |
| **Logon Type Analizi** | **Mevcut.** Saldırganın ağda nasıl ilerlediğini (Lateral Movement) gösterir. | **Mevcut.** Heddeflenen servisin türünü (RDP veya SMB) gösterir. |
| **Hata Kodları (Status)** | Bulunmaz. | **Mevcut.** Başarısızlık nedenini spesifik hex kodlarıyla açıklar. |
| **SOC Analisti Aksiyonu** | Hesabın yetki seviyesi ve yaptığı işlemler (**4688**) geriye dönük izlenir. | Tehdit üreten **Source IP**, Güvenlik Duvarı (Firewall) üzerinden izole edilir. |

---

## 🛠️ 4. Süreç İzleme ve Tehdit Avcılığı: Event ID 4688

Sistemde herhangi bir uygulama veya komut satırı aracı (Örn: `cmd.exe`, `powershell.exe`) çalıştırıldığında **Event ID 4688 (A New Process Has Been Created)** günlüğü tetiklenir.

* **Gelişmiş Denetim (Command-Line Auditing):** Group Policy (Grup Politikası) üzerinden *"Include command line in process creation events"* aktif edildiğinde, sadece programın çalıştığı değil, hangi parametrelerle çalıştırıldığı da loglanır.
* **Örnek Analiz:** Bir saldırganın başarılı giriş (4624) yaptıktan hemen sonra sistemde keşif yapmak amacıyla çalıştırdığı şu tarz komutlar bu log ile yakalanır:
    ```bash
    powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -File exploit.ps1
    whoami /all
    net localgroup administrators
    ```

---

## 🎯 5. Uygulama ve Laboratuvar Pratikleri (TryHackMe)

**TryHackMe (THM) - Windows Event Logs** odası kapsamında, Windows Olay Görüntüleyicisi (**Event Viewer**) üzerinde gelişmiş filtreleme yetenekleri uygulanmıştır.

### Gelişmiş XML Filtreleme Sorgusu
Binlerce log arasında kaybolmamak ve sadece **Uzaktan Masaüstü (RDP - Logon Type 10)** ile yapılan başarılı girişleri listelemek için Event Viewer `Filter Current Log -> XML` sekmesinde kullanılan özel sorgu:

```xml
<QueryList>
  <Query Id="0" Path="Security">
    <Select Path="Security">
      *[System[(EventID=4624)]] and *[EventData[Data[@Name='LogonType']=10]]
    </Select>
  </Query>
</QueryList>
