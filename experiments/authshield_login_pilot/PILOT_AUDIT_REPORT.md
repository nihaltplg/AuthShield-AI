# AuthShield AI – Pilot Sonrası Teknik Denetim

**Kapsam:** `experiments/authshield_login_pilot/` altındaki runner, protokol, README, üç CSV, kalite raporu ve örnek kayıtlar; ayrıca `app/ai/features.py`, `app/ai/synthetic_data.py`, `app/ai/train.py` ve `app/models.py` ile karşılaştırma.

**Sınırlar:** Mevcut pilot dosyaları, ana uygulama ve model değiştirilmedi. Yeni pilot olayı üretilmedi ve eğitim başlatılmadı. Özellik doğrulaması için mevcut CSV’deki 13 kayıt geçici bellek içi SQLite’a yeniden kuruldu; yeni olay veya kalıcı dosya oluşturulmadı.

## 1. Denetim özeti

- Ham olay, deney defteri ve özellik CSV’lerinde 13’er satır var; `event_id` kümeleri birebir aynı ve tüm kimlikler benzersiz.
- 3 normal olay ve 10 brute-force olayı protokoldeki etiket/etiket kaynağıyla eşleşiyor.
- Normal grubundaki tek başarısız giriş `label=normal` olarak kalmış.
- Tüm 13 özellik satırı mevcut `app.ai.features.features_for_login_event()` fonksiyonuyla yeniden hesaplandı; 24 özellikte sayısal uyuşmazlık yok.
- **Senaryo karışması mevcut:** brute-force olayları aynı uygulama, IP ve kullanıcı kapsamındaki önceki normal olayları 30/300 saniyelik pencerelerde görüyor. Özellik çıkarıcısı `scenario_id` veya `experiment_session_id` filtrelemiyor.
- Tüm olaylar 0,75 saniyeden kısa aralıkta. Her olay için 30 ve 300 saniyelik pencerelerin olay sayıları aynı; pilot zaman penceresi çeşitliliğini test etmiyor.
- `quality_report.json` içindeki `feature_recomputation_matches_database: true` değeri runner’da sabit atanıyor. Bu rapor alanı kendi başına yeniden hesaplama kanıtı değil. Bu denetimde gerçekleştirilen bağımsız yeniden hesaplama ise eşleşmeyi doğruladı.
- Veri pilot hattını ve etiket protokolünü sınamak için yararlı; model eğitimi veya genelleme değerlendirmesi için yeterli değil.

## 2. Veri bütünlüğü

### Dosyalar arası eşleşme

| Dosya | Satır | Sonuç |
|---|---:|---|
| `experiment_ledger.csv` | 13 | Ham ve özellik CSV’leriyle 13/13 `event_id` eşleşmesi |
| `raw_login_events.csv` | 13 | İzole AuthShield DB’sinden dışa aktarılan olaylar |
| `model_features.csv` | 13 | Aynı 13 olaya bağlı, tam 24 özellik |

Kayıtlarda tek `application_id` (`1`), tek gözlenen IP (`127.0.0.1`), tek kullanıcı adı (`pilot-demo-user`) ve tek `experiment_session_id` (`pilot-session-001`) bulunuyor. Kaynak CSV’deki `success` değerleri boolean metni olarak (`True`/`False`) yazılmış; özellik CSV’sinde ham sonuç kolonu yok, hedef `label` ve deney metadata’sı bulunuyor. Parola/API anahtarı alanı veya değeri çıktı kolonlarında yok.

### 13 olayın tamamı

Tabloda kısalık için her satırdaki olay kimliğinin ilk 8 karakteri gösterilmiştir. `IP fail/success`, `user fail/success` sayıları bu veri setinde aynı; çünkü IP ve kullanıcı her satırda tek ve sabit değer. `30s` ve `300s` sayıları bütün olaylarda eşit.

| # | `event_id` öneki | Senaryo | Giriş sonucu | Etiket | Pencere içi fail/success |
|---:|---|---|---|---|---:|
| 1 | `7bf7f294` | Normal | Başarılı | normal | 0 / 1 |
| 2 | `e27d448d` | Normal | Başarısız | normal | 1 / 1 |
| 3 | `b4001b82` | Normal | Başarılı | normal | 1 / 2 |
| 4 | `a6b18bde` | Brute force | Başarısız | brute_force | 2 / 2 |
| 5 | `fc37243d` | Brute force | Başarısız | brute_force | 3 / 2 |
| 6 | `db11d559` | Brute force | Başarısız | brute_force | 4 / 2 |
| 7 | `637ba83e` | Brute force | Başarısız | brute_force | 5 / 2 |
| 8 | `e20131fd` | Brute force | Başarısız | brute_force | 6 / 2 |
| 9 | `f6e80b9d` | Brute force | Başarısız | brute_force | 7 / 2 |
| 10 | `c4b72458` | Brute force | Başarısız | brute_force | 8 / 2 |
| 11 | `c879e45a` | Brute force | Başarısız | brute_force | 9 / 2 |
| 12 | `59398122` | Brute force | Başarısız | brute_force | 10 / 2 |
| 13 | `cde023a2` | Brute force | Başarısız | brute_force | 11 / 2 |

Her satırın `label_source` değeri senaryo protokolüne uygun: normal için `controlled_protocol_normal_user`, saldırı için `controlled_protocol_brute_force_single_source`. Normal başarısız olayın etiketini başarı alanından türetmeyen tasarım doğru uygulanmış.

### Özellik doğrulaması

`features.py` olayları aynı uygulama ve IP/kullanıcı kapsamına göre filtreliyor; pencereyi olayın zamanında bitiriyor ve `id <= target.id` koşuluyla hedef olaydan sonrasını dışarıda bırakıyor. CSV’deki ham olaylar geçici SQLite’a yeniden kuruldu ve güncel fonksiyon her olay için çağrıldı. 13 × 24 değer karşılaştırmasında uyuşmazlık çıkmadı.

Bu, mevcut CSV’lerdeki özellik değerlerinin kaynak fonksiyonun mevcut davranışına uyduğunu doğrular. Fakat runner’ın son sürümünde kalite raporundaki `feature_recomputation_matches_database` alanı sabit `True` atanıyor; bu alan gelecekte kendi başına çalıştırılan bir doğrulama değil. Ayrıca `PROTOCOL.md` özelliklerin her olaydan sonra çıkarıldığını söylüyor, mevcut runner ise olay toplama bittikten sonra DB’yi tek sefer okuyup özellikleri çıkarıyor. Mevcut sonuçlar her iki yöntemle aynı olabilir; belge akışı kodla güncel değil.

## 3. Senaryo karışması ve veri sızıntısı riski

Özellik fonksiyonunun kapsamı `application_id`, IP veya kullanıcı adı, zaman penceresi ve hedef olay sırasıdır. `scenario_id`, `scenario_type`, `experiment_session_id` gibi CSV metadata’sı veritabanı `LoginEvent` modelinin alanı değil ve özellik sorgusunda kullanılmıyor.

Bu pilotta normal ve brute-force olayları aynı uygulama/IP/kullanıcı altında, 300 saniyeden çok daha kısa sürede arka arkaya çalıştırılmış. Bu nedenle:

- İlk brute-force olayının `ip_30_failed_login_count` değeri **2**: normal senaryodaki bir başarısızlık ve bu brute-force olayı.
- Aynı olayın `ip_30_success_count` değeri **2**: önceki normal senaryodaki iki başarılı giriş.
- Aynı etkiler `user_30_*`, `ip_300_*` ve `user_300_*` alanlarında da var.
- Son brute-force olayında pencere `11 başarısız + 2 başarılı` sayıyor; 11 başarısızın biri normal kullanıcı senaryosundan geliyor.
- Hiçbir normal olay gelecekte gerçekleşen brute-force olayını içermiyor; olay zamanları sıralı ve fonksiyon gelecekteki zaman/ID’leri dışarıda bırakıyor. Bu yönlü koruma doğru çalışmış.

Dolayısıyla etiket protokolü doğru olsa da brute-force özellik vektörleri yalnızca brute-force senaryosunu temsil etmiyor. Bu bir **özellik bağlamı karışmasıdır**. Özellikle normal başarısızlığın brute-force grubunda sayılması mevcut 24 özellik tasarımının zaman/kapsam mantığından kaynaklanıyor; bu denetimde özellik mantığı değiştirilmedi.

Farklı deney oturumlarının birbirini etkilemesi de mümkündür: aynı uygulama, aynı IP veya kullanıcı ve 300 saniye içindeki olaylar birlikte sayılır. Mevcut pilotta iki `scenario_id` olmasına rağmen yalnızca bir `experiment_session_id` var; bağımsız oturum testi yapılmamış. Gelecek deneylerde aynı uygulama kimliği tekrar kullanılırsa, yalnız yeni `experiment_session_id` yazmak özellikleri yalıtmaz.

Eğitim/test sızıntısı açısından 13 satır bağımsız örnekler değildir. Bunlar aynı kısa dizinin kümülatif anlık görüntüleridir; son satırın sayımları önceki satırların çoğunu içerir. Satır bazlı rastgele bölme, neredeyse aynı oturumun özelliklerini hem eğitim hem testte bulundurur. Mevcut `train.py` sentetik veri akışını kullanır; pilot CSV’lerine göre bölme yapmıyor. Pilot için eğitim/test kümesi hiç oluşturulmamış.

## 4. Pilot sınırlamaları

- **Örneklem:** 13 olay; 3 normal, 10 saldırı. Bu, veri toplama boru hattı testi için yeterli bir küçük pilot; model performansı için değil.
- **Kaynak IP:** tek IP `127.0.0.1`. IP davranış çeşitliliği veya kaynaklar arası farklılık ölçülemez.
- **Loopback:** laboratuvar dışı ağ topolojisi, NAT, farklı istemci ağları veya gerçek uzak istemci davranışı temsil edilmiyor.
- **Kullanıcı:** tek kullanıcı adı. Normal davranışlar arası çeşitlilik ve kullanıcı kapsamının gerçekçi dağılımı yok.
- **Uygulama:** tek uygulama. Tenant/uygulama çeşitliliği test edilmedi.
- **Zaman:** tüm olaylar 0,75 saniyeden kısa aralıkta. 30 ve 300 saniye pencereleri her satırda aynı kayıtları içeriyor; gecikmeli, seyrek veya pencere sınırına yakın olay yok.
- **Senaryo:** yalnız normal ve tek kaynaklı brute-force denenmiş. Password spraying ve distributed brute force yok.
- **Bağımsız oturum:** tek oturum kimliği; oturumlar arası genelleme test edilemiyor.
- **Etiket:** kontrollü protokole dayalı olması iyi; gerçek uygulama etiketleri veya bağımsız gözden geçirme yok.
- **Model verisi:** train/validation/test bölmesi, algoritma karşılaştırması ve model eğitimi yapılmamış.

## 5. Sonraki deney planı

Her bağımsız çalıştırmaya ayrı `experiment_session_id` ve `scenario_id` verilmeli. Oturumlar uygulama kapsamı içinde yalıtılmalı: en güvenilir plan, her session için ayrı AuthShield `Application` kaydı kullanmak; özellik çıkarıcısı zaten `application_id` ile sınırlandırıyor. Alternatif olarak her session ayrı geçici DB’de toplanabilir ve dışa aktarımda kaynak DB/session kimliği korunabilir. Yalnız metadata ID’sini değiştirmek yalıtım sağlamaz.

| Senaryo | Kullanıcı çeşitliliği | Kaynak/IP | Zaman çeşitliliği | Uygulama/oturum |
|---|---|---|---|---|
| Normal kullanıcı | Birden çok sentetik demo hesabı; başarı, tekil yanlış parola, yeniden giriş ve farklı kullanıcı ritimleri | Her oturumda gözlenen gerçek laboratuvar istemci adresi; aynı/daha sonra ayrı istemciler | 30 sn altı, 30–300 sn ve 300 sn üstü aralıklar; seyrek doğal oturumlar | Her bağımsız session’a ayrı app kapsamı; normal içindeki başarısızlıklar `normal` |
| Tek kaynak brute force | Bir hedef kullanıcı; ayrıca farklı session’larda farklı sentetik hedef kullanıcılar | Her session’da bir gerçek gözlenen istemci IP’si | Kontrollü hız profilleri; 30 sn içi, pencere sınırına yakın ve 300 sn’ye yayılan denemeler | Her attack session ayrı application/session; yalnız bu oturumun olayları özellik bağlamına girsin |
| Password spraying | Aynı session içinde çok sayıda sentetik kullanıcı; kullanıcı başına az ve önceden belirlenmiş deneme | Tek gözlenen gerçek kaynak IP | Hesaplar arasında zamanlanmış denemeler; 30/300 saniye sınırlarını çeşitlendirme | Bağımsız session ve uygulama; kullanıcı adları yalnız sentetik hesaplar |
| Distributed brute force | Bir hedef sentetik kullanıcı; session’lar arasında farklı hedefler | **Sahte IP değil:** izole laboratuvar ağında ayrı fiziksel/VM/container istemcileri ve gerçek bağlantı adresleri | Aynı hedefe eşzamanlı ve aralıklı denemeler; 30/300 pencere varyasyonu | Her session için ayrı uygulama kapsamı; tüm kaynak istemciler aynı izole AuthShield’a bağlanır |

Mevcut demo `require_local_client` ile yalnız loopback istemcilerini kabul ediyor. Farklı ağ namespace’lerinden gelen gerçek istemciler loopback sayılmayabilir ve demo tarafından reddedilir. Distributed senaryo için ana projeyi değiştirmeden önce ayrı deney kopyası/lab istemci servisi tasarlanmalı; bu servis yalnız izole özel laboratuvar ağından erişim kabul etmeli, IP’yi gerçek soket bağlantısından almalı ve forwarded header ya da kullanıcı girdisiyle IP belirlememeli. Mevcut demo ile tek IP senaryolarına devam etmek mümkün; çok IP senaryosu mevcut kısıtla henüz uygulanabilir değil.

Oturumlar aynı application/user/IP üzerinde tutulacaksa 300 saniyelik pencerelerin birbirine bulaşmaması için en az 300 saniyelik olay zamanı boşluğu gerekir; ancak daha güvenli ve yeniden üretilebilir sınır ayrı `application_id`/DB’dir. Split işlemi olay satırlarında değil bağımsız `experiment_session_id` gruplarında yapılmalı. Bir oturumun hiçbir satırı birden fazla split’e girmemeli.

Gerçek uygulama trafiği ve kontrollü laboratuvar verisi ayrı raporlanmalı. Gerçek uygulamada senaryo ground truth’u yoksa `label=unknown` olmalı; `success=False` saldırı etiketi sayılmamalı.

## 6. Model eğitimine geçiş koşulları

13 olaydan öğrenilen bir model anlamlı olmaz. Ayrıca aynı oturumdaki olaylar bağımlı olduğundan ham satır sayısı bağımsız örnek sayısı değildir. Sabit ve evrensel bir minimum yoktur; aşağıdaki eşikler önerilen proje kapılarıdır, performans garantisi değildir.

### Önce veri toplama yeterliliği

- Her senaryo türü için çok sayıda bağımsız oturum: keşif aşaması için **en az 50 session/senaryo**; model karşılaştırması için hedef **100+ bağımsız session/senaryo**.
- Normal ve saldırı sınıflarında birden fazla kullanıcı/istemci/uygulama ve zaman profili; tek bir session’ın çok sayıda ardışık satırı bağımsız oturumun yerine geçmez.
- Her session’da yeterli olay sayısı, ancak sabit saldırı sayımlarını kopyalayan tek tip tekrarlar olmamalı. Örnek olay sayısı ve süre dağılımları raporlanmalı.
- Brute-force alt türlerinin her biri bağımsız tutulmalı; sonuçlar hem ikili sınıf (`normal`/`brute_force`) hem senaryo türü bazında değerlendirilmelidir.
- Kontrollü etiketlerin protokol ve `label_source` ile izlenmesi; normal başarısız olayların normal kalması.
- Özellik ve etiket QC’si her veri sürümünde otomatik tekrar çalışmalı; kalite raporu sabit başarı değeri değil, gerçek kontrol sonucu üretmeli.

### Bölme ve karşılaştırma

- Session bazlı train/validation/test; test session’ları eğitim ve model seçimi sırasında kullanılmamalı.
- Mümkünse daha sonraki tarihlerden bağımsız test holdout’u ve görülmemiş kullanıcı/istemci kombinasyonları.
- Her senaryo için testte yaklaşık **30 veya daha fazla bağımsız session** hedefi, alt tür bazlı oranları okumayı kolaylaştırır. Bu hedef, 30 satır değil 30 ayrı session demektir.
- Model karşılaştırmasında aynı split, özellik şeması ve etiketler; sınıf oranları, confusion matrix, precision/recall/F1, false positive rate ve PR-AUC raporlanmalı. Accuracy tek başına yeterli değil.
- Kontrollü lab ve gerçek uygulama sonuçları ayrı tutulmalı; gerçek uygulama etiketleri yeterli değilse denetimli eğitime katılmamalı.

100 session/senaryo hedefi bile 70/15/15 bölmede testte yaklaşık 15 session bırakır; alt tür bazında güvenilir ölçüm için yetersiz olabilir. Test başına 30 bağımsız session hedefleniyorsa daha fazla toplam oturum gerekir. Bu nedenle veri miktarı, bağımsız oturum sayısı ve alt tür dağılımı birlikte takip edilmeli.

Mevcut model artifact loader’ı yalnız uyumlu Random Forest’ı kabul ediyor ve şema sürümü 2/24 özellik adını doğruluyor. Bu denetimde eğitim başlatılmadı. Yeni verinin mevcut canlı modele alınması ancak split/etiket QC’si, ayrı holdout değerlendirmesi, veri köken raporu ve mevcut artifact uyumluluk planı onaylandıktan sonra düşünülmeli.

## 7. Tespit edilen sorunlar ve aksiyon sırası

1. **Özellik bağlamı karışması:** normal ve brute-force dizileri aynı uygulama/IP/kullanıcı ve zaman pencerelerinde. Mevcut özellik hesabı senaryo sınırı tanımıyor. Sonraki toplamadan önce session/app yalıtımı tasarlanmalı; özellik mantığı bu denetimde değiştirilmedi.
2. **QC raporu doğrulama alanı sabit:** runner `feature_recomputation_matches_database` alanına koşulsuz `True` yazıyor. Bu alanın gerçek bağımsız karşılaştırma sonucu olması gerekir. Bu raporda bağımsız yeniden hesaplamayı ayrıca yaptım ve eşleşme buldum.
3. **Protokol dokümanı kodla uyumsuz:** özelliklerin olay başına hemen hesaplandığını söylüyor; mevcut runner tüm olayları sonra DB’den alıp hesaplıyor.
4. **Tek session ve kimlikler:** 13 olayın tamamı aynı session, app, IP ve username’de; satırları bağımsız kabul etmek veya rastgele satır bölmek sızıntı doğurur.
5. **Zaman penceresi çeşitliliği yok:** 30/300 saniyelik sayımlar aynı; dağıtılmış ve yavaş davranış sınanmamış.
6. **Dağıtık kaynak planı mevcut demo sınırına takılır:** loopback-only demo çoklu uzak istemciyi kabul etmiyor; ayrı izole deney servisi/topolojisi tasarlanmalı.

**Denetim sonucu:** Etiketlerin protokol eşleşmesi ve 24 özellik değerleri doğrulandı. Pilotun veri bütünlüğü iyi; ancak brute-force satırlarında normal geçmiş olayların sayılması nedeniyle senaryo kapsamı karışmış ve tüm örnekler tek session’a bağımlı. Eğitim için veri yeterli değil.
