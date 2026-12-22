# AuthShield AI veri seti analizi

## Kapsam ve doğrulanmış sayımlar

İncelenen `raw_login_events.csv`, `model_features.csv` ve `experiment_ledger.csv` dosyalarının her biri başlık dışında **3,500 satır** içeriyor. `event_id` değerleri her dosyada benzersiz ve üç dosyanın kümeleri birebir aynı. Özellik CSV’sinde **24 özellik** ve **84,000 özellik değeri** bulunuyor.

| Senaryo | Olay | Oturum | Etiket |
|---|---:|---:|---|
| normal_user | 2000 | 50 | normal |
| brute_force_single_source | 1000 | 25 | brute_force |
| password_spraying | 500 | 25 | brute_force |
| distributed_brute_force | 0 | 0 | veri yok |

İkili sınıf toplamları: normal **2000**, brute_force **1500**. Sonuçlar: başarılı **1708**, başarısız **1792**. Normal etiketli başarısız olay sayısı **300**; protokol etiketini koruyor. Kalite raporundaki 4.000 hedefe göre 500 distributed olay yok; fiili toplam 3.500.

Kaynak dosyalar değiştirilmedi. İstatistikler mevcut özellik CSV’sinden hesaplandı; `quality_report.json` ve protokol belgeleri kapsam/etiket yorumları için çapraz kontrol edildi. Standart sapma nüfus standart sapmasıdır (`ddof=0`).

## Özellik istatistikleri ve sınıf karşılaştırması

`feature_statistics.csv` her özellik için overall, normal ve brute_force gruplarında min, max, ortalama, nüfus std, medyan, sıfır oranı ve benzersiz değer sayısını verir. Aşağıdaki tablo sınıf ortalaması ve sıfır oranlarını özetler; bunlar betimleyici ölçülerdir, istatistiksel anlamlılık iddiası değildir.

| Özellik | Normal ort. | Saldırı ort. | Normal medyan | Saldırı medyan | Normal sıfır % | Saldırı sıfır % |
|---|---:|---:|---:|---:|---:|---:|
| `ip_30_failed_login_count` | 2.973 | 16.828 | 3.000 | 15.000 | 12.9% | 0.0% |
| `ip_30_success_count` | 17.128 | 0.005 | 17.000 | 0.000 | 0.4% | 99.5% |
| `ip_30_failure_ratio` | 0.145 | 1.000 | 0.148 | 1.000 | 12.9% | 0.0% |
| `ip_30_attempts_per_minute` | 40.200 | 33.667 | 40.000 | 30.000 | 0.0% | 0.0% |
| `ip_30_unique_username_count` | 1.000 | 2.467 | 1.000 | 1.000 | 0.0% | 0.0% |
| `ip_30_unique_ip_count` | 1.000 | 1.000 | 1.000 | 1.000 | 0.0% | 0.0% |
| `ip_300_failed_login_count` | 3.002 | 17.161 | 3.000 | 15.500 | 12.4% | 0.0% |
| `ip_300_success_count` | 17.297 | 0.005 | 17.000 | 0.000 | 0.4% | 99.5% |
| `ip_300_failure_ratio` | 0.145 | 1.000 | 0.148 | 1.000 | 12.4% | 0.0% |
| `ip_300_attempts_per_minute` | 4.060 | 3.433 | 4.000 | 3.100 | 0.0% | 0.0% |
| `ip_300_unique_username_count` | 1.000 | 2.500 | 1.000 | 1.000 | 0.0% | 0.0% |
| `ip_300_unique_ip_count` | 1.000 | 1.000 | 1.000 | 1.000 | 0.0% | 0.0% |
| `user_30_failed_login_count` | 2.973 | 13.895 | 3.000 | 10.000 | 12.9% | 0.0% |
| `user_30_success_count` | 17.128 | 0.005 | 17.000 | 0.000 | 0.4% | 99.5% |
| `user_30_failure_ratio` | 0.145 | 1.000 | 0.148 | 1.000 | 12.9% | 0.0% |
| `user_30_attempts_per_minute` | 40.200 | 27.800 | 40.000 | 20.000 | 0.0% | 0.0% |
| `user_30_unique_username_count` | 1.000 | 1.000 | 1.000 | 1.000 | 0.0% | 0.0% |
| `user_30_unique_ip_count` | 1.000 | 1.000 | 1.000 | 1.000 | 0.0% | 0.0% |
| `user_300_failed_login_count` | 3.002 | 14.161 | 3.000 | 10.500 | 12.4% | 0.0% |
| `user_300_success_count` | 17.297 | 0.005 | 17.000 | 0.000 | 0.4% | 99.5% |
| `user_300_failure_ratio` | 0.145 | 1.000 | 0.148 | 1.000 | 12.4% | 0.0% |
| `user_300_attempts_per_minute` | 4.060 | 2.833 | 4.000 | 2.100 | 0.0% | 0.0% |
| `user_300_unique_username_count` | 1.000 | 1.000 | 1.000 | 1.000 | 0.0% | 0.0% |
| `user_300_unique_ip_count` | 1.000 | 1.000 | 1.000 | 1.000 | 0.0% | 0.0% |

### Okuma ve yorum

En belirgin betimleyici ayrım, başarısız giriş sayıları/oranları ve başarı sayılarında: saldırı sınıfında 30/300 sn pencerelerinde IP fail sayısı ortalama yaklaşık 16.8/17.2, normalde 3.0/3.0; failure ratio ortalaması saldırıda 1.0, normalde yaklaşık 0.145. Başarı sayısı saldırılarda neredeyse daima sıfır, normal akışta ortalama yaklaşık 17.1/17.3. Bu ayrım kontrollü protokolün tasarladığı başarılı normal oturumlar ile başarısız saldırı denemelerini yansıtıyor.
Deney protokolü nedeniyle bazı saldırı oturumlarında az sayıda başarılı giriş var (8 olay); dolayısıyla sınıf etiketi sonuçtan türetilmiyor. Normal oturumlarda 300 başarısız olay olmasına karşın normal etiketi korunmuş. Bu, etiketleme kuralı açısından doğru; modelin sadece başarısızlığı saldırı sayması riskini azaltıyor.
Hız özelliklerinde sınıf farkı daha zayıf ve pencereye bağlı: 30 sn attempts/minute ortalamaları normal 40.2, saldırı 33.7 (IP kapsamı); 300 sn değerleri sırasıyla 4.06 ve 3.43. Bunlar olay pacing’i ve 300 sn pencere dışına düşen duraklamalardan etkileniyor. Kullanıcı kapsamı sayımları brute-force ile spraying protokollerini birleştirdiği için saldırı sınıfı içinde heterojen.
`unique_ip_count` olan dört özellik (`ip_30`, `ip_300`, `user_30`, `user_300`) tüm 3.500 kayıtta tam olarak 1; min=max=mean=median=1, std=0, zero rate=0, unique values=1. Bunun nedeni gözlenen kaynak IP’nin her olayda `127.0.0.1` olmasıdır. Bu özellikler bu veri içinde sınıfları ayırt edemez. Saldırıda çoklu IP davranışı görülmediğinden dağıtık saldırı sinyali ölçülmemiştir.
Sınıflar benzer olan alanlar: unique_ip_count alanlarının tamamı sabit; user-scope unique_username_count da her iki sınıfta 1 (çünkü bu kapsam tek username’e filtreleniyor). Attempts-per-minute değerleri ölçek/pencere dikkate alındığında örtüşür; tek başına güvenilir ayrım sağlamaz. `ip_*_unique_username_count` spraying nedeniyle saldırı ortalamasını artırır (yaklaşık 2.47/2.50), fakat medyan 1 kalır ve saldırı sınıfı birleşik olduğu için bu sinyal protokol alt türüne özgüdür.
Bu satırlar olay başına bağımsız gözlem değildir: her olay, aynı oturumdaki geçmiş olaylardan hesaplanan kümülatif pencere snapshot’ıdır. Aynı oturumun kayıtlarını rastgele satır bazında bölmek ciddi sızıntı ve aşırı iyimser skor doğurabilir. Her oturumun ayrı application_id kullanması özellik geçmişinin oturumlar arasında karışmasını önler; fakat aynı protokol kalıbı, tek demo uygulaması ve aynı loopback kaynağı üzerinden tekrarlandığından oturumlar arası istatistiksel benzerlik sürer.

## Oturumlar ve grup bazlı bölme

Toplam 100 oturum var: 50 normal (40 olay/oturum), 25 single-source brute force (40 olay/oturum), 25 password spraying (20 olay/oturum). Kullanıcı sayısı oturum başına normalde 1, brute force’da 1, spraying’de 10. Ham veri toplamında kullanıcı sayıları sırasıyla 50, 25 ve 250 kullanım/kimlik; 325 benzersiz username. Bütün oturumlarda tek uygulama kaydı ve tek gözlenen IP var.

İstenen 70/15/15 oranı 100 bölünemez oturum üzerinde tam olarak yapılabiliyor. Oturumlar senaryo içinde deterministik SHA-256 sıralamasıyla atanmıştır; atama feature/label sonuçlarına bakmadan, sabit namespace kullanarak tekrar üretilebilir. Dağılım: normal 35/8/7 oturum; single-source brute force 18/4/3; spraying 17/3/5. Bu, toplam 70/15/15 oturumdur. Olay adetleri normal 1.400/320/280, brute-force protokolü 720/120/160, spraying 340/100/60; toplam train 2.460, validation 540, test 500. Yüzde olay bazında tam 70/15/15 değildir; oturum büyüklükleri eşit olmadığından bölme gruplara göre yapılmıştır. Her session_id tek bir bölümdedir.
`split_plan.json` oturumların tamamını, her oturumun olay/kullanıcı/zaman/başarı-başarısızlık özetini ve atamasını içerir. Plan dosyası oluşturulmuştur; veri CSV’leri bölünmemiş, model eğitilmemiştir.

### 100 oturumun özeti

Aşağıdaki tüm zamanlar ham CSV’deki UTC olay timestamp’lerinin ilk ve son değeridir.

| Oturum | Senaryo | Bölüm | Olay | Etiket | Kullanıcı | Başlangıç UTC | Bitiş UTC | Başarı | Başarısız |
|---|---|---|---:|---|---:|---|---|---:|---:|
| session-brute_force_single_source-001 | brute_force_single_source | train | 40 | brute_force | 1 | 2026-12-22T12:46:45.219576Z | 2026-12-22T12:47:19.141547Z | 0 | 40 |
| session-brute_force_single_source-002 | brute_force_single_source | train | 40 | brute_force | 1 | 2026-12-22T12:47:19.717715Z | 2026-12-22T12:47:22.636570Z | 0 | 40 |
| session-brute_force_single_source-003 | brute_force_single_source | train | 40 | brute_force | 1 | 2026-12-22T12:47:23.193154Z | 2026-12-22T12:47:26.182211Z | 1 | 39 |
| session-brute_force_single_source-004 | brute_force_single_source | train | 40 | brute_force | 1 | 2026-12-22T12:47:26.735396Z | 2026-12-22T12:47:29.635212Z | 0 | 40 |
| session-brute_force_single_source-005 | brute_force_single_source | validation | 40 | brute_force | 1 | 2026-12-22T12:47:30.172103Z | 2026-12-22T12:47:33.025326Z | 0 | 40 |
| session-brute_force_single_source-006 | brute_force_single_source | train | 40 | brute_force | 1 | 2026-12-22T12:47:33.569079Z | 2026-12-22T12:47:36.564385Z | 1 | 39 |
| session-brute_force_single_source-007 | brute_force_single_source | test | 40 | brute_force | 1 | 2026-12-22T12:47:37.109104Z | 2026-12-22T12:47:39.878481Z | 0 | 40 |
| session-brute_force_single_source-008 | brute_force_single_source | train | 40 | brute_force | 1 | 2026-12-22T12:47:40.440848Z | 2026-12-22T12:47:43.267804Z | 0 | 40 |
| session-brute_force_single_source-009 | brute_force_single_source | validation | 40 | brute_force | 1 | 2026-12-22T12:47:43.813631Z | 2026-12-22T12:47:46.611793Z | 1 | 39 |
| session-brute_force_single_source-010 | brute_force_single_source | train | 40 | brute_force | 1 | 2026-12-22T12:47:47.170981Z | 2026-12-22T12:47:49.993734Z | 0 | 40 |
| session-brute_force_single_source-011 | brute_force_single_source | test | 40 | brute_force | 1 | 2026-12-22T12:47:50.554334Z | 2026-12-22T12:47:53.478097Z | 0 | 40 |
| session-brute_force_single_source-012 | brute_force_single_source | train | 40 | brute_force | 1 | 2026-12-22T12:47:54.042427Z | 2026-12-22T12:47:57.000468Z | 1 | 39 |
| session-brute_force_single_source-013 | brute_force_single_source | train | 40 | brute_force | 1 | 2026-12-22T12:47:57.562032Z | 2026-12-22T12:48:00.686286Z | 0 | 40 |
| session-brute_force_single_source-014 | brute_force_single_source | train | 40 | brute_force | 1 | 2026-12-22T12:48:01.243058Z | 2026-12-22T12:48:03.952139Z | 0 | 40 |
| session-brute_force_single_source-015 | brute_force_single_source | test | 40 | brute_force | 1 | 2026-12-22T12:48:04.488450Z | 2026-12-22T12:48:07.401090Z | 1 | 39 |
| session-brute_force_single_source-016 | brute_force_single_source | train | 40 | brute_force | 1 | 2026-12-22T12:48:07.961886Z | 2026-12-22T12:48:10.889477Z | 0 | 40 |
| session-brute_force_single_source-017 | brute_force_single_source | train | 40 | brute_force | 1 | 2026-12-22T12:48:11.444378Z | 2026-12-22T12:48:14.163180Z | 0 | 40 |
| session-brute_force_single_source-018 | brute_force_single_source | train | 40 | brute_force | 1 | 2026-12-22T12:48:14.721385Z | 2026-12-22T12:48:17.500529Z | 1 | 39 |
| session-brute_force_single_source-019 | brute_force_single_source | train | 40 | brute_force | 1 | 2026-12-22T12:48:18.060654Z | 2026-12-22T12:48:20.983004Z | 0 | 40 |
| session-brute_force_single_source-020 | brute_force_single_source | train | 40 | brute_force | 1 | 2026-12-22T12:48:21.518269Z | 2026-12-22T12:48:24.421686Z | 0 | 40 |
| session-brute_force_single_source-021 | brute_force_single_source | validation | 40 | brute_force | 1 | 2026-12-22T12:48:24.981335Z | 2026-12-22T12:48:28.031717Z | 1 | 39 |
| session-brute_force_single_source-022 | brute_force_single_source | train | 40 | brute_force | 1 | 2026-12-22T12:48:28.598495Z | 2026-12-22T12:48:31.426716Z | 0 | 40 |
| session-brute_force_single_source-023 | brute_force_single_source | test | 40 | brute_force | 1 | 2026-12-22T12:48:31.988742Z | 2026-12-22T12:48:34.870242Z | 0 | 40 |
| session-brute_force_single_source-024 | brute_force_single_source | train | 40 | brute_force | 1 | 2026-12-22T12:48:35.441863Z | 2026-12-22T12:48:38.277648Z | 1 | 39 |
| session-brute_force_single_source-025 | brute_force_single_source | train | 40 | brute_force | 1 | 2026-12-22T12:48:38.830601Z | 2026-12-22T12:48:41.817873Z | 0 | 40 |
| session-normal_user-001 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:38:30.798433Z | 2026-12-22T12:39:04.430829Z | 34 | 6 |
| session-normal_user-002 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:39:04.974264Z | 2026-12-22T12:44:08.741931Z | 34 | 6 |
| session-normal_user-003 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:44:09.305265Z | 2026-12-22T12:44:11.902723Z | 34 | 6 |
| session-normal_user-004 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:44:12.463114Z | 2026-12-22T12:44:15.333958Z | 34 | 6 |
| session-normal_user-005 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:44:15.887207Z | 2026-12-22T12:44:18.609880Z | 34 | 6 |
| session-normal_user-006 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:44:19.165829Z | 2026-12-22T12:44:21.854364Z | 34 | 6 |
| session-normal_user-007 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:44:22.394807Z | 2026-12-22T12:44:25.128740Z | 34 | 6 |
| session-normal_user-008 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:44:25.665940Z | 2026-12-22T12:44:28.296059Z | 34 | 6 |
| session-normal_user-009 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:44:28.855827Z | 2026-12-22T12:44:31.589180Z | 34 | 6 |
| session-normal_user-010 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:44:32.128713Z | 2026-12-22T12:44:34.828936Z | 34 | 6 |
| session-normal_user-011 | normal_user | validation | 40 | normal | 1 | 2026-12-22T12:44:35.376477Z | 2026-12-22T12:44:37.933059Z | 34 | 6 |
| session-normal_user-012 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:44:38.480379Z | 2026-12-22T12:44:41.142257Z | 34 | 6 |
| session-normal_user-013 | normal_user | validation | 40 | normal | 1 | 2026-12-22T12:44:41.693793Z | 2026-12-22T12:44:44.447075Z | 34 | 6 |
| session-normal_user-014 | normal_user | validation | 40 | normal | 1 | 2026-12-22T12:44:45.004852Z | 2026-12-22T12:44:47.736802Z | 34 | 6 |
| session-normal_user-015 | normal_user | validation | 40 | normal | 1 | 2026-12-22T12:44:48.298688Z | 2026-12-22T12:44:51.001778Z | 34 | 6 |
| session-normal_user-016 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:44:51.567365Z | 2026-12-22T12:44:54.199765Z | 34 | 6 |
| session-normal_user-017 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:44:54.742573Z | 2026-12-22T12:44:57.512465Z | 34 | 6 |
| session-normal_user-018 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:44:58.057298Z | 2026-12-22T12:45:00.618931Z | 34 | 6 |
| session-normal_user-019 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:45:01.165677Z | 2026-12-22T12:45:03.941263Z | 34 | 6 |
| session-normal_user-020 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:45:04.479643Z | 2026-12-22T12:45:07.113303Z | 34 | 6 |
| session-normal_user-021 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:45:07.655111Z | 2026-12-22T12:45:10.184642Z | 34 | 6 |
| session-normal_user-022 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:45:10.752053Z | 2026-12-22T12:45:13.317755Z | 34 | 6 |
| session-normal_user-023 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:45:13.857308Z | 2026-12-22T12:45:16.564849Z | 34 | 6 |
| session-normal_user-024 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:45:17.124255Z | 2026-12-22T12:45:19.807976Z | 34 | 6 |
| session-normal_user-025 | normal_user | validation | 40 | normal | 1 | 2026-12-22T12:45:20.359187Z | 2026-12-22T12:45:23.110115Z | 34 | 6 |
| session-normal_user-026 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:45:23.658032Z | 2026-12-22T12:45:26.448203Z | 34 | 6 |
| session-normal_user-027 | normal_user | test | 40 | normal | 1 | 2026-12-22T12:45:27.008174Z | 2026-12-22T12:45:29.709723Z | 34 | 6 |
| session-normal_user-028 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:45:30.264551Z | 2026-12-22T12:45:32.941530Z | 34 | 6 |
| session-normal_user-029 | normal_user | test | 40 | normal | 1 | 2026-12-22T12:45:33.538872Z | 2026-12-22T12:45:36.291024Z | 34 | 6 |
| session-normal_user-030 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:45:36.850441Z | 2026-12-22T12:45:39.644164Z | 34 | 6 |
| session-normal_user-031 | normal_user | test | 40 | normal | 1 | 2026-12-22T12:45:40.199415Z | 2026-12-22T12:45:42.834423Z | 34 | 6 |
| session-normal_user-032 | normal_user | test | 40 | normal | 1 | 2026-12-22T12:45:43.368257Z | 2026-12-22T12:45:46.115088Z | 34 | 6 |
| session-normal_user-033 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:45:46.652108Z | 2026-12-22T12:45:49.247448Z | 34 | 6 |
| session-normal_user-034 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:45:49.796701Z | 2026-12-22T12:45:52.309959Z | 34 | 6 |
| session-normal_user-035 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:45:52.871745Z | 2026-12-22T12:45:55.605372Z | 34 | 6 |
| session-normal_user-036 | normal_user | validation | 40 | normal | 1 | 2026-12-22T12:45:56.154661Z | 2026-12-22T12:45:58.865771Z | 34 | 6 |
| session-normal_user-037 | normal_user | test | 40 | normal | 1 | 2026-12-22T12:45:59.417005Z | 2026-12-22T12:46:01.989777Z | 34 | 6 |
| session-normal_user-038 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:46:02.540528Z | 2026-12-22T12:46:05.265608Z | 34 | 6 |
| session-normal_user-039 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:46:05.813102Z | 2026-12-22T12:46:08.685204Z | 34 | 6 |
| session-normal_user-040 | normal_user | validation | 40 | normal | 1 | 2026-12-22T12:46:09.257459Z | 2026-12-22T12:46:11.930022Z | 34 | 6 |
| session-normal_user-041 | normal_user | test | 40 | normal | 1 | 2026-12-22T12:46:12.506293Z | 2026-12-22T12:46:15.188250Z | 34 | 6 |
| session-normal_user-042 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:46:15.734410Z | 2026-12-22T12:46:18.583103Z | 34 | 6 |
| session-normal_user-043 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:46:19.129692Z | 2026-12-22T12:46:21.817876Z | 34 | 6 |
| session-normal_user-044 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:46:22.364848Z | 2026-12-22T12:46:24.966167Z | 34 | 6 |
| session-normal_user-045 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:46:25.505286Z | 2026-12-22T12:46:28.254371Z | 34 | 6 |
| session-normal_user-046 | normal_user | test | 40 | normal | 1 | 2026-12-22T12:46:28.821480Z | 2026-12-22T12:46:31.399361Z | 34 | 6 |
| session-normal_user-047 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:46:31.959885Z | 2026-12-22T12:46:34.705661Z | 34 | 6 |
| session-normal_user-048 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:46:35.257467Z | 2026-12-22T12:46:37.876569Z | 34 | 6 |
| session-normal_user-049 | normal_user | validation | 40 | normal | 1 | 2026-12-22T12:46:38.417676Z | 2026-12-22T12:46:41.173299Z | 34 | 6 |
| session-normal_user-050 | normal_user | train | 40 | normal | 1 | 2026-12-22T12:46:41.746604Z | 2026-12-22T12:46:44.644064Z | 34 | 6 |
| session-password_spraying-001 | password_spraying | test | 20 | brute_force | 10 | 2026-12-22T12:48:42.374395Z | 2026-12-22T12:49:14.856711Z | 0 | 20 |
| session-password_spraying-002 | password_spraying | test | 20 | brute_force | 10 | 2026-12-22T12:49:15.440180Z | 2026-12-22T12:49:16.853029Z | 0 | 20 |
| session-password_spraying-003 | password_spraying | train | 20 | brute_force | 10 | 2026-12-22T12:49:17.406613Z | 2026-12-22T12:49:18.688821Z | 0 | 20 |
| session-password_spraying-004 | password_spraying | train | 20 | brute_force | 10 | 2026-12-22T12:49:19.272936Z | 2026-12-22T12:49:20.599462Z | 0 | 20 |
| session-password_spraying-005 | password_spraying | train | 20 | brute_force | 10 | 2026-12-22T12:49:21.135485Z | 2026-12-22T12:49:22.470038Z | 0 | 20 |
| session-password_spraying-006 | password_spraying | train | 20 | brute_force | 10 | 2026-12-22T12:49:23.049548Z | 2026-12-22T12:49:24.489269Z | 0 | 20 |
| session-password_spraying-007 | password_spraying | train | 20 | brute_force | 10 | 2026-12-22T12:49:25.064244Z | 2026-12-22T12:49:26.616592Z | 0 | 20 |
| session-password_spraying-008 | password_spraying | train | 20 | brute_force | 10 | 2026-12-22T12:49:27.182457Z | 2026-12-22T12:49:28.622504Z | 0 | 20 |
| session-password_spraying-009 | password_spraying | train | 20 | brute_force | 10 | 2026-12-22T12:49:29.184961Z | 2026-12-22T12:49:30.566635Z | 0 | 20 |
| session-password_spraying-010 | password_spraying | train | 20 | brute_force | 10 | 2026-12-22T12:49:31.119983Z | 2026-12-22T12:49:32.560467Z | 0 | 20 |
| session-password_spraying-011 | password_spraying | validation | 20 | brute_force | 10 | 2026-12-22T12:49:33.123947Z | 2026-12-22T12:49:34.535476Z | 0 | 20 |
| session-password_spraying-012 | password_spraying | test | 20 | brute_force | 10 | 2026-12-22T12:49:35.074122Z | 2026-12-22T12:49:36.557635Z | 0 | 20 |
| session-password_spraying-013 | password_spraying | train | 20 | brute_force | 10 | 2026-12-22T12:49:37.082922Z | 2026-12-22T12:49:38.483527Z | 0 | 20 |
| session-password_spraying-014 | password_spraying | test | 20 | brute_force | 10 | 2026-12-22T12:49:39.059649Z | 2026-12-22T12:49:40.355615Z | 0 | 20 |
| session-password_spraying-015 | password_spraying | train | 20 | brute_force | 10 | 2026-12-22T12:49:40.936373Z | 2026-12-22T12:49:42.265615Z | 0 | 20 |
| session-password_spraying-016 | password_spraying | train | 20 | brute_force | 10 | 2026-12-22T12:49:42.815712Z | 2026-12-22T12:49:44.135972Z | 0 | 20 |
| session-password_spraying-017 | password_spraying | validation | 20 | brute_force | 10 | 2026-12-22T12:49:44.689062Z | 2026-12-22T12:49:46.009447Z | 0 | 20 |
| session-password_spraying-018 | password_spraying | train | 20 | brute_force | 10 | 2026-12-22T12:49:46.565500Z | 2026-12-22T12:49:47.989431Z | 0 | 20 |
| session-password_spraying-019 | password_spraying | train | 20 | brute_force | 10 | 2026-12-22T12:49:48.561409Z | 2026-12-22T12:49:49.896836Z | 0 | 20 |
| session-password_spraying-020 | password_spraying | train | 20 | brute_force | 10 | 2026-12-22T12:49:50.459448Z | 2026-12-22T12:49:51.856935Z | 0 | 20 |
| session-password_spraying-021 | password_spraying | validation | 20 | brute_force | 10 | 2026-12-22T12:49:52.404189Z | 2026-12-22T12:49:53.776592Z | 0 | 20 |
| session-password_spraying-022 | password_spraying | train | 20 | brute_force | 10 | 2026-12-22T12:49:54.327138Z | 2026-12-22T12:49:55.784573Z | 0 | 20 |
| session-password_spraying-023 | password_spraying | validation | 20 | brute_force | 10 | 2026-12-22T12:49:56.339903Z | 2026-12-22T12:49:57.776509Z | 0 | 20 |
| session-password_spraying-024 | password_spraying | train | 20 | brute_force | 10 | 2026-12-22T12:49:58.336633Z | 2026-12-22T12:49:59.798157Z | 0 | 20 |
| session-password_spraying-025 | password_spraying | train | 20 | brute_force | 10 | 2026-12-22T12:50:00.371992Z | 2026-12-22T12:50:01.646945Z | 0 | 20 |

## Eğitim/test hazırlığı ve yeterlilik

Bu split, kontrollü bir ilk algoritma karşılaştırmasının teknik iskeleti olarak kullanılabilir; mevcut veri tek başına genellenebilir güvenlik performansı iddiası için yeterli değildir. Train/validation/test’te her mevcut senaryo tipi temsil edilir ve gruplar çakışmaz. Fakat 100 oturumun tamamı aynı gün, tek demo uygulaması ve loopback IP ile üretilmiştir; test seti de aynı dar toplama ortamından geliyor. Bu nedenle test, yeni oturumları ölçer ama yeni ağ/uygulama/istemci ortamını ölçmez.
Distributed brute force yoktur. IP çeşitliliği yoktur. Üretim trafiği yoktur. Normal, tek-IP brute force ve password spraying kontrollü lab akışlarıdır. Brute force ile spraying tek `brute_force` etiketine birleştirilmiştir; bu nedenle ikili sınıflandırma denenebilir, saldırı alt türü sınıflandırması yapılamaz. Özellikler oturum içinde güçlü korelasyonlu olduğundan efektif bağımsız örnek sayısı 3.500’den düşük ve oturum sayısı 100’dür. Eğitim performansı basit satır-rastgele bölmeye kıyasla grup split ile raporlanmalıdır.
Karar: **Evet, kontrollü bir ilk model karşılaştırma deneyi yapılabilir**, ancak yalnızca mevcut kontrollü dağılım içindeki keşifsel/ön çalışma olarak ve split_plan.json’daki oturum gruplamasıyla. Veri çeşitliliği önce tamamlanmadan sonuçları üretim genellemesi veya dağıtık saldırı tespiti olarak sunmak uygun değildir. Güvenilir sonraki aşama için gerçek/izole çoklu istemci kaynak IP’leri, distributed senaryo, farklı kullanıcı ve zaman/pacing örüntüleri, mümkünse farklı uygulama/ortam oturumları eklenmeli; ardından daha sonra toplanmış bağımsız bir dış test grubu tutulmalıdır. Model eğitimi bu görevde başlatılmadı.

## Üretilen dosyalar

- `feature_statistics.csv`: 24 özellik × overall/normal/brute_force istatistikleri (72 satır).
- `class_distribution.csv`: senaryo ve etiket başına olay/oturum/kullanıcı/uygulama/IP/sonuç sayıları.
- `split_plan.json`: 100 oturum için deterministik grup ataması ve oturum özetleri; CSV’ler split edilmedi.
- `DATASET_ANALYSIS.md`: bu analiz ve 100 oturumluk tablo.

## Sınırlamalar

Bu rapor, mevcut CSV ve JSON artefaktlarının içeriklerine dayanır. Test metrikleri veya model davranışı ölçülmedi; model eğitilmedi. Normal ve saldırı dağılım farkları nedensel/istatistiksel anlamlılık kanıtı değildir. Kalite raporundaki collection_status `partial` ve training_ready `false` durumları veri eksikliği ve dış çeşitlilik sınırlarıyla uyumludur.
