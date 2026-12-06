# AuthShield tespit motoru ve geçici giriş kararları

## Zaman pencereleri ve alarm kanıtı

Her pencere, olayın UTC zamanında sonlanır. Alt ve üst sınır dahildir. Sayaçlar aynı uygulamada, belirtilen IP veya kullanıcı kapsamında hesaplanır.

| Kural | 30 saniye | 5 dakika | Kapsam ve ek koşul |
|---|---:|---:|---|
| IP yoğunluğu | 10 | 24 | Aynı IP |
| Parola püskürtme | 10 | 20 | Aynı IP ve en az 5 farklı kullanıcı adı |
| Kullanıcı yoğunluğu | 10 | 18 | Aynı kullanıcı adı, bütün kaynak IP’ler |

Eşikler başarısız giriş sayılarıdır. Kısa penceredeki 10 başarısız giriş eşiği tekil parola hatalarına alan bırakır ve hızlı tekrarları yakalar. Uzun pencerenin eşiği daha yüksektir, çünkü normal tekrarlar zamanla birikebilir. Aynı kullanıcıya odaklanan veya çok sayıda hesabı hedefleyen örüntüler daha düşük uzun pencere eşikleriyle değerlendirilir. Bunlar başlangıç eşikleridir. Üretim verisi ile doğrulanmış yanlış pozitif oranlarını temsil etmezler.

İki pencere de eşiği karşıladığında alarm kısa pencerenin kanıtını gösterir. Alarmda sayım başlangıcı, son olay, başarısız deneme, farklı kullanıcı adı ve kaynak IP sayıları saklanır. Grup anahtarı uygulama, kural ve IP veya kullanıcı adıdır. Son nitelikli olaydan itibaren 5 dakika içinde açık veya incelenen alarm güncellenir. Çözülmüş grubun aynı süre içindeki yeni kayıtları tekrar alarm açmaz. Daha eski bir olay yeni alarm kanıtını geriye götürmez. SQLite olay alımında uygulama satırına ilk yazım, eşzamanlı grup güncellemelerini seri hale getirir. Durum geçişleri yönetici, eski/yeni değer ve UTC zamanıyla `alert_status_changes` tablosuna kaydedilir.

## Özellik şeması ve Random Forest

Sürüm 2 şemasında dört grup vardır. Kaynak IP ve kullanıcı kapsamlarının her biri için 30 ve 300 saniyelik pencere bulunur. Her grupta başarısız ve başarılı giriş sayısı, başarısızlık oranı, dakikadaki deneme, farklı kullanıcı adı ve farklı IP sayısı bulunur. Eğitim ve tahmin aynı 24 alanı ve sıralamayı kullanır.

Sentetik üretici IP yoğunluğu, parola püskürtme, birden çok IP’den aynı kullanıcıya yönelik örüntü ve normal oturumlar oluşturur. Özellik vektörünün deterministik özeti eğitim, doğrulama, değerlendirme veya SHAP referans bölümlerinden yalnızca birine atanır. Tohumun değişmesi aynı vektörü başka bir bölüme taşımaz. Her veri bölümü bağımsız bir rastgele akıştan kendi olay dizilerini üretir. Üretim olayları eğitim verisine alınmaz. Son yerel eğitimin parametreleri ve bağımsız sentetik test sonuçları `instance/model-evaluation.json` dosyasında saklanır.

Model dosyalarını yalnızca yetkili yerel eğitim süreci üretmelidir. Varsayılan model dizini `instance/models` olur. Hizmet yöneticisi gerekirse `AUTHSHIELD_MODEL_DIR` ile özel bir yerel dizin seçebilir. Dizin ve düzenli dosya hizmet hesabına ait olmalı, grup veya diğer kullanıcı izinleri taşımamalıdır. Sembolik bağlantılar ve birden çok sabit bağlantısı olan dosyalar kabul edilmez. Eğitim ve çalışma süreçleri, ortam üzerinden aynı ayrı `AUTHSHIELD_MODEL_SIGNING_KEY` değerini almalıdır. Anahtar en az 32 bayt ve rastgele olmalıdır. Model, anahtar ve gizli yapılandırma Git’e eklenmez. İmzalı dosya kapsayıcısındaki HMAC-SHA256, joblib çağrısından önce kontrol edilir. Yükleyici ayrıca şema sürümü, özellik sırası, sınıflar, algoritma ve scikit-learn sürümünü doğrular. Eski imzasız dosyalar devre dışı kalır.

Olay ve kural alarmı önce kaydedilir. İsteğe bağlı tahmin, yazma işlemi tamamlandıktan ve özellik okuma işlemi kapatıldıktan sonra hesaplanır. Tahmin hatası kaydedilmiş olayı geri almaz. SHAP sadece model ekranında hesaplanır. Ortak önbellek, doğrulanmış model nesnesini ve sentetik referans verisinden üretilen açıklayıcıyı kullanır. Şirkete ait son olayın açıklaması istek sırasında hesaplanır.

## Hibrit risk

Temel puanlar sırasıyla IP yoğunluğu 55, parola püskürtme 65, kullanıcı yoğunluğu 60 ve yalnız model sinyali 35’tir. Başarısız giriş sayısının 10 üzerindeki her birimi en çok 15 puan ekler. İlk kullanıcı dışındaki her farklı kullanıcı en çok 10 toplam puana kadar 2 puan ekler. Kanıt her değerlendirmede yeniden hesaplanır.

Model katkısı, tahmin edilen sınıf olasılığı için `round(24 × max(0, olasılık − 0.50))` formülüyle 0–12 puandır. Brute force olasılığı puanı artırır, normal sınıf olasılığı azaltır. Model sınıfı ve sınıf olasılığı ayrı alanlarda kaydedilir. Mevcut kural kanıtı korunur. Yalnız model alarmı için en az %85 brute force olasılığı ve IP’nin 5 dakikalık penceresinde en az 5 başarısız giriş gerekir. Uygulama ve IP kapsamında gruplanır, otomatik engel veremez.

Son puan 0–100 aralığına sınırlandırılır. 0–34 düşük, 35–59 orta, 60–79 yüksek ve 80–100 kritik düzeydir.

## Geçici giriş engeli kararları

Politika uygulama başına ayarlanır. Otomatik karar varsayılan olarak kapalıdır. Yönetici gerekçeli manuel karar oluşturabilir ve etkin kararı kaldırabilir. Her iki süre 60–3600 saniye arasında ayarlanır, varsayılan 300 saniyedir. Karar yalnızca ilgili uygulamanın anahtarıyla sorgulanabilir. Süre dolunca veya yönetici kararı kaldırınca API engel döndürmez.

Otomatik karar için temel kural puanı en az 80 olmalı, alarmın kendi kaynak IP’si olmalı, olay sunucu zamanına en fazla 30 saniye uzak olmalı ve son 5 dakikada aynı IP’den başarılı giriş bulunmamalıdır. Yalnızca genel yönlendirilebilir, çok noktaya yayın olmayan adresler değerlendirilir. Dağıtık kullanıcı alarmları veya yalnız model tahminleri otomatik engel vermez. Etkin kararın süresi uzatılmaz. Politikayı kapatmak yeni otomatik kararları durdurur. Mevcut karar süresi dolana veya yönetici kaldırana kadar geçerlidir. Aynı alarm yeniden otomatik karar üretemez ve kaldırılan bir kararın özgün bitiş zamanına kadar otomatik karar verilmez.

Panel, AuthShield kararını gösterir. Harici uygulamanın kararı uyguladığına dair doğrulama alınmaz. AuthShield bir işletim sistemi firewall kuralı yazmaz.

## Migration

`migrate_v6.py` açık bir SQLite yolu ister ve v5 şeması gerektirir. Değişiklikten önce ayrı bir yedek yazar. Yeniden çalıştırıldığında güncel şemayı değiştirmez. Migration, v5 test kopyalarında doğrulandıktan sonra yedek alınarak ekip test veritabanına uygulanmıştır.
