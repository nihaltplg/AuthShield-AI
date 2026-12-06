# AuthShield AI

AuthShield AI, web uygulamalarından gelen giriş olaylarını şirket bazında izleyen Flask tabanlı bir SOC panelidir. Canlı olayları, alarmları, İstanbul saatine göre raporları ve uygulama bazında geçici IP kararlarını gösterir. 30 saniyelik ve 5 dakikalık kurallar, isteğe bağlı Random Forest olmadan da çalışır.

## Hazır model ve örnek veritabanı

Python 3.12, SQLite ve Ed25519 destekli OpenSSL 3 gerekir. Yeni klonda:

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
./start-sample.sh
```

Panel `http://127.0.0.1:5001/login`, demo `http://127.0.0.1:5002/` adresinde açılır. İlk çalıştırmada örnek kopya, yönetici ve demo parolaları, ayrı oturum anahtarları ve aynı örnek şirkete bağlı API anahtarı `instance/sample-local/` altında yerel olarak oluşturulur. Giriş bilgileri yalnızca dosya sahibinin okuyabildiği `instance/sample-local/logins.txt` dosyasındadır. Sonraki başlatmalar bu veritabanını ve kimlik bilgilerini kullanır. `Ctrl+C` iki uygulamayı kapatır.

Örnek şirketin 23 olayı ve üç alarmı korunur. Kullanıcı adları, IP adresleri, şirket ve uygulama adları örnek değerlerle değiştirilmiştir. Raporlarda geçmiş örnek olayları görmek için 1 Ocak 2026’yı içeren bir tarih aralığı seçin. Yerel kullanım sırasında oluşan yeni olaylar özel kopyada saklanır.

Model yeniden eğitim gerektirmez. Uygulama, Ed25519 imzalı manifesti sabitlenmiş yayın açık anahtarıyla doğrular ve modelin SHA-256 özetini seri açmadan önce kontrol eder. Manifest ayrıca örnek veritabanını, model üst verisini ve değerlendirme sonucunu kapsar. `requirements.txt`, modelin eğitildiği scikit-learn **1.7.2** sürümünü kurar. Yayın özel anahtarı ve yerel model imzalama anahtarı dağıtılmaz.

## Yerel kurulum

Python 3.12 (doğrulanan sürüm), SQLite 3.35 veya üzeri ve `Europe/Istanbul` saat dilimi verisi gerekir. Aşağıdaki komutlar Linux ve macOS için Bash kullanır.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
umask 077
cp -n .env.example .env
chmod 600 .env
python - <<'PY'
from pathlib import Path
from secrets import token_urlsafe

path = Path(".env")
lines = path.read_text().splitlines()
keys = {"SECRET_KEY", "DEMO_SECRET_KEY", "AUTHSHIELD_MODEL_SIGNING_KEY"}
for index, line in enumerate(lines):
    key, separator, value = line.partition("=")
    if separator and key in keys and not value:
        lines[index] = f"{key}={token_urlsafe(48)}"
path.write_text("\n".join(lines) + "\n")
PY
python run.py
```

Paneli `http://127.0.0.1:5001/login` adresinde açın. İlk kurulumda `/register` üzerinden şirketinizi ve yönetici hesabınızı oluşturun. Sonraki açılışlarda aynı hesapla giriş yapın. Yeni kurulum varsayılan olarak `instance/authshield.db` dosyasını kullanır ve tabloları ilk çalıştırmada oluşturur. Farklı bir dosya için `DATABASE_URL` ayarlayın.

Mevcut v5 veritabanını yükseltirken çalışan süreçleri durdurun, veritabanını yedekleyin ve önce bir kopya üzerinde `python migrate_v6.py /veritabani/yolu.sqlite3` komutunu doğrulayın. Daha eski şemalar için önce ilgili önceki migration’ları uygulayın. Migrasyon ayrıntıları [3. etap belgesinde](docs/PHASE_3.md) bulunur.

## Yerel demo ve entegrasyon

1. Entegrasyonlar ekranında `http://127.0.0.1:5002` adresiyle bir demo uygulaması oluşturun.
2. Bir kez gösterilen uygulama anahtarını özel `.env` dosyanızda `AUTHSHIELD_API_KEY` alanına yazın. `DEMO_PASSWORD` için yalnızca yerel demoya ait sentetik bir parola seçin.
3. Ayrı bir terminalde proje dizininden `.venv/bin/python -m demo_app` çalıştırın. Demo `http://127.0.0.1:5002/` adresinde açılır.
4. Başarılı ve başarısız girişleri paneldeki Canlı Olaylar ekranından kontrol edin. Demo geçici IP kararını girişten önce sorgular. Sorguya ulaşılamazsa kendi parola kontrolüne devam eder.

Panelin portunu değiştirirseniz `AUTHSHIELD_PORT` ile `AUTHSHIELD_ENDPOINT` adresindeki portu birlikte güncelleyin. Ekip bilgisayarına özel `./start.sh` komutu mevcut `.env.team-test`, `.env.team-model` ve `.env.team-local-demo` dosyalarını kullanır. Yeni klonlarda yukarıdaki iki terminal akışı yeterlidir.

Harici bir uygulamayı bağlarken `AUTHSHIELD_PUBLIC_API_URL` alanına erişilebilir AuthShield HTTPS adresini girin. Olay gönderme, hız sınırları, anahtar yönetimi ve engel sorgusu için [entegrasyon kılavuzunu](docs/INTEGRATION.md) kullanın.

## Random Forest modelini yerelde hazırlama

Yerel olarak yeniden eğittiğiniz model `instance/` altında Git dışında kalır. Yukarıdaki kurulum, boş `AUTHSHIELD_MODEL_SIGNING_KEY` alanı için ayrı bir yerel anahtar oluşturur. Eğitim ve uygulama aynı anahtarı kullanır. Varsayılan model yolu `instance/models/brute_force_rf.joblib` olur.

```bash
source .venv/bin/activate
mkdir -p instance
mkdir -m 700 -p instance/models
python -m app.ai.train --seed 42 --samples-per-class 800
python -m app.ai.evaluate --seed 2026 --samples-per-class 300
```

Güvenli yükleme için model dizininin izinleri `700`, dosyanın izinleri `600` olmalıdır ve ikisi de çalıştıran kullanıcıya ait olmalıdır. Model yüklenemezse kural tespiti çalışmaya devam eder. Yalnızca güvenilir yerel süreçle üretilmiş imzalı modelleri kullanın. Değerlendirme bağımsız sentetik veriyi ölçer. [Model şeması, imza ve risk hesaplaması](docs/DETECTION_ENGINE.md)

## Testler

```bash
PYTHON_DOTENV_DISABLED=1 AUTHSHIELD_MODEL_SIGNING_KEY= .venv/bin/python -m pytest -q
```

Testler bellek içi ve geçici SQLite dosyaları kullanır. Demo entegrasyon testi yerel döngü adresinde iki geçici port açar. Model testleri kendi geçici imzalı modellerini oluşturur. Günlük geliştirme veritabanı ve modeli testler tarafından kullanılmaz.

## Yapılandırma ve yayınlama

`.env.example` boş gizli alanları içeren kurulum şablonudur. Gerçek `.env` dosyalarını, API anahtarlarını, oturum ve model imzalama anahtarlarını, yerel model dosyalarını, SQLite veritabanlarını, yedekleri ve sanal ortamları yerel tutun. `release/` altında yalnızca imzalı örnek paket izlenir. Git’e eklemeden önce `git status --short` ve `git diff --cached --stat` çıktısını inceleyin.

Üretimde `APP_ENV=production` ve `FLASK_DEBUG=0` ile `run:app` nesnesini bir üretim WSGI sunucusunda HTTPS arkasında çalıştırın. İstek ve yanıt gövdelerini veya `Authorization` başlıklarını vekil ve izleme günlüklerine yazmayın. Yerel demo yalnızca loopback üzerinde çalışır.
