# iocayikla

Serbest metinden (olay raporu, e-posta, log) **IOC**'leri (tehdit göstergeleri) çıkarır: genel IPv4,
alan adı, URL, e-posta, MD5/SHA1/SHA256 ve CVE numaraları. `hxxp`, `[.]`, `(dot)`, `(at)` gibi
*defang* edilmiş yazımları düzeltip bulur, çıktıda tekrar defang eder. **Hiçbir şeyi sorgulamaz**,
ağa bağlanmaz. Sadece standart kütüphane.

## Kullanım

```
python iocayikla.py samples/rapor.txt
python iocayikla.py rapor.txt --format json
type rapor.txt | python iocayikla.py --format csv
```

`--ham` defang'i kapatır, `--ozel-ip` özel/yerel IP'leri de dahil eder (varsayılan: elenir).

## Güvenlik notları

- Çıktı varsayılan defang'lidir; yanlışlıkla tıklanmaz.
- CSV çıktısında `=`, `+`, `-`, `@` ile başlayan değerler etkisizleştirilir (Excel formül enjeksiyonu).
- Girdi boyutu sınırlıdır; çıktıdan kontrol karakterleri temizlenir.

## Sınırlar

Alan adı tespiti sınırlı bir TLD listesiyle yapılır (`script.py` gibi dosya adları alan adı sayılmasın
diye); listede olmayan TLD'ler kaçabilir. IPv6 desteklenmez. Belgeleme amaçlı ayrılmış IP aralıkları
(ör. 198.51.100.0/24) genel IP olmadığı için elenir.

## Test

```
python -m unittest discover -s tests
```
