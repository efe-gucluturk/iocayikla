#!/usr/bin/env python3
"""iocayikla - serbest metinden (rapor, e-posta, log) IOC'leri (tehdit göstergeleri) çıkarır.

IP, alan adı, URL, e-posta, MD5/SHA1/SHA256 ve CVE numaralarını bulur; "defang" edilmiş yazımı
(hxxp, [.], (dot)) otomatik düzeltip tekrar defang ederek yazar. Ağa bağlanmaz, hiçbir şeyi
sorgulamaz. Sadece standart kütüphane.
"""
from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import re
import sys
from pathlib import Path

MAX_BYTES = 20 * 1024 * 1024
TLDS = {
    "com", "net", "org", "info", "biz", "io", "co", "ru", "cn", "tk", "xyz", "top", "site", "online",
    "club", "shop", "app", "dev", "me", "us", "uk", "de", "fr", "nl", "tr", "ir", "kp", "su", "cc",
    "ws", "pw", "ml", "ga", "cf", "gq", "icu", "live", "work", "click", "link", "edu", "gov", "mil",
    "in", "br", "jp", "kr", "ua", "pl", "it", "es", "ch", "se", "no", "fi", "eu", "tv", "onion",
}
CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")

REFANG = [
    (re.compile(r"hxxp", re.I), "http"),
    (re.compile(r"fxp", re.I), "ftp"),
    (re.compile(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[dot\]|\(dot\)", re.I), "."),
    (re.compile(r"\[@\]|\(at\)|\[at\]", re.I), "@"),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[://\]"), "://"),
]
RX = {
    "url": re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`)\]]+", re.I),
    "email": re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,10}\b"),
    "ipv4": re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])"),
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "sha1": re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
    "cve": re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I),
    "domain": re.compile(r"[A-Za-z0-9.-]{4,253}"),  # doğrusal aday; doğrulama kodda (iç içe tekrar = ReDoS riski)
}


LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


def valid_domain(d: str) -> bool:
    parts = d.lower().strip(".").split(".")
    return len(parts) >= 2 and parts[-1].isalpha() and 2 <= len(parts[-1]) <= 24 and all(LABEL.match(x) for x in parts)


def refang(text: str) -> str:
    for rx, rep in REFANG:
        text = rx.sub(rep, text)
    return text


def defang(v: str) -> str:
    return v.replace("http", "hxxp", 1).replace(".", "[.]").replace("@", "[@]") if v else v


def extract(text: str, include_private: bool = False) -> dict[str, list[str]]:
    text = refang(text)
    found: dict[str, set[str]] = {k: set() for k in RX}
    for kind in ("url", "email", "ipv4", "sha256", "sha1", "md5", "cve"):
        for m in RX[kind].findall(text):
            found[kind].add(m.rstrip(".,;:") if kind == "url" else m.lower() if kind != "cve" else m.upper())
    # SHA256/SHA1 içindeki MD5 parçalarını eleme: bir hash daha uzun olanın parçası değilse zaten \b ile ayrılır
    if not include_private:
        keep = set()
        for ip in found["ipv4"]:
            try:
                a = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if a.is_global:
                keep.add(ip)
        found["ipv4"] = keep
    # alan adları: URL ve e-posta içindekiler dahil, ama IP olmayanlar ve bilinen TLD'liler
    hosts = set()
    for u in found["url"]:
        m = re.match(r"\w+://(?:[^/@]*@)?([^/:?#]+)", u)
        if m:
            hosts.add(m.group(1).lower())
    for e in found["email"]:
        hosts.add(e.rsplit("@", 1)[1])
    for d in RX["domain"].findall(text):
        if valid_domain(d):
            hosts.add(d.strip(".").lower())
    found["domain"] = {h for h in hosts if h.rsplit(".", 1)[-1] in TLDS and not RX["ipv4"].fullmatch(h)}
    return {k: sorted(v) for k, v in found.items() if v}


def clean(s: str) -> str:
    return CTRL.sub("?", s)[:300]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Metinden IOC çıkarır (sorgulama yapmaz)")
    ap.add_argument("dosya", nargs="?", type=Path, help="metin dosyası (yoksa stdin)")
    ap.add_argument("--format", choices=["text", "json", "csv"], default="text")
    ap.add_argument("--ham", action="store_true", help="defang yapma, ham değerleri yaz")
    ap.add_argument("--ozel-ip", action="store_true", help="özel/yerel IP'leri de dahil et")
    args = ap.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    try:
        if args.dosya:
            if args.dosya.stat().st_size > MAX_BYTES:
                raise ValueError("çok büyük")
            text = args.dosya.read_text(encoding="utf-8", errors="replace")
        else:
            text = sys.stdin.read(MAX_BYTES)
    except (OSError, ValueError):
        print("Hata: girdi okunamadı.", file=sys.stderr)
        return 2
    res = extract(text, args.ozel_ip)
    fmt = (lambda v: v) if args.ham else defang
    out = {k: [clean(fmt(v)) if k in {"url", "ipv4", "domain", "email"} else v for v in vs] for k, vs in res.items()}
    if args.format == "json":
        print(json.dumps(out, ensure_ascii=False, indent=2))
    elif args.format == "csv":
        w = csv.writer(sys.stdout, lineterminator="\n")
        w.writerow(["tur", "deger"])
        for k, vs in out.items():
            for v in vs:
                # CSV enjeksiyonuna karşı formül başlangıçlarını etkisizleştir
                w.writerow([k, "'" + v if v[:1] in "=+-@" else v])
    else:
        for k, vs in out.items():
            print(f"== {k} ({len(vs)})")
            for v in vs:
                print("  " + v)
        if not out:
            print("IOC bulunamadı.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
