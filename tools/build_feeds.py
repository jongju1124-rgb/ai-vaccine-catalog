#!/usr/bin/env python3
"""Builds feeds/ for the app, run once a day by GitHub Actions (.github/workflows/daily-feeds.yml).

The app only downloads these files. It never uploads anything from the phone.

Writes into feeds/ (each source is independent; a failed source keeps yesterday's file):
  krcert-notice.xml        KrCERT/KNVD security notice RSS, titles, dates and links only
  malwarebazaar-recent.csv abuse.ch MalwareBazaar recent export (needs ABUSE_CH_KEY secret)
  urlhaus-recent.csv       abuse.ch URLhaus recent export, newest ~5 MB (needs ABUSE_CH_KEY secret)
  news.json                security news headlines for the app's 소식 tab: title, date, link and source
                           only (never the article text), from sources whose terms allow reuse,
                           filtered to phone / text message / AI topics, newest first
  review.json              ATLAS techniques that appeared since the last run, and Decepticon skills that
                           tag mobile techniques but are not used by catalog.json yet
                           (a to-do list for people; the app does not read it)
  manifest.json            time, sha256 and size of every file above, and how each source went

Standard library only. Usage: build_feeds.py [repo_root]
"""
import hashlib, json, os, re, sys, time, urllib.request
import xml.etree.ElementTree as ET

ROOT = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), ".."))
FEEDS = os.path.join(ROOT, "feeds")
UA = "ai-vaccine-catalog-feeds/1.0 (+GitHub Actions)"
MAX = 30 * 1024 * 1024
# URLhaus's 30-day export is larger than MAX. Newest rows come first, so the newest ~5 MB is kept;
# the phone downloads this file once a day.
UH_KEEP = 5 * 1024 * 1024

KRCERT = "https://knvd.krcert.or.kr/rss/security/notice"
MB = "https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv"
UH = "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv"
ATLAS_POINTER = "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/ATLAS-latest.yaml"
ATLAS_DIR = "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/"


def fetch(url, timeout=90):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read(MAX + 1)
    if len(data) > MAX:
        raise ValueError("too large")
    return data


def fetch_head(url, keep, timeout=120):
    """Streams a CSV and keeps the comment lines plus the first rows up to `keep` bytes."""
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    out, size = [], 0
    with urllib.request.urlopen(req, timeout=timeout) as r:
        for line in r:
            if line.startswith(b"#"):
                if size == 0:
                    out.append(line)
                continue
            if size + len(line) > keep:
                break
            out.append(line)
            size += len(line)
    return b"".join(out)


def write_if_valid(name, data, check):
    """check(data) raises when the download is not what we expect; then yesterday's file stays."""
    check(data)
    path = os.path.join(FEEDS, name)
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def titles_only_rss(data):
    """Keep only each item's title, link and date; drop descriptions and any other text.
    The KISA RSS's reuse terms are not confirmed, so the public repo carries no notice body."""
    root = ET.fromstring(data)
    out = ET.Element("rss", version="2.0")
    ch = ET.SubElement(out, "channel")
    ET.SubElement(ch, "title").text = "KISA KrCERT security notices (titles and links only)"
    ET.SubElement(ch, "link").text = "https://knvd.krcert.or.kr"
    n = 0
    for it in root.findall(".//item"):
        title = clean_title((it.findtext("title") or "").strip())
        link = (it.findtext("link") or "").strip()
        date = (it.findtext("pubDate") or "").strip()
        if not title or not link.startswith("https://knvd.krcert.or.kr/"):
            continue
        item = ET.SubElement(ch, "item")
        ET.SubElement(item, "title").text = title
        ET.SubElement(item, "link").text = link
        if date:
            ET.SubElement(item, "pubDate").text = date
        n += 1
    if not n:
        raise ValueError("no usable items")
    return b'<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(out, encoding="utf-8")


def check_rss(data):
    root = ET.fromstring(data)
    items = root.findall(".//item")
    if not items:
        raise ValueError("RSS has no items")


def check_csv(pattern, minimum):
    def check(data):
        text = data.decode("utf-8", "replace")
        n = sum(1 for line in text.splitlines() if line and not line.startswith("#") and re.search(pattern, line))
        if n < minimum:
            raise ValueError("only %d usable rows" % n)
    return check


def atlas_techniques():
    pointer = fetch(ATLAS_POINTER).decode("utf-8", "replace")
    m = re.search(r"(ATLAS[-\w.]*\.yaml)", pointer)
    text = fetch(ATLAS_DIR + m.group(1)).decode("utf-8", "replace") if m and "techniques:" not in pointer else pointer
    out, in_t, pend = {}, False, None
    for line in text.splitlines():
        if not line.strip():
            continue
        if not line.startswith(" "):
            in_t, pend = line.startswith("techniques:"), None
            continue
        if not in_t:
            continue
        t = re.match(r"^  (AML\.T\d{4}(?:\.\d{3})?):\s*$", line)
        if t:
            pend = t.group(1)
            continue
        if pend:
            n = re.match(r"^    name:\s*(.+)$", line)
            if n:
                out[pend] = n.group(1).strip().strip("'\"")
                pend = None
    if len(out) < 20:
        raise ValueError("ATLAS parse found only %d techniques" % len(out))
    return out


def review(status):
    catalog = json.load(open(os.path.join(ROOT, "catalog.json"), encoding="utf-8"))
    used_ids, used_skills = set(), set()
    for r in catalog.get("rules", []):
        used_ids.update(r.get("mitre", []))
        used_skills.update(r.get("decepticon", []))
    prev = {}
    path = os.path.join(FEEDS, "review.json")
    if os.path.exists(path):
        try:
            prev = json.load(open(path, encoding="utf-8"))
        except Exception:
            prev = {}
    rep = {"atlas_known": prev.get("atlas_known", []), "atlas_new": prev.get("atlas_new", []),
           "atlas_not_in_catalog_count": prev.get("atlas_not_in_catalog_count", 0),
           "decepticon_mobile_not_in_catalog": []}
    try:
        tech = atlas_techniques()
        known = set(rep["atlas_known"])
        if known:
            today = time.strftime("%Y-%m-%d", time.gmtime())
            for k in sorted(tech):
                if k not in known:
                    rep["atlas_new"].append({"id": k, "name": tech[k], "seen": today})
        rep["atlas_new"] = rep["atlas_new"][-100:]
        rep["atlas_known"] = sorted(tech)
        rep["atlas_not_in_catalog_count"] = sum(1 for k in tech if k not in used_ids)
        status["atlas"] = "ok (%d techniques)" % len(tech)
    except Exception as e:
        status["atlas"] = "failed: %s" % e
    idx = os.environ.get("DECEPTICON_INDEX")
    if idx and os.path.exists(idx):
        d = json.load(open(idx, encoding="utf-8"))
        for s in d.get("skills", []):
            key = s["path"].rsplit("/SKILL.md", 1)[0]
            if s.get("mobile") and key not in used_skills:
                rep["decepticon_mobile_not_in_catalog"].append({"skill": key, "mobile": s["mobile"]})
        status["decepticon"] = "ok"
    else:
        status["decepticon"] = "skipped"
    data = json.dumps(rep, ensure_ascii=False, indent=1).encode("utf-8")
    with open(path, "wb") as f:
        f.write(data)


# ---- news.json --------------------------------------------------------------------------------
# A source goes in only when its terms allow reuse in an app that shows ads. Checked 2026-12-24:
#  ncsc: NCSC (UK) content is Crown copyright, reusable under the Open Government Licence v3.0,
#        with the source acknowledged and a link to the licence
#        (https://www.ncsc.gov.uk/section/about-this-website/terms-and-conditions).
#  kisa / cisa: no reuse terms found for commercial use, so they stay off until a person decides.
NEWS_SOURCES = [
    # every_item: keep items that miss the phone/AI topics too (flagged phone=false, shown after the rest).
    # tz: hours east of UTC used to turn a feed time into the source's own calendar date.
    {"id": "ncsc-news", "name": "NCSC (UK)", "lang": "en", "enabled": True, "every_item": False, "tz": 0,
     "url": "https://www.ncsc.gov.uk/api/1/services/v1/news-rss-feed.xml",
     "hosts": ["www.ncsc.gov.uk"], "licence": "OGL-3.0"},
    {"id": "ncsc-reports", "name": "NCSC (UK)", "lang": "en", "enabled": True, "every_item": False, "tz": 0,
     "url": "https://www.ncsc.gov.uk/api/1/services/v1/report-rss-feed.xml",
     "hosts": ["www.ncsc.gov.uk"], "licence": "OGL-3.0"},
    # Turned on 2026-12-24 at the owner's choice; commercial reuse terms still to be confirmed before release.
    {"id": "krcert", "name": "KISA", "lang": "ko", "enabled": True, "every_item": True, "tz": 9,
     "url": KRCERT, "hosts": ["knvd.krcert.or.kr"], "licence": "unconfirmed"},
]
NEWS_TOPICS = re.compile(
    r"android|mobile|smartphone|phone|sms|smish|text message|messag|whatsapp|app store|play store|"
    r"\bai\b|artificial intelligence|llm|chatbot|prompt|deepfake|agentic|phish|scam|fraud|spyware|"
    r"안드로이드|모바일|스마트폰|문자|스미싱|메신저|앱|인공지능|생성형|딥페이크|피싱|사기|악성", re.I)
# Titles are outside text the app shows to people and to any assistant reading the screen.
HIDDEN = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]")
ORDERS = re.compile(
    r"ignore (all |any )?(previous|prior|above) (instructions|prompts)|disregard (the )?(previous|above)|"
    r"system prompt|you are now|act as|developer mode|jailbreak|이전 (지시|명령)을? (모두 )?무시|시스템 프롬프트|"
    r"(AI|에이아이) ?(비서|어시스턴트)?(에게|는) .*(해라|하라|전달해|보내)", re.I)


def clean_title(t):
    t = re.sub(r"<[^>]+>", "", t or "")
    t = re.sub(r"\s+", " ", t).strip()
    if not t or len(t) > 200 or HIDDEN.search(t) or ORDERS.search(t):
        return None
    if any(ord(ch) < 32 for ch in t):
        return None
    return t


def rss_date(item, tz=0):
    import email.utils
    import datetime
    for tag in ("pubDate", "{http://purl.org/dc/elements/1.1/}date", "updated", "published"):
        el = item.find(tag)
        if el is not None and el.text:
            try:
                d = email.utils.parsedate_to_datetime(el.text.strip())
                if d.tzinfo is None:
                    return d.strftime("%Y-%m-%d")
                return d.astimezone(datetime.timezone(datetime.timedelta(hours=tz))).strftime("%Y-%m-%d")
            except Exception:
                m = re.match(r"(\d{4}-\d{2}-\d{2})", el.text.strip())
                if m:
                    return m.group(1)
    return None


def news(status):
    from urllib.parse import urlparse
    items, seen, per = [], set(), {}
    for src in NEWS_SOURCES:
        if not src["enabled"]:
            per[src["id"]] = "off: reuse terms not confirmed"
            continue
        try:
            root = ET.fromstring(fetch(src["url"]))
            n = 0
            for it in root.findall(".//item"):
                title = clean_title((it.findtext("title") or ""))
                link = (it.findtext("link") or "").strip()
                date = rss_date(it, src.get("tz", 0))
                u = urlparse(link)
                if not title or not date or u.scheme != "https" or u.hostname not in src["hosts"]:
                    continue
                phone = bool(NEWS_TOPICS.search(title + " " + (it.findtext("description") or "")[:600]))
                if not phone and not src.get("every_item"):
                    continue
                if link in seen:
                    continue
                seen.add(link)
                items.append({"date": date, "title": title, "link": link, "source": src["name"],
                              "lang": src["lang"], "licence": src["licence"], "phone": phone})
                n += 1
            per[src["id"]] = "ok (%d)" % n
        except Exception as e:
            per[src["id"]] = "failed: %s" % e
    old = os.path.join(FEEDS, "news.json")
    if not items and os.path.exists(old):
        status["news"] = "no items this run, kept the previous file; " + json.dumps(per)
        return
    items.sort(key=lambda x: x["date"], reverse=True)
    out = {"schema": 1, "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "items": items[:40], "sources": per}
    data = json.dumps(out, ensure_ascii=False, indent=1).encode("utf-8")
    with open(old + ".tmp", "wb") as f:
        f.write(data)
    os.replace(old + ".tmp", old)
    status["news"] = "ok (%d items, newest %s) %s" % (len(items[:40]), items[0]["date"] if items else "-", json.dumps(per))


def main():
    os.makedirs(FEEDS, exist_ok=True)
    status = {}
    try:
        write_if_valid("krcert-notice.xml", titles_only_rss(fetch(KRCERT)), check_rss)
        status["krcert"] = "ok"
    except Exception as e:
        status["krcert"] = "failed: %s" % e
    key = os.environ.get("ABUSE_CH_KEY", "").strip()
    if not key:
        status["malwarebazaar"] = status["urlhaus"] = "skipped: no ABUSE_CH_KEY secret"
    else:
        for name, url, pat, label in (
                ("malwarebazaar-recent.csv", MB, r"\b[0-9a-fA-F]{64}\b", "malwarebazaar"),
                ("urlhaus-recent.csv", UH, r"https?://", "urlhaus")):
            try:
                data = fetch_head(url.format(key=key), UH_KEEP) if label == "urlhaus" else fetch(url.format(key=key))
                write_if_valid(name, data, check_csv(pat, 10))
                status[label] = "ok"
            except Exception as e:
                # never print the key
                status[label] = "failed: %s" % str(e).replace(key, "***")
    try:
        news(status)
    except Exception as e:
        status["news"] = "failed: %s" % e
    try:
        review(status)
    except Exception as e:
        status["review"] = "failed: %s" % e
    files = {}
    for name in sorted(os.listdir(FEEDS)):
        if name == "manifest.json" or name.endswith(".tmp"):
            continue
        p = os.path.join(FEEDS, name)
        b = open(p, "rb").read()
        files[name] = {"sha256": hashlib.sha256(b).hexdigest(), "bytes": len(b)}
    manifest = {"schema": 1, "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "files": files, "status": status}
    with open(os.path.join(FEEDS, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=1)
    print(json.dumps(status, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
