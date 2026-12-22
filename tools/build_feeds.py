#!/usr/bin/env python3
"""Builds feeds/ for the app, run once a day by GitHub Actions (.github/workflows/daily-feeds.yml).

The app only downloads these files. It never uploads anything from the phone.

Writes into feeds/ (each source is independent; a failed source keeps yesterday's file):
  krcert-notice.xml        KrCERT/KNVD security notice RSS, copied as is
  malwarebazaar-recent.csv abuse.ch MalwareBazaar recent export (needs ABUSE_CH_KEY secret)
  urlhaus-recent.csv       abuse.ch URLhaus recent export, newest ~5 MB (needs ABUSE_CH_KEY secret)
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


def main():
    os.makedirs(FEEDS, exist_ok=True)
    status = {}
    try:
        write_if_valid("krcert-notice.xml", fetch(KRCERT), check_rss)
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
