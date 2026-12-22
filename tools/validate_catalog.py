#!/usr/bin/env python3
"""Checks catalog.json the same way the app does (Catalog.validate in the app source).
Run before every push: python3 tools/validate_catalog.py catalog.json
A file that fails here is also refused by the app, which then keeps its built-in list."""
import json, re, sys

def strings(a, name, max_items, max_len):
    if a is None:
        return None
    if len(a) > max_items:
        return name + " 너무 많음"
    for i, v in enumerate(a):
        if not isinstance(v, str) or not (0 < len(v) <= max_len):
            return "%s[%d] 형식 오류" % (name, i)
    return None

def validate(o):
    if o.get("schema") != 1:
        return "schema 값이 1이 아님"
    v = o.get("version", "")
    if not v or len(v) > 40:
        return "version 없음"
    if not re.fullmatch(r"\d{4}\.\d{2}\.\d{2}-\d{2}", v):
        return "version은 YYYY.MM.DD-NN 형식 (앱은 문자열 순서로 새 판을 고름)"
    rules = o.get("rules")
    if not isinstance(rules, list) or not (0 < len(rules) <= 200):
        return "rules 개수가 맞지 않음"
    for i, r in enumerate(rules):
        for k in ("title", "status", "attack", "check"):
            if not isinstance(r.get(k), str) or not (0 < len(r[k]) <= 1000):
                return "rules[%d].%s 비었거나 너무 김" % (i, k)
    s = o.get("signals") or {}
    for k in ("ai_name_words", "url_shorteners", "abused_tlds"):
        e = strings(s.get(k), k, 500, 60)
        if e:
            return e
    for i, b in enumerate(s.get("brand_lookalikes") or []):
        t = b.get("token", "")
        if not re.fullmatch(r"[a-z0-9-]{5,40}", t):
            return "brand token 형식 오류 (영소문자·숫자 5~40자): " + t
        if not b.get("official"):
            return "official 없음: " + t
        e = strings(b.get("official"), "official", 20, 100)
        if e:
            return e
    for i, p in enumerate(s.get("risky_permissions") or []):
        if not re.fullmatch(r"[A-Za-z0-9_.]{3,120}", p.get("permission", "")):
            return "permission 형식 오류"
        if p.get("weight") not in (1, 2, 3):
            return "weight는 1~3"
        if not (0 < len(p.get("reason", "")) <= 200):
            return "reason 비었거나 너무 김"
    ai = s.get("official_ai_apps") or []
    if len(ai) > 50:
        return "official_ai_apps 너무 많음"
    for i, a in enumerate(ai):
        if not re.fullmatch(r"[A-Za-z0-9_.]{3,150}", a.get("package", "")):
            return "official_ai_apps package 형식 오류"
        if not (0 < len(a.get("name", "")) <= 40):
            return "official_ai_apps name 비었거나 너무 김"
        for c in a.get("certs") or []:
            if not re.fullmatch(r"[0-9a-f]{64}", c.lower().replace(":", "")):
                return "official_ai_apps cert는 SHA-256 16진수"
    cases = o.get("cases") or []
    if len(cases) > 50:
        return "cases 너무 많음"
    for i, c in enumerate(cases):
        if not re.fullmatch(r"\d{4}-\d{2}(-\d{2})?", c.get("date", "")):
            return "cases[%d].date 형식 오류" % i
        for k, mx in (("title", 80), ("story", 240), ("tip", 200), ("source", 40)):
            if not (0 < len(c.get(k, "")) <= mx):
                return "cases[%d].%s 글자 수 오류 (최대 %d)" % (i, k, mx)
        u = c.get("url", "")
        if len(u) > 400 or not re.fullmatch(r"https://[A-Za-z0-9.-]+(/\S*)?", u):
            return "cases[%d].url은 https 주소여야 함" % i
    return None

if __name__ == "__main__":
    raw = open(sys.argv[1], "rb").read()
    if len(raw) > 512 * 1024:
        sys.exit("파일이 512KB를 넘음")
    err = validate(json.loads(raw.decode("utf-8")))
    if err:
        sys.exit("거부: " + err)
    print("통과:", json.loads(raw)["version"])
