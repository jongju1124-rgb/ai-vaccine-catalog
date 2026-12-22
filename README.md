# AI 백신 가드: 점검 항목

AI 백신 가드 앱이 하루에 한 번 이 저장소의 `catalog.json`을 받아 씁니다.
앱을 다시 설치하지 않아도 여기를 고치면 다음 갱신 때 폰에 반영돼요.

## 앱이 쓰는 방식
- 주소: `https://raw.githubusercontent.com/<계정>/<저장소>/main/catalog.json`
- 받은 파일이 형식 검사를 통과하고, `version`이 앱에 든 판보다 같거나 새로울 때만 씁니다. 아니면 앱에 든 기본 목록을 써요.
- `signals`는 경고를 **더하기만** 합니다. 앱이나 사이트를 안전하다고 표시하거나 경고를 끄는 항목은 없어요. 그래서 파일이 잘못 바뀌어도 보호가 꺼지지는 않아요.

## 고칠 때
1. `catalog.json` 수정, `version`을 `YYYY.MM.DD-NN`으로 올리기 (예: `2026.12.21-01`)
2. `python3 tools/validate_catalog.py catalog.json` 으로 확인
3. main에 올리기

## 항목
- `rules`: 공격 유형과 앱의 대응 (화면 '공격 유형과 대응'에 표시)
- `signals.ai_name_words`: AI 앱 사칭으로 볼 이름 단어 (영문은 소문자)
- `signals.url_shorteners`: 단축 URL 도메인 (예: `bit.ly`)
- `signals.abused_tlds`: 피싱에 자주 쓰이는 최상위 도메인 (점 없이, 예: `top`)
- `signals.brand_lookalikes`: `{"token": "kbstar", "official": ["kbstar.com"]}` 형식. 토큰이 주소에 있는데 공식 도메인이 아니면 사칭 경고. 토큰은 5자 이상
- `signals.risky_permissions`: `{"permission": "android.permission.X", "weight": 1~3, "reason": "화면에 보일 설명"}`. 허용된 앱에 점수를 더함

## 출처
`tools/decepticon_index.py`는 디셉티콘(Apache-2.0) 스킬 머리말의 MITRE 번호만 읽어 정리합니다. 디셉티콘을 실행하지 않아요. 자세한 출처는 NOTICE.

## 매일 자동 갱신 (서버 없음, GitHub Actions)
`.github/workflows/daily-feeds.yml`이 매일 03:10(한국 시각)에 `tools/build_feeds.py`를 돌려 `feeds/`를 갱신합니다. Actions 탭에서 바로 실행할 수도 있어요.
- `feeds/krcert-notice.xml`: KrCERT 보안 공지 RSS
- `feeds/malwarebazaar-recent.csv`, `feeds/urlhaus-recent.csv`: abuse.ch 최근 악성 파일·URL 목록. 저장소 Settings → Secrets and variables → Actions에 `ABUSE_CH_KEY`(auth.abuse.ch 무료 키)를 넣어야 받아요. 키는 저장소 밖으로 나가지 않아요.
- `feeds/review.json`: 지난 실행 뒤 새로 생긴 MITRE ATLAS 기법, 아직 점검 항목에 없는 디셉티콘 모바일 스킬. 사람이 보고 `catalog.json`을 고칠 때 쓰는 목록이에요. 점검 항목은 자동으로 바뀌지 않아요.
- `feeds/manifest.json`: 각 파일의 sha256과 출처별 결과. 앱은 sha256이 맞는 파일만 씁니다.

앱은 이 저장소에서 파일을 받기만 하고, 폰의 정보는 어디로도 보내지 않아요. 공개 저장소의 예약 실행은 무료예요.
