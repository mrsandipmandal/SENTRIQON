# Sentriqon প্রথমবার চালু করার সহজ গাইড (বাংলা)

এই গাইডে দেখানো হয়েছে: Sentriqon প্রথমবার চালু করা, একটা টেন্যান্ট বানানো, একটা স্ক্যান চালানো আর রিপোর্ট দেখা। সব কমান্ড লিনাক্স/ম্যাক-এ চলবে।

## ১. প্রস্তুতি

Sentriqon একটা Python প্রজেক্ট। আগে এগুলো লাগবে:

- Python 3.12 বা তার উপরে
- uv (প্যাকেজ ম্যানেজার)
- PostgreSQL (প্রোডাকশনের জন্য), টেস্টের জন্য SQLite চলবে

প্রজেক্ট ফোল্ডারে যান এবং ডিপেন্ডেন্সি বসান:

```bash
cd /media/sandip/Pro/OpenSource/SENTRIQON
uv sync
```

## ২. পরিবেশ ভেরিয়েবল সেট করুন

প্রথমবারের জন্য একটা SQLite ডেটাবেস ও আর্টিফ্যাক্ট ফোল্ডার ব্যবহার করুন (প্রোডাকশনে PostgreSQL ব্যবহার করুন):

```bash
mkdir -p /tmp/sentriqon-demo/artifacts
export SENTRIQON_DATABASE_URL=sqlite:////tmp/sentriqon-demo/demo.db
export SENTRIQON_ARTIFACT_DIR=/tmp/sentriqon-demo/artifacts
```

## ৩. টেন্যান্ট বানান

একটা টেন্যান্ট ও অ্যাডমিন ক্রেডেনশিয়াল বানান। এটা API key একবার দেখাবে, সংরক্ষণ করুন:

```bash
uv run python scripts/bootstrap.py --tenant "Demo Org" --slug demo-org \
  --email admin@demo.test --name "Demo Admin" --role security_lead
```

আউটপুটে দেখবেন:

```
tenant_id: ten_xxx
api_key:   sq_xxx
```

API key কেউ দেখাবে না আবার। এটা একটা সিক্রেট।

## ৪. API চালু করুন

একটা টার্মিনালে API চালান:

```bash
SENTRIQON_DATABASE_URL=sqlite:////tmp/sentriqon-demo/demo.db \
SENTRIQON_ARTIFACT_DIR=/tmp/sentriqon-demo/artifacts \
uv run uvicorn --app-dir apps/api sentriqon_api.main:app --host 127.0.0.1 --port 8000
```

পরীক্ষা করুন:

```bash
curl http://127.0.0.1:8000/healthz
# {"status":"ok","version":"0.0.0"}
```

## ৫. টার্গেট বানান ও যাচাই করুন

```bash
KEY=...   # উপরের api_key
BASE=http://127.0.0.1:8000
H=(-H "X-API-Key: $KEY" -H "Content-Type: application/json")

# টার্গেট বানান
T=$(curl -s "${H[@]}" -X POST $BASE/api/v1/targets \
  -d '{"kind":"web","value":"https://example.com"}')
TID=$(echo "$T" | jq -r .id)
TOK=$(echo "$T" | jq -r .verification_token)

# ownership token দিয়ে যাচাই করুন
curl -s "${H[@]}" -X POST $BASE/api/v1/targets/$TID/verify \
  -d "{\"observed_token\":\"$TOK\"}"
```

## ৬. স্কোপ ও অনুমোদন বানান

```bash
S=$(curl -s "${H[@]}" -X POST $BASE/api/v1/scopes \
  -d "{\"target_id\":\"$TID\",\"hosts\":[\"example.com\"],\"url_prefixes\":[\"https://example.com/\"],\"ports\":[443],\"environment\":\"lab\",\"allowed_test_categories\":[\"passive\"],\"max_requests_per_second\":2,\"max_concurrency\":1,\"max_duration_seconds\":60,\"expires_at\":\"2027-12-31T00:00:00Z\"}")
SID=$(echo "$S" | jq -r .id)

# engagement authorization
curl -s "${H[@]}" -X POST $BASE/api/v1/authorizations \
  -d "{\"target_id\":\"$TID\",\"evidence_ref\":\"demo://engagement-1\",\"expires_at\":\"2027-12-31T00:00:00Z\"}"
```

## ৭. স্ক্যান প্ল্যান বানান, অনুমোদন দিন, স্ক্যান শুরু করুন

```bash
P=$(curl -s "${H[@]}" -X POST $BASE/api/v1/scan-plans \
  -d "{\"target_id\":\"$TID\",\"scope_id\":\"$SID\",\"profile\":\"passive\",\"environment\":\"lab\",\"adapter_ids\":[\"mock-lab\"]}")
PID=$(echo "$P" | jq -r .id)

A=$(curl -s "${H[@]}" -X POST $BASE/api/v1/scan-plans/$PID/approve \
  -d '{"expires_at":"2027-12-31T00:00:00Z"}')
AID=$(echo "$A" | jq -r .id)

C=$(curl -s "${H[@]}" -X POST $BASE/api/v1/scans \
  -d "{\"plan_id\":\"$PID\",\"approval_id\":\"$AID\",\"idempotency_key\":\"demo-scan-1\"}")
SCN=$(echo "$C" | jq -r .id)
```

## ৮. ওয়ার্কার চালান (আলাদা টার্মিনালে)

API কখনো নিজে স্ক্যান চালায় না। ওয়ার্কার চালান:

```bash
SENTRIQON_DATABASE_URL=sqlite:////tmp/sentriqon-demo/demo.db \
SENTRIQON_ARTIFACT_DIR=/tmp/sentriqon-demo/artifacts \
uv run python scripts/run_worker.py --once
# scn_xxx completed
```

## ৯. ফাইন্ডিং দেখুন

```bash
curl -s "${H[@]}" "$BASE/api/v1/findings?scan_id=$SCN" | jq
```

## ১০. রিপোর্ট বানান ও দেখুন

```bash
R=$(curl -s "${H[@]}" -X POST $BASE/api/v1/reports \
  -d "{\"scan_id\":\"$SCN\",\"format\":\"json\"}")
RID=$(echo "$R" | jq -r .id)
curl -s "${H[@]}" $BASE/api/v1/reports/$RID | jq '.summary'
```

## ১১. ড্যাশবোর্ড (ঐচ্ছিক)

```bash
python3 -m http.server 8001 --directory apps/dashboard
```

ব্রাউজারে `http://127.0.0.1:8001` খুলুন। API base `http://127.0.0.1:8000` এবং API key দিন।

## ১২. MCP সার্ভার (ঐচ্ছিক)

MCP সার্ভার প্যাকেজ হিসেবে ইনস্টল করে চালানো যায়:

```bash
uvx --from . sentriqon mcp
```

অথবা ইনস্টল করা থাকলে এন্ট্রি পয়েন্ট দিয়ে:

```bash
sentriqon mcp
```

প্রয়োজনীয় পরিবেশ ভেরিয়েবল:

- `SENTRIQON_TENANT_ID` (বাধ্যতামূলক) — টেন্যান্ট আইডি।
- `SENTRIQON_DATABASE_URL` — ডেটাবেস URL (ডিফল্ট SQLite)।
- `SENTRIQON_ARTIFACT_DIR` — আর্টিফ্যাক্ট ফোল্ডার।
- `SENTRIQON_ACTOR` (ঐচ্ছিক) — অ্যাক্টর নাম, ডিফল্ট `mcp`।
- `SENTRIQON_CORS_ALLOWED_ORIGINS` (ঐচ্ছিক) — কমা-বিচ্ছিন্ন origin তালিকা; খালি হলে শুধু localhost।

## PyPI থেকে ইনস্টল, সেটআপ ও আপগ্রেড

Python ≥ 3.12 এবং `uv` বা `pipx` থাকতে হবে:

```bash
# ১. PyPI থেকে ইনস্টল (লোকাল চেকআউট থেকে হলে: uv tool install .)
uv tool install sentriqon
# অথবা: pipx install sentriqon

# ২. এক কমান্ডে সেটআপ (ডাটাবেস তৈরি, migration, tenant bootstrap,
#    API key একবার প্রিন্ট, এবং ~/.config/sentriqon/.env mode 0600-এ সংরক্ষণ)
sentriqon setup --tenant Acme --slug acme --email admin@acme.test --name "Acme Admin"
# ঐচ্ছিক: --role, --db, --artifacts, --force

# ৩. external scanner tool গুলো ইনস্টল (ডিফল্টভাবে ইনস্টল হয় না)
sentriqon setup install tools
# ঐচ্ছিক: --tools-dir, --tool, --force

# ৪. stdio MCP সার্ভার চালান (স্বয়ংক্রিয়ভাবে ~/.config/sentriqon/.env পড়ে)
sentriqon mcp

# ইনস্টল করা সংস্করণ দেখুন
sentriqon mcp -v
sentriqon setup -v

# নতুন রিলিজে আপগ্রেড এবং বাকি DB migration চালানো
uv tool upgrade sentriqon   # অথবা: pipx upgrade sentriqon
sentriqon update
```

উদাহরণ:

```bash
SENTRIQON_TENANT_ID=ten_xxx \
SENTRIQON_DATABASE_URL=sqlite:////tmp/sentriqon-demo/demo.db \
uvx --from . sentriqon mcp
```

## মনে রাখবেন

- API key একবার দেখায়, হারিয়ে গেলে নতুন বানাতে হবে।
- ওয়ার্কার ছাড়া স্ক্যান চালবে না।
- `mock-lab` অ্যাডাপ্টার ল্যাবের জন্য; প্রোডাকশনে এটা ব্যবহার করবেন না।
- ডেমো শেষে `/tmp/sentriqon-demo` ফোল্ডার মুছে ফেলুন।
