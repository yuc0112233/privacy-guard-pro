import csv
import datetime
import io
import ipaddress
import json
import pathlib
import urllib.error
import urllib.parse
import urllib.request

DATASET_ID = "176455"
META_URL = "https://data.gov.tw/api/v2/rest/dataset/" + DATASET_ID
LIMIT = 32 * 1024 * 1024
headers = {"User-Agent": "Privacy-Guard-Pro/0.2.6 (Taiwan 165 open-data client)", "Accept": "application/json,text/csv,*/*"}

def is_government_https(url):
    try:
        parsed = urllib.parse.urlsplit(url)
        host = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port
        return (parsed.scheme == "https" and
                (host == "gov.tw" or host.endswith(".gov.tw")) and
                parsed.username is None and parsed.password is None and
                port in (None, 443))
    except ValueError:
        return False

class GovernmentRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not is_government_https(newurl):
            raise urllib.error.URLError("Refusing redirect outside HTTPS gov.tw")
        return super().redirect_request(req, fp, code, msg, headers, newurl)

government_opener = urllib.request.build_opener(GovernmentRedirectHandler())

def get(url, accept):
    if not is_government_https(url):
        raise SystemExit("Refusing non-government or non-HTTPS request URL: " + str(url))
    req = urllib.request.Request(url, headers={**headers, "Accept": accept})
    with government_opener.open(req, timeout=45) as response:
        final_url = response.geturl()
        if not is_government_https(final_url):
            raise SystemExit("Refusing non-government or non-HTTPS resource URL: " + final_url)
        data = response.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise SystemExit("165 source response exceeds 32 MiB safety limit")
    return data, final_url

metadata_bytes, _ = get(META_URL, "application/json")
metadata = json.loads(metadata_bytes.decode("utf-8-sig"))

def find_dataset(obj):
    if isinstance(obj, dict):
        if str(obj.get("datasetId", obj.get("dataset_id", ""))) == DATASET_ID:
            return obj
        for value in obj.values():
            found = find_dataset(value)
            if found: return found
    elif isinstance(obj, list):
        for value in obj:
            found = find_dataset(value)
            if found: return found
    return None

dataset = find_dataset(metadata) or (metadata if isinstance(metadata, dict) else None)
if not isinstance(dataset, dict):
    raise SystemExit("Cannot locate dataset 176455 in official metadata response")
title = str(dataset.get("title", ""))
if "165" not in title or "停止解析" not in title:
    raise SystemExit("Dataset title does not match the expected Taiwan Police 165 suspended-domain dataset")
distributions = dataset.get("distribution") or dataset.get("distributions") or []
if isinstance(distributions, dict): distributions = [distributions]
candidates = []
for item in distributions:
    if not isinstance(item, dict): continue
    fmt = str(item.get("resourceFormat", "")).upper()
    url = item.get("resourceDownloadUrl") or item.get("resourceDownloadURL")
    if fmt == "CSV" and isinstance(url, str) and url.startswith("https://"):
        candidates.append((url, item))
if not candidates:
    raise SystemExit("No HTTPS CSV resource was found in current official dataset metadata")
resource_url, resource_meta = candidates[0]
raw, final_url = get(resource_url, "text/csv,application/octet-stream,*/*")
text = None
for encoding in ("utf-8-sig", "big5", "cp950"):
    try:
        text = raw.decode(encoding)
        break
    except UnicodeDecodeError:
        pass
if text is None:
    raise SystemExit("Cannot decode official CSV as UTF-8 or Big5")
try:
    dialect = csv.Sniffer().sniff(text[:8192], delimiters=",;\t")
except csv.Error:
    dialect = csv.excel
reader = csv.DictReader(io.StringIO(text), dialect=dialect)
if not reader.fieldnames:
    raise SystemExit("Official CSV has no header")
domain_column = next((name for name in reader.fieldnames if name and ("網域" in name or name.strip().lower() in ("domain", "website_domain"))), None)
if not domain_column:
    raise SystemExit("Cannot find expected 網域/domain column. Headers: " + repr(reader.fieldnames))
domains = set()
rows = 0
for row in reader:
    rows += 1
    if rows > 500000:
        raise SystemExit("CSV exceeds 500,000-row safety limit")
    value = (row.get(domain_column) or "").strip()
    if not value or len(value) > 253 or "*" in value or "/" in value or " " in value:
        continue
    try:
        host = urllib.parse.urlsplit(value if "://" in value else "https://" + value).hostname
        if not host: continue
        host = host.rstrip(".").lower().encode("idna").decode("ascii")
        if len(host) > 253 or "." not in host: continue
        ipaddress.ip_address(host)
        continue
    except ValueError:
        pass
    except Exception:
        continue
    labels = host.split(".")
    if any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-") or not all(c.isalnum() or c == "-" for c in label) for label in labels):
        continue
    domains.add(host)
if not domains:
    raise SystemExit("No valid domains parsed; refusing to overwrite the last known feed")
if len(domains) > 300000:
    raise SystemExit("Domain count exceeds 300,000 safety limit")
now = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
source_modified = dataset.get("modifiedDate") or dataset.get("modified") or dataset.get("modifiedDateTime")
output = {
    "schemaVersion": 1,
    "source": "Taiwan Police 165",
    "datasetId": DATASET_ID,
    "datasetTitle": title,
    "sourceUrl": "https://data.gov.tw/dataset/176455",
    "license": "政府資料開放授權條款-第1版",
    "generatedAt": now,
    "sourceUpdatedAt": source_modified,
    "resourceUrl": final_url,
    "entryCount": len(domains),
    "domains": sorted(domains)
}
output_path = pathlib.Path("threat-feed.json")
if output_path.exists():
    try:
        previous = json.loads(output_path.read_text(encoding="utf-8"))
        if (previous.get("datasetId") == DATASET_ID and
                previous.get("sourceUpdatedAt") == source_modified and
                previous.get("domains") == output["domains"]):
            output["generatedAt"] = previous.get("generatedAt", now)
    except (OSError, ValueError, AttributeError):
        pass
output_path.write_text(json.dumps(output, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
print("Validated " + str(len(domains)) + " unique domains from Taiwan Police 165 dataset 176455.")
print("Source metadata modified date: " + str(source_modified))
with open(__import__("os").environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
    summary.write("## Taiwan Police 165 feed updated\n\n- Dataset: [176455](https://data.gov.tw/dataset/176455)\n- Unique domains: " + str(len(domains)) + "\n- Source modified date: " + str(source_modified) + "\n- License: Government Open Data License v1.0\n")
