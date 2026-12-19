import csv
import datetime
import io
import ipaddress
import json
import os
import pathlib
import urllib.error
import urllib.parse
import urllib.request

DATASET_ID = "176455"
META_URL = "https://data.gov.tw/api/v2/rest/dataset/" + DATASET_ID
LIMIT = 32 * 1024 * 1024
HEADERS = {
    "User-Agent": "Privacy-Guard-Pro/0.3.1 (Taiwan 165 open-data client)",
    "Accept": "application/json,text/csv,*/*",
}


def is_government_https(url):
    try:
        parsed = urllib.parse.urlsplit(url)
        host = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port
        return (
            parsed.scheme == "https"
            and (host == "gov.tw" or host.endswith(".gov.tw"))
            and parsed.username is None
            and parsed.password is None
            and port in (None, 443)
        )
    except (TypeError, ValueError):
        return False


class GovernmentRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not is_government_https(newurl):
            raise urllib.error.URLError("Refusing redirect outside HTTPS gov.tw")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def get(url, accept, opener=None):
    if not is_government_https(url):
        raise SystemExit("Refusing non-government or non-HTTPS request URL: " + str(url))
    request = urllib.request.Request(url, headers={**HEADERS, "Accept": accept})
    safe_opener = opener or urllib.request.build_opener(GovernmentRedirectHandler())
    with safe_opener.open(request, timeout=45) as response:
        final_url = response.geturl()
        if not is_government_https(final_url):
            raise SystemExit("Refusing non-government or non-HTTPS resource URL: " + final_url)
        data = response.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise SystemExit("165 source response exceeds 32 MiB safety limit")
    return data, final_url


def find_dataset(obj):
    if isinstance(obj, dict):
        if str(obj.get("datasetId", obj.get("dataset_id", ""))) == DATASET_ID:
            return obj
        for value in obj.values():
            found = find_dataset(value)
            if found:
                return found
    elif isinstance(obj, list):
        for value in obj:
            found = find_dataset(value)
            if found:
                return found
    return None


def normalize_source_domain(value):
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if (
        not raw
        or len(raw) > 253
        or any(char in raw for char in "/\\@?#:*")
        or any(char.isspace() for char in raw)
    ):
        return None
    try:
        host = raw.rstrip(".").lower().encode("idna").decode("ascii")
        if len(host) > 253 or "." not in host:
            return None
        try:
            ipaddress.ip_address(host)
            return None
        except ValueError:
            pass
        labels = host.split(".")
        if any(
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or not all(char.isalnum() or char == "-" for char in label)
            for label in labels
        ):
            return None
        if all(label.isdigit() for label in labels):
            return None
        return host
    except (UnicodeError, ValueError):
        return None


def main():
    metadata_bytes, _ = get(META_URL, "application/json")
    metadata = json.loads(metadata_bytes.decode("utf-8-sig"))
    dataset = find_dataset(metadata) or (metadata if isinstance(metadata, dict) else None)
    if not isinstance(dataset, dict):
        raise SystemExit("Cannot locate dataset 176455 in official metadata response")

    title = str(dataset.get("title", ""))
    if "165" not in title or "停止解析" not in title:
        raise SystemExit("Dataset title does not match the expected Taiwan Police 165 suspended-domain dataset")

    distributions = dataset.get("distribution") or dataset.get("distributions") or []
    if isinstance(distributions, dict):
        distributions = [distributions]
    candidates = []
    for item in distributions:
        if not isinstance(item, dict):
            continue
        file_format = str(item.get("resourceFormat", "")).upper()
        resource_url = item.get("resourceDownloadUrl") or item.get("resourceDownloadURL")
        if file_format == "CSV" and isinstance(resource_url, str) and resource_url.startswith("https://"):
            candidates.append(resource_url)
    if not candidates:
        raise SystemExit("No HTTPS CSV resource was found in current official dataset metadata")

    raw, final_url = get(candidates[0], "text/csv,application/octet-stream,*/*")
    decoded = None
    for encoding in ("utf-8-sig", "big5", "cp950"):
        try:
            decoded = raw.decode(encoding)
            break
        except UnicodeDecodeError:
            pass
    if decoded is None:
        raise SystemExit("Cannot decode official CSV as UTF-8 or Big5")

    try:
        dialect = csv.Sniffer().sniff(decoded[:8192], delimiters=",;\\t")
    except csv.Error:
        dialect = csv.excel
    reader = csv.DictReader(io.StringIO(decoded), dialect=dialect)
    if not reader.fieldnames:
        raise SystemExit("Official CSV has no header")
    domain_column = next(
        (
            name
            for name in reader.fieldnames
            if name and ("網域" in name or name.strip().lower() in ("domain", "website_domain"))
        ),
        None,
    )
    if not domain_column:
        raise SystemExit("Cannot find expected 網域/domain column. Headers: " + repr(reader.fieldnames))

    domains = set()
    for row_number, row in enumerate(reader, start=1):
        if row_number > 500000:
            raise SystemExit("CSV exceeds 500,000-row safety limit")
        host = normalize_source_domain(row.get(domain_column))
        if host:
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
        "domains": sorted(domains),
    }

    output_path = pathlib.Path("threat-feed.json")
    if output_path.exists():
        try:
            previous = json.loads(output_path.read_text(encoding="utf-8"))
            if (
                previous.get("datasetId") == DATASET_ID
                and previous.get("sourceUpdatedAt") == source_modified
                and previous.get("domains") == output["domains"]
            ):
                output["generatedAt"] = previous.get("generatedAt", now)
        except (OSError, ValueError, AttributeError):
            pass

    output_path.write_text(
        json.dumps(output, ensure_ascii=False, separators=(",", ":")) + "\\n",
        encoding="utf-8",
    )
    print("Validated " + str(len(domains)) + " unique domains from Taiwan Police 165 dataset 176455.")
    print("Source metadata modified date: " + str(source_modified))
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as summary:
            summary.write(
                "## Taiwan Police 165 feed updated\\n\\n"
                "- Dataset: [176455](https://data.gov.tw/dataset/176455)\\n"
                "- Unique domains: " + str(len(domains)) + "\\n"
                "- Source modified date: " + str(source_modified) + "\\n"
                "- License: Government Open Data License v1.0\\n"
            )


if __name__ == "__main__":
    main()
