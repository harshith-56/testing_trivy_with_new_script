import json
import requests
import os
import re

GITHUB_TOKEN = os.environ["GITHUB_TOKEN"]
REPO = os.environ["REPO"]
#headers 
headers = {
    "Authorization": f"Bearer {GITHUB_TOKEN}",
    "Accept": "application/vnd.github+json"
}

# ----------------------------------------
# Fetch ALL issues with pagination
# ----------------------------------------
def get_all_existing_vuln_ids():
    vuln_ids = set()
    page = 1

    while True:
        url = f"https://api.github.com/repos/{REPO}/issues?state=open&per_page=100&page={page}"
        res = requests.get(url, headers=headers)

        if res.status_code != 200:
            print("Error fetching issues:", res.text)
            break

        issues = res.json()

        # Stop when no more issues
        if not issues:
            break

        for issue in issues:
            title = issue.get("title", "")

            # Extract CVE / GHSA IDs
            matches = re.findall(r"(CVE-\d{4}-\d+|GHSA-[\w-]+)", title)
            for m in matches:
                vuln_ids.add(m)

        page += 1

    return vuln_ids

# ----------------------------------------
# Create issue
# ----------------------------------------
def create_issue(title):
    url = f"https://api.github.com/repos/{REPO}/issues"
    data = {"title": title}

    res = requests.post(url, headers=headers, json=data)

    if res.status_code != 201:
        print("Failed to create issue:", res.text)

# ----------------------------------------
# Load Trivy results
# ----------------------------------------
with open("trivy-results.json") as f:
    data = json.load(f)

existing_vuln_ids = get_all_existing_vuln_ids()
seen = set()

# ----------------------------------------
# Process vulnerabilities
# ----------------------------------------
for result in data.get("Results", []):
    for vuln in result.get("Vulnerabilities", []):

        if vuln["Severity"] not in ["HIGH", "CRITICAL"]:
            continue

        vuln_id = vuln.get("VulnerabilityID")
        pkg = vuln.get("PkgName", "unknown")
        title_text = vuln.get("Title") or vuln_id

        severity = "Critical" if vuln["Severity"] == "CRITICAL" else "High"

        # include CVE/GHSA in title (important for dedup)
        title = f"[{vuln_id}] {pkg}: {title_text}\n{severity}"

        key = (vuln_id, pkg)

        # Skip duplicates within same run
        if key in seen:
            continue
        seen.add(key)

        # Skip if already exists (based on CVE)
        if vuln_id in existing_vuln_ids:
            continue

        print("Creating issue:", title)
        create_issue(title)