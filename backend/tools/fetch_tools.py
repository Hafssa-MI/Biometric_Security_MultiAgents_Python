import httpx
from typing import Optional

MITRE_BASE_URL = "https://attack.mitre.org/techniques"
NIST_NVD_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

def fetch_mitre_technique(technique_id: str) -> dict:
    url = f"https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/attack-pattern/attack-pattern--{technique_id}.json"
    try:
        with httpx.Client(timeout=10) as client:
            response = client.get(url)
            if response.status_code == 200:
                return {"status": "ok", "data": response.text[:3000]}
            return {"status": "error", "message": f"HTTP {response.status_code}"}
    except Exception as e:
        return {"status": "error", "message": str(e)}

def search_nist_cves(keyword: str, results_per_page: int = 3) -> dict:
    params = {
        "keywordSearch": keyword,
        "resultsPerPage": results_per_page
    }
    try:
        with httpx.Client(timeout=15) as client:
            response = client.get(NIST_NVD_BASE_URL, params=params)
            if response.status_code == 200:
                data = response.json()
                vulnerabilities = data.get("vulnerabilities", [])
                simplified = []
                for v in vulnerabilities:
                    cve = v.get("cve", {})
                    cve_id = cve.get("id", "N/A")
                    descriptions = cve.get("descriptions", [])
                    desc = next((d["value"] for d in descriptions if d["lang"] == "en"), "No description")
                    published = cve.get("published", "N/A")
                    simplified.append({
                        "id": cve_id,
                        "published": published,
                        "description": desc[:500]
                    })
                return {"status": "ok", "results": simplified}
            return {"status": "error", "message": f"HTTP {response.status_code}"}
    except Exception as e:
        return {"status": "error", "message": str(e)}

def fetch_mitre_attack_summary(attack_type: str) -> str:
    attack_queries = {
        "replay": "T1550",
        "brute_force": "T1110",
        "credential_stuffing": "T1110.004",
        "deepfake": "T1566",
        "presentation_attack": "T1078"
    }

    summaries = {
        "replay": (
            "Replay Attack (MITRE T1550): Adversaries may use stolen credentials or "
            "captured biometric samples to bypass authentication. In biometric systems, "
            "this manifests as replaying a previously captured valid sample. Indicators: "
            "identical scores across multiple attempts, high success rate, no liveness variation."
        ),
        "brute_force": (
            "Brute Force Attack (MITRE T1110): Adversaries try many authentication attempts "
            "to guess valid credentials or samples. In biometric context: hill-climbing attacks "
            "where scores gradually increase. Indicators: many attempts, incrementally rising scores."
        ),
        "credential_stuffing": (
            "Credential Stuffing (MITRE T1110.004): Use of stolen credential databases "
            "to gain unauthorized access. Indicators: multiple users attacked from same device/IP, "
            "perfect scores from unknown devices."
        ),
        "deepfake": (
            "Deepfake/Synthetic Media Injection (MITRE T1566 variant): Adversaries use AI-generated "
            "biometric samples to spoof authentication. Indicators: perfect scores on first attempt, "
            "unknown device, foreign location, no prior history for user."
        ),
        "presentation_attack": (
            "Presentation Attack (MITRE T1078): Use of physical artifacts (photos, masks, fake fingers) "
            "to spoof biometric sensors. Indicators: unusual score patterns, failed liveness checks, "
            "repeated attempts with artifacts."
        )
    }

    for key, summary in summaries.items():
        if key in attack_type.lower():
            return summary

    return (
        f"No specific MITRE mapping found for '{attack_type}'. "
        "Refer to MITRE ATT&CK framework authentication bypass techniques (T1078, T1110, T1550)."
    )

def format_cve_results(results: dict) -> str:
    if results["status"] == "error":
        return f"Failed to fetch CVE data: {results['message']}"
    
    items = results.get("results", [])
    if not items:
        return "No relevant CVEs found."
    
    lines = []
    for item in items:
        lines.append(f"CVE: {item['id']} | Published: {item['published']}\n{item['description']}")
    
    return "\n\n".join(lines)