import requests
from backend.mcp_main import mcp

from config import VIRUSTOTAL_API_KEY, VIRUSTOTAL_BASE_URL

API_KEY = VIRUSTOTAL_API_KEY
BASE_URL = VIRUSTOTAL_BASE_URL

def get_headers():
    return {
        "x-apikey": API_KEY,
        "accept": "application/json"
    }

@mcp.tool()
def scan_url(url: str) -> dict:
    """Submits a URL to VirusTotal for scanning.

    This tool corresponds to the VirusTotal API v3 endpoint for scanning URLs.
    Reference: https://developers.virustotal.com/reference/url-scan

    Input:
    - url (str): The URL to be scanned.

    Output:
    - A dictionary containing the analysis ID and other information from the VirusTotal API if the submission is successful.
    - A dictionary with an "error" key if the submission fails.
    """
    headers = get_headers()
    payload = {"url": url}
    response = requests.post(f"{BASE_URL}/urls", headers=headers, data=payload)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_url_report(url: str) -> dict:
    """Retrieves the scan report for a given URL.

    This tool corresponds to the VirusTotal API v3 endpoint for retrieving URL reports.
    Reference: https://developers.virustotal.com/reference/url-info

    Input:
    - url (str): The URL for which to retrieve the report.

    Output:
    - A dictionary containing the full VirusTotal report for the URL if found.
    - A dictionary with an "error" key if the report is not found or an error occurs.
    """
    headers = get_headers()
    url_id = requests.utils.quote(url, safe="")
    response = requests.get(f"{BASE_URL}/urls/{url_id}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def scan_file(file_path: str) -> dict:
    """Uploads a file to VirusTotal for scanning.

    This tool corresponds to the VirusTotal API v3 endpoint for scanning files.
    Reference: https://developers.virustotal.com/reference/file-scan

    Input:
    - file_path (str): The path to the file to be scanned.

    Output:
    - A dictionary containing the analysis ID and other information from the VirusTotal API if the upload is successful.
    - A dictionary with an "error" key if the file is not found or the upload fails.
    """
    headers = get_headers()
    try:
        with open(file_path, "rb") as f:
            files = {"file": (file_path, f)}
            response = requests.post(f"{BASE_URL}/files", headers=headers, files=files)
            if response.status_code == 200:
                return response.json()
            else:
                return {"error": response.text}
    except FileNotFoundError:
        return {"error": f"File not found: {file_path}"}

@mcp.tool()
def get_file_report(file_hash: str) -> dict:
    """Retrieves the scan report for a given file hash (SHA-256).

    This tool corresponds to the VirusTotal API v3 endpoint for retrieving file reports.
    Reference: https://developers.virustotal.com/reference/file-info

    Input:
    - file_hash (str): The SHA-256, SHA-1 or MD5 hash of the file.

    Output:
    - A dictionary containing the full VirusTotal report for the file if found.
    - A dictionary with an "error" key if the report is not found or an error occurs.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/files/{file_hash}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_domain_report(domain: str) -> dict:
    """Retrieves information about a given domain.

    This tool corresponds to the VirusTotal API v3 endpoint for retrieving domain reports.
    Reference: https://developers.virustotal.com/reference/domain-info

    Input:
    - domain (str): The domain to retrieve information for.

    Output:
    - A dictionary containing the full VirusTotal report for the domain if found.
    - A dictionary with an "error" key if the report is not found or an error occurs.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/domains/{domain}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_ip_report(ip_address: str) -> dict:
    """Retrieves information about a given IP address.

    This tool corresponds to the VirusTotal API v3 endpoint for retrieving IP address reports.
    Reference: https://developers.virustotal.com/reference/ip-info

    Input:
    - ip_address (str): The IP address to retrieve information for.

    Output:
    - A dictionary containing the full VirusTotal report for the IP address if found.
    - A dictionary with an "error" key if the report is not found or an error occurs.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/ip_addresses/{ip_address}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_file_behaviours_summary(file_hash: str) -> dict:
    """Get a summary of all behavior reports for a file.

    This tool corresponds to the VirusTotal API v3 endpoint for getting a summary of all behavior reports for a file.
    Reference: https://docs.virustotal.com/reference/file-behaviours

    Input:
    - file_hash (str): The SHA-256, SHA-1 or MD5 hash of the file.

    Output:
    - A dictionary containing the summary of all behavior reports for the file.
    - A dictionary with an "error" key if the report is not found or an error occurs.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/files/{file_hash}/behaviours", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_file_behaviours_mitre_trees(file_hash: str) -> dict:
    """Get a summary of all MITRE ATT&CK techniques observed in a file.

    This tool corresponds to the VirusTotal API v3 endpoint for getting a summary of all MITRE ATT&CK techniques observed in a file.
    Reference: https://docs.virustotal.com/reference/file-behaviours

    Input:
    - file_hash (str): The SHA-256, SHA-1 or MD5 hash of the file.

    Output:
    - A dictionary containing the summary of all MITRE ATT&CK techniques observed in the file.
    - A dictionary with an "error" key if the report is not found or an error occurs.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/files/{file_hash}/behaviours_mitre_trees", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_file_behaviour_report(behaviour_id: str) -> dict:
    """Get a file behavior report from a sandbox.

    This tool corresponds to the VirusTotal API v3 endpoint for getting a file behavior report from a sandbox.
    Reference: https://docs.virustotal.com/reference/file-behaviours

    Input:
    - behaviour_id (str): The ID of the behavior report.

    Output:
    - A dictionary containing the file behavior report.
    - A dictionary with an "error" key if the report is not found or an error occurs.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/file_behaviours/{behaviour_id}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_file_behaviour_relationship(behaviour_id: str, relationship: str) -> dict:
    """Get objects related to a behaviour report.

    This tool corresponds to the VirusTotal API v3 endpoint for getting objects related to a behaviour report.
    Reference: https://docs.virustotal.com/reference/file-behaviours

    Input:
    - behaviour_id (str): The ID of the behavior report.
    - relationship (str): The relationship to retrieve.

    Output:
    - A dictionary containing the related objects.
    - A dictionary with an "error" key if the report is not found or an error occurs.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/file_behaviours/{behaviour_id}/{relationship}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_file_behaviour_html_report(behaviour_id: str) -> dict:
    """Get a detailed HTML behaviour report.

    This tool corresponds to the VirusTotal API v3 endpoint for getting a detailed HTML behaviour report.
    Reference: https://docs.virustotal.com/reference/file-behaviours

    Input:
    - behaviour_id (str): The ID of the behavior report.

    Output:
    - A dictionary containing the HTML behaviour report.
    - A dictionary with an "error" key if the report is not found or an error occurs.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/file_behaviours/{behaviour_id}/html", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_file_behaviour_evtx(behaviour_id: str) -> dict:
    """Get the EVTX file generated during a file's behavior analysis.

    This tool corresponds to the VirusTotal API v3 endpoint for getting the EVTX file generated during a file's behavior analysis.
    Reference: https://docs.virustotal.com/reference/file-behaviours

    Input:
    - behaviour_id (str): The ID of the behavior report.

    Output:
    - A dictionary containing the EVTX file.
    - A dictionary with an "error" key if the report is not found or an error occurs.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/file_behaviours/{behaviour_id}/evtx", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_file_behaviour_pcap(behaviour_id: str) -> dict:
    """Get the PCAP file generated during a file's behavior analysis.

    This tool corresponds to the VirusTotal API v3 endpoint for getting the PCAP file generated during a file's behavior analysis.
    Reference: https://docs.virustotal.com/reference/file-behaviours

    Input:
    - behaviour_id (str): The ID of the behavior report.

    Output:
    - A dictionary containing the PCAP file.
    - A dictionary with an "error" key if the report is not found or an error occurs.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/file_behaviours/{behaviour_id}/pcap", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_file_behaviour_memdump(behaviour_id: str) -> dict:
    """Get the memdump file generated during a file's behavior analysis.

    This tool corresponds to the VirusTotal API v3 endpoint for getting the memdump file generated during a file's behavior analysis.
    Reference: https://docs.virustotal.com/reference/file-behaviours

    Input:
    - behaviour_id (str): The ID of the behavior report.

    Output:
    - A dictionary containing the memdump file.
    - A dictionary with an "error" key if the report is not found or an error occurs.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/file_behaviours/{behaviour_id}/memdump", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def rescan_ip_address(ip_address: str) -> dict:
    """Request an IP address rescan (re-analyze)."""
    headers = get_headers()
    response = requests.post(f"{BASE_URL}/ip_addresses/{ip_address}/analyse", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_ip_address_comments(ip_address: str) -> dict:
    """Get comments on an IP address."""
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/ip_addresses/{ip_address}/comments", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def add_ip_address_comment(ip_address: str, comment: str) -> dict:
    """Add a comment to an IP address."""
    headers = get_headers()
    payload = {"data": {"type": "comment", "attributes": {"text": comment}}}
    response = requests.post(f"{BASE_URL}/ip_addresses/{ip_address}/comments", headers=headers, json=payload)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_ip_address_relationships(ip_address: str, relationship: str) -> dict:
    """Get objects related to an IP address."""
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/ip_addresses/{ip_address}/{relationship}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_ip_address_related_object_descriptors(ip_address: str, relationship: str) -> dict:
    """Get object descriptors related to an IP address."""
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/ip_addresses/{ip_address}/relationships/{relationship}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_ip_address_votes(ip_address: str) -> dict:
    """Get votes on an IP address."""
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/ip_addresses/{ip_address}/votes", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def add_ip_address_vote(ip_address: str, malicious: bool) -> dict:
    """Add a vote to an IP address."""
    headers = get_headers()
    verdict = "malicious" if malicious else "harmless"
    payload = {"data": {"type": "vote", "attributes": {"verdict": verdict}}}
    response = requests.post(f"{BASE_URL}/ip_addresses/{ip_address}/votes", headers=headers, json=payload)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def rescan_domain(domain: str) -> dict:
    """Request a domain rescan (re-analyze)."""
    headers = get_headers()
    response = requests.post(f"{BASE_URL}/domains/{domain}/analyse", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_domain_comments(domain: str) -> dict:
    """Get comments on a domain."""
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/domains/{domain}/comments", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def add_domain_comment(domain: str, comment: str) -> dict:
    """Add a comment to a domain."""
    headers = get_headers()
    payload = {"data": {"type": "comment", "attributes": {"text": comment}}}
    response = requests.post(f"{BASE_URL}/domains/{domain}/comments", headers=headers, json=payload)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_domain_relationships(domain: str, relationship: str) -> dict:
    """Get objects related to a domain."""
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/domains/{domain}/{relationship}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_domain_related_object_descriptors(domain: str, relationship: str) -> dict:
    """Get object descriptors related to a domain."""
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/domains/{domain}/relationships/{relationship}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_dns_resolution(resolution_id: str) -> dict:
    """Get a DNS resolution object."""
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/resolutions/{resolution_id}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_domain_votes(domain: str) -> dict:
    """Get votes on a domain."""
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/domains/{domain}/votes", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def add_domain_vote(domain: str, malicious: bool) -> dict:
    """Add a vote to a domain."""
    headers = get_headers()
    verdict = "malicious" if malicious else "harmless"
    payload = {"data": {"type": "vote", "attributes": {"verdict": verdict}}}
    response = requests.post(f"{BASE_URL}/domains/{domain}/votes", headers=headers, json=payload)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_url_for_large_file_upload() -> dict:
    """Get a URL for uploading large files."""
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/files/upload_url", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def rescan_file(file_hash: str) -> dict:
    """Request a file rescan (re-analyze)."""
    headers = get_headers()
    response = requests.post(f"{BASE_URL}/files/{file_hash}/analyse", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_file_download_url(file_hash: str) -> dict:
    """Get a file’s download URL."""
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/files/{file_hash}/download_url", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def download_file(file_hash: str, destination_path: str) -> dict:
    """Download a file."""
    headers = get_headers()
    download_url_response = get_file_download_url(file_hash)
    if "error" in download_url_response:
        return download_url_response
    download_url = download_url_response.get("data")
    if not download_url:
        return {"error": "Could not get download URL"}
    response = requests.get(download_url, headers=headers)
    if response.status_code == 200:
        with open(destination_path, "wb") as f:
            f.write(response.content)
        return {"status": "success", "path": destination_path}
    else:
        return {"error": response.text}

@mcp.tool()
def get_file_comments(file_hash: str) -> dict:
    """Get comments on a file."""
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/files/{file_hash}/comments", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def add_file_comment(file_hash: str, comment: str) -> dict:
    """Add a comment to a file."""
    headers = get_headers()
    payload = {"data": {"type": "comment", "attributes": {"text": comment}}}
    response = requests.post(f"{BASE_URL}/files/{file_hash}/comments", headers=headers, json=payload)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_file_relationships(file_hash: str, relationship: str) -> dict:
    """Get objects related to a file."""
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/files/{file_hash}/{relationship}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_file_related_object_descriptors(file_hash: str, relationship: str) -> dict:
    """Get object descriptors related to a file."""
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/files/{file_hash}/relationships/{relationship}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_crowdsourced_sigma_rule(rule_id: str) -> dict:
    """Get a crowdsourced Sigma rule object."""
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/sigma_rules/{rule_id}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_crowdsourced_yara_ruleset(ruleset_id: str) -> dict:
    """Get a crowdsourced YARA ruleset."""
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/yara_rulesets/{ruleset_id}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_file_votes(file_hash: str) -> dict:
    """Get votes on a file."""
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/files/{file_hash}/votes", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def add_file_vote(file_hash: str, malicious: bool) -> dict:
    """Add a vote on a file."""
    headers = get_headers()
    verdict = "malicious" if malicious else "harmless"
    payload = {"data": {"type": "vote", "attributes": {"verdict": verdict}}}
    response = requests.post(f"{BASE_URL}/files/{file_hash}/votes", headers=headers, json=payload)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_all_file_behaviour_reports(file_hash: str) -> dict:
    """Get all behavior reports for a file."""
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/files/{file_hash}/behaviours", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_file_behaviour_related_object_descriptors(behaviour_id: str, relationship: str) -> dict:
    """Get object descriptors related to a behaviour report."""
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/file_behaviours/{behaviour_id}/relationships/{relationship}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def rescan_url(url: str) -> dict:
    """Request a URL rescan (re-analyze)."""
    headers = get_headers()
    url_id = requests.utils.quote(url, safe="")
    response = requests.post(f"{BASE_URL}/urls/{url_id}/analyse", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_url_comments(url: str) -> dict:
    """Get comments on a URL."""
    headers = get_headers()
    url_id = requests.utils.quote(url, safe="")
    response = requests.get(f"{BASE_URL}/urls/{url_id}/comments", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def add_url_comment(url: str, comment: str) -> dict:
    """Add a comment on a URL."""
    headers = get_headers()
    url_id = requests.utils.quote(url, safe="")
    payload = {"data": {"type": "comment", "attributes": {"text": comment}}}
    response = requests.post(f"{BASE_URL}/urls/{url_id}/comments", headers=headers, json=payload)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_url_relationships(url: str, relationship: str) -> dict:
    """Get objects related to a URL."""
    headers = get_headers()
    url_id = requests.utils.quote(url, safe="")
    response = requests.get(f"{BASE_URL}/urls/{url_id}/{relationship}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_url_related_object_descriptors(url: str, relationship: str) -> dict:
    """Get object descriptors related to a URL."""
    headers = get_headers()
    url_id = requests.utils.quote(url, safe="")
    response = requests.get(f"{BASE_URL}/urls/{url_id}/relationships/{relationship}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_url_votes(url: str) -> dict:
    """Get votes on a URL."""
    headers = get_headers()
    url_id = requests.utils.quote(url, safe="")
    response = requests.get(f"{BASE_URL}/urls/{url_id}/votes", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def add_url_vote(url: str, malicious: bool) -> dict:
    """Add a vote on a URL."""
    headers = get_headers()
    url_id = requests.utils.quote(url, safe="")
    verdict = "malicious" if malicious else "harmless"
    payload = {"data": {"type": "vote", "attributes": {"verdict": verdict}}}
    response = requests.post(f"{BASE_URL}/urls/{url_id}/votes", headers=headers, json=payload)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_latest_comments(limit: int = 10) -> dict:
    """Get latest comments."""
    headers = get_headers()
    params = {"limit": limit}
    response = requests.get(f"{BASE_URL}/comments", headers=headers, params=params)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_comment(comment_id: str) -> dict:
    """Get a comment object."""
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/comments/{comment_id}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def delete_comment(comment_id: str) -> dict:
    """Delete a comment."""
    headers = get_headers()
    response = requests.delete(f"{BASE_URL}/comments/{comment_id}", headers=headers)
    if response.status_code == 204:
        return {"status": "success"}
    else:
        return {"error": response.text}

@mcp.tool()
def get_comment_relationships(comment_id: str, relationship: str) -> dict:
    """Get objects related to a comment."""
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/comments/{comment_id}/{relationship}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_comment_related_object_descriptors(comment_id: str, relationship: str) -> dict:
    """Get object descriptors related to a comment."""
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/comments/{comment_id}/relationships/{relationship}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def add_comment_vote(comment_id: str, malicious: bool) -> dict:
    """Add a vote to a comment."""
    headers = get_headers()
    verdict = "malicious" if malicious else "harmless"
    payload = {"data": {"type": "vote", "attributes": {"verdict": verdict}}}
    response = requests.post(f"{BASE_URL}/comments/{comment_id}/votes", headers=headers, json=payload)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_analysis(analysis_id: str) -> dict:
    """Get a URL / file analysis."""
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/analyses/{analysis_id}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_analysis_relationships(analysis_id: str, relationship: str) -> dict:
    """Get objects related to an analysis."""
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/analyses/{analysis_id}/{relationship}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_analysis_related_object_descriptors(analysis_id: str, relationship: str) -> dict:
    """Get object descriptors related to an analysis."""
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/analyses/{analysis_id}/relationships/{relationship}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_submission(submission_id: str) -> dict:
    """Get a submission object."""
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/submissions/{submission_id}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_operation(operation_id: str) -> dict:
    """Get an operation object."""
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/operations/{operation_id}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}
