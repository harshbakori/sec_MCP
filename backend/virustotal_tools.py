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