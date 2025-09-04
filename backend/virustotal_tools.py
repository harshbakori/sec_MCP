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
    """Get a summary of all behavior reports for a file. This tool provides a high-level overview of a file's activities when executed in a sandbox.

    Use Case: An analyst has a suspicious file and wants to quickly understand its behavior without going through detailed sandbox reports. They can use this tool to get a summary of the file's actions, such as which files it created, which registry keys it modified, and which network connections it made.

    Input:
    - file_hash (str): The SHA-256, SHA-1 or MD5 hash of the file.

    Output:
    - A dictionary containing the summary of all behavior reports for the file, or an error message.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/files/{file_hash}/behaviours", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_file_behaviours_mitre_trees(file_hash: str) -> dict:
    """Get a summary of all MITRE ATT&CK techniques observed in a file's behavior. This tool maps the file's activities to the ATT&CK framework, providing a standardized way to understand the threat.

    Use Case: A threat researcher is analyzing a new malware sample and wants to understand its capabilities in the context of the ATT&CK framework. They can use this tool to get a list of all the ATT&CK techniques the malware uses, which can then be used to create a detailed report on the malware's TTPs (Tactics, Techniques, and Procedures).

    Input:
    - file_hash (str): The SHA-256, SHA-1 or MD5 hash of the file.

    Output:
    - A dictionary containing the summary of all MITRE ATT&CK techniques observed in the file, or an error message.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/files/{file_hash}/behaviours_mitre_trees", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_file_behaviour_report(behaviour_id: str) -> dict:
    """Get a file behavior report from a sandbox. This tool provides a detailed report of a file's activities when executed in a specific sandbox environment.

    Use Case: A malware analyst wants to do a deep dive into a specific malware sample's behavior. They can use this tool to get a detailed report from a specific sandbox, which includes information about the processes it created, the files it accessed, and the network traffic it generated. This information can be used to understand the malware's functionality and create detection rules.

    Input:
    - behaviour_id (str): The ID of the behavior report.

    Output:
    - A dictionary containing the file behavior report, or an error message.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/file_behaviours/{behaviour_id}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_file_behaviour_relationship(behaviour_id: str, relationship: str) -> dict:
    """Get objects related to a behaviour report. This tool allows you to pivot from a behavior report to other related objects in the VirusTotal dataset, such as the file that was executed, the domains it contacted, or the IPs it connected to.

    Use Case: An incident responder is analyzing a behavior report and wants to find other related indicators of compromise (IOCs). They can use this tool to find all the domains and IPs the malware contacted, which can then be used to block those domains and IPs on the firewall.

    Input:
    - behaviour_id (str): The ID of the behavior report.
    - relationship (str): The relationship to retrieve.

    Output:
    - A dictionary containing the related objects, or an error message.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/file_behaviours/{behaviour_id}/{relationship}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_file_behaviour_html_report(behaviour_id: str) -> dict:
    """Get a detailed HTML behaviour report. This tool provides a human-readable HTML report of a file's activities when executed in a sandbox.

    Use Case: An analyst wants to share a detailed report of a malware's behavior with a colleague who is not a technical expert. They can use this tool to get an HTML report that is easy to read and understand. The report can be saved as an HTML file and shared via email or other means.

    Input:
    - behaviour_id (str): The ID of the behavior report.

    Output:
    - A dictionary containing the HTML behaviour report, or an error message.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/file_behaviours/{behaviour_id}/html", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_file_behaviour_evtx(behaviour_id: str) -> dict:
    """Get the EVTX file generated during a file's behavior analysis. This tool provides the Windows Event Log file generated by the sandbox, which can be used for further analysis.

    Use Case: A forensic investigator wants to do a very detailed analysis of a malware's behavior on a Windows machine. They can use this tool to get the EVTX file from the sandbox and analyze it with their own forensic tools. This can help them uncover additional details about the malware's activities that are not available in the standard VirusTotal report.

    Input:
    - behaviour_id (str): The ID of the behavior report.

    Output:
    - A dictionary containing the EVTX file, or an error message.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/file_behaviours/{behaviour_id}/evtx", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def scan_url(url: str) -> dict:
    """Submits a URL to VirusTotal for scanning. This is useful when you have a new or suspicious URL and you want to get it analyzed by VirusTotal's engines. The tool returns an analysis ID which can be used with the `get_analysis` tool to check the status of the scan.

    Use Case: A user receives a phishing email with a suspicious link. They can use this tool to submit the link to VirusTotal for analysis. This will help them determine if the link is malicious without having to visit it in their browser.

    Input:
    - url (str): The URL to be scanned.

    Output:
    - A dictionary containing the analysis ID if the submission is successful, or an error message.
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
    """Retrieves the latest scan report for a given URL. This is useful to get the results of a previous scan or to check the reputation of a URL that is already in the VirusTotal dataset.

    Use Case: An analyst is investigating a suspicious domain and wants to see the latest VirusTotal report for a specific URL associated with that domain. They can use this tool to get the report and see how many engines have flagged the URL as malicious.

    Input:
    - url (str): The URL for which to retrieve the report.

    Output:
    - A dictionary containing the full VirusTotal report for the URL, or an error message.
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
    """Uploads a file to VirusTotal for scanning. This is for analyzing a file that is not yet in the VirusTotal dataset. The tool returns an analysis ID which can be used with the `get_analysis` tool to check the status of the scan.

    Use Case: A user downloads a file from the internet and wants to check if it's safe before opening it. They can use this tool to upload the file to VirusTotal and get it scanned by multiple antivirus engines.

    Input:
    - file_path (str): The path to the file to be scanned.

    Output:
    - A dictionary containing the analysis ID if the upload is successful, or an error message.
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
    """Retrieves the latest scan report for a given file hash (MD5, SHA-1, or SHA-256). This is the primary way to check the reputation of a file that is already in the VirusTotal dataset.

    Use Case: An incident responder finds a suspicious file on a compromised machine. They calculate the hash of the file and use this tool to get the VirusTotal report. The report will tell them if the file is known to be malicious and will provide additional information, such as the malware family it belongs to.

    Input:
    - file_hash (str): The MD5, SHA-1 or SHA-256 hash of the file.

    Output:
    - A dictionary containing the full VirusTotal report for the file, or an error message.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/files/{file_hash}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_domain_report(domain: str) -> dict:
    """Retrieves a report on a given domain. This includes information about its reputation, related URLs, and other relevant data.

    Use Case: A security analyst is investigating a phishing campaign and wants to gather information about the domain used in the phishing emails. They can use this tool to get a report on the domain, which can help them understand the scope of the campaign and identify other related infrastructure.

    Input:
    - domain (str): The domain to retrieve information for.

    Output:
    - A dictionary containing the full VirusTotal report for the domain, or an error message.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/domains/{domain}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_ip_report(ip_address: str) -> dict:
    """Retrieves a report on a given IP address. This includes information about its reputation, hosting country, and any malicious files that have been downloaded from it.

    Use Case: A SOC analyst is investigating a suspicious connection from an external IP address. They can use this tool to get a report on the IP address and see if it has a bad reputation or if it's associated with any known malicious activity. This can help them determine if the connection is a threat.

    Input:
    - ip_address (str): The IP address to retrieve information for.

    Output:
    - A dictionary containing the full VirusTotal report for the IP address, or an error message.
    """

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
    """Get object descriptors related to an IP address. This tool provides a summary of the relationships between an IP address and other objects in the VirusTotal dataset.

    Use Case: An analyst wants to get a quick overview of all the different types of objects related to a suspicious IP address. They can use this tool to get a summary of the relationships, such as the number of domains hosted on the IP, the number of files downloaded from it, and the number of URLs that have been observed on it.

    Input:
    - ip_address (str): The IP address to get related object descriptors for.
    - relationship (str): The relationship to retrieve.

    Output:
    - A dictionary containing the related object descriptors, or an error message.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/ip_addresses/{ip_address}/relationships/{relationship}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_file_behaviour_pcap(behaviour_id: str) -> dict:
    """Get the PCAP file generated during a file's behavior analysis. This tool provides the network traffic capture from the sandbox, which can be used for network-level analysis.

    Use Case: A network security analyst wants to understand the network behavior of a malware sample. They can use this tool to get the PCAP file from the sandbox and analyze it in Wireshark or other network analysis tools. This can help them identify command and control (C2) servers, lateral movement attempts, and other network-based indicators.

    Input:
    - behaviour_id (str): The ID of the behavior report.

    Output:
    - A dictionary containing the PCAP file, or an error message.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/file_behaviours/{behaviour_id}/pcap", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_file_behaviour_memdump(behaviour_id: str) -> dict:
    """Get the memdump file generated during a file's behavior analysis. This tool provides a memory dump of the process created by the file in the sandbox, which can be used for memory forensics.

    Use Case: A malware reverse engineer wants to analyze the memory of a running malware sample to find decrypted strings, injected code, or other artifacts that are not present in the static file. They can use this tool to get the memory dump from the sandbox and analyze it with tools like Volatility.

    Input:
    - behaviour_id (str): The ID of the behavior report.

    Output:
    - A dictionary containing the memdump file, or an error message.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/file_behaviours/{behaviour_id}/memdump", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def rescan_ip_address(ip_address: str) -> dict:
    """Request an IP address rescan (re-analyze). This tool allows you to request a new analysis of an IP address, which can be useful if the IP's reputation has changed or if you want to get the latest information.

    Use Case: An analyst is monitoring a suspicious IP address and wants to get the latest information about it. They can use this tool to request a rescan of the IP address and get an updated report from VirusTotal.

    Input:
    - ip_address (str): The IP address to rescan.

    Output:
    - A dictionary containing the analysis ID if the submission is successful, or an error message.
    """
    headers = get_headers()
    response = requests.post(f"{BASE_URL}/ip_addresses/{ip_address}/analyse", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_ip_address_comments(ip_address: str) -> dict:
    """Get comments on an IP address. This tool allows you to retrieve the comments posted by the VirusTotal community about a specific IP address.

    Use Case: An analyst is investigating an IP address and wants to see what other security professionals have said about it. They can use this tool to get the comments from the VirusTotal community, which can provide valuable context and insights.

    Input:
    - ip_address (str): The IP address to get comments for.

    Output:
    - A dictionary containing the comments, or an error message.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/ip_addresses/{ip_address}/comments", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def add_ip_address_comment(ip_address: str, comment: str) -> dict:
    """Add a comment to an IP address. This tool allows you to share your own findings and insights with the VirusTotal community by adding a comment to an IP address.

    Use Case: An analyst has discovered that a specific IP address is being used for malicious purposes. They can use this tool to add a comment to the IP address on VirusTotal, warning other users about the threat. This helps to improve the collective knowledge of the security community.

    Input:
    - ip_address (str): The IP address to add a comment to.
    - comment (str): The comment to add.

    Output:
    - A dictionary containing the new comment if successful, or an error message.
    """
    headers = get_headers()
    payload = {"data": {"type": "comment", "attributes": {"text": comment}}}
    response = requests.post(f"{BASE_URL}/ip_addresses/{ip_address}/comments", headers=headers, json=payload)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_ip_address_relationships(ip_address: str, relationship: str) -> dict:
    """Get objects related to an IP address. This tool allows you to pivot from an IP address to other related objects in the VirusTotal dataset, such as the domains hosted on the IP, the files downloaded from it, or the URLs that have been observed on it.

    Use Case: An incident responder is investigating a malicious IP address and wants to find other related IOCs. They can use this tool to find all the domains hosted on the IP address, which can then be used to block those domains on the firewall.

    Input:
    - ip_address (str): The IP address to get relationships for.
    - relationship (str): The relationship to retrieve.

    Output:
    - A dictionary containing the related objects, or an error message.
    """

@mcp.tool()
def add_ip_address_vote(ip_address: str, malicious: bool) -> dict:
    """Add a vote to an IP address. This tool allows you to contribute to the VirusTotal community by voting on whether an IP address is malicious or harmless.

    Use Case: An analyst has confirmed that an IP address is malicious. They can use this tool to cast a malicious vote on the IP address, which will help other users to identify it as a threat.

    Input:
    - ip_address (str): The IP address to add a vote to.
    - malicious (bool): Whether the IP is malicious or not.

    Output:
    - A dictionary containing the new vote if successful, or an error message.
    """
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
    """Request a domain rescan (re-analyze). This tool allows you to request a new analysis of a domain, which can be useful if the domain's reputation has changed or if you want to get the latest information.

    Use Case: An analyst is monitoring a suspicious domain and wants to get the latest information about it. They can use this tool to request a rescan of the domain and get an updated report from VirusTotal.

    Input:
    - domain (str): The domain to rescan.

    Output:
    - A dictionary containing the analysis ID if the submission is successful, or an error message.
    """
    headers = get_headers()
    response = requests.post(f"{BASE_URL}/domains/{domain}/analyse", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_domain_comments(domain: str) -> dict:
    """Get comments on a domain. This tool allows you to retrieve the comments posted by the VirusTotal community about a specific domain.

    Use Case: An analyst is investigating a domain and wants to see what other security professionals have said about it. They can use this tool to get the comments from the VirusTotal community, which can provide valuable context and insights.

    Input:
    - domain (str): The domain to get comments for.

    Output:
    - A dictionary containing the comments, or an error message.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/domains/{domain}/comments", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def add_domain_comment(domain: str, comment: str) -> dict:
    """Add a comment to a domain. This tool allows you to share your own findings and insights with the VirusTotal community by adding a comment to a domain.

    Use Case: An analyst has discovered that a specific domain is being used for malicious purposes. They can use this tool to add a comment to the domain on VirusTotal, warning other users about the threat. This helps to improve the collective knowledge of the security community.

    Input:
    - domain (str): The domain to add a comment to.
    - comment (str): The comment to add.

    Output:
    - A dictionary containing the new comment if successful, or an error message.
    """
    headers = get_headers()
    payload = {"data": {"type": "comment", "attributes": {"text": comment}}}
    response = requests.post(f"{BASE_URL}/domains/{domain}/comments", headers=headers, json=payload)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_domain_relationships(domain: str, relationship: str) -> dict:
    """Get objects related to a domain. This tool allows you to pivot from a domain to other related objects in the VirusTotal dataset, such as the IP addresses that have hosted the domain, the subdomains that have been observed, or the URLs that have been found on the domain.

    Use Case: An analyst is investigating a malicious domain and wants to find other related infrastructure. They can use this tool to find all the IP addresses that have hosted the domain, which can then be used to find other malicious domains hosted on the same infrastructure.

    Input:
    - domain (str): The domain to get relationships for.
    - relationship (str): The relationship to retrieve.

    Output:
    - A dictionary containing the related objects, or an error message.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/domains/{domain}/{relationship}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_domain_related_object_descriptors(domain: str, relationship: str) -> dict:
    """Get object descriptors related to a domain. This tool provides a summary of the relationships between a domain and other objects in the VirusTotal dataset.

    Use Case: An analyst wants to get a quick overview of all the different types of objects related to a suspicious domain. They can use this tool to get a summary of the relationships, such as the number of IP addresses that have hosted the domain, the number of subdomains that have been observed, and the number of URLs that have been found on the domain.

    Input:
    - domain (str): The domain to get related object descriptors for.
    - relationship (str): The relationship to retrieve.

    Output:
    - A dictionary containing the related object descriptors, or an error message.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/domains/{domain}/relationships/{relationship}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_dns_resolution(resolution_id: str) -> dict:
    """Get a DNS resolution object. This tool provides information about a specific DNS resolution, including the IP address that the domain resolved to.

    Use Case: An analyst is investigating a domain and wants to see its historical DNS resolutions. They can use this tool to get a list of all the IP addresses that the domain has resolved to over time, which can help them to identify changes in the domain's infrastructure.

    Input:
    - resolution_id (str): The ID of the resolution object.

    Output:
    - A dictionary containing the DNS resolution object, or an error message.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/resolutions/{resolution_id}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_domain_votes(domain: str) -> dict:
    """Get votes on a domain. This tool allows you to retrieve the votes from the VirusTotal community on whether a domain is malicious or harmless.

    Use Case: An analyst is investigating a domain and wants to see how the community has voted on it. They can use this tool to get the vote count, which can help them make a decision about whether to block the domain or not.

    Input:
    - domain (str): The domain to get votes for.

    Output:
    - A dictionary containing the votes, or an error message.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/domains/{domain}/votes", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def add_domain_vote(domain: str, malicious: bool) -> dict:
    """Add a vote to a domain. This tool allows you to contribute to the VirusTotal community by voting on whether a domain is malicious or harmless.

    Use Case: An analyst has confirmed that a domain is malicious. They can use this tool to cast a malicious vote on the domain, which will help other users to identify it as a threat.

    Input:
    - domain (str): The domain to add a vote to.
    - malicious (bool): Whether the domain is malicious or not.

    Output:
    - A dictionary containing the new vote if successful, or an error message.
    """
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
    """Get a URL for uploading large files. This tool provides a special URL for uploading files larger than 32MB.

    Use Case: An analyst wants to scan a large file with VirusTotal, but the file is larger than the standard 32MB limit. They can use this tool to get a special URL for uploading the file, which will allow them to scan it with VirusTotal.

    Output:
    - A dictionary containing the upload URL, or an error message.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/files/upload_url", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def rescan_file(file_hash: str) -> dict:
    """Request a file rescan (re-analyze). This tool allows you to request a new analysis of a file, which can be useful if the file's reputation has changed or if you want to get the latest information.

    Use Case: An analyst has a file that was previously scanned by VirusTotal, but they suspect that the file may have been updated or that new information about it may be available. They can use this tool to request a rescan of the file and get an updated report from VirusTotal.

    Input:
    - file_hash (str): The SHA-256, SHA-1 or MD5 hash of the file.

    Output:
    - A dictionary containing the analysis ID if the submission is successful, or an error message.
    """
    headers = get_headers()
    response = requests.post(f"{BASE_URL}/files/{file_hash}/analyse", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_file_download_url(file_hash: str) -> dict:
    """Get a file’s download URL. This tool provides a URL for downloading a file from the VirusTotal dataset.

    Use Case: An analyst wants to download a malware sample from VirusTotal for further analysis. They can use this tool to get a download URL for the file, which they can then use to download the file to their machine.

    Input:
    - file_hash (str): The SHA-256, SHA-1 or MD5 hash of the file.

    Output:
    - A dictionary containing the download URL, or an error message.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/files/{file_hash}/download_url", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def download_file(file_hash: str, destination_path: str) -> dict:
    """Download a file. This tool downloads a file from the VirusTotal dataset to a specified destination path.

    Use Case: An analyst wants to download a malware sample from VirusTotal and save it to a specific location on their machine for further analysis. They can use this tool to download the file and save it to the desired location.

    Input:
    - file_hash (str): The SHA-256, SHA-1 or MD5 hash of the file.
    - destination_path (str): The path to save the file to.

    Output:
    - A dictionary with a "status" key if successful, or an error message.
    """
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
    """Get comments on a file. This tool allows you to retrieve the comments posted by the VirusTotal community about a specific file.

    Use Case: An analyst is investigating a file and wants to see what other security professionals have said about it. They can use this tool to get the comments from the VirusTotal community, which can provide valuable context and insights.

    Input:
    - file_hash (str): The SHA-256, SHA-1 or MD5 hash of the file.

    Output:
    - A dictionary containing the comments, or an error message.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/files/{file_hash}/comments", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def add_file_comment(file_hash: str, comment: str) -> dict:
    """Add a comment to a file. This tool allows you to share your own findings and insights with the VirusTotal community by adding a comment to a file.

    Use Case: An analyst has discovered that a specific file is malicious. They can use this tool to add a comment to the file on VirusTotal, warning other users about the threat. This helps to improve the collective knowledge of the security community.

    Input:
    - file_hash (str): The SHA-256, SHA-1 or MD5 hash of the file.
    - comment (str): The comment to add.

    Output:
    - A dictionary containing the new comment if successful, or an error message.
    """
    headers = get_headers()
    payload = {"data": {"type": "comment", "attributes": {"text": comment}}}
    response = requests.post(f"{BASE_URL}/files/{file_hash}/comments", headers=headers, json=payload)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_file_relationships(file_hash: str, relationship: str) -> dict:
    """Get objects related to a file. This tool allows you to pivot from a file to other related objects in the VirusTotal dataset, such as the domains and IPs that the file has contacted, or the URLs that it has been downloaded from.

    Use Case: An incident responder is investigating a malicious file and wants to find other related IOCs. They can use this tool to find all the domains and IPs that the file has contacted, which can then be used to block those domains and IPs on the firewall.

    Input:
    - file_hash (str): The SHA-256, SHA-1 or MD5 hash of the file.
    - relationship (str): The relationship to retrieve.

    Output:
    - A dictionary containing the related objects, or an error message.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/files/{file_hash}/{relationship}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_file_related_object_descriptors(file_hash: str, relationship: str) -> dict:
    """Get object descriptors related to a file. This tool provides a summary of the relationships between a file and other objects in the VirusTotal dataset.

    Use Case: An analyst wants to get a quick overview of all the different types of objects related to a suspicious file. They can use this tool to get a summary of the relationships, such as the domains and IPs that the file has contacted, or the URLs that it has been downloaded from.

    Input:
    - file_hash (str): The SHA-256, SHA-1 or MD5 hash of the file.
    - relationship (str): The relationship to retrieve.

    Output:
    - A dictionary containing the related object descriptors, or an error message.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/files/{file_hash}/relationships/{relationship}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_crowdsourced_sigma_rule(rule_id: str) -> dict:
    """Get a crowdsourced Sigma rule object. This tool allows you to retrieve a specific Sigma rule from the VirusTotal dataset.

    Use Case: A security analyst wants to get a specific Sigma rule to use in their SIEM. They can use this tool to retrieve the rule by its ID and then import it into their security tools.

    Input:
    - rule_id (str): The ID of the Sigma rule.

    Output:
    - A dictionary containing the Sigma rule, or an error message.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/sigma_rules/{rule_id}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_crowdsourced_yara_ruleset(ruleset_id: str) -> dict:
    """Get a crowdsourced YARA ruleset. This tool allows you to retrieve a specific YARA ruleset from the VirusTotal dataset.

    Use Case: A malware analyst wants to get a specific YARA ruleset to use for hunting malware. They can use this tool to retrieve the ruleset by its ID and then use it with their YARA scanner.

    Input:
    - ruleset_id (str): The ID of the YARA ruleset.

    Output:
    - A dictionary containing the YARA ruleset, or an error message.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/yara_rulesets/{ruleset_id}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_file_votes(file_hash: str) -> dict:
    """Get votes on a file. This tool allows you to retrieve the votes from the VirusTotal community on whether a file is malicious or harmless.

    Use Case: An analyst is investigating a file and wants to see how the community has voted on it. They can use this tool to get the vote count, which can help them make a decision about whether to quarantine the file or not.

    Input:
    - file_hash (str): The SHA-256, SHA-1 or MD5 hash of the file.

    Output:
    - A dictionary containing the votes, or an error message.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/files/{file_hash}/votes", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def add_file_vote(file_hash: str, malicious: bool) -> dict:
    """Add a vote on a file. This tool allows you to contribute to the VirusTotal community by voting on whether a file is malicious or harmless.

    Use Case: An analyst has confirmed that a file is malicious. They can use this tool to cast a malicious vote on the file, which will help other users to identify it as a threat.

    Input:
    - file_hash (str): The SHA-256, SHA-1 or MD5 hash of the file.
    - malicious (bool): Whether the file is malicious or not.

    Output:
    - A dictionary containing the new vote if successful, or an error message.
    """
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
    """Get all behavior reports for a file. This tool provides a list of all the behavior reports that VirusTotal has for a specific file.

    Use Case: An analyst wants to get all the behavior reports for a file to get a comprehensive view of its behavior across different sandbox environments. They can use this tool to get a list of all the reports and then use the `get_file_behaviour_report` tool to get the details of each report.

    Input:
    - file_hash (str): The SHA-256, SHA-1 or MD5 hash of the file.

    Output:
    - A dictionary containing a list of all the behavior reports, or an error message.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/files/{file_hash}/behaviours", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_file_behaviour_related_object_descriptors(behaviour_id: str, relationship: str) -> dict:
    """Get object descriptors related to a behaviour report. This tool provides a summary of the relationships between a behavior report and other objects in the VirusTotal dataset.

    Use Case: An analyst wants to get a quick overview of all the different types of objects related to a suspicious behavior report. They can use this tool to get a summary of the relationships, such as the file that was executed, the domains it contacted, or the IPs it connected to.

    Input:
    - behaviour_id (str): The ID of the behavior report.
    - relationship (str): The relationship to retrieve.

    Output:
    - A dictionary containing the related object descriptors, or an error message.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/file_behaviours/{behaviour_id}/relationships/{relationship}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def rescan_url(url: str) -> dict:
    """Request a URL rescan (re-analyze). This tool allows you to request a new analysis of a URL, which can be useful if the URL's reputation has changed or if you want to get the latest information.

    Use Case: An analyst is monitoring a suspicious URL and wants to get the latest information about it. They can use this tool to request a rescan of the URL and get an updated report from VirusTotal.

    Input:
    - url (str): The URL to rescan.

    Output:
    - A dictionary containing the analysis ID if the submission is successful, or an error message.
    """
    headers = get_headers()
    url_id = requests.utils.quote(url, safe="")
    response = requests.post(f"{BASE_URL}/urls/{url_id}/analyse", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_url_comments(url: str) -> dict:
    """Get comments on a URL. This tool allows you to retrieve the comments posted by the VirusTotal community about a specific URL.

    Use Case: An analyst is investigating a URL and wants to see what other security professionals have said about it. They can use this tool to get the comments from the VirusTotal community, which can provide valuable context and insights.

    Input:
    - url (str): The URL to get comments for.

    Output:
    - A dictionary containing the comments, or an error message.
    """
    headers = get_headers()
    url_id = requests.utils.quote(url, safe="")
    response = requests.get(f"{BASE_URL}/urls/{url_id}/comments", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def add_url_comment(url: str, comment: str) -> dict:
    """Add a comment on a URL. This tool allows you to share your own findings and insights with the VirusTotal community by adding a comment to a URL.

    Use Case: An analyst has discovered that a specific URL is being used for malicious purposes. They can use this tool to add a comment to the URL on VirusTotal, warning other users about the threat. This helps to improve the collective knowledge of the security community.

    Input:
    - url (str): The URL to add a comment to.
    - comment (str): The comment to add.

    Output:
    - A dictionary containing the new comment if successful, or an error message.
    """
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
    """Get objects related to a URL. This tool allows you to pivot from a URL to other related objects in the VirusTotal dataset, such as the domain that the URL belongs to, the IP address that it resolves to, or the files that have been downloaded from it.

    Use Case: An incident responder is investigating a malicious URL and wants to find other related IOCs. They can use this tool to find the domain that the URL belongs to and the IP address that it resolves to, which can then be used to block the domain and IP on the firewall.

    Input:
    - url (str): The URL to get relationships for.
    - relationship (str): The relationship to retrieve.

    Output:
    - A dictionary containing the related objects, or an error message.
    """
    headers = get_headers()
    url_id = requests.utils.quote(url, safe="")
    response = requests.get(f"{BASE_URL}/urls/{url_id}/{relationship}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_url_related_object_descriptors(url: str, relationship: str) -> dict:
    """Get object descriptors related to a URL. This tool provides a summary of the relationships between a URL and other objects in the VirusTotal dataset.

    Use Case: An analyst wants to get a quick overview of all the different types of objects related to a suspicious URL. They can use this tool to get a summary of the relationships, such as the domain that the URL belongs to, the IP address that it resolves to, and the files that have been downloaded from it.

    Input:
    - url (str): The URL to get related object descriptors for.
    - relationship (str): The relationship to retrieve.

    Output:
    - A dictionary containing the related object descriptors, or an error message.
    """
    headers = get_headers()
    url_id = requests.utils.quote(url, safe="")
    response = requests.get(f"{BASE_URL}/urls/{url_id}/relationships/{relationship}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_url_votes(url: str) -> dict:
    """Get votes on a URL. This tool allows you to retrieve the votes from the VirusTotal community on whether a URL is malicious or harmless.

    Use Case: An analyst is investigating a URL and wants to see how the community has voted on it. They can use this tool to get the vote count, which can help them make a decision about whether to block the URL or not.

    Input:
    - url (str): The URL to get votes for.

    Output:
    - A dictionary containing the votes, or an error message.
    """
    headers = get_headers()
    url_id = requests.utils.quote(url, safe="")
    response = requests.get(f"{BASE_URL}/urls/{url_id}/votes", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def add_url_vote(url: str, malicious: bool) -> dict:
    """Add a vote on a URL. This tool allows you to contribute to the VirusTotal community by voting on whether a URL is malicious or harmless.

    Use Case: An analyst has confirmed that a URL is malicious. They can use this tool to cast a malicious vote on the URL, which will help other users to identify it as a threat.

    Input:
    - url (str): The URL to add a vote to.
    - malicious (bool): Whether the URL is malicious or not.

    Output:
    - A dictionary containing the new vote if successful, or an error message.
    """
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
    """Get latest comments. This tool allows you to retrieve the latest comments posted by the VirusTotal community.

    Use Case: An analyst wants to get a quick overview of the latest threats that are being discussed by the community. They can use this tool to get the latest comments and see what new malware, phishing campaigns, or other threats are being reported.

    Input:
    - limit (int): The maximum number of comments to retrieve.

    Output:
    - A dictionary containing the latest comments, or an error message.
    """
    headers = get_headers()
    params = {"limit": limit}
    response = requests.get(f"{BASE_URL}/comments", headers=headers, params=params)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_comment(comment_id: str) -> dict:
    """Get a comment object. This tool allows you to retrieve a specific comment from the VirusTotal dataset.

    Use Case: An analyst is investigating a threat and finds a comment that seems relevant. They can use this tool to get the full details of the comment, including the user who posted it and the date it was posted.

    Input:
    - comment_id (str): The ID of the comment.

    Output:
    - A dictionary containing the comment object, or an error message.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/comments/{comment_id}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def delete_comment(comment_id: str) -> dict:
    """Delete a comment. This tool allows you to delete a comment that you have posted on VirusTotal.

    Use Case: An analyst has posted a comment on VirusTotal, but they later realize that the comment contains a mistake. They can use this tool to delete the comment and prevent it from misleading other users.

    Input:
    - comment_id (str): The ID of the comment to delete.

    Output:
    - A dictionary with a "status" key if successful, or an error message.
    """
    headers = get_headers()
    response = requests.delete(f"{BASE_URL}/comments/{comment_id}", headers=headers)
    if response.status_code == 204:
        return {"status": "success"}
    else:
        return {"error": response.text}

@mcp.tool()
def get_comment_relationships(comment_id: str, relationship: str) -> dict:
    """Get objects related to a comment. This tool allows you to pivot from a comment to other related objects in the VirusTotal dataset, such as the user who posted the comment, or the file, URL, or domain that the comment is about.

    Use Case: An analyst is investigating a threat and finds a comment that seems relevant. They can use this tool to find other related objects, such as the user who posted the comment, and then use the user's profile to find other comments that they have posted. This can help them to identify other related threats.

    Input:
    - comment_id (str): The ID of the comment.
    - relationship (str): The relationship to retrieve.

    Output:
    - A dictionary containing the related objects, or an error message.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/comments/{comment_id}/{relationship}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_comment_related_object_descriptors(comment_id: str, relationship: str) -> dict:
    """Get object descriptors related to a comment. This tool provides a summary of the relationships between a comment and other objects in the VirusTotal dataset.

    Use Case: An analyst wants to get a quick overview of all the different types of objects related to a suspicious comment. They can use this tool to get a summary of the relationships, such as the user who posted the comment, or the file, URL, or domain that the comment is about.

    Input:
    - comment_id (str): The ID of the comment.
    - relationship (str): The relationship to retrieve.

    Output:
    - A dictionary containing the related object descriptors, or an error message.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/comments/{comment_id}/relationships/{relationship}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def add_comment_vote(comment_id: str, malicious: bool) -> dict:
    """Add a vote to a comment. This tool allows you to vote on whether a comment is helpful or not.

    Use Case: An analyst finds a comment that is particularly insightful and helpful. They can use this tool to cast a positive vote on the comment, which will help other users to identify it as a valuable comment.

    Input:
    - comment_id (str): The ID of the comment to add a vote to.
    - malicious (bool): Whether the comment is malicious or not.

    Output:
    - A dictionary containing the new vote if successful, or an error message.
    """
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
    """Get a URL / file analysis. This tool allows you to retrieve the results of a URL or file analysis.

    Use Case: An analyst has submitted a URL or file for scanning and wants to check the status of the scan. They can use this tool to get the analysis results and see if the scan is complete and what the verdict is.

    Input:
    - analysis_id (str): The ID of the analysis.

    Output:
    - A dictionary containing the analysis results, or an error message.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/analyses/{analysis_id}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_analysis_relationships(analysis_id: str, relationship: str) -> dict:
    """Get objects related to an analysis. This tool allows you to pivot from an analysis to other related objects in the VirusTotal dataset, such as the file or URL that was analyzed, or the submissions that it is associated with.

    Use Case: An analyst is investigating a malicious file and wants to find other related objects. They can use this tool to find the submissions that the file is associated with, which can then be used to find other related files and URLs.

    Input:
    - analysis_id (str): The ID of the analysis.
    - relationship (str): The relationship to retrieve.

    Output:
    - A dictionary containing the related objects, or an error message.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/analyses/{analysis_id}/{relationship}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_analysis_related_object_descriptors(analysis_id: str, relationship: str) -> dict:
    """Get object descriptors related to an analysis. This tool provides a summary of the relationships between an analysis and other objects in the VirusTotal dataset.

    Use Case: An analyst wants to get a quick overview of all the different types of objects related to a suspicious analysis. They can use this tool to get a summary of the relationships, such as the file or URL that was analyzed, or the submissions that it is associated with.

    Input:
    - analysis_id (str): The ID of the analysis.
    - relationship (str): The relationship to retrieve.

    Output:
    - A dictionary containing the related object descriptors, or an error message.
    """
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
