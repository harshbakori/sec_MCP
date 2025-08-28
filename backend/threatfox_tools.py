import requests
from backend.mcp_main import mcp
from config import THREATFOX_API_KEY

BASE_URL = "https://threatfox.abuse.ch/api/v1/"

def get_headers():
    return {
        "API-KEY": THREATFOX_API_KEY
    }

@mcp.tool()
def search_ioc(ioc: str) -> dict:
    """
    Queries ThreatFox for a given Indicator of Compromise (IOC).
    Reference: https://threatfox.abuse.ch/api/#search-ioc
    Input:
    - ioc (str): The IOC to query (e.g., an IP address, domain, or hash).
    Output:
    - A dictionary containing the ThreatFox report for the IOC if found.
    """
    headers = get_headers()
    payload = {
        "query": "search_ioc",
        "search_term": ioc
    }
    response = requests.post(BASE_URL, headers=headers, json=payload)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_recent_iocs(days: int = 1) -> dict:
    """
    Get recent IOCs from ThreatFox.
    Reference: https://threatfox.abuse.ch/api/#get-iocs
    Input:
    - days (int): Number of days to look back (1-7).
    Output:
    - A dictionary containing recent IOCs.
    """
    headers = get_headers()
    payload = {
        "query": "get_iocs",
        "days": days
    }
    response = requests.post(BASE_URL, headers=headers, json=payload)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_ioc_by_id(ioc_id: int) -> dict:
    """
    Get an IOC by its ThreatFox ID.
    Reference: https://threatfox.abuse.ch/api/#get-ioc
    Input:
    - ioc_id (int): The ThreatFox ID of the IOC.
    Output:
    - A dictionary containing the IOC data.
    """
    headers = get_headers()
    payload = {
        "query": "get_ioc",
        "id": ioc_id
    }
    response = requests.post(BASE_URL, headers=headers, json=payload)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def search_iocs_by_hash(file_hash: str) -> dict:
    """
    Search for IOCs by file hash (MD5 or SHA256).
    Reference: https://threatfox.abuse.ch/api/#search-hash
    Input:
    - file_hash (str): The file hash to search for.
    Output:
    - A dictionary containing the search results.
    """
    headers = get_headers()
    payload = {
        "query": "search_hash",
        "hash": file_hash
    }
    response = requests.post(BASE_URL, headers=headers, json=payload)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def query_tag(tag: str) -> dict:
    """
    Query for IOCs with a specific tag.
    Reference: https://threatfox.abuse.ch/api/#query-tag
    Input:
    - tag (str): The tag to query for.
    Output:
    - A dictionary containing the search results.
    """
    headers = get_headers()
    payload = {
        "query": "tag",
        "tag": tag
    }
    response = requests.post(BASE_URL, headers=headers, json=payload)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def query_malware(malware: str) -> dict:
    """
    Query for IOCs associated with a specific malware family.
    Reference: https://threatfox.abuse.ch/api/#query-malware
    Input:
    - malware (str): The malware family to query for.
    Output:
    - A dictionary containing the search results.
    """
    headers = get_headers()
    payload = {
        "query": "malware",
        "search_term": malware
    }
    response = requests.post(BASE_URL, headers=headers, json=payload)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_malware_list() -> dict:
    """
    Get a list of all supported malware families.
    Reference: https://threatfox.abuse.ch/api/#get-malware-list
    Output:
    - A dictionary containing the list of malware families.
    """
    headers = get_headers()
    payload = {"query": "malware_list"}
    response = requests.post(BASE_URL, headers=headers, json=payload)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_ioc_types() -> dict:
    """
    Get a list of all supported IOC and threat types.
    Reference: https://threatfox.abuse.ch/api/#get-ioc-types
    Output:
    - A dictionary containing the list of IOC and threat types.
    """
    headers = get_headers()
    payload = {"query": "ioc_types"}
    response = requests.post(BASE_URL, headers=headers, json=payload)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_tag_list() -> dict:
    """
    Get a list of all tags known to ThreatFox.
    Reference: https://threatfox.abuse.ch/api/#get-tag-list
    Output:
    - A dictionary containing the list of tags.
    """
    headers = get_headers()
    payload = {"query": "tag_list"}
    response = requests.post(BASE_URL, headers=headers, json=payload)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}
