import requests
from backend.mcp_main import mcp

from config import SHODAN_API_KEY, SHODAN_BASE_URL

API_KEY = SHODAN_API_KEY
BASE_URL = SHODAN_BASE_URL

def get_headers():
    return {
        "accept": "application/json"
    }

@mcp.tool()
def search_shodan(query: str) -> dict:
    """Search Shodan for hosts that match a given query.

    Reference: https://developer.shodan.io/api#operation/search
    Input:
    - query (str): The search query (e.g., 'apache').
    Output:
    - A dictionary containing the search results from Shodan.
    - A dictionary with an "error" key if the search fails.
    """
    params = {"key": API_KEY, "query": query}
    response = requests.get(f"{BASE_URL}/shodan/host/search", params=params, headers=get_headers())
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def host_info(ip: str) -> dict:
    """Get all available information for an IP address from Shodan.

    Reference: https://developer.shodan.io/api#operation/host
    Input:
    - ip (str): The IP address to look up.
    Output:
    - A dictionary containing the host information from Shodan.
    - A dictionary with an "error" key if the lookup fails.
    """
    params = {"key": API_KEY}
    response = requests.get(f"{BASE_URL}/shodan/host/{ip}", params=params, headers=get_headers())
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def shodan_count(query: str) -> dict:
    """Get the total number of results for a Shodan search query.
    Reference: https://developer.shodan.io/api/get-shodan-host-count
    Input:
    - query (str): The search query.
    Output:
    - A dictionary containing the total number of results.
    """
    params = {"key": API_KEY, "query": query}
    response = requests.get(f"{BASE_URL}/shodan/host/count", params=params, headers=get_headers())
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def shodan_protocols() -> dict:
    """Get a list of all protocols that Shodan's crawlers support.
    Reference: https://developer.shodan.io/api/get-shodan-protocols
    Output:
    - A dictionary containing the list of protocols.
    """
    params = {"key": API_KEY}
    response = requests.get(f"{BASE_URL}/shodan/protocols", params=params, headers=get_headers())
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def shodan_ports() -> dict:
    """Get a list of ports that Shodan actively crawls.
    Reference: https://developer.shodan.io/api/get-shodan-ports
    Output:
    - A dictionary containing the list of ports.
    """
    params = {"key": API_KEY}
    response = requests.get(f"{BASE_URL}/shodan/ports", params=params, headers=get_headers())
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def shodan_scan(ips: str) -> dict:
    """Request Shodan to scan an IP or a list of IPs on-demand.
    Reference: https://developer.shodan.io/api/post-shodan-scan
    Input:
    - ips (str): A comma-separated list of IPs to scan.
    Output:
    - A dictionary containing the scan results.
    """
    params = {"key": API_KEY}
    payload = {"ips": ips}
    response = requests.post(f"{BASE_URL}/shodan/scan", params=params, json=payload, headers=get_headers())
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def shodan_api_info() -> dict:
    """Get information about your API plan.
    Reference: https://developer.shodan.io/api/get-api-info
    Output:
    - A dictionary containing information about your API plan.
    """
    params = {"key": API_KEY}
    response = requests.get(f"{BASE_URL}/api-info", params=params, headers=get_headers())
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def shodan_scan_internet(port: int, protocol: str) -> dict:
    """Request Shodan to crawl the internet for a specific port and protocol.
    Reference: https://developer.shodan.io/api/post-shodan-scan-internet
    Input:
    - port (int): The port to scan.
    - protocol (str): The protocol of the service.
    Output:
    - A dictionary containing the scan results.
    """
    params = {"key": API_KEY}
    payload = {"port": port, "protocol": protocol}
    response = requests.post(f"{BASE_URL}/shodan/scan/internet", params=params, json=payload, headers=get_headers())
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}
