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
