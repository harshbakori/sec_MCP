import requests
from backend.mcp_main import mcp
from config import OTX_API_KEY

BASE_URL = "https://otx.alienvault.com/api/v1/"

def get_headers():
    return {
        "X-OTX-API-KEY": OTX_API_KEY
    }

@mcp.tool()
def get_indicator_details(indicator_type: str, indicator: str, section: str = 'general') -> dict:
    """
    Retrieves details for a specific indicator from AlienVault OTX.
    Reference: https://otx.alienvault.com/api
    Input:
    - indicator_type (str): The type of indicator (e.g., 'ipv4', 'domain', 'url', 'hash').
    - indicator (str): The indicator value.
    - section (str): The section of the report to retrieve (e.g., 'general', 'geo', 'malware', 'url_list', 'passive_dns').
    Output:
    - A dictionary containing the OTX report for the indicator if found.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}indicators/{indicator_type}/{indicator}/{section}", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_pulse_indicators(pulse_id: str) -> dict:
    """
    Get indicators for a specific pulse.
    Reference: https://otx.alienvault.com/api
    Input:
    - pulse_id (str): The ID of the pulse.
    Output:
    - A dictionary containing the indicators for the pulse.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}pulses/{pulse_id}/indicators", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_subscribed_pulses() -> dict:
    """
    Get the latest pulses from the users you are subscribed to.
    Reference: https://otx.alienvault.com/api
    Output:
    - A dictionary containing the latest pulses.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}pulses/subscribed", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def search_indicators(indicator_type: str, value: str) -> dict:
    """
    Search for indicators.
    Reference: https://otx.alienvault.com/api
    Input:
    - indicator_type (str): The type of indicator to search for.
    - value (str): The value to search for.
    Output:
    - A dictionary containing the search results.
    """
    headers = get_headers()
    params = {"type": indicator_type, "value": value}
    response = requests.get(f"{BASE_URL}indicators", params=params, headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_latest_indicators() -> dict:
    """
    Get the latest indicators added to OTX.
    Reference: https://otx.alienvault.com/api
    Output:
    - A dictionary containing the latest indicators.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}indicators/latest", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def search_pulses(query: str) -> dict:
    """
    Search for pulses.
    Reference: https://otx.alienvault.com/api
    Input:
    - query (str): The search query.
    Output:
    - A dictionary containing the search results.
    """
    headers = get_headers()
    params = {"q": query}
    response = requests.get(f"{BASE_URL}search/pulses", params=params, headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}
