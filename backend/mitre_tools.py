import requests
from backend.mcp_main import mcp

BASE_URL = "https://attack-taxii.mitre.org/api/v21/collections/x-mitre-collection--1f5f1533-f617-4ca8-9ab4-6a02367fa019/objects/"

def get_headers():
    return {
        "Accept": "application/taxii+json;version=2.1"
    }

def make_request(params):
    headers = get_headers()
    response = requests.get(BASE_URL, params=params, headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def search_attack(search_type: str, query: str) -> dict:
    """
    Searches for ATT&CK objects by type and name.

    Input:
    - search_type (str): The type of object to search for (e.g., 'attack-pattern', 'x-mitre-tactic', 'malware', 'tool').
    - query (str): The name of the object to search for.

    Output:
    - A dictionary containing the search results.
    """
    params = {
        "match[type]": search_type,
        "match[name]": query
    }
    return make_request(params)

@mcp.tool()
def get_object_by_attack_id(attack_id: str) -> dict:
    """
    Retrieves an ATT&CK object by its ATT&CK ID.

    Input:
    - attack_id (str): The ATT&CK ID of the object (e.g., 'T1548').

    Output:
    - A dictionary containing the object if found.
    """
    params = {
        "match[external_references.external_id]": attack_id
    }
    return make_request(params)