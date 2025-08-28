import requests
from backend.mcp_main import mcp

BASE_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"

@mcp.tool()
def get_stix_object_by_id(stix_id: str) -> dict:
    """
    Retrieves a STIX object from the MITRE ATT&CK repository by its STIX ID.

    Input:
    - stix_id (str): The STIX ID of the object (e.g., 'attack-pattern--0836e2d0-40d4-43b6-a713-26f755000adb').

    Output:
    - A dictionary containing the STIX object if found.
    - A dictionary with an "error" key if the object is not found or an error occurs.
    """
    object_type = stix_id.split('--')[0]
    url = f"{BASE_URL}enterprise-attack/{object_type}/{stix_id}.json"
    response = requests.get(url)
    if response.status_code == 200:
        return response.json()
    else:
        # Try other domains if not found in enterprise-attack
        for domain in ["mobile-attack", "ics-attack"]:
            url = f"{BASE_URL}{domain}/{object_type}/{stix_id}.json"
            response = requests.get(url)
            if response.status_code == 200:
                return response.json()
        return {"error": f"STIX object with ID {stix_id} not found."}