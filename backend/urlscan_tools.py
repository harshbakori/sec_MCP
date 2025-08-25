import requests
from backend.mcp_main import mcp

from config import URLSCAN_API_KEY, URLSCAN_BASE_URL

API_KEY = URLSCAN_API_KEY
BASE_URL = URLSCAN_BASE_URL

def get_headers():
    return {
        "API-Key": API_KEY,
        "Content-Type": "application/json",
        "accept": "application/json"
    }

@mcp.tool()
def scan_url(url: str) -> dict:
    """Submit a URL to URLScan.io for scanning.

    Reference: https://urlscan.io/docs/api/#submit-a-scan

    Input:
    - url (str): The URL to scan.

    Output:
    - A dictionary containing the scan result from URLScan.io.
    - A dictionary with an "error" key if the scan fails.
    """
    headers = get_headers()
    data = {"url": url}
    response = requests.post(f"{BASE_URL}/scan/", json=data, headers=headers)
    if response.status_code in (200, 201):
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_scan_result(uuid: str) -> dict:
    """Retrieve the scan result for a given UUID from URLScan.io.

    Reference: https://urlscan.io/docs/api/#result-endpoint

    Input:
    - uuid (str): The UUID of the scan result.

    Output:
    - A dictionary containing the scan result from URLScan.io.
    - A dictionary with an "error" key if the retrieval fails.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/result/{uuid}/", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}
