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

@mcp.tool()
def search_scans(query: str) -> dict:
    """Search for scans on URLScan.io.

    Reference: https://urlscan.io/docs/api/#search-api

    Input:
    - query (str): The search query (e.g., 'domain:example.com').

    Output:
    - A dictionary containing the search results from URLScan.io.
    - A dictionary with an "error" key if the search fails.
    """
    headers = get_headers()
    params = {"q": query}
    response = requests.get(f"{BASE_URL}/search/", params=params, headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_screenshot(uuid: str, destination_path: str) -> dict:
    """Get the screenshot of a scan from URLScan.io.

    Reference: https://urlscan.io/docs/api/#result-api-screenshots--dom-snapshots

    Input:
    - uuid (str): The UUID of the scan.
    - destination_path (str): The path to save the screenshot to.

    Output:
    - A dictionary with a "status" key if successful.
    - A dictionary with an "error" key if it fails.
    """
    response = requests.get(f"https://urlscan.io/screenshots/{uuid}.png")
    if response.status_code == 200:
        with open(destination_path, "wb") as f:
            f.write(response.content)
        return {"status": "success", "path": destination_path}
    else:
        return {"error": response.text}

@mcp.tool()
def get_dom(uuid: str) -> dict:
    """Get the DOM of a scan from URLScan.io.

    Reference: https://urlscan.io/docs/api/#result-api-screenshots--dom-snapshots

    Input:
    - uuid (str): The UUID of the scan.

    Output:
    - A dictionary containing the DOM of the scan.
    - A dictionary with an "error" key if it fails.
    """
    response = requests.get(f"https://urlscan.io/dom/{uuid}/")
    if response.status_code == 200:
        return {"dom": response.text}
    else:
        return {"error": response.text}

@mcp.tool()
def get_user_quotas() -> dict:
    """Get your API quotas from URLScan.io.

    Reference: https://urlscan.io/docs/api/#quotas--rate-limiting

    Output:
    - A dictionary containing your API quotas.
    - A dictionary with an "error" key if it fails.
    """
    headers = get_headers()
    response = requests.get(f"{BASE_URL}/user/quotas/", headers=headers)
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}
