
import requests
import concurrent.futures
from backend.mcp_main import mcp

BASE_URL = "https://api.greynoise.io/v3/community/"

@mcp.tool()
def get_greynoise_ip_context(ip_address: str) -> dict:
    """
    Retrieves the context of a specific IP address from GreyNoise.

    This tool corresponds to the GreyNoise Community API endpoint for retrieving IP address context.
    Reference: https://docs.greynoise.io/reference/get_v3-community-ip

    Input:
    - ip_address (str): The IP address to retrieve context for.

    Output:
    - A dictionary containing the GreyNoise context for the IP address if found.
    - A dictionary with an "error" key if the report is not found or an error occurs.
    """
    response = requests.get(f"{BASE_URL}{ip_address}")
    if response.status_code == 200:
        return response.json()
    else:
        return {"error": response.text}

@mcp.tool()
def get_greynoise_ip_context_bulk(ip_addresses: list[str]) -> list[dict]:
    """
    Retrieves the context of multiple IP addresses from GreyNoise in parallel.

    This tool takes a list of IP addresses and uses threading to fetch the context for each IP concurrently.

    Input:
    - ip_addresses (list[str]): A list of IP addresses to retrieve context for.

    Output:
    - A list of dictionaries, where each dictionary contains the GreyNoise context for an IP address.
    """
    with concurrent.futures.ThreadPoolExecutor() as executor:
        results = list(executor.map(get_greynoise_ip_context, ip_addresses))
    return results
