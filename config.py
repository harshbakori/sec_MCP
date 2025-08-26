from os import getenv
from dotenv import load_dotenv

load_dotenv()

VIRUSTOTAL_API_KEY = getenv("VIRUSTOTAL_API_KEY")
VIRUSTOTAL_BASE_URL = getenv("VIRUSTOTAL_BASE_URL", "https://www.virustotal.com/api/v3")

# Shodan API configuration
SHODAN_API_KEY = getenv("SHODAN_API_KEY")
SHODAN_BASE_URL = getenv("SHODAN_BASE_URL", "https://api.shodan.io")

# URLScan.io API configuration
URLSCAN_API_KEY = getenv("URLSCAN_API_KEY")
URLSCAN_BASE_URL = getenv("URLSCAN_BASE_URL", "https://urlscan.io/api/v1")

# OpenWebUI API configuration
OPENWEBUI_URL = getenv("OPENWEBUI_URL")
OPENWEBUI_TOKEN = getenv("OPENWEBUI_TOKEN")
