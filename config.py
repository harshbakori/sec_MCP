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

# ThreatFox API configuration
THREATFOX_API_KEY = getenv("THREATFOX_API_KEY")

# OTX API configuration
OTX_API_KEY = getenv("OTX_API_KEY")
