from os import getenv
from dotenv import load_dotenv

load_dotenv()

VIRUSTOTAL_API_KEY = getenv("VIRUSTOTAL_API_KEY")
VIRUSTOTAL_BASE_URL = getenv("VIRUSTOTAL_BASE_URL", "https://www.virustotal.com/api/v3")