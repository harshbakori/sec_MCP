# Creative Use Cases for Analyst AI Tools

This document provides creative use cases for the available tools. These can be used as inspiration for interacting with the Analyst AI.

## Individual Tools

### VirusTotal

- **Use Case 1: Proactive Domain Monitoring**
  - **Scenario:** You are responsible for the security of your organization's domain names. You want to be notified if any of your domains are associated with malicious activity.
  - **LLM Prompt:** "Continuously monitor the following domains for any new malicious associations in VirusTotal and alert me if anything changes: [domain1], [domain2], [domain3]"

- **Use Case 2: Hunting for Phishing Kits**
  - **Scenario:** You are investigating a phishing campaign and have identified a phishing URL. You want to find other phishing sites that use the same phishing kit.
  - **LLM Prompt:** "I have a phishing URL: [phishing_url]. Can you find other URLs that have a similar structure or content using VirusTotal's similarity search?"

### Shodan

- **Use Case 1: Discovering Shadow IT**
  - **Scenario:** You are a security administrator and you suspect that some departments in your organization have set up their own servers without proper authorization.
  - **LLM Prompt:** "Search Shodan for any devices with our company's SSL certificate outside of our known IP ranges. Our organization name is [organization_name]."

- **Use Case 2: IoT Device Profiling**
  - **Scenario:** You are performing a security assessment of a new IoT device. You want to understand its attack surface.
  - **LLM Prompt:** "I have an IoT device with the IP address [ip_address]. Can you use Shodan to identify all open ports, services, and potential vulnerabilities?"

### URLScan.io

- **Use Case 1: Brand Monitoring**
  - **Scenario:** You want to protect your brand from typosquatting and phishing attacks.
  - **LLM Prompt:** "Continuously scan for new domains that are visually similar to our brand '[brand_name]' using URLScan.io and report any suspicious findings."

- **Use Case 2: Ad-hoc Sandbox**
  - **Scenario:** You have received a suspicious link and you want to see what it does without opening it on your machine.
  - **LLM Prompt:** "Scan this URL with URLScan.io and provide a screenshot of the page, the final URL after redirects, and a list of all network requests."

### ThreatFox

- **Use Case 1: Threat Actor Tracking**
  - **Scenario:** You are tracking a specific threat actor and you want to be notified of their latest infrastructure.
  - **LLM Prompt:** "Query ThreatFox for all IOCs associated with the threat actor '[threat_actor_name]' in the last 30 days."

- **Use Case 2: Incident Response**
  - **Scenario:** You are responding to an incident and have found a suspicious hash on a compromised machine.
  - **LLM Prompt:** "Check if this hash '[hash]' is a known IOC on ThreatFox. If so, what malware family is it associated with?"

### OTX (AlienVault)

- **Use Case 1: Correlating Incidents**
  - **Scenario:** You are investigating a security incident and want to see if it is related to any known campaigns.
  - **LLM Prompt:** "I have an IP address '[ip_address]' from a security alert. Can you check OTX for any pulses that mention this IP?"

- **Use Case 2: Building a Threat Landscape**
  - **Scenario:** You are a threat intelligence analyst and you want to build a picture of the threats targeting your industry.
  - **LLM Prompt:** "Search OTX for all pulses related to the '[industry_name]' industry in the last quarter."

### GreyNoise

- **Use Case 1: Reducing Alert Fatigue**
  - **Scenario:** Your SIEM is generating a lot of alerts for traffic from known scanners. You want to filter out this noise.
  - **LLM Prompt:** "I have a list of IP addresses from my firewall logs. Can you use GreyNoise to identify which of these are known internet scanners?"

- **Use Case 2: Identifying Opportunistic Attacks**
  - **Scenario:** You want to know if a new vulnerability is being actively exploited in the wild.
  - **LLM Prompt:** "Is GreyNoise seeing an increase in scanning activity for the vulnerability '[CVE_ID]'?"

### MITRE ATT&CK

- **Use Case 1: Threat Hunt Planning**
  - **Scenario:** You are a threat hunter and you want to plan your next hunt based on the TTPs of a specific threat actor.
  - **LLM Prompt:** "What are the common TTPs used by the threat actor '[threat_actor_name]' according to the MITRE ATT&CK framework?"

- **Use Case 2: Security Control Gap Analysis**
  - **Scenario:** You want to assess your organization's security posture against the MITRE ATT&CK framework.
  - **LLM Prompt:** "Map our current security controls to the MITRE ATT&CK framework and identify any gaps in our coverage."

## Chaining Tools

### investigate_url

- **Use Case 1: Phishing Email Investigation**
  - **Scenario:** A user has reported a phishing email. You want to quickly assess the risk of the URL in the email.
  - **LLM Prompt:** "Investigate this URL from a suspected phishing email: [url]"

- **Use Case 2: Threat Intelligence Enrichment**
  - **Scenario:** You have received a new piece of threat intelligence with a list of malicious URLs. You want to enrich this information.
  - **LLM Prompt:** "Perform a full investigation on each of these URLs and provide a consolidated report: [url1], [url2], [url3]"

### investigate_file_hash

- **Use Case 1: Malware Analysis**
  - **Scenario:** You have found a suspicious file on a user's machine and have calculated its hash. You want to know if it is malicious.
  - **LLM Prompt:** "Investigate this file hash: [hash]"

- **Use Case 2: Incident Response**
  - **Scenario:** You are responding to a security incident and have a list of file hashes from the compromised systems. You want to understand the scope of the attack.
  - **LLM Prompt:** "Investigate these file hashes and provide a report on any associated malware, domains, and IPs: [hash1], [hash2], [hash3]"
