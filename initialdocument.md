# **Active Analyst AI: Architecture & Tools**

This document outlines the architecture and recommended tools for building an AI assistant that can actively participate in cyber forensic investigations. The system leverages your existing Ollama and Open WebUI setup, adding a crucial backend component to enable tool usage.

## **\#\# Core Architecture**

The system's architecture is designed to empower a Large Language Model (LLM) to act as a reasoning engine that can select and use tools to answer an analyst's query. The process is managed by a central Python backend that orchestrates the flow of information.

**The workflow is as follows:**

1. **Query Initiation:** An analyst submits a prompt in the **Open WebUI** interface (e.g., *"What is the VirusTotal score for the hash e4d909c290d0fb1ca068ffaddf22cbd0?"*).  
2. **Backend Relay:** The query is sent from Open WebUI to a custom **Python Backend** (built with Flask or FastAPI).  
3. **Agentic Prompting:** The backend, using a framework like **LangChain**, constructs a detailed prompt for your **Ollama LLM**. This prompt includes the original user query plus a description of all available tools (e.g., lookup\_hash\_reputation).  
4. **Tool Selection:** The **LLM** analyzes the combined prompt. It recognizes that it cannot answer the question from its own knowledge and determines that it must use the lookup\_hash\_reputation tool. It then outputs a structured response indicating its intent to call this tool with the provided hash.  
5. **Tool Execution:** The **LangChain** framework in the backend parses the LLM's response, identifies the requested tool, and executes the corresponding Python function. This function makes a live API call to VirusTotal.  
6. **Context Enrichment:** The result from the VirusTotal API (e.g., a JSON object showing the hash was detected by 67 vendors) is returned to the LLM as new context.  
7. **Response Synthesis:** With the necessary information now available, the **LLM** formulates a final, human-readable answer (e.g., *"The hash e4d909c290d0fb1ca068ffaddf22cbd0 is highly malicious and has been detected by 67 security vendors on VirusTotal."*).  
8. **Final Output:** This synthesized answer is sent back to the **Open WebUI** for the analyst to view.

## **\#\# Tools to Connect**

Integrating a diverse set of tools is what transforms the AI from a simple chatbot into a capable assistant. The functions you build should mirror the queries an analyst would manually perform. Below is a table of recommended APIs and command-line tools to build into your agent's capabilities.

| Category | Area of Cyber Forensics | Example Tools / APIs | Relevant MCP? | MCP Link | Link to API Documentation |
| :---- | :---- | :---- | :---- | :---- | :---- |
| **Threat Intelligence** | IOC Enrichment & Analysis | **VirusTotal** | No (Concepts in SC-200) |  | [API Docs](https://developers.virustotal.com/reference/overview) |
|  |  | **AbuseIPDB** | No (Concepts in SC-200) |  | [API Docs](https://docs.abuseipdb.com/) |
|  |  | **Shodan** | No (Concepts in SC-200) |  | [API Docs](https://developer.shodan.io/api) |
|  |  | **URLScan.io** | No (Concepts in SC-200) |  | [API Docs](https://urlscan.io/about-api/) |
| **SIEM & Log Analysis** | Incident Response, Log Correlation | **Splunk** | Yes (SC-200) | [SC-200](https://learn.microsoft.com/en-us/credentials/certifications/exams/sc-200/) | [REST API Docs](https://docs.splunk.com/Documentation/Splunk/latest/RESTREF/RESTprolog) |
|  |  | **Elasticsearch** | Yes (SC-200) | [SC-200](https://learn.microsoft.com/en-us/credentials/certifications/exams/sc-200/) | [REST API Docs](https://www.elastic.co/guide/en/elasticsearch/reference/current/rest-apis.html) |
|  |  | **Graylog** | Yes (SC-200) | [SC-200](https://learn.microsoft.com/en-us/credentials/certifications/exams/sc-200/) | [REST API Docs](https://www.google.com/search?q=https://go2.graylog.org/graylog-api-browser) |
| **Network Analysis** | Network Forensics | **Tshark (CLI)** | No |  | [Man Page](https://www.wireshark.org/docs/man-pages/tshark.html) |
|  |  | **Zeek (CLI)** | No |  | [Docs](https://docs.zeek.org/en/master/script-reference/index.html) |
| **Endpoint Forensics** | Memory & Disk Forensics | **Volatility 3 (CLI)** | No |  | [Docs](https://volatility3.readthedocs.io/en/latest/) |
|  |  | **The Sleuth Kit (CLI)** | No |  | [Docs](https://www.sleuthkit.org/sleuthkit/docs.php) |
| **Internal Systems** | Identity & Asset Analysis | **Internal CMDB** | Yes (SC-300) | [SC-300](https://learn.microsoft.com/en-us/credentials/certifications/exams/sc-300/) | (Varies by organization) |
|  |  | **Active Directory/LDAP** | Yes (SC-300) | [SC-300](https://learn.microsoft.com/en-us/credentials/certifications/exams/sc-300/) | (Use Python libraries like python-ldap) |

## **\#\# Example Use Cases**

Here are practical examples of how an analyst would interact with the AI assistant, demonstrating how it would use its tools to provide comprehensive answers with a focus on threat intelligence and cyber forensics.

### **\#\#\# Use Case 1: Proactive Threat Hunting with New Intelligence**

* **Analyst Query:** *"A new threat intel report just dropped for the 'Iron Tiger' APT group. They are using the C2 IP address 203.0.113.88. Hunt for any related activity in our environment over the last 30 days."*  
* **AI's Actions:**  
  1. **Tool Call 1 (lookup\_ip\_reputation):** The AI first calls a threat intelligence tool like VirusTotal or AbuseIPDB with 203.0.113.88 to gather all known associated domains, hashes, and TTPs.  
  2. **Tool Call 2 (search\_siem\_for\_ioc):** The AI performs a broad search in the SIEM for the IP address and any associated domains found in the first step.  
  3. **Tool Call 3 (run\_yara\_scan\_on\_host):** If any internal hosts are found communicating with the C2, the AI could trigger a tool that runs a YARA scan on the endpoint using rules associated with 'Iron Tiger'.  
* **AI's Synthesized Response:** *"The IP 203.0.113.88 is confirmed as a C2 server for 'Iron Tiger'. Our SIEM logs show that host LAPT-FIN-07 communicated with this IP 15 days ago via port 443\. No other hosts show similar activity. I have initiated a targeted YARA scan on LAPT-FIN-07 for 'Iron Tiger' signatures. I recommend a forensic memory acquisition of the device for deeper analysis."*

### **\#\#\# Use Case 2: Deep Dive Forensic Analysis of a Compromised Host**

* **Analyst Query:** *"We have a confirmed compromised host, SRV-WEB-03. A memory dump memdump.raw has been acquired. Analyze it for signs of the 'Cobalt Strike' toolkit."*  
* **AI's Actions:**  
  1. **Tool Call 1 (run\_volatility\_pslist):** The AI calls the Volatility tool to list all running processes from the memory image.  
  2. **Tool Call 2 (run\_volatility\_netscan):** The AI runs Volatility's netscan module to extract active and closed network connections at the time of acquisition.  
  3. **Tool Call 3 (lookup\_ip\_reputation):** The AI takes the external IPs from the netscan output and enriches them with threat intelligence tools to identify suspicious connections.  
* **AI's Synthesized Response:** *"Analysis of memdump.raw from SRV-WEB-03 is complete. Volatility's pslist shows a suspicious powershell.exe process running with a malicious parent process. The netscan module revealed an active connection to 45.55.99.24, which is a known Cobalt Strike C2 server. This strongly indicates an active Cobalt Strike beacon on the host."*

### **\#\#\# Use Case 3: Enriching and Correlating Network Forensic Data**

* **Analyst Query:** *"I'm analyzing network traffic from a firewall log. I see a large data transfer from our internal server 10.1.1.50 to an external IP 198.18.0.11. What can you tell me about this activity?"*  
* **AI's Actions:**  
  1. **Tool Call 1 (lookup\_ip\_reputation):** The AI first checks the reputation of 198.18.0.11 using multiple threat intelligence feeds.  
  2. **Tool Call 2 (run\_shodan\_scan):** The AI calls Shodan to check for any open ports and services on 198.18.0.11 to understand what kind of server it is.  
  3. **Tool Call 3 (get\_asset\_info):** The AI queries the internal CMDB for information on the internal server 10.1.1.50 to understand its role and data sensitivity.  
* **AI's Synthesized Response:** *"The external IP 198.18.0.11 has no negative reputation, but Shodan indicates it's an FTP server running an outdated and vulnerable version of vsftpd. Our CMDB identifies the internal server 10.1.1.50 as a database backup server containing sensitive customer data. A large, unexpected data transfer to a vulnerable external FTP server is highly suspicious and could be an exfiltration event. I recommend immediate investigation."*