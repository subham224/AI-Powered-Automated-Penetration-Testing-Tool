import asyncio
import os
import shutil
import json
import re
import socket
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from typing import List, Dict, Any, Optional, Tuple, Literal
from urllib.parse import urlparse
from enum import Enum
from datetime import datetime
from fastapi import FastAPI, HTTPException, WebSocket
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, HttpUrl
import google.generativeai as genai
from pathlib import Path
import logging
from dotenv import load_dotenv
from fastapi.staticfiles import StaticFiles 

# --- Configuration Variables ---
SCAN_OUTPUT_DIR = "scans/"
os.makedirs(SCAN_OUTPUT_DIR, exist_ok=True)

NMAP_TARGETS_FILE = os.path.join(SCAN_OUTPUT_DIR, "targets.txt")
UPORTS_PATH = "uports.txt"
TPORTS_PATH = "tports.txt"

WORDLIST_PATH = "/home/subham/SecLists/Discovery/DNS/subdomains-top1million-20000.txt"
MINIMAL_WL_PATH = "/home/subham/skipfish/dictionaries/minimal.wl"
COMPLETE_WL_PATH = "/home/subham/skipfish/dictionaries/complete.wl"
EXTENSIONS_WL_PATH = "/home/subham/skipfish/dictionaries/extensions-only.wl"
SKIPFISH_DUMMY_TXT = os.path.join(SCAN_OUTPUT_DIR, "dummy.txt")
SKIPFISH_INDEX_HTML_PATH = "/home/subham/globalai/backend/scans/skipfish/index.html"
SKIPFISH_ISSUE_DESCRIPTIONS_JSON_PATH = "/home/subham/issue_descriptions.json"

# Dictionary to store active scan progress
active_scans = {}

async def run_command(command: List[str], capture_output: bool = True, cwd: Optional[str] = None) -> Optional[str]:
    """Runs a shell command and optionally captures its output."""
    print(f"Executing command: {' '.join(command)}")
    try:
        if capture_output:
            process = await asyncio.create_subprocess_exec(
                *command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=cwd
            )
            stdout, stderr = await process.communicate()
            if process.returncode != 0:
                print(f"Command failed with error: {stderr.decode()}")
                raise Exception(f"Command '{' '.join(command)}' failed with exit code {process.returncode}: {stderr.decode()}")
            return stdout.decode().strip()
        else:
            process = await asyncio.create_subprocess_exec(
                *command,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE,
                cwd=cwd
            )
            _, stderr = await process.communicate()
            if process.returncode != 0:
                print(f"Command failed with error: {stderr.decode()}")
                raise Exception(f"Command '{' '.join(command)}' failed with exit code {process.returncode}: {stderr.decode()}")
            return None
    except FileNotFoundError:
        raise Exception(f"Tool not found: {command[0]}. Please ensure it's installed and in your PATH.")
    except Exception as e:
        raise Exception(f"Error running command '{' '.join(command)}': {e}")

async def clear_scan_outputs():
    """Clears all temporary output files in the scans directory."""
    if os.path.exists(SCAN_OUTPUT_DIR):
        print(f"Clearing contents of {SCAN_OUTPUT_DIR}...")
        for filename in os.listdir(SCAN_OUTPUT_DIR):
            file_path = os.path.join(SCAN_OUTPUT_DIR, filename)
            try:
                if os.path.isfile(file_path) or os.path.islink(file_path):
                    os.unlink(file_path)
                elif os.path.isdir(file_path):
                    shutil.rmtree(file_path)
            except Exception as e:
                print(f"Failed to delete {file_path}. Reason: {e}")
        print("Scan outputs cleared.")
    else:
        os.makedirs(SCAN_OUTPUT_DIR)

async def read_file_lines(file_path: str) -> List[str]:
    """Reads lines from a file, stripping whitespace and empty lines."""
    lines = []
    if os.path.exists(file_path):
        with open(file_path, 'r') as f:
            for line in f:
                stripped_line = line.strip()
                if stripped_line:
                    lines.append(stripped_line)
    return lines

async def write_lines_to_file(file_path: str, lines: List[str]):
    """Writes a list of strings to a file, each on a new line."""
    with open(file_path, 'w') as f:
        for line in lines:
            f.write(f"{line}\n")

def resolve_domain_sync(domain: str) -> Optional[str]:
    """Attempts to resolve a domain to an IP address (synchronous)."""
    try:
        ip = socket.gethostbyname(domain)
        return ip
    except socket.gaierror:
        return None

async def generate_ai_response(tool_name: str, filtered_data: List[Dict[str, Any]], target: str) -> Dict[str, Any]:
    """Generates AI response for filtered data and returns it as a dictionary."""
    try:
        summary_text = json.dumps(filtered_data, indent=2)
        prompt = f"""
        Provide me all the major possible threats which may occur due to the data in {summary_text}.Output should be in
    json format with fields in json being Vulnerability, Description, Impact, Remediation

Output the analysis in JSON format with the following fields for each identified threat:
- Vulnerability: Name of the vulnerability or issue.
- Description: Detailed explanation of the vulnerability.
- Impact: Potential impact of the vulnerability on the system or application.
- Remediation: Steps or recommendations to mitigate or fix the vulnerability.

Ensure the output is a JSON array of objects, each containing the above fields. Return only the JSON array, without any markdown or code fences.
"""
        model = genai.GenerativeModel('gemini-2.5-flash')
        response = await model.generate_content_async(prompt)
        # Clean the response to extract JSON content
        cleaned_response = response.text.strip()
        # Remove markdown code fences if present
        json_pattern = re.compile(r'```(?:json)?\n(.*?)\n```', re.DOTALL)
        match = json_pattern.match(cleaned_response)
        if match:
            cleaned_response = match.group(1).strip()
        else:
            # Remove any leading/trailing ``` or other non-JSON content
            cleaned_response = re.sub(r'^```.*?\n|\n```$', '', cleaned_response, flags=re.MULTILINE).strip()
        try:
            # Parse the cleaned response as JSON
            ai_output = json.loads(cleaned_response)
            if not isinstance(ai_output, list):
                print(f"AI response for {tool_name} is not a list: {cleaned_response}")
                return {"error": "AI response is not a valid JSON array", "raw_response": response.text}
            # Validate that each item has required fields
            required_fields = {"Vulnerability", "Description", "Impact", "Remediation"}
            for item in ai_output:
                if not isinstance(item, dict) or not all(field in item for field in required_fields):
                    print(f"Invalid item in AI response for {tool_name}: {item}")
                    return {
                        "error": "AI response contains invalid items missing required fields",
                        "raw_response": response.text,
                        "cleaned_response": cleaned_response
                    }
            return {"threats": ai_output}
        except json.JSONDecodeError as e:
            print(f"Error decoding AI response for {tool_name}: {e}")
            return {
                "error": f"Invalid JSON format in AI response: {e}",
                "raw_response": response.text,
                "cleaned_response": cleaned_response
            }
    except Exception as e:
        print(f"Error generating AI response for {tool_name}: {e}")
        return {
            "error": str(e),
            "raw_response": response.text if hasattr(response, 'text') else None,
            "cleaned_response": None
        }

# --- Pydantic Models ---
class WhatWebResult(BaseModel):
    target: str
    http_status: int
    HTTPServer: Optional[str] = None
    IP: Optional[str] = None
    UncommonHeaders: Optional[List[str]] = None
    X_Frame_Options: Optional[str] = Field(None, alias="X-Frame-Options")
    X_Powered_By: Optional[List[str]] = Field(None, alias="X-Powered-By")
    MetaGenerator: Optional[str] = None
    Title: Optional[str] = None
    X_XSS_Protection: Optional[str] = Field(None, alias="X-XSS-Protection")

class SubdomainResult(BaseModel):
    subdomain: str
    source: str
    resolved_ip: Optional[str] = None

class NmapCipherDetail(BaseModel):
    name: str
    kex: Optional[str] = None
    auth: Optional[str] = None
    bits: Optional[int] = None
    strength: Optional[str] = None
    raw_kex_auth: Optional[str] = None

class NmapPort(BaseModel):
    portid: str
    protocol: str
    state: str
    service: Optional[str] = None
    version: Optional[str] = None
    reason: Optional[str] = None
    cipher_details: List[NmapCipherDetail] = []

class NmapOSClass(BaseModel):
    type: Optional[str] = None
    vendor: Optional[str] = None
    osfamily: Optional[str] = None
    osgen: Optional[str] = None
    accuracy: Optional[str] = None
    cpe: Optional[str] = None

class NmapHost(BaseModel):
    address: str
    hostname: Optional[str] = None
    ports: List[NmapPort] = []
    os_details: Optional[str] = None
    os_classes: List[NmapOSClass] = []
    scripts: Optional[Dict[str, Any]] = {}

class NmapScanResult(BaseModel):
    scan_type: str
    hosts: List[NmapHost] = []

class WapitiVulnerability(BaseModel):
    info: str

class WapitiScanResult(BaseModel):
    vulnerabilities: List[WapitiVulnerability] = []

class SkipfishIssueSample(BaseModel):
    severity: str
    type: str
    url: str

class SkipfishScanResult(BaseModel):
    issue_samples: List[SkipfishIssueSample] = []

class ScanType(str, Enum):
    LIGHT = "light"
    DEEP = "deep"

'''class ScanRequest(BaseModel):
    target_url: str
    scan_type: ScanType = Field(ScanType.DEEP, description="Type of scan: 'light' or 'deep'")
    scan_id: str'''

'''from pydantic import BaseModel, HttpUrl
from typing import Literal

class ScanRequest(BaseModel):
    target: HttpUrl
    scan_type: Literal["light_scan", "deep_scan"]
    scan_id: str  # Optional; remove if not used

class ScanResponse(BaseModel):
    whatweb_info: List[WhatWebResult] = []
    harvester_info: List[SubdomainResult] = []
    gobuster_info: List[SubdomainResult] = []
    nmap_info: Dict[str, Any] = {}
    wapiti_info: WapitiScanResult = WapitiScanResult()
    skipfish_info: SkipfishScanResult = SkipfishScanResult()
    ai_output_files: Dict[str, List[str]] = Field(default_factory=dict)  # Changed to allow lists of strings
'''
clients: Dict[str, WebSocket] = {}
# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class ScanRequest(BaseModel):
    target: HttpUrl
    scan_type: Literal["light_scan", "deep_scan"]
    scan_id: str

class ScanResponse(BaseModel):
    whatweb_info: List[Dict]
    harvester_info: List[Dict]
    gobuster_info: List[Dict]
    nmap_info: Dict
    wapiti_info: Dict
    skipfish_info: Dict
    ai_output_files: Dict[str, List[str]]

# --- Scanner Functions ---
async def run_whatweb(target: str, scan_id: str, update_progress: callable, command_increment: float, timestamp: str) -> Tuple[List[WhatWebResult], Optional[str]]:
    target_sanitized = re.sub(r'[^a-zA-Z0-9.-]', '_', target).strip('_')
    raw_output_file = os.path.join(SCAN_OUTPUT_DIR, f"whatweb_raw_{target_sanitized}.json")
    filtered_output_file = os.path.join(SCAN_OUTPUT_DIR, f"whatweb_filtered_{target_sanitized}.json")
    ai_output_file = os.path.join(SCAN_OUTPUT_DIR, f"ai_whatweb_output_{target_sanitized}_{timestamp}.json")
    os.makedirs(SCAN_OUTPUT_DIR, exist_ok=True)
    command = ["whatweb", "--log-json", raw_output_file, target]
    await update_progress(f"Executing WhatWeb: {command[0]}", 0)
    try:
        await run_command(command)
        await update_progress("WhatWeb command completed", command_increment)
        if not os.path.exists(raw_output_file) or os.path.getsize(raw_output_file) == 0:
            print(f"WhatWeb output file issue: {raw_output_file}")
            return [], None
        with open(raw_output_file, 'r', encoding='utf-8', errors='ignore') as f:
            raw_results = json.load(f)
        filtered_results = []
        for res in raw_results:
            if isinstance(res, dict):
                plugins = res.get("plugins", {})
                http_status = res.get("http_status")
                if http_status == 200:
                    def get_plugin_string(plugin_name: str) -> Optional[str]:
                        plugin = plugins.get(plugin_name)
                        if not plugin:
                            return None
                        strings = plugin.get("string")
                        if isinstance(strings, list):
                            return ", ".join(set(strings))
                        elif isinstance(strings, str):
                            return strings
                        return None
                    def get_plugin_string_list(plugin_name: str) -> List[str]:
                        plugin_data = plugins.get(plugin_name)
                        if plugin_data:
                            strings = plugin_data.get("string")
                            if isinstance(strings, list):
                                return strings
                        return []
                    result = WhatWebResult(
                        target=res.get("target"),
                        http_status=http_status,
                        HTTPServer=get_plugin_string("HTTPServer"),
                        IP=get_plugin_string("IP"),
                        MetaGenerator=get_plugin_string("MetaGenerator"),
                        Title=get_plugin_string("Title"),
                        UncommonHeaders=get_plugin_string_list("UncommonHeaders"),
                        **{
                            "X-Frame-Options": get_plugin_string("X-Frame-Options"),
                            "X-XSS-Protection": get_plugin_string("X-XSS-Protection"),
                            "X-Powered-By": get_plugin_string_list("X-Powered-By")
                        }
                    )
                    filtered_results.append(result)
        if filtered_results:
            with open(filtered_output_file, 'w', encoding='utf-8') as f_out:
                json.dump([r.model_dump() for r in filtered_results], f_out, indent=4)
            # Generate AI response
            ai_response = await generate_ai_response("WhatWeb", [r.model_dump() for r in filtered_results], target)
            with open(ai_output_file, 'w', encoding='utf-8') as f_out:
                json.dump(ai_response, f_out, indent=4)
        return filtered_results, ai_output_file
    except Exception as e:
        print(f"Error in WhatWeb: {e}")
        await update_progress(f"WhatWeb command failed: {str(e)}", command_increment)
        return [], None

def clean_domain(domain: str) -> str:
    """Removes http:// or https:// from the domain string."""
    if domain.startswith("http://"):
        return domain[len("http://"):]
    elif domain.startswith("https://"):
        return domain[len("https://"):]
    elif domain.startswith("www."):
        return domain[len("www."):]
    return domain

async def run_harvester(domain: str, limit: int, scan_id: str, update_progress: callable, command_increment: float, timestamp: str) -> Tuple[List[SubdomainResult], Optional[str]]:
    harvester_base_name = f"harvester_output_{domain.replace('.', '_')}"
    raw_output_file = os.path.join(SCAN_OUTPUT_DIR, f"{harvester_base_name}.json")
    filtered_output_file = os.path.join(SCAN_OUTPUT_DIR, f"harvester_filtered_{domain.replace('.', '_')}.json")
    ai_output_file = os.path.join(SCAN_OUTPUT_DIR, f"ai_harvester_output_{domain.replace('.', '_')}_{timestamp}.json")
    n_domain = clean_domain(domain)
    command = ["theHarvester", "-d", n_domain, "-b", "bing,crtsh,certspotter", "-l", str(limit), "-f", harvester_base_name]
    subdomains = []
    await update_progress(f"Executing theHarvester: {command[0]}", 0)
    try:
        await run_command(command, cwd=SCAN_OUTPUT_DIR)
        await update_progress("theHarvester command completed", command_increment)
        await asyncio.sleep(1)
        if os.path.exists(raw_output_file) and os.path.getsize(raw_output_file) > 0:
            with open(raw_output_file, 'r') as f:
                try:
                    data = json.loads(f.read())
                    if 'hosts' in data:
                        for host in data['hosts']:
                            if ':' in host:
                                s, ip = host.split(':')
                                subdomains.append(SubdomainResult(subdomain=s, source="harvester", resolved_ip=ip))
                            else:
                                subdomains.append(SubdomainResult(subdomain=host, source="harvester"))
                    if 'ips' in data:
                        for ip in data['ips']:
                            subdomains.append(SubdomainResult(subdomain=f"[IP]:{ip}", source="harvester", resolved_ip=ip))
                    if subdomains:
                        with open(filtered_output_file, 'w', encoding='utf-8') as f_out:
                            json.dump([s.model_dump() for s in subdomains], f_out, indent=4)
                        # Uncomment and restore AI response generation if needed
                        # ai_response = await generate_ai_response("theHarvester", [s.model_dump() for s in subdomains], domain)
                        # with open(ai_output_file, 'w', encoding='utf-8') as f_out:
                        #     json.dump(ai_response, f_out, indent=4)
                        # return subdomains, ai_output_file
                except json.JSONDecodeError as e:
                    print(f"Error decoding JSON from theHarvester output: {e}")
                    return subdomains, None
        return subdomains, None  # Return None for ai_output_file if no AI response is generated
    except Exception as e:
        print(f"Error running theHarvester: {e}")
        await update_progress(f"theHarvester command failed: {str(e)}", command_increment)
        return subdomains, None
    

async def run_gobuster(domain: str, scan_id: str, update_progress: callable, command_increment: float, timestamp: str) -> Tuple[List[SubdomainResult], Optional[str]]:
    n_domain = clean_domain(domain)
    raw_output_file = os.path.join(SCAN_OUTPUT_DIR, f"gobuster_raw_{n_domain.replace('.', '_')}.txt")
    filtered_output_file = os.path.join(SCAN_OUTPUT_DIR, f"gobuster_filtered_{n_domain.replace('.', '_')}.json")
    ai_output_file = os.path.join(SCAN_OUTPUT_DIR, f"ai_gobuster_output_{n_domain.replace('.', '_')}_{timestamp}.json")
    command = ["gobuster", "dns", "-d", n_domain, "-w", WORDLIST_PATH, "-t", "50", "--wildcard"]
    subdomains = []
    await update_progress(f"Executing Gobuster: {command[0]}", 0)
    try:
        process = await asyncio.create_subprocess_exec(
            *command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await process.communicate()
        await update_progress("Gobuster command completed", command_increment)
        if stdout:
            decoded_stdout = stdout.decode().strip()
            with open(raw_output_file, 'w', encoding='utf-8') as f:
                f.write(decoded_stdout)
            lines = decoded_stdout.splitlines()
            for line in lines:
                match = re.search(r'Found: ([\w.-]+)\s*(\(([\d.]+)\))?', line)
                if match:
                    sub = match.group(1)
                    ip = match.group(3) if match.group(3) else None
                    subdomains.append(SubdomainResult(subdomain=sub, source="gobuster", resolved_ip=ip))
        if stderr:
            print(f"Gobuster stderr: {stderr.decode()}")
        if subdomains:
            with open(filtered_output_file, 'w', encoding='utf-8') as f_out:
                json.dump([s.model_dump() for s in subdomains], f_out, indent=4)
            # Uncomment and restore AI response generation if needed
            # ai_response = await generate_ai_response("Gobuster", [s.model_dump() for s in subdomains], domain)
            # with open(ai_output_file, 'w', encoding='utf-8') as f_out:
            #     json.dump(ai_response, f_out, indent=4)
            # return subdomains, ai_output_file
        return subdomains, None  # Return None for ai_output_file if no AI response is generated
    except Exception as e:
        print(f"Error running Gobuster: {e}")
        await update_progress(f"Gobuster command failed: {str(e)}", command_increment)
        return subdomains, None

def parse_ssl_ciphers_script_output(script_output: str) -> List[NmapCipherDetail]:
    ciphers_list = []
    cipher_pattern = re.compile(
        r'^\s*(?P<name>TLS_[A-Z0-9_]+(?:_WITH_[A-Z0-9_]+)*)\s*'
        r'(?:\((?P<raw_kex_auth>[^)]+)\))?\s*'
        r'(?:(?P<bits>\d+)\s+bits)?\s*'
        r'-\s*(?P<strength>[A-Z0-9+-]+)\s*$'
    )
    lines = script_output.strip().split('\n')
    current_section = None
    for line in lines:
        line = line.strip()
        if line.startswith('TLSv'):
            current_section = line
        elif line.startswith('ciphers:'):
            current_section = 'ciphers'
        elif current_section == 'ciphers' and line:
            match = cipher_pattern.match(line)
            if match:
                data = match.groupdict()
                cipher_name_upper = data['name'].upper()
                raw_kex_auth = data.get('raw_kex_auth', '')
                kex_auth_raw_lower = raw_kex_auth.lower()
                kex = None
                auth = None
                if 'ecdh' in kex_auth_raw_lower:
                    kex = 'ECDH'
                elif 'dhe' in kex_auth_raw_lower:
                    kex = 'DHE'
                elif 'rsa' in kex_auth_raw_lower:
                    kex = 'RSA'
                if 'AKE' in cipher_name_upper:
                    kex = 'AKE'
                    auth = 'AKE'
                elif 'RSA' in cipher_name_upper:
                    auth = 'RSA'
                elif 'DSS' in cipher_name_upper:
                    auth = 'DSS'
                elif 'ECDHE' in cipher_name_upper:
                    auth = 'ECDHE'
                bits = None
                if data.get('bits'):
                    try:
                        bits = int(data['bits'])
                    except (ValueError, TypeError):
                        pass
                if bits is None:
                    bits_match_in_name = re.search(r'_(?P<bits_val>\d{3})_', cipher_name_upper)
                    if bits_match_in_name:
                        try:
                            bits = int(bits_match_in_name.group('bits_val'))
                        except (ValueError, TypeError):
                            pass
                ciphers_list.append(NmapCipherDetail(
                    name=data['name'],
                    kex=kex,
                    auth=auth,
                    bits=bits,
                    strength=data.get('strength'),
                    raw_kex_auth=raw_kex_auth
                ))
    unique_ciphers = []
    seen = set()
    for cipher in ciphers_list:
        cipher_tuple = (cipher.name, cipher.kex, cipher.auth, cipher.bits, cipher.strength, cipher.raw_kex_auth)
        if cipher_tuple not in seen:
            seen.add(cipher_tuple)
            unique_ciphers.append(cipher)
    return unique_ciphers

async def parse_nmap_xml(xml_file: str) -> NmapScanResult:
    """Parses an Nmap XML output file and returns structured data."""
    hosts = []
    try:
        tree = ET.parse(xml_file)
        root = tree.getroot()
        for host_elem in root.findall('host'):
            address_elem = host_elem.find('address')
            if address_elem is None:
                continue
            host_address = address_elem.get('addr')
            hostname_elem = host_elem.find('hostnames/hostname')
            host_hostname = hostname_elem.get('name') if hostname_elem is not None else None
            os_details = None
            os_classes_list = []
            for os_match_elem in host_elem.findall('os/osmatch'):
                os_details = os_match_elem.get('name')
                for os_class_elem in os_match_elem.findall('osclass'):
                    os_classes_list.append(NmapOSClass(
                        type=os_class_elem.get('type'), vendor=os_class_elem.get('vendor'),
                        osfamily=os_class_elem.get('osfamily'), osgen=os_class_elem.get('osgen'),
                        accuracy=os_class_elem.get('accuracy'), cpe=os_class_elem.get('cpe')
                    ))
            ports_list = []
            for port_elem in host_elem.findall('ports/port'):
                portid = port_elem.get('portid')
                protocol = port_elem.get('protocol')
                state_elem = port_elem.find('state')
                state = state_elem.get('state') if state_elem is not None else None
                reason = state_elem.get('reason') if state_elem is not None else None
                service_elem = port_elem.find('service')
                service_name = service_elem.get('name') if service_elem is not None else None
                port_cipher_details = []
                for script_elem in port_elem.findall('script'):
                    script_id = script_elem.get('id')
                    script_output = script_elem.get('output')
                    if script_id == 'ssl-enum-ciphers' and script_output:
                        parsed_ciphers = parse_ssl_ciphers_script_output(script_output)
                        port_cipher_details.extend(parsed_ciphers)
                ports_list.append(NmapPort(
                    portid=portid, protocol=protocol, state=state,
                    service=service_name, reason=reason, cipher_details=port_cipher_details
                ))
            scripts_output = {}
            for script_elem in host_elem.findall('ports/port/script'):
                script_id = None
                try:
                    script_id = script_elem.get('id')
                    if script_id not in ['ssl-enum-ciphers']:
                        script_output = script_elem.get('output', '').strip()
                        if script_output:
                            scripts_output[script_id] = script_output
                except Exception:
                    pass
            for script_elem in host_elem.findall('hostscript/script'):
                script_id = None
                try:
                    script_id = script_elem.get('id')
                    script_output = script_elem.get('output', '').strip()
                    if script_output:
                        scripts_output[script_id] = script_output
                except Exception:
                    pass
            hosts.append(NmapHost(
                address=host_address, hostname=host_hostname, ports=ports_list,
                os_details=os_details, os_classes=os_classes_list, scripts=scripts_output
            ))
        return NmapScanResult(scan_type="generic", hosts=hosts)
    except Exception as e:
        print(f"Error parsing Nmap XML: {e}")
        return NmapScanResult()

async def nmap_run_command(commands: List[List[str]], capture_output: bool, scan_id: str, update_progress: callable, command_increment: float) -> None:
    async def execute_single_command(cmd: List[str]):
        await update_progress(f"Executing Nmap: {cmd[0]} {' '.join(cmd[1:3])}", 0)
        print(f"Executing: {' '.join(cmd)}")
        try:
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE if capture_output else None,
                stderr=asyncio.subprocess.PIPE if capture_output else None
            )
            stdout, stderr = await process.communicate()
            await update_progress(f"Nmap command completed: {cmd[0]} {' '.join(cmd[1:3])}", command_increment)
            if process.returncode != 0:
                error_message = f"Command failed: {' '.join(cmd)} with exit code {process.returncode}"
                if stderr:
                    error_message += f"\nStderr: {stderr.decode().strip()}"
                raise RuntimeError(error_message)
            if capture_output and stdout:
                print(f"Output from '{cmd[0]}':\n{stdout.decode().strip()}")
        except Exception as e:
            await update_progress(f"Nmap command failed: {str(e)}", command_increment)
            raise RuntimeError(f"Error running command '{' '.join(cmd)}': {e}")
    tasks = [execute_single_command(cmd) for cmd in commands]
    try:
        await asyncio.gather(*tasks)
    except Exception as e:
        print(f"One or more Nmap commands failed: {e}")
        raise

async def run_nmap_scans(scan_type: ScanType, scan_id: str, update_progress: callable, command_increment: float, timestamp: str) -> Tuple[Dict[str, Any], Optional[str]]:
    nmap_results = {}
    target_list_path = NMAP_TARGETS_FILE
    ai_output_file = os.path.join(SCAN_OUTPUT_DIR, f"ai_nmap_output_{scan_id}_{timestamp}.json")
    if not os.path.exists(target_list_path) or os.stat(target_list_path).st_size == 0:
        print(f"Targets file not found or empty: {target_list_path}")
        return {}, None
    uports_list = await read_file_lines(UPORTS_PATH)
    uports = ",".join(uports_list) if uports_list else "53,67,68,123,137,138,139"
    tports_list = await read_file_lines(TPORTS_PATH)
    tports = ",".join(tports_list) if tports_list else "20,21,22,23,25,53,67,68,80,110,119,137,138,139,443,445,3389,8080"
    commands_to_run = []
    scan_keys_and_output_files = []
    if scan_type == ScanType.LIGHT:
        commands_to_run.append(["nmap", "-p", uports, "-sU", "-sV", "-O", "--max-retries", "3", "-iL", target_list_path, "-oX", os.path.join(SCAN_OUTPUT_DIR, "nmap1_udp_svc_os_light.xml")])
        scan_keys_and_output_files.append(("udp_service_os_light", os.path.join(SCAN_OUTPUT_DIR, "nmap1_udp_svc_os_light.xml")))
        commands_to_run.append(["nmap", "-p", tports, "-sT", "-sV", "-O", "--max-retries", "3", "-iL", target_list_path, "-oX", os.path.join(SCAN_OUTPUT_DIR, "nmap2_tcp_svc_os_light.xml")])
        scan_keys_and_output_files.append(("tcp_service_os_light", os.path.join(SCAN_OUTPUT_DIR, "nmap2_tcp_svc_os_light.xml")))
        commands_to_run.append(["nmap", "-sO", "--max-retries", "3", "-iL", target_list_path, "-oX", os.path.join(SCAN_OUTPUT_DIR, "nmap3_ip_protocol_light.xml")])
        scan_keys_and_output_files.append(("ip_protocol_light", os.path.join(SCAN_OUTPUT_DIR, "nmap3_ip_protocol_light.xml")))
        commands_to_run.append(["nmap", "--script", "ssh-auth-methods", "-p", "22", "--max-retries", "3", "-iL", target_list_path, "-oX", os.path.join(SCAN_OUTPUT_DIR, "nmap4_ssh_auth_light.xml")])
        scan_keys_and_output_files.append(("ssh_auth_methods_light", os.path.join(SCAN_OUTPUT_DIR, "nmap4_ssh_auth_light.xml")))
        commands_to_run.append(["nmap", "--script", "ssl-enum-ciphers", "-p", "443", "--max-retries", "3", "-iL", target_list_path, "-oX", os.path.join(SCAN_OUTPUT_DIR, "nmap5_ssl_ciphers_light.xml")])
        scan_keys_and_output_files.append(("ssl_enum_ciphers_light", os.path.join(SCAN_OUTPUT_DIR, "nmap5_ssl_ciphers_light.xml")))
        commands_to_run.append(["nmap", "--script", "http-enum", "-p", "80", "--max-retries", "3", "-iL", target_list_path, "-oX", os.path.join(SCAN_OUTPUT_DIR, "nmap6_http_enum_light.xml")])
        scan_keys_and_output_files.append(("http_enum_light", os.path.join(SCAN_OUTPUT_DIR, "nmap6_http_enum_light.xml")))
    else:
        commands_to_run.append(["nmap", "-p", uports, "-sU", "-sV", "-O", "--max-retries", "3", "-iL", target_list_path, "-oX", os.path.join(SCAN_OUTPUT_DIR, "nmap1_udp_svc_os_deep.xml")])
        scan_keys_and_output_files.append(("udp_service_os_deep", os.path.join(SCAN_OUTPUT_DIR, "nmap1_udp_svc_os_deep.xml")))
        commands_to_run.append(["nmap", "-p", tports, "-sT", "-sV", "-O", "--max-retries", "3", "-iL", target_list_path, "-oX", os.path.join(SCAN_OUTPUT_DIR, "nmap2_tcp_svc_os_deep.xml")])
        scan_keys_and_output_files.append(("tcp_service_os_deep", os.path.join(SCAN_OUTPUT_DIR, "nmap2_tcp_svc_os_deep.xml")))
        commands_to_run.append(["nmap", "-sO", "--max-retries", "3", "-iL", target_list_path, "-oX", os.path.join(SCAN_OUTPUT_DIR, "nmap3_ip_protocol_deep.xml")])
        scan_keys_and_output_files.append(("ip_protocol_deep", os.path.join(SCAN_OUTPUT_DIR, "nmap3_ip_protocol_deep.xml")))
        commands_to_run.append(["nmap", "--script", "ssh-auth-methods", "-p", "22", "--max-retries", "3", "-iL", target_list_path, "-oX", os.path.join(SCAN_OUTPUT_DIR, "nmap4_ssh_auth_deep.xml")])
        scan_keys_and_output_files.append(("ssh_auth_methods_deep", os.path.join(SCAN_OUTPUT_DIR, "nmap4_ssh_auth_deep.xml")))
        commands_to_run.append(["nmap", "--script", "ssl-enum-ciphers", "-p", "443", "--max-retries", "3", "-iL", target_list_path, "-oX", os.path.join(SCAN_OUTPUT_DIR, "nmap5_ssl_ciphers_deep.xml")])
        scan_keys_and_output_files.append(("ssl_enum_ciphers_deep", os.path.join(SCAN_OUTPUT_DIR, "nmap5_ssl_ciphers_deep.xml")))
        commands_to_run.append(["nmap", "--script", "http-enum", "-p", "80", "--max-retries", "3", "-iL", target_list_path, "-oX", os.path.join(SCAN_OUTPUT_DIR, "nmap6_http_enum_deep.xml")])
        scan_keys_and_output_files.append(("http_enum_deep", os.path.join(SCAN_OUTPUT_DIR, "nmap6_http_enum_deep.xml")))
        commands_to_run.append(["nmap", "--script", "vulners", "--max-retries", "3", "-iL", target_list_path, "-oX", os.path.join(SCAN_OUTPUT_DIR, "nmap7_vulners_deep.xml")])
        scan_keys_and_output_files.append(("vulners_deep", os.path.join(SCAN_OUTPUT_DIR, "nmap7_vulners_deep.xml")))
        commands_to_run.append(["nmap", "--script", "vuln", "--max-retries", "3", "-iL", target_list_path, "-oX", os.path.join(SCAN_OUTPUT_DIR, "nmap8_vuln_deep.xml")])
        scan_keys_and_output_files.append(("vuln_deep", os.path.join(SCAN_OUTPUT_DIR, "nmap8_vuln_deep.xml")))
    
    try:
        for i, (cmd, (key, output_file)) in enumerate(zip(commands_to_run, scan_keys_and_output_files)):
            await update_progress(f"Executing Nmap scan {i+1}/{len(commands_to_run)}: {cmd[0]} {' '.join(cmd[1:3])}", 0)
            await run_command(cmd, capture_output=False)
            await update_progress(f"Nmap scan {i+1}/{len(commands_to_run)} completed", command_increment)
            if os.path.exists(output_file):
                parsed_data = await parse_nmap_xml(output_file)
                parsed_data.scan_type = key
                nmap_results[key] = parsed_data.model_dump()
            else:
                nmap_results[key] = {"error": "Output file not generated"}
        if nmap_results:
            # Create a new variable for the filename
            output_filename = 'nmap_results.json'
            with open(output_filename, 'w', encoding='utf-8') as f_ou:
                json.dump(nmap_results, f_ou, indent=4)

            ai_response = await generate_ai_response("Nmap", nmap_results, target_list_path)
            with open(ai_output_file, 'w', encoding='utf-8') as f_out:
                json.dump(ai_response, f_out, indent=4)
        return nmap_results, ai_output_file
    except Exception as e:
        print(f"Error during Nmap scans: {e}")
        for key, _ in scan_keys_and_output_files:
            nmap_results[key] = {"error": str(e)}
        return nmap_results, None

async def wapiti_run_command(command: List[str], scan_id: str, update_progress: callable, command_increment: float) -> None:
    await update_progress(f"Executing Wapiti: {' '.join(command[:3])}", 0)
    try:
        process = await asyncio.create_subprocess_exec(
            *command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await process.communicate()
        await update_progress(f"Wapiti command completed: {' '.join(command[:3])}", command_increment)
        if stdout:
            print(f"[Wapiti stdout]\n{stdout.decode().strip()}")
        if stderr:
            print(f"[Wapiti stderr]\n{stderr.decode().strip()}")
        if process.returncode != 0:
            raise RuntimeError(f"Command {' '.join(command)} failed with exit code {process.returncode}")
    except Exception as e:
        print(f"[!] Error while running Wapiti command: {' '.join(command)}")
        await update_progress(f"Wapiti command failed: {str(e)}", command_increment)
        raise

async def run_wapiti(target: str, scan_type: ScanType, scan_id: str, update_progress: callable, command_increment: float, timestamp: str) -> Tuple[WapitiScanResult, Optional[str]]:
    def parse_wapiti_results(file_path: str) -> List[WapitiVulnerability]:
        vulnerabilities = []
        if not os.path.exists(file_path) or os.stat(file_path).st_size == 0:
            print(f"Wapiti output file not found or empty: {file_path}")
            return vulnerabilities
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                raw_results = json.load(f)
        except json.JSONDecodeError as e:
            print(f"Error decoding Wapiti JSON from {file_path}: {e}")
            return vulnerabilities
        vuln_dict = raw_results.get("vulnerabilities", {})
        for category, findings in vuln_dict.items():
            if not findings:
                continue
            for finding in findings:
                if isinstance(finding, dict) and "info" in finding:
                    vulnerabilities.append(WapitiVulnerability(info=finding["info"]))
                elif isinstance(finding, dict) and "name" in finding and "description" in finding:
                    vulnerabilities.append(WapitiVulnerability(info=f"{finding['name']}: {finding['description']}"))
        return vulnerabilities
    target_sanitized = re.sub(r'[^a-zA-Z0-9.-]', '_', target).strip('_')
    ai_output_file = os.path.join(SCAN_OUTPUT_DIR, f"ai_wapiti_output_{target_sanitized}_{timestamp}.json")
    try:
        if scan_type == ScanType.LIGHT:
            raw_output_file = os.path.join(SCAN_OUTPUT_DIR, f"wapiti_raw_light_{target_sanitized}.json")
            filtered_output_file = os.path.join(SCAN_OUTPUT_DIR, f"wapiti_filtered_light_{target_sanitized}.json")
            commands = [
                "wapiti", "-u", target,
                "-m", "all,-blindsql,-exec,-wapp,-brute_login_form,-xxe,-buster,-file,-backup",
                "-d", "3", "--no-bugreport", "-f", "json", "-o", raw_output_file
            ]
            await wapiti_run_command(commands, scan_id, update_progress, command_increment)
            vulns = parse_wapiti_results(raw_output_file)
        else:
            raw_output_files = [
                os.path.join(SCAN_OUTPUT_DIR, f"wapiti_raw_deep1_{target_sanitized}.json"),
                os.path.join(SCAN_OUTPUT_DIR, f"wapiti_raw_deep2_{target_sanitized}.json")
            ]
            filtered_output_file = os.path.join(SCAN_OUTPUT_DIR, f"wapiti_filtered_deep_{target_sanitized}.json")
            commands_list = [
                [
                    "wapiti", "-u", target,
                    "-m", "all,-blindsql,-exec,-wapp,-brute_login_form,-xxe,-buster,-file,-backup",
                    "-d", "3", "--no-bugreport", "-f", "json", "-o", raw_output_files[0]
                ],
                [
                    "wapiti", "-u", target,
                    "-m", "all,-blindsql,-wapp,-brute_login_form,-xxe,-buster,-file,-exec",
                    "-d", "5", "--no-bugreport", "-f", "json", "-o", raw_output_files[1]
                ]
            ]
            vulns = []
            for i, (cmd, file_path) in enumerate(zip(commands_list, raw_output_files)):
                print(f"Wapiti DEEP command {i+1}: {' '.join(cmd)}")
                await wapiti_run_command(cmd, scan_id, update_progress, command_increment)
                v = parse_wapiti_results(file_path)
                vulns.extend(v)
        unique_infos = {}
        for v in vulns:
            if v.info not in unique_infos:
                unique_infos[v.info] = v
        deduped_vulns = list(unique_infos.values())
        if deduped_vulns:
            with open(filtered_output_file, 'w', encoding='utf-8') as f_out:
                json.dump([v.model_dump() for v in deduped_vulns], f_out, indent=4)
            # Generate AI response
            ai_response = await generate_ai_response("Wapiti", [v.model_dump() for v in deduped_vulns], target)
            with open(ai_output_file, 'w', encoding='utf-8') as f_out:
                json.dump(ai_response, f_out, indent=4)
        return WapitiScanResult(vulnerabilities=deduped_vulns), ai_output_file
    except Exception as e:
        print(f"Error running Wapiti: {e}")
        return WapitiScanResult(), None

async def skipfish_run_command(command: List[str], capture_output: bool, cwd: Optional[str], scan_id: str, update_progress: callable, command_increment: float) -> Optional[str]:
    await update_progress(f"Executing Skipfish: {' '.join(command[:3])}", 0)
    print(f"Executing command: {' '.join(command)}")
    try:
        if capture_output:
            process = await asyncio.create_subprocess_exec(
                *command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=cwd
            )
            stdout, stderr = await process.communicate()
            await update_progress(f"Skipfish command completed: {' '.join(command[:3])}", command_increment)
            if process.returncode != 0:
                print(f"Command failed with error: {stderr.decode()}")
                raise Exception(f"Command '{' '.join(command)}' failed: {stderr.decode()}")
            return stdout.decode().strip()
        else:
            process = await asyncio.create_subprocess_exec(
                *command,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE,
                cwd=cwd
            )
            _, stderr = await process.communicate()
            await update_progress(f"Skipfish command completed: {' '.join(command[:3])}", command_increment)
            if process.returncode != 0:
                print(f"Command failed with error: {stderr.decode()}")
                raise Exception(f"Command '{' '.join(command)}' failed: {stderr.decode()}")
            return None
    except FileNotFoundError:
        await update_progress(f"Skipfish command failed: Tool not found", command_increment)
        raise Exception(f"Tool not found: {command[0]}. Please ensure it's installed and in your PATH.")
    except Exception as e:
        await update_progress(f"Skipfish command failed: {str(e)}", command_increment)
        raise Exception(f"Error running command '{' '.join(command)}': {e}")

async def run_skipfish(target: str, scan_type: ScanType, scan_id: str, update_progress: callable, command_increment: float, timestamp: str) -> Tuple[SkipfishScanResult, Optional[str]]:
    target_sanitized = re.sub(r'[^a-zA-Z0-9.-]', '_', target).strip('_')
    output_dir_base = os.path.join(SCAN_OUTPUT_DIR, f"skipfish_{target_sanitized}_{datetime.now().strftime('%H%M%S')}")
    os.makedirs(output_dir_base, exist_ok=True)
    filtered_output_file = os.path.join(SCAN_OUTPUT_DIR, f"skipfish_filtered_{target_sanitized}_{timestamp}.json")
    ai_output_file = os.path.join(SCAN_OUTPUT_DIR, f"ai_skipfish_output_{target_sanitized}_{timestamp}.json")
    
    if not os.path.exists(SKIPFISH_DUMMY_TXT):
        with open(SKIPFISH_DUMMY_TXT, 'w') as f:
            f.write("")
    
    issue_samples = []
    
    async def run_and_parse_skipfish_single(cmd: list, out_dir: str, scan_index: int, total_scans: int) -> list:
        samples = []
        # Split command_increment into stages: 10% start, 70% scanning, 20% parsing
        start_increment = command_increment * 0.1
        scan_increment = command_increment * 0.7
        parse_increment = command_increment * 0.2
        
        try:
            # Stage 1: Starting the scan
            await update_progress(f"Skipfish scan {scan_index}/{total_scans}: Starting", start_increment)
            print(f"Executing Skipfish command: {' '.join(cmd)}")
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE,
                cwd=None
            )
            
            # Stage 2: Scanning phase with incremental updates
            max_scan_duration = 300  # Max expected duration in seconds (adjust based on testing)
            poll_interval = 10  # Check every 10 seconds
            elapsed_time = 0
            scan_sub_increment = scan_increment / (max_scan_duration / poll_interval)
            sample_js_path = os.path.join(out_dir, "samples.js")
            
            while await process.communicate() is None:  # Check if process is still running
                if os.path.exists(sample_js_path):
                    # If samples.js exists, assume scan is progressing
                    await update_progress(f"Skipfish scan {scan_index}/{total_scans}: Scanning ({elapsed_time}s)", scan_sub_increment)
                await asyncio.sleep(poll_interval)
                elapsed_time += poll_interval
                if elapsed_time >= max_scan_duration:
                    break  # Prevent infinite loop
            
            # Check process completion
            _, stderr = await process.communicate()
            if process.returncode != 0:
                print(f"Skipfish command failed with error: {stderr.decode()}")
                raise Exception(f"Skipfish command failed: {stderr.decode()}")
            
            # Stage 3: Parsing results
            await update_progress(f"Skipfish scan {scan_index}/{total_scans}: Parsing results", parse_increment)
            if os.path.exists(sample_js_path):
                with open(sample_js_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                match = re.search(r'var issue_samples\s*=\s*(\[.*?\]);', content, re.DOTALL)
                if match:
                    json_str = match.group(1)
                    json_str = re.sub(r"'\s*([a-zA-Z_$][a-zA-Z0-9_$]*)\s*'\s*:", r'"\1":', json_str)
                    json_str = re.sub(r"(?<![:\w])'([^']*)'", r'"\1"', json_str)
                    json_str = re.sub(r'\\(?!["\\/bfnrtu])', r'\\\\', json_str)
                    try:
                        raw_samples = json.loads(json_str)
                        for group in raw_samples:
                            severity = str(group.get("severity", "N/A"))
                            type_id = str(group.get("type", "N/A"))
                            for sample_item in group.get("samples", []):
                                samples.append(SkipfishIssueSample(
                                    severity=severity,
                                    type=type_id,
                                    url=str(sample_item.get("url") or "N/A")
                                ))
                    except json.JSONDecodeError as e:
                        print(f"Error decoding Skipfish samples.js JSON: {e}")
                else:
                    print(f"Could not find 'issue_samples' in Skipfish samples.js")
            else:
                print(f"Skipfish samples.js not found: {sample_js_path}")
        except Exception as e:
            print(f"Error running Skipfish scan {scan_index}/{total_scans}: {e}")
            await update_progress(f"Skipfish scan {scan_index}/{total_scans}: Failed", 0)
        return samples
    
    try:
        if scan_type == ScanType.LIGHT:
            command = [
                "skipfish", "-d", "3", "-c", "8", "-x", "4", "-r", "10000", "-f", "5", "-t", "15", "-i", "7",
                "-Z", "-O", "-U", "-Q", "-k", "0:5:0",
                "-W", SKIPFISH_DUMMY_TXT,
                "-S", MINIMAL_WL_PATH,
                "-o", output_dir_base, target
            ]
            issue_samples.extend(await run_and_parse_skipfish_single(command, output_dir_base, 1, 1))
            final_index_html_path = os.path.join(output_dir_base, "index.html")
        else:
            output_dir1 = os.path.join(output_dir_base, "scan1")
            output_dir2 = os.path.join(output_dir_base, "scan2")
            os.makedirs(output_dir1, exist_ok=True)
            os.makedirs(output_dir2, exist_ok=True)
            command1 = [
                "skipfish", "-d", "3", "-c", "8", "-x", "4", "-r", "10000", "-f", "5", "-t", "15", "-i", "7",
                "-Z", "-O", "-U", "-Q", "-k", "0:5:0",
                "-W", SKIPFISH_DUMMY_TXT,
                "-S", MINIMAL_WL_PATH,
                "-o", output_dir1, target
            ]
            command2 = [
                "skipfish", "-d", "5", "-c", "16", "-x", "8", "-r", "100000", "-f", "5", "-t", "15", "-i", "7",
                "-Z", "-O", "-U", "-Q", "-k", "0:15:0",
                "-W", SKIPFISH_DUMMY_TXT,
                "-S", MINIMAL_WL_PATH,
                "-S", COMPLETE_WL_PATH,
                "-S", EXTENSIONS_WL_PATH,
                "-o", output_dir2, target
            ]
            issues1 = await run_and_parse_skipfish_single(command1, output_dir1, 1, 2)
            issues2 = await run_and_parse_skipfish_single(command2, output_dir2, 2, 2)
            issue_samples.extend(issues1)
            issue_samples.extend(issues2)
            final_index_html_path = os.path.join(output_dir2, "index.html")
        
        global SKIPFISH_INDEX_HTML_PATH
        SKIPFISH_INDEX_HTML_PATH = final_index_html_path
        if issue_samples:
            with open(filtered_output_file, 'w', encoding='utf-8') as f_out:
                json.dump([s.model_dump() for s in issue_samples], f_out, indent=4)
            # Generate AI response
            ai_response = await generate_ai_response("Skipfish", [s.model_dump() for s in issue_samples], target)
            with open(ai_output_file, 'w', encoding='utf-8') as f_out:
                json.dump(ai_response, f_out, indent=4)
        return SkipfishScanResult(issue_samples=issue_samples), ai_output_file
    except Exception as e:
        print(f"Error running Skipfish: {e}")
        await update_progress("Skipfish failed", 0)
        return SkipfishScanResult(), None
# ... (imports and other functions remain the same)


async def process_scan(target_url: str, scan_type: ScanType, scan_id: str, websocket: Optional[WebSocket] = None) -> Dict[str, Any]:
    target_url = str(target_url)
    print(f"Starting {scan_type.value} scan for: {target_url} with scan_id: {scan_id}")
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    active_scans[scan_id] = {"progress": 0, "status": "running", "step": "Initializing", "error": None}

    async def update_progress(step: str, increment: float):
        if scan_id in active_scans:
            active_scans[scan_id]["progress"] = min(active_scans[scan_id]["progress"] + increment, 100.0)
            active_scans[scan_id]["step"] = step
            if websocket:
                try:
                    await websocket.send_json({
                        "scan_id": scan_id,
                        "progress": active_scans[scan_id]["progress"],
                        "step": step,
                        "status": active_scans[scan_id]["status"],
                        "error": active_scans[scan_id].get("error", None)
                    })
                    print(f"Sent progress update for {scan_id}: {active_scans[scan_id]['progress']}% - {step}")
                except Exception as e:
                    print(f"WebSocket send error for {scan_id}: {e}")
                    active_scans[scan_id]["status"] = "failed"
                    active_scans[scan_id]["error"] = f"WebSocket communication error: {str(e)}"
            else:
                print(f"No WebSocket for {scan_id}: {active_scans[scan_id]['progress']}% - {step}")

    await clear_scan_outputs()
    all_results = {
        "whatweb_info": [],
        "harvester_info": [],
        "gobuster_info": [],
        "nmap_info": {},
        "wapiti_info": {},
        "skipfish_info": {},
        "ai_output_files": {}
    }
    parsed_url = urlparse(str(target_url))
    base_domain = parsed_url.netloc.split(':')[0]
    if not base_domain:
        active_scans[scan_id]["status"] = "failed"
        active_scans[scan_id]["error"] = "Invalid base domain parsed."
        await update_progress("Invalid domain", 0)
        if websocket:
            try:
                await websocket.send_json({
                    "scan_id": scan_id,
                    "progress": 0,
                    "step": "Invalid domain",
                    "status": "failed",
                    "error": "Invalid base domain parsed."
                })
            except Exception as e:
                print(f"Error sending WebSocket error for {scan_id}: {e}")
        raise ValueError("Invalid base domain parsed.")

    # Define progress weights
    progress_weights = {
        "whatweb": 5.0,  # Fast scan
        "harvester": 10.0,  # Per domain
        "gobuster": 10.0,  # Per domain
        "nmap_prep": 5.0,  # Preparing Nmap targets
        "nmap": 40.0,  # Multiple scans, slow
        "wapiti": 20.0,  # Moderate to slow
        "skipfish": 25.0  # Slow
    }

    # Step 1: WhatWeb
    await update_progress("Starting WhatWeb", 0)
    try:
        whatweb_results, ai_whatweb_file = await run_whatweb(target_url, scan_id, update_progress, progress_weights["whatweb"], timestamp)
        all_results["whatweb_info"] = [r.model_dump() for r in whatweb_results]
        if ai_whatweb_file:
            all_results["ai_output_files"]["whatweb"] = [ai_whatweb_file]
        await update_progress("WhatWeb completed", progress_weights["whatweb"])
    except Exception as e:
        print(f"WhatWeb error: {e}")
        all_results["whatweb_info"] = [{"error": str(e)}]
        active_scans[scan_id]["error"] = str(e)
        await update_progress("WhatWeb failed", 0)

    # Step 2: Wapiti
    await update_progress("Starting Wapiti", 0)
    try:
        wapiti_commands = 1 if scan_type == ScanType.LIGHT else 2
        wapiti_increment = progress_weights["wapiti"] / wapiti_commands
        wapiti_results, ai_wapiti_file = await run_wapiti(target_url, scan_type, scan_id, update_progress, wapiti_increment, timestamp)
        all_results["wapiti_info"] = wapiti_results.model_dump()
        if ai_wapiti_file:
            all_results["ai_output_files"]["wapiti"] = [ai_wapiti_file]
        await update_progress("Wapiti completed", 0)
    except Exception as e:
        print(f"Wapiti error: {e}")
        all_results["wapiti_info"] = [{"error": str(e)}]
        active_scans[scan_id]["error"] = str(e)
        await update_progress("Wapiti failed", 0)

    # Step 3: Skipfish
    await update_progress("Starting Skipfish", 0)
    try:
        skipfish_commands = 1 if scan_type == ScanType.LIGHT else 2
        skipfish_increment = progress_weights["skipfish"] / skipfish_commands
        skipfish_results, ai_skipfish_file = await run_skipfish(target_url, scan_type, scan_id, update_progress, skipfish_increment, timestamp)
        all_results["skipfish_info"] = skipfish_results.model_dump()
        if ai_skipfish_file:
            all_results["ai_output_files"]["skipfish"] = [ai_skipfish_file]
        await update_progress("Skipfish completed", 0)
    except Exception as e:
        print(f"Skipfish error: {e}")
        all_results["skipfish_info"] = [{"error": str(e)}]
        active_scans[scan_id]["error"] = str(e)
        await update_progress("Skipfish failed", 0)

    # Step 4: Subdomain Enumeration
    await update_progress("Starting Subdomain Enumeration", 0)
    try:
        domains_for_sub_enum = [base_domain]
        live_targets_from_whatweb = [urlparse(r.target).netloc.split(':')[0] for r in whatweb_results if r.http_status == 200 and urlparse(r.target).netloc]
        domains_for_sub_enum.extend(live_targets_from_whatweb)
        domains_for_sub_enum = list(set(filter(None, domains_for_sub_enum)))
        all_harvester_subdomains = []
        all_gobuster_subdomains = []
        ai_harvester_files = []
        ai_gobuster_files = []
        if domains_for_sub_enum:
            harvester_limit = 100 if scan_type == ScanType.LIGHT else 300
            sub_enum_increment = (progress_weights["harvester"] + progress_weights["gobuster"]) / (len(domains_for_sub_enum) * 2)
            harvester_tasks = [run_harvester(domain, harvester_limit, scan_id, update_progress, sub_enum_increment, timestamp) for domain in domains_for_sub_enum]
            gobuster_tasks = [run_gobuster(domain, scan_id, update_progress, sub_enum_increment, timestamp) for domain in domains_for_sub_enum]
            harvester_raw, gobuster_raw = await asyncio.gather(
                asyncio.gather(*harvester_tasks, return_exceptions=True),
                asyncio.gather(*gobuster_tasks, return_exceptions=True)
            )
            for i, res in enumerate(harvester_raw):
                if isinstance(res, Exception):
                    print(f"Harvester task for {domains_for_sub_enum[i]} failed: {repr(res)}")
                else:
                    subdomains, ai_file = res
                    all_harvester_subdomains.extend(subdomains)
                    if ai_file:
                        ai_harvester_files.append(ai_file)
            for i, res in enumerate(gobuster_raw):
                if isinstance(res, Exception):
                    print(f"Gobuster task for {domains_for_sub_enum[i]} failed: {repr(res)}")
                else:
                    subdomains, ai_file = res
                    all_gobuster_subdomains.extend(subdomains)
                    if ai_file:
                        ai_gobuster_files.append(ai_file)
            all_results["harvester_info"] = [r.model_dump() for r in all_harvester_subdomains]
            all_results["gobuster_info"] = [r.model_dump() for r in all_gobuster_subdomains]
            if ai_harvester_files:
                all_results["ai_output_files"]["harvester"] = ai_harvester_files
            if ai_gobuster_files:
                all_results["ai_output_files"]["gobuster"] = ai_gobuster_files
        await update_progress("Subdomain Enumeration completed", 0)
    except Exception as e:
        print(f"Subdomain Enumeration error: {e}")
        all_results["harvester_info"] = [{"error": str(e)}]
        all_results["gobuster_info"] = [{"error": str(e)}]
        active_scans[scan_id]["error"] = str(e)
        await update_progress("Subdomain Enumeration failed", 0)

    # Step 5: Nmap Prep
    await update_progress("Preparing Nmap Targets", 0)
    try:
        unique_targets = set()
        if base_domain:
            unique_targets.add(base_domain)
        for r in whatweb_results:
            if r.IP:
                unique_targets.add(r.IP)
        if scan_type == ScanType.DEEP:
            for r in all_harvester_subdomains + all_gobuster_subdomains:
                if r.subdomain and not r.subdomain.startswith("[IP]:"):
                    unique_targets.add(r.subdomain)
                if r.resolved_ip:
                    unique_targets.add(r.resolved_ip)
        unique_targets = list(set(filter(None, unique_targets)))
        final_nmap_targets = []
        if unique_targets:
            with ThreadPoolExecutor(max_workers=10) as executor:
                loop = asyncio.get_event_loop()
                resolution_tasks = []
                for target_entry in unique_targets:
                    if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", target_entry):
                        resolution_tasks.append(asyncio.to_thread(lambda: target_entry))
                    else:
                        resolution_tasks.append(loop.run_in_executor(executor, resolve_domain_sync, target_entry))
                resolved_ips = await asyncio.gather(*resolution_tasks, return_exceptions=True)
                for i, target_entry in enumerate(unique_targets):
                    resolved_ip = resolved_ips[i]
                    if isinstance(resolved_ip, Exception):
                        print(f"Failed to resolve {target_entry}: {resolved_ip}")
                        final_nmap_targets.append(target_entry)
                    elif resolved_ip:
                        final_nmap_targets.append(resolved_ip)
                    else:
                        print(f"Warning: Could not resolve {target_entry} to an IP")
                        final_nmap_targets.append(target_entry)
        final_nmap_targets = list(set(filter(None, final_nmap_targets)))
        if not final_nmap_targets and base_domain:
            resolved_base_ip = await asyncio.to_thread(resolve_domain_sync, base_domain)
            if resolved_base_ip:
                final_nmap_targets.append(resolved_base_ip)
                print(f"Using resolved IP for base_domain {base_domain}: {resolved_base_ip}")
            else:
                final_nmap_targets.append(base_domain)
                print(f"Using base_domain {base_domain} as fallback (no IP resolved)")
        if final_nmap_targets:
            await write_lines_to_file(NMAP_TARGETS_FILE, final_nmap_targets)
            print(f"Nmap targets written to {NMAP_TARGETS_FILE}: {final_nmap_targets}")
        else:
            raise Exception("No valid Nmap targets could be determined")
        await update_progress("Nmap Targets Prepared", progress_weights["nmap_prep"])
    except Exception as e:
        print(f"Nmap Prep error: {e}")
        all_results["nmap_info"] = {"error": f"Nmap target preparation failed: {str(e)}"}
        active_scans[scan_id]["error"] = str(e)
        await update_progress("Nmap Target Prep failed", 0)

    # Step 6: Nmap Scan
    max_nmap_targets = 2
    try:
        if os.path.exists(NMAP_TARGETS_FILE) and os.stat(NMAP_TARGETS_FILE).st_size > 0:
            with open(NMAP_TARGETS_FILE, "r") as f:
                targets = [line.strip() for line in f.readlines() if line.strip()]
            limited_targets = targets[:max_nmap_targets]
            await write_lines_to_file(NMAP_TARGETS_FILE, limited_targets)
            nmap_commands = 6 if scan_type == ScanType.LIGHT else 8
            nmap_increment = progress_weights["nmap"] / nmap_commands
            await update_progress("Starting Nmap Scans", 0)
            nmap_results, ai_nmap_file = await run_nmap_scans(scan_type, scan_id, update_progress, nmap_increment, timestamp)
            all_results["nmap_info"] = nmap_results
            if ai_nmap_file:
                all_results["ai_output_files"]["nmap"] = [ai_nmap_file]
            await update_progress("Nmap Scans completed", 0)
        else:
            all_results["nmap_info"] = {"message": "No valid targets for Nmap scan."}
            await update_progress("No Nmap targets", 0)
    except Exception as e:
        print(f"Nmap Scan error: {e}")
        all_results["nmap_info"] = {"error": str(e)}
        active_scans[scan_id]["error"] = str(e)
        await update_progress("Nmap Scans failed", 0)

    active_scans[scan_id]["status"] = "completed"
    await update_progress("Scan completed", 0)
    return all_results

load_dotenv()

app = FastAPI(
    title="Pentesting Tool API with GenAI",
    description="Backend for automated pentesting workflows with integrated GenAI analysis.",
    version="0.1.0"
)


# Mount the static files directory. This makes the 'scans' folder accessible
# at http://localhost:8000/scans in the browser.
app.mount("/scans", StaticFiles(directory="scans"), name="scans")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

genai.configure(api_key=os.getenv("GEMINI_API_KEY"))

class ScanSummaryRequest(BaseModel):
    scanSummary: List[Dict[str, Any]]

@app.get("/")
async def root():
    return {"message": "Welcome to the Pentesting Tool API with GenAI!"}

@app.post("/api/v1/scan", response_model=ScanResponse)
async def start_scan_endpoint(request: ScanRequest):
    scan_id = request.scan_id
    active_scans[scan_id] = {"progress": 0, "status": "running", "step": "Initializing"}
    print(f"Received scan request with scan_id: {scan_id}")
    try:
        # Map string scan_type to ScanType enum
        scan_type_map = {
            "light_scan": ScanType.LIGHT,
            "deep_scan": ScanType.DEEP
        }
        scan_type = scan_type_map.get(request.scan_type)
        if not scan_type:
            raise ValueError(f"Invalid scan_type: {request.scan_type}")
        results = await process_scan(request.target, scan_type, scan_id)
        active_scans[scan_id]["status"] = "completed"
        return ScanResponse(**results)
    except Exception as e:
        active_scans[scan_id]["status"] = "failed"
        active_scans[scan_id]["error"] = str(e)
        print(f"Scan API Error for {scan_id}: {e}")
        raise HTTPException(status_code=500, detail=f"Scan failed: {str(e)}")
    

@app.websocket("/ws/scan_progress")
async def scan_progress_websocket(websocket: WebSocket):
    await websocket.accept()
    print("WebSocket connection accepted")
    scan_id = None
    try:
        data = await websocket.receive_json()
        scan_id = data.get("scan_id")
        if not scan_id:
            await websocket.send_json({"error": "No scan_id provided"})
            await websocket.close()
            return
        print(f"WebSocket received scan_id: {scan_id}")
        while scan_id in active_scans and active_scans[scan_id]["status"] not in ["completed", "failed"]:
            try:
                await websocket.send_json({
                    "scan_id": scan_id,
                    "progress": active_scans[scan_id]["progress"],
                    "step": active_scans[scan_id]["step"],
                    "status": active_scans[scan_id]["status"],
                    "error": active_scans[scan_id].get("error", None)
                })
                #print(f"WebSocket sent update for {scan_id}: {active_scans[scan_id]['progress']}% - {active_scans[scan_id]['step']}")
            except Exception as e:
                print(f"WebSocket send error for {scan_id}: {e}")
                active_scans[scan_id]["status"] = "failed"
                active_scans[scan_id]["error"] = f"WebSocket communication error: {str(e)}"
                break
            await asyncio.sleep(1.0)  # Increase polling interval to reduce load
        if scan_id in active_scans:
            try:
                await websocket.send_json({
                    "scan_id": scan_id,
                    "progress": active_scans[scan_id]["progress"],
                    "step": active_scans[scan_id]["step"],
                    "status": active_scans[scan_id]["status"],
                    "error": active_scans[scan_id].get("error", None)
                })
                #print(f"WebSocket sent final update for {scan_id}: {active_scans[scan_id]['status']}")
            except Exception as e:
                print(f"WebSocket send error on final update for {scan_id}: {e}")
    except Exception as e:
        print(f"WebSocket error for {scan_id}: {e}")
        try:
            await websocket.send_json({"error": f"WebSocket error: {str(e)}"})
        except Exception as close_error:
            print(f"Failed to send WebSocket error message for {scan_id}: {close_error}")
    finally:
        try:
            await websocket.close()
            print(f"WebSocket connection closed for {scan_id}")
        except Exception as e:
            print(f"Error closing WebSocket for {scan_id}: {e}")

@app.get("/api/v1/issues")
def get_issue_descriptions():
    try:
        path = Path(SKIPFISH_ISSUE_DESCRIPTIONS_JSON_PATH)
        if not path.exists() or path.stat().st_size == 0:
            return {"content": {}}
        with open(path, "r", encoding='utf-8') as f:
            issue_data = json.load(f)
        return {"content": issue_data}
    except json.JSONDecodeError as e:
        print(f"Error decoding JSON from {path}: {e}")
        raise HTTPException(status_code=500, detail=f"Invalid JSON format in issue descriptions file: {e}")
    except Exception as e:
        print(f"Error in /api/v1/issues endpoint: {e}")
        raise HTTPException(status_code=500, detail=f"Internal server error: {e}")

@app.post("/generate_pentest_response")
async def generate_pentest_response(request_data: ScanSummaryRequest):
    scan_summary = request_data.scanSummary
    if not scan_summary:
        raise HTTPException(status_code=400, detail="No scan summary provided.")
    summary_text = json.dumps(scan_summary, indent=2)
    prompt = f"""
    Provide me all the major possible threats which may occur due to the data in {summary_text}.Output should be in
    json format with fields in json being Vulnerability, Description, Impact, Remediation
    """
    try:
        model = genai.GenerativeModel('gemini-2.0-flash')
        response = await model.generate_content_async(prompt)
        return {"aiResponse": response.text}
    except Exception as e:
        print(f"Error calling Gemini API: {e}")
        raise HTTPException(status_code=500, detail=f"Internal server error during AI generation: {str(e)}")