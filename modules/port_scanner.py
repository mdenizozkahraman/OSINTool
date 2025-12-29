"""
Port Scanner Module
TCP port scanning with domain resolution and service detection
"""
import socket
import time
from typing import List, Dict, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed
import dns.resolver
from modules.port_lists import TOP_100_PORTS, TOP_1000_PORTS
from modules.port_risk import get_port_info, is_web_port


# Scanning configuration
CONNECTION_TIMEOUT = 2.0  # seconds
MAX_WORKERS = 50  # Concurrent connection attempts
RATE_LIMIT_DELAY = 0.05  # seconds between port scans (conservative)


def resolve_domain(domain: str) -> List[str]:
    """
    Resolve domain to IP address(es)
    
    Args:
        domain: Domain name to resolve
    
    Returns:
        List of IP addresses (IPv4)
    """
    ip_addresses = []
    
    try:
        # Try DNS A record lookup first
        answers = dns.resolver.resolve(domain, 'A')
        for answer in answers:
            ip_addresses.append(str(answer))
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, Exception):
        # Fallback to socket.gethostbyname
        try:
            ip = socket.gethostbyname(domain)
            if ip not in ip_addresses:
                ip_addresses.append(ip)
        except socket.gaierror:
            pass
    
    if not ip_addresses:
        raise Exception(f"Could not resolve domain: {domain}")
    
    return ip_addresses


def scan_port(ip: str, port: int) -> Dict:
    """
    Scan a single TCP port
    
    Args:
        ip: IP address to scan
        port: Port number to scan
    
    Returns:
        Dictionary with port scan results
    """
    result = {
        'port': port,
        'state': 'closed',
        'service': None,
        'risk_level': None
    }
    
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(CONNECTION_TIMEOUT)
        
        # Attempt connection
        connection_result = sock.connect_ex((ip, port))
        sock.close()
        
        if connection_result == 0:
            result['state'] = 'open'
            # Get service info and risk level
            service, risk = get_port_info(port)
            result['service'] = service
            result['risk_level'] = risk
            result['is_web_port'] = is_web_port(port)
        else:
            result['state'] = 'closed'
        
        # Rate limiting
        time.sleep(RATE_LIMIT_DELAY)
        
    except socket.timeout:
        result['state'] = 'filtered'
    except Exception as e:
        result['state'] = 'error'
        result['error'] = str(e)
    
    return result


def scan_ports(ip: str, ports: List[int]) -> List[Dict]:
    """
    Scan multiple TCP ports on a given IP address
    
    Args:
        ip: IP address to scan
        ports: List of port numbers to scan
    
    Returns:
        List of port scan result dictionaries
    """
    results = []
    
    # Use ThreadPoolExecutor for concurrent scanning (with conservative limits)
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        # Submit all port scan tasks
        future_to_port = {executor.submit(scan_port, ip, port): port for port in ports}
        
        # Collect results as they complete
        for future in as_completed(future_to_port):
            try:
                result = future.result()
                results.append(result)
            except Exception as e:
                port = future_to_port[future]
                results.append({
                    'port': port,
                    'state': 'error',
                    'error': str(e)
                })
    
    # Sort results by port number
    results.sort(key=lambda x: x['port'])
    
    return results


def scan_domain(domain: str, port_list_type: str = '100') -> Dict:
    """
    Perform port scanning on a domain
    
    Args:
        domain: Domain name to scan
        port_list_type: '100' for top 100 ports, '1000' for top 1000 ports
    
    Returns:
        Dictionary containing scan results with IPs and port scan results
    """
    # Resolve domain to IP addresses
    ip_addresses = resolve_domain(domain)
    
    # Select port list
    if port_list_type == '1000':
        ports_to_scan = TOP_1000_PORTS
    else:
        ports_to_scan = TOP_100_PORTS
    
    # Scan ports for each IP address
    all_results = {}
    
    for ip in ip_addresses:
        port_results = scan_ports(ip, ports_to_scan)
        all_results[ip] = port_results
    
    # Aggregate results
    aggregated_results = []
    for ip, port_results in all_results.items():
        for result in port_results:
            result_copy = result.copy()
            result_copy['ip'] = ip
            aggregated_results.append(result_copy)
    
    return {
        'domain': domain,
        'ip_addresses': ip_addresses,
        'ports_scanned': len(ports_to_scan),
        'results': aggregated_results,
        'open_ports_count': sum(1 for r in aggregated_results if r.get('state') == 'open')
    }

