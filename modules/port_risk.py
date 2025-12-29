"""
Port Risk Assessment Module
Maps well-known ports to risk levels and service names
"""
from typing import Dict, Optional, Tuple

# Risk levels
RISK_INFORMATIONAL = "Informational"
RISK_WARNING = "Warning"
RISK_HIGH = "High Risk"

# Port to (Service Name, Risk Level) mapping
PORT_RISK_MAP: Dict[int, Tuple[str, str]] = {
    # High Risk Ports
    23: ("Telnet", RISK_HIGH),  # Unencrypted remote access
    3389: ("RDP", RISK_HIGH),  # Remote Desktop Protocol
    445: ("SMB", RISK_HIGH),  # SMB/CIFS - often vulnerable
    135: ("MSRPC", RISK_HIGH),  # Microsoft RPC
    1433: ("MSSQL", RISK_HIGH),  # Microsoft SQL Server
    3306: ("MySQL", RISK_HIGH),  # MySQL - often misconfigured
    5432: ("PostgreSQL", RISK_HIGH),  # PostgreSQL
    27017: ("MongoDB", RISK_HIGH),  # MongoDB - often unsecured
    
    # Warning Ports
    21: ("FTP", RISK_WARNING),  # FTP - often unencrypted
    110: ("POP3", RISK_WARNING),  # POP3 - often unencrypted
    143: ("IMAP", RISK_WARNING),  # IMAP - often unencrypted
    25: ("SMTP", RISK_WARNING),  # SMTP
    161: ("SNMP", RISK_WARNING),  # SNMP - often default community strings
    162: ("SNMP Trap", RISK_WARNING),
    5900: ("VNC", RISK_WARNING),  # VNC - often unencrypted
    5800: ("VNC HTTP", RISK_WARNING),
    4899: ("Radmin", RISK_WARNING),
    5985: ("WinRM HTTP", RISK_WARNING),
    5986: ("WinRM HTTPS", RISK_WARNING),
    
    # Informational Ports
    22: ("SSH", RISK_INFORMATIONAL),  # SSH - secure
    80: ("HTTP", RISK_INFORMATIONAL),  # HTTP
    443: ("HTTPS", RISK_INFORMATIONAL),  # HTTPS - secure
    8080: ("HTTP-Proxy", RISK_INFORMATIONAL),
    8443: ("HTTPS-Alt", RISK_INFORMATIONAL),
    53: ("DNS", RISK_INFORMATIONAL),
    88: ("Kerberos", RISK_INFORMATIONAL),
    139: ("NetBIOS", RISK_INFORMATIONAL),
    389: ("LDAP", RISK_INFORMATIONAL),
    636: ("LDAPS", RISK_INFORMATIONAL),
    993: ("IMAPS", RISK_INFORMATIONAL),
    995: ("POP3S", RISK_INFORMATIONAL),
    587: ("SMTP Submission", RISK_INFORMATIONAL),
    465: ("SMTPS", RISK_INFORMATIONAL),
    514: ("Syslog", RISK_INFORMATIONAL),
    5060: ("SIP", RISK_INFORMATIONAL),
    5353: ("mDNS", RISK_INFORMATIONAL),
    6379: ("Redis", RISK_INFORMATIONAL),
    9200: ("Elasticsearch", RISK_INFORMATIONAL),
    11211: ("Memcached", RISK_INFORMATIONAL),
}

# HTTP/HTTPS related ports for web recon integration
WEB_PORTS = {80, 443, 8080, 8081, 8443, 8000, 8008, 8888, 9000, 9090}


def get_port_info(port: int) -> Tuple[Optional[str], str]:
    """
    Get service name and risk level for a port
    
    Args:
        port: Port number
    
    Returns:
        Tuple of (service_name, risk_level)
        If port not in map, returns (None, RISK_INFORMATIONAL)
    """
    if port in PORT_RISK_MAP:
        return PORT_RISK_MAP[port]
    
    # Try to get service name from system
    try:
        import socket
        service = socket.getservbyport(port, 'tcp')
        return (service, RISK_INFORMATIONAL)
    except (OSError, socket.error):
        return (None, RISK_INFORMATIONAL)


def is_web_port(port: int) -> bool:
    """
    Check if port is HTTP/HTTPS related
    
    Args:
        port: Port number
    
    Returns:
        True if port is a web port
    """
    return port in WEB_PORTS


def get_risk_color(risk_level: str) -> str:
    """
    Get color code for risk level (for frontend display)
    
    Args:
        risk_level: Risk level string
    
    Returns:
        Color name/code
    """
    if risk_level == RISK_HIGH:
        return "red"
    elif risk_level == RISK_WARNING:
        return "orange"
    else:
        return "blue"


