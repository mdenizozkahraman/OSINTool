"""
Certificate Transparency (crt.sh) Subdomain Enumeration Module
Performs passive subdomain enumeration using Certificate Transparency logs
"""
import requests
import re
from typing import List, Set


def enumerate_subdomains(domain: str) -> List[str]:
    """
    Enumerate subdomains for a given domain using Certificate Transparency logs
    
    Args:
        domain: The target domain name (e.g., 'example.com')
    
    Returns:
        A sorted list of unique subdomains (without wildcards)
    """
    try:
        # Query crt.sh API for certificates matching the domain pattern
        # Using %25 for URL-encoded % wildcard pattern
        url = f"https://crt.sh/?q=%25.{domain}&output=json"
        
        response = requests.get(url, timeout=30)
        response.raise_for_status()
        
        certificates = response.json()
        
        # Extract unique subdomains from certificate common names and SAN entries
        subdomains: Set[str] = set()
        
        for cert in certificates:
            # Extract from common name (CN)
            common_name = cert.get('common_name', '')
            if common_name:
                extracted = _extract_subdomains(common_name, domain)
                subdomains.update(extracted)
            
            # Extract from name value (may contain SAN entries)
            name_value = cert.get('name_value', '')
            if name_value:
                # name_value can contain multiple entries separated by newlines
                for name in name_value.split('\n'):
                    extracted = _extract_subdomains(name.strip(), domain)
                    subdomains.update(extracted)
        
        # Remove wildcard entries and clean the results
        cleaned_subdomains = _clean_subdomains(subdomains, domain)
        
        # Sort and return as list
        return sorted(cleaned_subdomains)
        
    except requests.RequestException as e:
        raise Exception(f"Failed to query crt.sh: {str(e)}")
    except (KeyError, ValueError, AttributeError) as e:
        raise Exception(f"Error parsing response from crt.sh: {str(e)}")


def _extract_subdomains(text: str, domain: str) -> Set[str]:
    """
    Extract subdomain names from certificate text fields
    
    Args:
        text: Text that may contain domain names
        domain: The target domain to match against
    
    Returns:
        Set of matching subdomain names
    """
    subdomains: Set[str] = set()
    
    if not text or not domain:
        return subdomains
    
    # Pattern to match subdomains ending with the target domain
    # Matches: subdomain.example.com, *.example.com, etc.
    pattern = rf'([\w\*\-\.]+\.{re.escape(domain)})'
    matches = re.findall(pattern, text, re.IGNORECASE)
    
    for match in matches:
        # Normalize to lowercase
        normalized = match.lower().strip()
        # Remove any trailing dots
        normalized = normalized.rstrip('.')
        if normalized:
            subdomains.add(normalized)
    
    return subdomains


def _clean_subdomains(subdomains: Set[str], domain: str) -> List[str]:
    """
    Clean subdomains by removing wildcards and duplicates, and validating format
    
    Args:
        subdomains: Set of subdomain strings (may include wildcards)
        domain: The target domain name
    
    Returns:
        List of cleaned, unique subdomains
    """
    cleaned: Set[str] = set()
    
    for subdomain in subdomains:
        # Skip wildcard entries (containing * or starting with *. )
        if '*' in subdomain or subdomain.startswith('*.') or subdomain.startswith('*.'):
            continue
        
        # Skip if it's just the base domain
        if subdomain == domain:
            continue
        
        # Validate that it's a proper subdomain of the target domain
        if subdomain.endswith(f'.{domain}') or subdomain == domain:
            # Additional validation: ensure it's a valid domain format
            if re.match(r'^[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?)*$', subdomain):
                cleaned.add(subdomain)
    
    return list(cleaned)


