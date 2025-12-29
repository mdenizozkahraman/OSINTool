"""
DNS & Email Security Records Analyzer Module
Retrieves and analyzes DNS-related records for a given domain
"""
import dns.resolver
import dns.exception
import re
from typing import Dict, List, Optional


def analyze_dns_records(domain: str) -> Dict:
    """
    Analyze DNS and email security records for a given domain
    
    Args:
        domain: The target domain name (e.g., 'example.com')
    
    Returns:
        Dictionary containing all discovered DNS records organized by type
    """
    results = {
        'domain': domain,
        'a': [],
        'aaaa': [],
        'ns': [],
        'mx': [],
        'txt': [],
        'spf': None,
        'dmarc': None,
        'dkim': {}
    }
    
    try:
        # A Records (IPv4 addresses)
        results['a'] = _get_a_records(domain)
    except Exception as e:
        results['a'] = {'error': str(e)}
    
    try:
        # AAAA Records (IPv6 addresses)
        results['aaaa'] = _get_aaaa_records(domain)
    except Exception as e:
        results['aaaa'] = {'error': str(e)}
    
    try:
        # NS Records (Name servers)
        results['ns'] = _get_ns_records(domain)
    except Exception as e:
        results['ns'] = {'error': str(e)}
    
    try:
        # MX Records (Mail exchangers)
        results['mx'] = _get_mx_records(domain)
    except Exception as e:
        results['mx'] = {'error': str(e)}
    
    try:
        # TXT Records
        txt_records = _get_txt_records(domain)
        results['txt'] = txt_records
        
        # Parse SPF from TXT records
        results['spf'] = _parse_spf(txt_records)
    except Exception as e:
        results['txt'] = {'error': str(e)}
    
    try:
        # DMARC Record
        results['dmarc'] = _get_dmarc_record(domain)
    except Exception as e:
        results['dmarc'] = {'error': str(e)}
    
    try:
        # DKIM Records (common selectors)
        results['dkim'] = _get_dkim_records(domain)
    except Exception as e:
        results['dkim'] = {'error': str(e)}
    
    return results


def _get_a_records(domain: str) -> List[Dict]:
    """Get A records (IPv4 addresses) for a domain"""
    try:
        answers = dns.resolver.resolve(domain, 'A')
        ttl = answers.rrset.ttl if answers.rrset else None
        return [{'address': str(answer), 'ttl': ttl} for answer in answers]
    except dns.resolver.NoAnswer:
        return []
    except dns.resolver.NXDOMAIN:
        return []
    except Exception as e:
        raise Exception(f"Failed to resolve A records: {str(e)}")


def _get_aaaa_records(domain: str) -> List[Dict]:
    """Get AAAA records (IPv6 addresses) for a domain"""
    try:
        answers = dns.resolver.resolve(domain, 'AAAA')
        ttl = answers.rrset.ttl if answers.rrset else None
        return [{'address': str(answer), 'ttl': ttl} for answer in answers]
    except dns.resolver.NoAnswer:
        return []
    except dns.resolver.NXDOMAIN:
        return []
    except Exception as e:
        raise Exception(f"Failed to resolve AAAA records: {str(e)}")


def _get_ns_records(domain: str) -> List[Dict]:
    """Get NS records (name servers) for a domain"""
    try:
        answers = dns.resolver.resolve(domain, 'NS')
        ttl = answers.rrset.ttl if answers.rrset else None
        return [{'nameserver': str(answer).rstrip('.'), 'ttl': ttl} for answer in answers]
    except dns.resolver.NoAnswer:
        return []
    except dns.resolver.NXDOMAIN:
        return []
    except Exception as e:
        raise Exception(f"Failed to resolve NS records: {str(e)}")


def _get_mx_records(domain: str) -> List[Dict]:
    """Get MX records (mail exchangers) for a domain"""
    try:
        answers = dns.resolver.resolve(domain, 'MX')
        ttl = answers.rrset.ttl if answers.rrset else None
        mx_list = []
        for answer in answers:
            mx_list.append({
                'priority': answer.preference,
                'exchange': str(answer.exchange).rstrip('.'),
                'ttl': ttl
            })
        # Sort by priority
        mx_list.sort(key=lambda x: x['priority'])
        return mx_list
    except dns.resolver.NoAnswer:
        return []
    except dns.resolver.NXDOMAIN:
        return []
    except Exception as e:
        raise Exception(f"Failed to resolve MX records: {str(e)}")


def _get_txt_records(domain: str) -> List[Dict]:
    """Get TXT records for a domain"""
    try:
        answers = dns.resolver.resolve(domain, 'TXT')
        ttl = answers.rrset.ttl if answers.rrset else None
        txt_list = []
        for answer in answers:
            # TXT records can have multiple strings, join them
            text = ''.join([s.decode('utf-8') if isinstance(s, bytes) else str(s) for s in answer.strings])
            txt_list.append({
                'record': text,
                'ttl': ttl
            })
        return txt_list
    except dns.resolver.NoAnswer:
        return []
    except dns.resolver.NXDOMAIN:
        return []
    except Exception as e:
        raise Exception(f"Failed to resolve TXT records: {str(e)}")


def _parse_spf(txt_records: List[Dict]) -> Optional[Dict]:
    """
    Parse SPF record from TXT records
    
    Args:
        txt_records: List of TXT record dictionaries
    
    Returns:
        Dictionary with parsed SPF information or None if not found
    """
    for txt_record in txt_records:
        record = txt_record.get('record', '')
        if record.startswith('v=spf1'):
            # Parse SPF record
            spf_parts = record.split()
            mechanisms = []
            modifiers = {}
            
            for part in spf_parts[1:]:  # Skip 'v=spf1'
                if '=' in part:
                    # This is a modifier (e.g., redirect=, exp=)
                    key, value = part.split('=', 1)
                    modifiers[key] = value
                else:
                    # This is a mechanism
                    mechanisms.append(part)
            
            return {
                'record': record,
                'mechanisms': mechanisms,
                'modifiers': modifiers,
                'ttl': txt_record.get('ttl')
            }
    
    return None


def _get_dmarc_record(domain: str) -> Optional[Dict]:
    """
    Get DMARC record for a domain (_dmarc.domain)
    
    Args:
        domain: The target domain name
    
    Returns:
        Dictionary with DMARC information or None if not found
    """
    dmarc_domain = f'_dmarc.{domain}'
    
    try:
        answers = dns.resolver.resolve(dmarc_domain, 'TXT')
        ttl = answers.rrset.ttl if answers.rrset else None
        for answer in answers:
            record = ''.join([s.decode('utf-8') if isinstance(s, bytes) else str(s) for s in answer.strings])
            if record.startswith('v=DMARC1'):
                # Parse DMARC record
                dmarc_parts = {}
                parts = record.split(';')
                for part in parts:
                    part = part.strip()
                    if '=' in part:
                        key, value = part.split('=', 1)
                        dmarc_parts[key.strip()] = value.strip()
                
                return {
                    'record': record,
                    'parsed': dmarc_parts,
                    'ttl': ttl
                }
    except dns.resolver.NoAnswer:
        return None
    except dns.resolver.NXDOMAIN:
        return None
    except Exception as e:
        raise Exception(f"Failed to resolve DMARC record: {str(e)}")
    
    return None


def _get_dkim_records(domain: str) -> Dict[str, Optional[Dict]]:
    """
    Get DKIM records for common selectors
    
    Args:
        domain: The target domain name
    
    Returns:
        Dictionary mapping selector names to their DKIM records
    """
    selectors = ['default', 'selector1', 'selector2', 'google']
    dkim_records = {}
    
    for selector in selectors:
        dkim_domain = f'{selector}._domainkey.{domain}'
        
        try:
            answers = dns.resolver.resolve(dkim_domain, 'TXT')
            ttl = answers.rrset.ttl if answers.rrset else None
            for answer in answers:
                record = ''.join([s.decode('utf-8') if isinstance(s, bytes) else str(s) for s in answer.strings])
                if record.startswith('v=DKIM1'):
                    dkim_records[selector] = {
                        'record': record,
                        'ttl': ttl,
                        'domain': dkim_domain
                    }
                    break
        except dns.resolver.NoAnswer:
            dkim_records[selector] = None
        except dns.resolver.NXDOMAIN:
            dkim_records[selector] = None
        except Exception:
            # Silently skip errors for individual selectors
            dkim_records[selector] = None
    
    return dkim_records

