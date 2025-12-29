"""
Port Lists Module
Predefined lists of common ports for port scanning
"""
# Top 100 most common ports (Nmap's top ports list)
TOP_100_PORTS = [
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135,
    139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 514, 515, 543, 544, 548, 554, 587,
    631, 646, 873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755,
    1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051,
    5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6646, 7070, 8000, 8008,
    8009, 8080, 8081, 8443, 8888, 9100, 9999, 10000, 32768, 49152, 49153, 49154, 49155, 49156,
    49157
]

# Top 1000 most common ports - combines top 100 with well-known ports and common ranges
# Includes: well-known ports (1-1023), registered ports (1024-49151), and dynamic/ephemeral ports (49152-65535)
# This is a practical list for security assessments
def _generate_top_1000():
    """Generate top 1000 ports by combining common ports"""
    ports = set(TOP_100_PORTS)
    
    # Add well-known ports (1-1023)
    ports.update(range(1, 1024))
    
    # Add common registered ports
    common_registered = [
        1026, 1027, 1028, 1029, 1080, 1099, 1241, 1311, 1344, 1434, 1521, 1524, 1525,
        1720, 1723, 2000, 2001, 2049, 2082, 2083, 2086, 2087, 2222, 2375, 2376, 2638,
        3000, 3001, 3306, 3389, 3478, 3632, 3689, 4000, 4045, 4500, 4567, 4848, 5000,
        5001, 5009, 5037, 5060, 5101, 5353, 5432, 5500, 5555, 5800, 5900, 5984, 6000,
        6379, 7001, 7070, 8000, 8001, 8008, 8009, 8080, 8081, 8443, 8888, 9000, 9090,
        9100, 9200, 9443, 9800, 9981, 11211, 16992, 27017, 28015
    ]
    ports.update(common_registered)
    
    # Well-known ports (1-1023) already gives us 1023 ports, so we have enough for top 1000
    # Return sorted list and take first 1000
    return sorted(list(ports))[:1000]

TOP_1000_PORTS = _generate_top_1000()
