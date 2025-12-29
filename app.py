"""
OSINT Tool - Flask Web Application
Main application file for OSINT enumeration tools
"""
from flask import Flask, render_template, request, jsonify
from modules.crt_sh import enumerate_subdomains
from modules.dns_analyzer import analyze_dns_records
from modules.port_scanner import scan_domain

app = Flask(__name__)


def validate_domain(domain: str) -> bool:
    """Validate domain format"""
    if not domain:
        return False
    # Basic validation: alphanumeric, dots, and hyphens only
    return all(c.isalnum() or c in '.-' for c in domain)


@app.route('/')
def index():
    """Render the main dashboard page with navigation menu"""
    return render_template('index.html')


@app.route('/enumerate', methods=['POST'])
def enumerate():
    """
    Handle subdomain enumeration requests
    Accepts domain name via POST request and returns discovered subdomains
    """
    try:
        data = request.get_json()
        domain = data.get('domain', '').strip()

        if not domain:
            return jsonify({'error': 'Domain is required'}), 400

        if not validate_domain(domain):
            return jsonify({'error': 'Invalid domain format'}), 400

        # Perform passive subdomain enumeration using Certificate Transparency logs
        subdomains = enumerate_subdomains(domain)

        return jsonify({
            'domain': domain,
            'subdomains': subdomains,
            'count': len(subdomains)
        })

    except Exception as e:
        return jsonify({'error': f'An error occurred: {str(e)}'}), 500


@app.route('/analyze-dns', methods=['POST'])
def analyze_dns():
    """
    Handle DNS and email security records analysis requests
    Accepts domain name via POST request and returns DNS records
    """
    try:
        data = request.get_json()
        domain = data.get('domain', '').strip()

        if not domain:
            return jsonify({'error': 'Domain is required'}), 400

        if not validate_domain(domain):
            return jsonify({'error': 'Invalid domain format'}), 400

        # Perform DNS and email security records analysis
        results = analyze_dns_records(domain)

        return jsonify(results)

    except Exception as e:
        return jsonify({'error': f'An error occurred: {str(e)}'}), 500


@app.route('/scan-ports', methods=['POST'])
def scan_ports():
    """
    Handle port scanning requests
    Accepts domain name and port list type via POST request
    """
    try:
        data = request.get_json()
        domain = data.get('domain', '').strip()
        port_list_type = data.get('port_list', '100')  # '100' or '1000'

        if not domain:
            return jsonify({'error': 'Domain is required'}), 400

        if not validate_domain(domain):
            return jsonify({'error': 'Invalid domain format'}), 400

        if port_list_type not in ['100', '1000']:
            return jsonify({'error': 'Invalid port list type. Use "100" or "1000"'}), 400

        # Perform port scanning
        results = scan_domain(domain, port_list_type)

        return jsonify(results)

    except Exception as e:
        return jsonify({'error': f'An error occurred: {str(e)}'}), 500


if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)

