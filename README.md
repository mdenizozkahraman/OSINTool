# OSINT Tool - Flask Web Application

A comprehensive OSINT (Open Source Intelligence) toolkit for security assessments and reconnaissance.

## Features

- **Subdomain Finder**: Passive subdomain enumeration using Certificate Transparency logs (crt.sh)
- **DNS & Email Security Analyzer**: DNS record analysis including A, AAAA, NS, MX, TXT, SPF, DMARC, and DKIM records
- **Port Scanner**: TCP port scanning with service detection and risk assessment (Active Reconnaissance)

## Requirements

- Python 3.7 or higher
- pip (Python package manager)

## Installation

1. **Activate the virtual environment** (recommended):

   On Windows (PowerShell):
   ```powershell
   .\venv\Scripts\Activate.ps1
   ```

   On Windows (Command Prompt):
   ```cmd
   venv\Scripts\activate.bat
   ```

   On Linux/Mac:
   ```bash
   source venv/bin/activate
   ```

2. **Install dependencies** (if not already installed):

   ```bash
   pip install -r requirements.txt
   ```

## Running the Application

1. **Make sure the virtual environment is activated** (you should see `(venv)` in your terminal prompt)

2. **Run the Flask application**:

   ```bash
   python app.py
   ```

   Or using Flask directly:
   ```bash
   flask run
   ```

3. **Access the application**:

   Open your web browser and navigate to:
   ```
   http://localhost:5000
   ```

   Or if running on a different host:
   ```
   http://0.0.0.0:5000
   ```

## Usage

### Subdomain Finder
- Enter a domain name
- Click "Enumerate Subdomains"
- Results will show discovered subdomains from Certificate Transparency logs

### DNS & Email Security Analyzer
- Enter a domain name
- Click "Analyze DNS Records"
- View comprehensive DNS records and email security configurations

### Port Scanner (Active Reconnaissance)
- Enter a domain name
- Select port list (Top 100 or Top 1000)
- Optionally check "Show only open ports"
- Click "Scan Ports"
- View scan results with risk assessments and service detection

## Security Notice

⚠️ **Important**: The Port Scanner performs active reconnaissance. Only use this tool on systems you own or have explicit written authorization to test. Unauthorized scanning may be illegal.

## Troubleshooting

### Port already in use
If port 5000 is already in use, you can change it in `app.py`:
```python
app.run(debug=True, host='0.0.0.0', port=5001)  # Change port number
```

### Virtual environment not activating
On Windows PowerShell, you may need to allow script execution:
```powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
```

## Dependencies

- Flask 3.0.0
- requests 2.31.0
- dnspython 2.4.2

All dependencies are listed in `requirements.txt`.


