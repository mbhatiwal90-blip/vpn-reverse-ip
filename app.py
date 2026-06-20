from flask import Flask, render_template, request, jsonify, send_file
from datetime import datetime
import requests
import pandas as pd
import io
import json
import os
import socket
import whois
import dns.resolver
from urllib.parse import urlparse

app = Flask(__name__)

# Simple file-based storage
DATA_FILE = 'ip_checks.json'

def load_checks():
    try:
        with open(DATA_FILE, 'r') as f:
            return json.load(f)
    except:
        return []

def save_check(check_data):
    checks = load_checks()
    checks.append(check_data)
    if len(checks) > 500:
        checks = checks[-500:]
    with open(DATA_FILE, 'w') as f:
        json.dump(checks, f)

def reverse_ip_lookup(ip_address):
    """
    Reverse IP Lookup - Find domains hosted on this IP
    """
    try:
        # Method 1: Reverse DNS
        hostname = socket.gethostbyaddr(ip_address)[0]
    except:
        hostname = None
    
    # Method 2: Using HackerTarget API (Free)
    domains = []
    try:
        url = f"https://api.hackertarget.com/reverseiplookup/?q={ip_address}"
        response = requests.get(url, timeout=10)
        if response.status_code == 200 and "error" not in response.text.lower():
            domains = response.text.strip().split('\n')
            if len(domains) > 50:  # Limit to 50 domains
                domains = domains[:50]
    except:
        domains = []
    
    return {
        'hostname': hostname,
        'domains_hosted': domains,
        'total_domains': len(domains)
    }

def dns_lookup(ip_address):
    """
    DNS Lookup - Get all DNS records
    """
    dns_info = {}
    
    try:
        # Reverse DNS
        dns_info['PTR'] = socket.gethostbyaddr(ip_address)[0]
    except:
        dns_info['PTR'] = None
    
    # If we have hostname, get other records
    if dns_info['PTR']:
        domain = dns_info['PTR']
        try:
            # A Record
            a_records = dns.resolver.resolve(domain, 'A')
            dns_info['A'] = [str(r) for r in a_records]
        except:
            dns_info['A'] = []
        
        try:
            # MX Record
            mx_records = dns.resolver.resolve(domain, 'MX')
            dns_info['MX'] = [str(r.exchange) for r in mx_records]
        except:
            dns_info['MX'] = []
        
        try:
            # NS Record
            ns_records = dns.resolver.resolve(domain, 'NS')
            dns_info['NS'] = [str(r) for r in ns_records]
        except:
            dns_info['NS'] = []
        
        try:
            # TXT Record
            txt_records = dns.resolver.resolve(domain, 'TXT')
            dns_info['TXT'] = [str(r) for r in txt_records]
        except:
            dns_info['TXT'] = []
    
    return dns_info

def whois_lookup(ip_address):
    """
    WHOIS Lookup - Get ownership info
    """
    try:
        w = whois.whois(ip_address)
        return {
            'registrar': w.registrar,
            'organization': w.org,
            'country': w.country,
            'city': w.city,
            'address': w.address,
            'creation_date': str(w.creation_date) if w.creation_date else None,
            'updated_date': str(w.updated_date) if w.updated_date else None,
            'name_servers': w.name_servers
        }
    except:
        return None

def ip_geolocation(ip_address):
    """
    Get detailed geolocation
    """
    try:
        response = requests.get(f"http://ip-api.com/json/{ip_address}", timeout=5)
        data = response.json()
        return {
            'country': data.get('country'),
            'city': data.get('city'),
            'region': data.get('regionName'),
            'zip': data.get('zip'),
            'lat': data.get('lat'),
            'lon': data.get('lon'),
            'timezone': data.get('timezone'),
            'isp': data.get('isp'),
            'org': data.get('org'),
            'as': data.get('as')
        }
    except:
        return None

def check_ip_abuseipdb(ip_address, api_key):
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {
        "Key": api_key,
        "Accept": "application/json"
    }
    params = {
        "ipAddress": ip_address,
        "maxAgeInDays": 90,
        "verbose": True
    }
    
    try:
        response = requests.get(url, headers=headers, params=params, timeout=10)
        data = response.json()
        
        if "data" in data:
            ip_data = data["data"]
            
            usage_type = str(ip_data.get('usageType', '')).lower()
            isp = str(ip_data.get('isp', '')).lower()
            
            vpn_keywords = ['vpn', 'proxy', 'tor', 'hosting', 'data center', 'datacenter',
                          'nordvpn', 'expressvpn', 'protonvpn', 'surfshark', 'cyberghost']
            
            is_vpn = any(keyword in usage_type for keyword in vpn_keywords) or \
                    any(keyword in isp for keyword in vpn_keywords)
            
            return {
                'ip_address': ip_data.get('ipAddress'),
                'is_vpn': is_vpn,
                'provider': ip_data.get('isp', 'Unknown'),
                'usage_type': ip_data.get('usageType', 'N/A'),
                'domain': ip_data.get('domain', 'N/A'),
                'abuse_score': ip_data.get('abuseConfidenceScore', 0),
                'total_reports': ip_data.get('totalReports', 0),
                'last_reported': ip_data.get('lastReportedAt')
            }
        else:
            return {'error': 'Invalid response from API'}
    except Exception as e:
        return {'error': str(e)}

# ============ ROUTES ============

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/check-ip-full', methods=['POST'])
def check_ip_full():
    """
    Full IP check with Reverse IP, DNS, WHOIS, Geo
    """
    data = request.get_json()
    ip_address = data.get('ip_address', '').strip()
    api_key = data.get('api_key', '').strip()
    
    if not ip_address:
        return jsonify({'error': 'IP address required'}), 400
    
    result = {}
    
    # 1. AbuseIPDB Check
    if api_key:
        result['abuseipdb'] = check_ip_abuseipdb(ip_address, api_key)
    else:
        result['abuseipdb'] = {'note': 'API key required for AbuseIPDB'}
    
    # 2. Reverse IP Lookup
    result['reverse_ip'] = reverse_ip_lookup(ip_address)
    
    # 3. DNS Lookup
    result['dns'] = dns_lookup(ip_address)
    
    # 4. WHOIS Lookup
    result['whois'] = whois_lookup(ip_address)
    
    # 5. Geolocation
    result['geo'] = ip_geolocation(ip_address)
    
    # Save to history
    save_check({
        'ip_address': ip_address,
        'is_vpn': result['abuseipdb'].get('is_vpn', False) if 'abuseipdb' in result else False,
        'provider': result['abuseipdb'].get('provider', 'Unknown') if 'abuseipdb' in result else 'Unknown',
        'reverse_domains': len(result['reverse_ip']['domains_hosted']),
        'hostname': result['reverse_ip']['hostname'],
        'checked_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    })
    
    return jsonify(result)

@app.route('/api/check-ip', methods=['POST'])
def check_ip():
    """Simple check (backward compatible)"""
    data = request.get_json()
    ip_address = data.get('ip_address', '').strip()
    api_key = data.get('api_key', '').strip()
    
    if not ip_address:
        return jsonify({'error': 'IP address required'}), 400
    if not api_key:
        return jsonify({'error': 'API key required'}), 400
    
    result = check_ip_abuseipdb(ip_address, api_key)
    return jsonify(result)

@app.route('/api/reverse-ip', methods=['POST'])
def reverse_ip():
    """Standalone Reverse IP Lookup"""
    data = request.get_json()
    ip_address = data.get('ip_address', '').strip()
    
    if not ip_address:
        return jsonify({'error': 'IP address required'}), 400
    
    result = reverse_ip_lookup(ip_address)
    return jsonify(result)

@app.route('/api/dns-lookup', methods=['POST'])
def dns_lookup_endpoint():
    """Standalone DNS Lookup"""
    data = request.get_json()
    ip_address = data.get('ip_address', '').strip()
    
    if not ip_address:
        return jsonify({'error': 'IP address required'}), 400
    
    result = dns_lookup(ip_address)
    return jsonify(result)

@app.route('/api/whois', methods=['POST'])
def whois_endpoint():
    """Standalone WHOIS Lookup"""
    data = request.get_json()
    ip_address = data.get('ip_address', '').strip()
    
    if not ip_address:
        return jsonify({'error': 'IP address required'}), 400
    
    result = whois_lookup(ip_address)
    return jsonify(result or {'error': 'WHOIS lookup failed'})

@app.route('/api/history')
def history():
    checks = load_checks()
    return jsonify(list(reversed(checks[-100:])))

@app.route('/api/stats')
def stats():
    checks = load_checks()
    total = len(checks)
    vpn_count = sum(1 for c in checks if c.get('is_vpn'))
    
    return jsonify({
        'total_checks': total,
        'vpn_checks': vpn_count,
        'vpn_percentage': round((vpn_count / total * 100) if total > 0 else 0, 1)
    })

@app.route('/api/export/<format>')
def export_data(format):
    checks = load_checks()
    data = [{
        'IP': c.get('ip_address'),
        'VPN': 'Yes' if c.get('is_vpn') else 'No',
        'Provider': c.get('provider'),
        'Hostname': c.get('hostname'),
        'Domains Hosted': c.get('reverse_domains', 'N/A'),
        'Checked': c.get('checked_at')
    } for c in checks]
    
    df = pd.DataFrame(data)
    
    if format == 'csv':
        output = io.StringIO()
        df.to_csv(output, index=False)
        return send_file(
            io.BytesIO(output.getvalue().encode('utf-8')),
            mimetype='text/csv',
            as_attachment=True,
            download_name=f'ip_report_{datetime.now().strftime("%Y%m%d_%H%M%S")}.csv'
        )
    elif format == 'excel':
        output = io.BytesIO()
        with pd.ExcelWriter(output, engine='openpyxl') as writer:
            df.to_excel(writer, index=False, sheet_name='IP Report')
        output.seek(0)
        return send_file(
            output,
            mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
            as_attachment=True,
            download_name=f'ip_report_{datetime.now().strftime("%Y%m%d_%H%M%S")}.xlsx'
        )

if __name__ == '__main__':
    print("\n" + "="*60)
    print("🚀 VPN Detector Pro - Starting...")
    print("="*60)
    print("\n📱 Open: http://127.0.0.1:5000")
    print("⚠️  Press Ctrl+C to stop\n")
    
    app.run(debug=True, host='127.0.0.1', port=5000)