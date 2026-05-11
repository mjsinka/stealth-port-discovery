from flask import Flask, render_template, request, jsonify
from scapy.all import IP, TCP, sr1, conf
import logging

# FIX FOR WINDOWS: Import L3RawSocket from the correct architecture layer
try:
    from scapy.arch.windows import L3RawSocket
except ImportError:
    try:
        from scapy.all import L3RawSocket
    except ImportError:
        L3RawSocket = None

app = Flask(__name__)

# Apply the socket configuration to bypass Windows OS restrictions
if L3RawSocket:
    conf.L3socket = L3RawSocket

# This dictionary maps port numbers to their common names
# We use the key "protocol" to match your screenshot requirements
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 80: "HTTP", 
    443: "HTTPS", 3306: "MySQL", 8080: "Proxy"
}

def stealth_scan(ip, port):
    try:
        # Create a SYN packet
        pkt = IP(dst=ip)/TCP(dport=port, flags="S")
        # Send and wait for 1 response (timeout 1s)
        resp = sr1(pkt, timeout=1, verbose=0)
        
        if resp and resp.haslayer(TCP):
            # 0x12 is SYN-ACK (Port is Open)
            if resp.getlayer(TCP).flags == 0x12:
                # Send a RST packet to close the connection stealthily
                sr1(IP(dst=ip)/TCP(dport=port, flags="R"), timeout=1, verbose=0)
                return "Open"
    except Exception:
        pass
    return "Closed"

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/scan', methods=['POST'])
def run_scan():
    target = request.json.get('target')
    results = []
    for port, proto_name in COMMON_PORTS.items():
        status = stealth_scan(target, port)
        # CRITICAL: The key name "protocol" must match the JS variable
        results.append({
            "port": port, 
            "status": status, 
            "protocol": proto_name
        })
    return jsonify(results)

if __name__ == '__main__':
    # REMINDER: Run VS Code as Administrator
    app.run(debug=True, port=5000)