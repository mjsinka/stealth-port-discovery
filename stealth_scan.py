from scapy.all import IP, TCP, sr1

def stealth_scan(target_ip, port):
    # 1. Craft the IP layer with the destination address
    ip_layer = IP(dst=target_ip)
    
    # 2. Craft the TCP layer with the SYN flag ('S')
    tcp_layer = TCP(dport=port, flags="S")
    
    # 3. Stack layers and send the packet, wait for 1 response
    packet = ip_layer/tcp_layer
    response = sr1(packet, timeout=2, verbose=0)

    if response is None:
        print(f"Port {port}: Filtered (No response)")
    elif response.haslayer(TCP):
        # Check flags: 0x12 is SYN-ACK (Open), 0x14 is RST-ACK (Closed)
        if response.getlayer(TCP).flags == 0x12:
            print(f"Port {port}: OPEN (Received SYN-ACK)")
            # Optional: Send a RST to be extra "silent"
            rst_packet = IP(dst=target_ip)/TCP(dport=port, flags="R")
            sr1(rst_packet, timeout=1, verbose=0)
        elif response.getlayer(TCP).flags == 0x14:
            print(f"Port {port}: Closed")

# Usage
target = "192.168.1.1" # Change to your test target
stealth_scan(target, 80)