from scapy.all import sniff, IP, TCP, UDP, ICMP

def packet_callback(packet):
    if IP in packet:
        ip_src = packet[IP].src
        ip_dst = packet[IP].dst
        proto = packet[IP].proto

        if proto == 6 and TCP in packet:
            print(f"[TCP] {ip_src}:{packet[TCP].sport} -> {ip_dst}:{packet[TCP].dport}")
        elif proto == 17 and UDP in packet:
            print(f"[UDP] {ip_src}:{packet[UDP].sport} -> {ip_dst}:{packet[UDP].dport}")
        elif proto == 1 and ICMP in packet:
            print(f"[ICMP] {ip_src} -> {ip_dst}")
        else:
            print(f"[IP] {ip_src} -> {ip_dst} | Protocol: {proto}")

print("=== Starting Packet Sniffer ===")
print("Press CTRL+C to stop...\n")

# Sniff packets on all interfaces
sniff(prn=packet_callback, store=False)
