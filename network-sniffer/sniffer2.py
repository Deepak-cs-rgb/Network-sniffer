from scapy.all import sniff, IP, TCP, UDP, ICMP
import socket
from scapy.all import sniff, wrpcap




def packet_callback(packet):
    if IP in packet:
        proto = ""
        ports = ""

        # TCP
        if TCP in packet:
            sport = packet[TCP].sport
            dport = packet[TCP].dport
            proto = "TCP"
            try:
                service = socket.getservbyport(dport)
            except:
                service = "Unknown"
            ports = f"{sport} -> {dport} ({service})"

        # UDP
        elif UDP in packet:
            sport = packet[UDP].sport
            dport = packet[UDP].dport
            proto = "UDP"
            try:
                service = socket.getservbyport(dport)
            except:
                service = "Unknown"
            ports = f"{sport} -> {dport} ({service})"

        # ICMP
        elif ICMP in packet:
            proto = "ICMP"
            ports = "N/A"

        else:
            proto = "Other"

        print(f">> {packet[IP].src} -> {packet[IP].dst} | {proto} | Ports: {ports} | Len={len(packet)}")

print("=== Enhanced Packet Sniffer (with ports + services) ===")
sniff(prn=packet_callback, store=0)
print("Press CTRL+C to stop...\n")



packets = sniff(count=10000)  # capture 100 packets
wrpcap("capture.pcap", packets)

print("✅ Saved 100 packets into capture.pcap (open in Wireshark)")