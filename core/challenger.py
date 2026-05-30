from scapy.all import Dot11, RadioTap, srp1, sendp

def send_null_probe(target_mac, ap_mac, interface):
    dot11 = Dot11(addr1=target_mac, addr2=ap_mac, addr3=ap_mac, type=2, subtype=4)
    packet = RadioTap()/dot11

    try:
        response = srp1(packet, iface=interface, timeout=1, verbose=False)

        print(f"      [>] Layer 3: Probe sent to {target_mac}")

        if response:
            print("      [✔] Device responded → FAKE ATTACK (Ghost)")
            return True
        else:
            print("      [❌] No response → REAL DISCONNECT")
            return False

    except Exception as e:
        print(f"      [!] Layer 3 Error: {e}")
        return False