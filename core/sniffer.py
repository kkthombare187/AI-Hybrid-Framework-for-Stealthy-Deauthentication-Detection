


import scapy.all as scapy
import pandas as pd
import time
import os
import joblib
import sqlite3
import json

try:
    from core.challenger import send_null_probe
except ImportError:
    from challenger import send_null_probe


class GhostSniffer:

    # ================= INIT =================
    def __init__(self, interface):
        self.interface = interface
        self.scan_mode = "all"
        self.target_device = None

        self.state_table = {}
        self.data_log = []
        self.packet_count = 0

        # Attack tracking
        self.attack_active = False
        self.last_attack_time = 0
        self.last_attack_device = None

        # 🔥 NEW: Cooldown (anti-spam)
        self.attack_cooldown = 5   # seconds

        # Paths
        self.base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.data_dir = os.path.join(self.base_dir, "data")
        self.db_path = os.path.join(self.data_dir, "alerts.db")

        if not os.path.exists(self.data_dir):
            os.makedirs(self.data_dir)

        self._init_db()

        # Load AI model
        model_path = os.path.join(self.base_dir, "models", "isolation_forest.pkl")
        try:
            self.model = joblib.load(model_path)
            print("[+] Layer 2 AI Model loaded successfully.")
        except Exception:
            self.model = None
            print(f"[!] Warning: AI Model not found. Running L1 only.")

    # ================= DEVICE SCAN =================
    def scan_devices(self):
        print("[*] Scanning nearby devices... (10 sec)")

        devices = {}

        def handler(pkt):
            if pkt.haslayer(scapy.Dot11):
                mac = pkt.addr2

                ssid = None
                if pkt.haslayer(scapy.Dot11Beacon) or pkt.haslayer(scapy.Dot11ProbeResp):
                    try:
                        ssid = pkt[scapy.Dot11Elt].info.decode(errors="ignore")
                    except:
                        ssid = "Hidden"

                if mac:
                    if mac not in devices:
                        devices[mac] = ssid if ssid else "Unknown"

        scapy.sniff(iface=self.interface, prn=handler, timeout=10)

        scan_path = os.path.join(self.data_dir, "scan.json")
        with open(scan_path, "w") as f:
            json.dump(devices, f)

        print("\n📡 Devices Found:")
        for mac, name in devices.items():
            print(f"{mac} --> {name}")

        return devices

    # ================= DATABASE =================
    def _init_db(self):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute('''CREATE TABLE IF NOT EXISTS alerts 
                          (id INTEGER PRIMARY KEY AUTOINCREMENT, 
                           timestamp TEXT, src TEXT, dst TEXT, 
                           rssi INTEGER, layer_flagged TEXT)''')
        conn.commit()
        conn.close()

    def log_alert(self, src, dst, rssi, layer):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO alerts (timestamp, src, dst, rssi, layer_flagged) VALUES (?, ?, ?, ?, ?)",
            (time.strftime('%Y-%m-%d %H:%M:%S'), src, dst, rssi, layer)
        )
        conn.commit()
        conn.close()

    # ================= RSSI =================
    def get_rssi(self, pkt):
        try:
            return pkt.dBm_AntSignal
        except:
            return -50

    # ================= PACKET HANDLER =================
    def handle_packet(self, pkt):
        # 1. Read dashboard control (mode/target)
        control_path = os.path.join(self.data_dir, "control.json")
        if os.path.exists(control_path):
            try:
                with open(control_path) as f:
                    ctrl = json.load(f)
                self.scan_mode = ctrl.get("mode", "all")
                self.target_device = ctrl.get("target", None)
            except:
                pass

        self.packet_count += 1
        if self.packet_count % 10 == 0:
            print(f"\r[*] Monitoring... Packets: {self.packet_count}", end="", flush=True)

        # 2. Basic Packet Filtering
        if not pkt.haslayer(scapy.Dot11) or pkt.SC is None:
            return

        src = pkt.addr2 # The sender (Access Point or Attacker spoofing AP)
        dst = pkt.addr1 # The receiver (Client or Broadcast MAC)

        if not src or not dst:
            return

        # 3. Target filter logic
        if self.scan_mode == "target" and self.target_device:
            # If target mode is ON, only process if the victim or the AP is our target
            if dst.lower() != self.target_device.lower() and src.lower() != self.target_device.lower():
                return

        current_seq = pkt.SC >> 4
        rssi = self.get_rssi(pkt)
        timestamp = time.time()

        self.data_log.append([timestamp, src, dst, current_seq, rssi, pkt.type, pkt.subtype])

        # Initialize flags for the current packet to prevent NameErrors
        l1_detected = False
        l2_anomalous = False
        l3_ack_found = False
        verdict = "NORMAL"

        # 4. TRIPLE LAYER DETECTION LOGIC
        if pkt.haslayer(scapy.Dot11Deauth):
            print(f"\n[!] Deauth Detected: {src} -> {dst}")

            if (src, dst) in self.state_table:
                prev_seq = self.state_table[(src, dst)]
                diff = (current_seq - prev_seq) % 4096

                # --- LAYER 1: Sequence Jump ---
                if diff > 5 or diff == 0: # Attacks often reset sequence to 0 or jump drastically
                    l1_detected = True

                    # --- LAYER 2: AI Behavioral Analysis ---
                    if self.model:
                        try:
                            features = pd.DataFrame([[rssi, current_seq, diff]],
                                                    columns=['rssi', 'seq', 'diff'])
                            if self.model.predict(features)[0] == -1:
                                l2_anomalous = True
                        except:
                            l2_anomalous = True # Fail-safe to suspicious if prediction errors
                    else:
                        l2_anomalous = True # If no model loaded, default True so L3 can run

                    # --- TRIGGER LAYER 3 & VERDICT ---
                    if l1_detected and l2_anomalous:
                        # Cooldown check to prevent terminal spam
                        if time.time() - self.last_attack_time < self.attack_cooldown:
                            return

                        # If it's a broadcast attack, L3 cannot be performed (no specific client to ACK)
                        if dst.lower() == "ff:ff:ff:ff:ff:ff":
                            verdict = "REAL ATTACK (BROADCAST)"
                            print("🚨 VERDICT: BROADCAST DEAUTH (Layer 3 bypassed, no ACK possible)")
                        else:
                            print(f"[?] Attack suspected on {dst}. Activating L3 Challenger...")
                            
                            # send_null_probe should return True if it hears an ACK
                            try:
                                l3_ack_found = send_null_probe(target_mac=dst, ap_mac=src, interface=self.interface)
                            except Exception as e:
                                print(f"[!] L3 Error: {e}")
                                l3_ack_found = False

                            # Final Verdict determination
                            if l3_ack_found:
                                verdict = "GHOST ATTACK"
                                print(f"👻 VERDICT: GHOST ATTACK (Device {dst} responded to probe)")
                            else:
                                verdict = "REAL ATTACK"
                                print(f"🚨 VERDICT: REAL ATTACK (No response from {dst})")

                        # Log to SQLite database
                        self.log_alert(src, dst, rssi, verdict)

                        # Set attack tracking states
                        self.attack_active = True
                        self.last_attack_time = time.time()
                        self.last_attack_device = dst

                        # Debug Output Table
                        print("\n--- Tri-Layer Analysis ---")
                        print(f"L1 (Protocol): {'❌ Jump Detected' if l1_detected else '✅ OK'}")
                        print(f"L2 (AI Signal): {'⚠️ Anomaly Detected' if l2_anomalous else '✅ OK'}")
                        print(f"L3 (Active):   {'✅ ACK RECEIVED' if l3_ack_found else '❌ NO RESPONSE / NA'}")
                        print(f"FINAL RESULT:  {verdict}")
                        print("--------------------------")
            else:
                # If first time seeing this pair, just initialize state
                pass 

        # Update sequence state for the next packet
        self.state_table[(src, dst)] = current_seq

        # 5. LIVE JSON UPDATES (Dashboard Feed)
        try:
            live_path = os.path.join(self.data_dir, "live.json")
            live_data = []
            for entry in self.data_log[-50:]:
                ts, s, d, seq, sig, t, st = entry
                status = "🟢 Normal"
                if self.attack_active and (time.time() - self.last_attack_time < 8):
                    if d == self.last_attack_device:
                        status = "🔴 Attack"
                    elif l1_detected:
                        status = "🟡 Suspicious"

                live_data.append({
                    "time": ts, "src": s, "dst": d, "seq": seq, "rssi": sig, "status": status
                })
            with open(live_path, "w") as f:
                json.dump(live_data, f)
        except Exception as e:
            print(f"[!] Live JSON Error: {e}")

        # 6. SYSTEM STATUS JSON (Dashboard UI Banner)
        try:
            status_path = os.path.join(self.data_dir, "status.json")
            current_status = "UNDER_ATTACK" if (self.attack_active and (time.time() - self.last_attack_time < 8)) else "NORMAL"
            with open(status_path, "w") as f:
                json.dump({"status": current_status, "time": time.time()}, f)
        except Exception as e:
            print(f"[!] Status Error: {e}")
    # ================= SAVE =================
    def save_data(self):
        if self.data_log:
            output_path = os.path.join(self.data_dir, "training_capture.csv")
            df = pd.DataFrame(
                self.data_log,
                columns=['ts', 'src', 'dst', 'seq', 'rssi', 'type', 'subtype']
            )
            df.to_csv(output_path, index=False)
            print(f"\n[+] Logs saved to: {output_path}")

    # ================= START =================
    def start(self):
        print(f"[*] Ghost-WIDS Engine Active on {self.interface}...")

        while True:
            try:
                scapy.sniff(iface=self.interface, prn=self.handle_packet, store=0)
            except Exception as e:
                print(f"\n[!] Interface Error: {e}")
                time.sleep(3)

    def stop(self):
        print("\n[*] Stopping Sniffer...")
        self.save_data()


# ================= MAIN =================
# if __name__ == "__main__":
#     interface = "wlan1mon"
#     sniffer = GhostSniffer(interface)

#     mode = input("\nSelect Mode:\n1. Monitor All Devices\n2. Target Device\nEnter choice: ")

#     if mode == "1":
#         sniffer.scan_mode = "all"

#         channel = input("Enter Channel (1-13): ")

#         try:
#             channel = int(channel)
#             if 1 <= channel <= 13:
#                 os.system(f"iwconfig {interface} channel {channel}")
#                 print(f"[+] Locked to Channel {channel}")
#         except:
#             print("[!] Invalid channel")

#         print("[+] GLOBAL mode")

#     elif mode == "2":
#         sniffer.scan_mode = "target"
#         devices = sniffer.scan_devices()

#         target = input("\nEnter Target MAC: ").lower()
#         sniffer.target_device = target

#         print(f"[+] Target set: {target}")

#     else:
#         print("[!] Default GLOBAL mode")

#     sniffer.start()


if __name__ == "__main__":
    interface = "wlan1mon"
    sniffer = GhostSniffer(interface)

    print("[*] Starting Ghost-WIDS in GUI mode...")

    # Default settings (GUI will override using control.json)
    sniffer.scan_mode = "all"
    sniffer.target_device = None

    # Optional: default channel lock
    default_channel = 5
    try:
        os.system(f"iwconfig {interface} channel {default_channel}")
        print(f"[+] Locked to Channel {default_channel}")
    except:
        print("[!] Failed to set channel")

    # Start sniffer (NO INPUT)
    sniffer.start()





















# import scapy.all as scapy
# import pandas as pd
# import time
# import os
# import joblib
# import sqlite3
# import json

# try:
#     from core.challenger import send_null_probe
# except ImportError:
#     from challenger import send_null_probe


# class GhostSniffer:

#     # ================= INIT =================
#     def __init__(self, interface):
#         self.interface = interface
#         self.scan_mode = "all"
#         self.target_device = None

#         self.state_table = {}
#         self.data_log = []
#         self.packet_count = 0

#         # Attack tracking
#         self.attack_active = False
#         self.last_attack_time = 0
#         self.last_attack_device = None

#         # 🔥 NEW: Cooldown (anti-spam)
#         self.attack_cooldown = 5   # seconds

#         # Paths
#         self.base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
#         self.data_dir = os.path.join(self.base_dir, "data")
#         self.db_path = os.path.join(self.data_dir, "alerts.db")

#         if not os.path.exists(self.data_dir):
#             os.makedirs(self.data_dir)

#         self._init_db()

#         # Load AI model
#         model_path = os.path.join(self.base_dir, "models", "isolation_forest.pkl")
#         try:
#             self.model = joblib.load(model_path)
#             print("[+] Layer 2 AI Model loaded successfully.")
#         except Exception:
#             self.model = None
#             print(f"[!] Warning: AI Model not found. Running L1 only.")

#     # ================= DEVICE SCAN =================
#     def scan_devices(self):
#         print("[*] Scanning nearby devices... (10 sec)")

#         devices = {}

#         def handler(pkt):
#             if pkt.haslayer(scapy.Dot11):
#                 mac = pkt.addr2

#                 ssid = None
#                 if pkt.haslayer(scapy.Dot11Beacon) or pkt.haslayer(scapy.Dot11ProbeResp):
#                     try:
#                         ssid = pkt[scapy.Dot11Elt].info.decode(errors="ignore")
#                     except:
#                         ssid = "Hidden"

#                 if mac:
#                     if mac not in devices:
#                         devices[mac] = ssid if ssid else "Unknown"

#         scapy.sniff(iface=self.interface, prn=handler, timeout=10)

#         scan_path = os.path.join(self.data_dir, "scan.json")
#         with open(scan_path, "w") as f:
#             json.dump(devices, f)

#         print("\n📡 Devices Found:")
#         for mac, name in devices.items():
#             print(f"{mac} --> {name}")

#         return devices

#     # ================= DATABASE =================
#     def _init_db(self):
#         conn = sqlite3.connect(self.db_path)
#         cursor = conn.cursor()
#         cursor.execute('''CREATE TABLE IF NOT EXISTS alerts 
#                           (id INTEGER PRIMARY KEY AUTOINCREMENT, 
#                            timestamp TEXT, src TEXT, dst TEXT, 
#                            rssi INTEGER, layer_flagged TEXT)''')
#         conn.commit()
#         conn.close()

#     def log_alert(self, src, dst, rssi, layer):
#         conn = sqlite3.connect(self.db_path)
#         cursor = conn.cursor()
#         cursor.execute(
#             "INSERT INTO alerts (timestamp, src, dst, rssi, layer_flagged) VALUES (?, ?, ?, ?, ?)",
#             (time.strftime('%Y-%m-%d %H:%M:%S'), src, dst, rssi, layer)
#         )
#         conn.commit()
#         conn.close()

#     # ================= RSSI =================
#     def get_rssi(self, pkt):
#         try:
#             return pkt.dBm_AntSignal
#         except:
#             return -50

#     # ================= PACKET HANDLER =================
#     def handle_packet(self, pkt):

#         # Read control (dashboard)
#         control_path = os.path.join(self.data_dir, "control.json")
#         if os.path.exists(control_path):
#             try:
#                 with open(control_path) as f:
#                     ctrl = json.load(f)

#                 self.scan_mode = ctrl.get("mode", "all")
#                 self.target_device = ctrl.get("target", None)
#             except:
#                 pass

#         self.packet_count += 1

#         if self.packet_count % 10 == 0:
#             print(f"\r[*] Monitoring... Packets: {self.packet_count}", end="", flush=True)

#         if not pkt.haslayer(scapy.Dot11) or pkt.SC is None:
#             return

#         src = pkt.addr2
#         dst = pkt.addr3 if pkt.addr3 else pkt.addr1

#         if not src or not dst:
#             return

#         if dst == "ff:ff:ff:ff:ff:ff":
#             return

#         # Target filter
#         if self.scan_mode == "target" and self.target_device:
#             if dst.lower() != self.target_device.lower():
#                 return

#         current_seq = pkt.SC >> 4
#         rssi = self.get_rssi(pkt)
#         timestamp = time.time()

#         self.data_log.append([timestamp, src, dst, current_seq, rssi, pkt.type, pkt.subtype])

#         layer1_flag = False
#         layer2_flag = False
#         layer3_flag = False

#         # ================= LAYER 1 =================
#         if pkt.haslayer(scapy.Dot11Deauth):
#             if (src, dst) in self.state_table:
#                 prev_seq = self.state_table[(src, dst)]
#                 diff = (current_seq - prev_seq) % 4096

#                 # 🔥 UPDATED threshold
#                 if diff > 50:
#                     layer1_flag = True

#                     # ================= LAYER 2 =================
#                     if self.model:
#                         try:
#                             features = pd.DataFrame([[rssi, current_seq, diff]],
#                                                     columns=['rssi', 'seq', 'diff'])
#                             prediction = self.model.predict(features)

#                             if prediction[0] == -1:
#                                 layer2_flag = True
#                         except:
#                             pass

#                     # ================= DETECTION =================
#                     if layer1_flag and layer2_flag:

#                         # 🔥 COOLDOWN
#                         if time.time() - self.last_attack_time < self.attack_cooldown:
#                             return

#                         print(f"\n[!!!] GHOST ATTACK DETECTED [L1+L2] !!!")
#                         print(f"Target: {dst} | RSSI: {rssi} dBm")

#                         # ================= LAYER 3 =================
#                         try:
#                             send_null_probe(target_mac=dst, ap_mac=src, interface=self.interface)
#                             layer3_flag = True
#                         except Exception as e:
#                             print(f"[!] L3 Error: {e}")

#                         # 🔥 IMPROVED LOGIC
#                         if not layer3_flag:
#                             verdict = "REAL ATTACK"
#                             print("🚨 REAL ATTACK CONFIRMED")
#                         else:
#                             verdict = "GHOST ATTACK"
#                             print("👻 FAKE / GHOST ATTACK")

#                         # 👉 THIS IS THE LINE YOU ASKED
#                         self.log_alert(src, dst, rssi, verdict)

#                         self.attack_active = True
#                         self.last_attack_time = time.time()
#                         self.last_attack_device = dst

#         self.state_table[(src, dst)] = current_seq

#         # ================= LIVE JSON =================
#         try:
#             live_path = os.path.join(self.data_dir, "live.json")
#             live_data = []

#             for entry in self.data_log[-50:]:
#                 ts, s, d, seq, sig, t, st = entry

#                 status = "🟢 Normal"

#                 if self.attack_active and (time.time() - self.last_attack_time < 8):
#                     if d == self.last_attack_device:
#                         status = "🔴 Attack"
#                     elif layer1_flag:
#                         status = "🟡 Suspicious"

#                 live_data.append({
#                     "time": ts,
#                     "src": s,
#                     "dst": d,
#                     "seq": seq,
#                     "rssi": sig,
#                     "status": status
#                 })

#             with open(live_path, "w") as f:
#                 json.dump(live_data, f)

#         except Exception as e:
#             print(f"[!] Live JSON Error: {e}")

#         # ================= DEBUG =================
#         if layer1_flag or layer2_flag or layer3_flag:
#             print("\n--- Tri-Layer Analysis ---")
#             print(f"L1: {'❌ Jump' if layer1_flag else '✅'}")
#             print(f"L2: {'⚠️' if layer2_flag else '✅'}")
#             print(f"L3: {'✔' if layer3_flag else '❌'}")
#             print("--------------------------")

#         # ================= STATUS =================
#         try:
#             status_path = os.path.join(self.data_dir, "status.json")

#             if self.attack_active and (time.time() - self.last_attack_time < 8):
#                 status = "UNDER_ATTACK"
#             else:
#                 status = "NORMAL"
#                 self.attack_active = False

#             with open(status_path, "w") as f:
#                 json.dump({
#                     "status": status,
#                     "time": time.time()
#                 }, f)

#         except Exception as e:
#             print(f"[!] Status Error: {e}")

#     # ================= SAVE =================
#     def save_data(self):
#         if self.data_log:
#             output_path = os.path.join(self.data_dir, "training_capture.csv")
#             df = pd.DataFrame(
#                 self.data_log,
#                 columns=['ts', 'src', 'dst', 'seq', 'rssi', 'type', 'subtype']
#             )
#             df.to_csv(output_path, index=False)
#             print(f"\n[+] Logs saved to: {output_path}")

#     # ================= START =================
#     def start(self):
#         print(f"[*] Ghost-WIDS Engine Active on {self.interface}...")

#         while True:
#             try:
#                 scapy.sniff(iface=self.interface, prn=self.handle_packet, store=0)
#             except Exception as e:
#                 print(f"\n[!] Interface Error: {e}")
#                 time.sleep(3)

#     def stop(self):
#         print("\n[*] Stopping Sniffer...")
#         self.save_data()


# # ================= MAIN =================
# if __name__ == "__main__":
#     interface = "wlan1mon"
#     sniffer = GhostSniffer(interface)

#     mode = input("\nSelect Mode:\n1. Monitor All Devices\n2. Target Device\nEnter choice: ")

#     if mode == "1":
#         sniffer.scan_mode = "all"

#         channel = input("Enter Channel (1-13): ")

#         try:
#             channel = int(channel)
#             if 1 <= channel <= 13:
#                 os.system(f"iwconfig {interface} channel {channel}")
#                 print(f"[+] Locked to Channel {channel}")
#         except:
#             print("[!] Invalid channel")

#         print("[+] GLOBAL mode")

#     elif mode == "2":
#         sniffer.scan_mode = "target"
#         devices = sniffer.scan_devices()

#         target = input("\nEnter Target MAC: ").lower()
#         sniffer.target_device = target

#         print(f"[+] Target set: {target}")

#     else:
#         print("[!] Default GLOBAL mode")

#     sniffer.start()



















# Second

# import scapy.all as scapy
# import pandas as pd
# import time
# import os
# import joblib
# import sqlite3
# import json

# try:
#     from core.challenger import send_null_probe
# except ImportError:
#     from challenger import send_null_probe


# class GhostSniffer:

#     # ================= INIT =================
#     def __init__(self, interface):
#         self.interface = interface
#         self.scan_mode = "all"
#         self.target_device = None

#         self.state_table = {}
#         self.data_log = []
#         self.packet_count = 0

#         # Attack tracking
#         self.attack_active = False
#         self.last_attack_time = 0
#         self.last_attack_device = None

#         # Paths
#         self.base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
#         self.data_dir = os.path.join(self.base_dir, "data")
#         self.db_path = os.path.join(self.data_dir, "alerts.db")

#         if not os.path.exists(self.data_dir):
#             os.makedirs(self.data_dir)

#         self._init_db()

#         # Load AI model
#         model_path = os.path.join(self.base_dir, "models", "isolation_forest.pkl")
#         try:
#             self.model = joblib.load(model_path)
#             print("[+] Layer 2 AI Model loaded successfully.")
#         except Exception:
#             self.model = None
#             print(f"[!] Warning: AI Model not found at {model_path}. Running L1 only.")

#     # ================= DEVICE SCAN =================
#     def scan_devices(self):
#         print("[*] Scanning nearby devices... (10 sec)")

#         devices = {}

#         def handler(pkt):
#             if pkt.haslayer(scapy.Dot11):

#                 mac = pkt.addr2

#                 # 📡 Try to get SSID
#                 ssid = None
#                 if pkt.haslayer(scapy.Dot11Beacon) or pkt.haslayer(scapy.Dot11ProbeResp):
#                     try:
#                         ssid = pkt[scapy.Dot11Elt].info.decode(errors="ignore")
#                     except:
#                         ssid = "Hidden"

#                 if mac:
#                     if mac not in devices:
#                         devices[mac] = ssid if ssid else "Unknown"

#         scapy.sniff(iface=self.interface, prn=handler, timeout=10)

#         # Save JSON
#         scan_path = os.path.join(self.data_dir, "scan.json")
#         with open(scan_path, "w") as f:
#             json.dump(devices, f)

#         print("\n📡 Devices Found:")
#         for mac, name in devices.items():
#             print(f"{mac}  -->  {name}")

#         return devices

#     # ================= DATABASE =================
#     def _init_db(self):
#         conn = sqlite3.connect(self.db_path)
#         cursor = conn.cursor()
#         cursor.execute('''CREATE TABLE IF NOT EXISTS alerts 
#                           (id INTEGER PRIMARY KEY AUTOINCREMENT, 
#                            timestamp TEXT, src TEXT, dst TEXT, 
#                            rssi INTEGER, layer_flagged TEXT)''')
#         conn.commit()
#         conn.close()

#     def log_alert(self, src, dst, rssi, layer):
#         try:
#             conn = sqlite3.connect(self.db_path)
#             cursor = conn.cursor()
#             cursor.execute(
#                 "INSERT INTO alerts (timestamp, src, dst, rssi, layer_flagged) VALUES (?, ?, ?, ?, ?)",
#                 (time.strftime('%Y-%m-%d %H:%M:%S'), src, dst, rssi, layer)
#             )
#             conn.commit()
#             conn.close()
#         except Exception as e:
#             print(f"[!] Database Error: {e}")

#     # ================= RSSI =================
#     def get_rssi(self, pkt):
#         try:
#             return pkt.dBm_AntSignal
#         except:
#             return -50

#     # ================= PACKET HANDLER =================
#     def handle_packet(self, pkt):

#         # 🔥 READ CONTROL FILE (from dashboard)
#         control_path = os.path.join(self.data_dir, "control.json")

#         if os.path.exists(control_path):
#             try:
#                 with open(control_path) as f:
#                     ctrl = json.load(f)

#                 self.scan_mode = ctrl.get("mode", "all")
#                 self.target_device = ctrl.get("target", None)

#             except:
#                 pass

#         self.packet_count += 1

#         if self.packet_count % 10 == 0:
#             print(f"\r[*] Monitoring... Packets seen: {self.packet_count}", end="", flush=True)

#         # Basic validation
#         if not pkt.haslayer(scapy.Dot11) or pkt.SC is None:
#             return

#         src = pkt.addr2
#         dst = pkt.addr3 if pkt.addr3 else pkt.addr1

#         if not src or not dst:
#             return

#         # Ignore broadcast noise
#         if dst == "ff:ff:ff:ff:ff:ff":
#             return

#         # 🎯 Target filtering
#         if self.scan_mode == "target" and self.target_device:
#             if dst.lower() != self.target_device.lower():
#                 return

#         current_seq = pkt.SC >> 4
#         rssi = self.get_rssi(pkt)
#         timestamp = time.time()

#         # Log data
#         self.data_log.append([timestamp, src, dst, current_seq, rssi, pkt.type, pkt.subtype])

#         layer1_flag = False
#         layer2_flag = False
#         layer3_flag = False

#         # ================= LAYER 1 =================
#         if pkt.haslayer(scapy.Dot11Deauth):
#             if (src, dst) in self.state_table:
#                 prev_seq = self.state_table[(src, dst)]
#                 diff = (current_seq - prev_seq) % 4096

#                 if diff > 5:
#                     layer1_flag = True

#                     # ================= LAYER 2 =================
#                     if self.model:
#                         try:
#                             features = pd.DataFrame([[rssi, current_seq]], columns=['rssi', 'seq'])
#                             prediction = self.model.predict(features)

#                             if prediction[0] == -1:
#                                 layer2_flag = True
#                         except:
#                             pass

#                     # ================= LAYER 3 =================
#                     if layer1_flag and layer2_flag:
#                         print(f"\n[!!!] GHOST ATTACK DETECTED [L1+L2] !!!")
#                         print(f"      Target: {dst} | RSSI: {rssi}dBm")

#                         try:
#                             send_null_probe(target_mac=dst, ap_mac=src, interface=self.interface)
#                             layer3_flag = True
#                         except Exception as e:
#                             print(f"[!] L3 Error: {e}")

#                         self.log_alert(src, dst, rssi, "L1+L2+L3 Hybrid")

#                         # Attack state
#                         self.attack_active = True
#                         self.last_attack_time = time.time()
#                         self.last_attack_device = dst

#         # Update state
#         self.state_table[(src, dst)] = current_seq

#         # ================= LIVE JSON =================
#         try:
#             live_path = os.path.join(self.data_dir, "live.json")
#             live_data = []

#             for entry in self.data_log[-50:]:
#                 ts, s, d, seq, sig, t, st = entry

#                 status = "🟢 Normal"

#                 if self.attack_active and (time.time() - self.last_attack_time < 8):
#                     if d == self.last_attack_device:
#                         status = "🔴 Attack"
#                     elif layer1_flag:
#                         status = "🟡 Suspicious"

#                 live_data.append({
#                     "time": ts,
#                     "src": s,
#                     "dst": d,
#                     "seq": seq,
#                     "rssi": sig,
#                     "status": status
#                 })

#             with open(live_path, "w") as f:
#                 json.dump(live_data, f)

#         except Exception as e:
#             print(f"[!] Live JSON Error: {e}")

#         # ================= DEBUG =================
#         if layer1_flag or layer2_flag or layer3_flag:
#             print("\n--- Tri-Layer Analysis ---")
#             print(f"L1: {'❌ Jump' if layer1_flag else '✅'}")
#             print(f"L2: {'⚠️' if layer2_flag else '✅'}")
#             print(f"L3: {'✔' if layer3_flag else '❌'}")
#             print("--------------------------")

#         # ================= STATUS =================
#         try:
#             status_path = os.path.join(self.data_dir, "status.json")

#             if self.attack_active and (time.time() - self.last_attack_time < 8):
#                 status = "UNDER_ATTACK"
#             else:
#                 status = "NORMAL"
#                 self.attack_active = False

#             with open(status_path, "w") as f:
#                 json.dump({
#                     "status": status,
#                     "time": time.time()
#                 }, f)

#         except Exception as e:
#             print(f"[!] Status Error: {e}")

#     # ================= SAVE DATA =================
#     def save_data(self):
#         if self.data_log:
#             output_path = os.path.join(self.data_dir, "training_capture.csv")
#             df = pd.DataFrame(
#                 self.data_log,
#                 columns=['ts', 'src', 'dst', 'seq', 'rssi', 'type', 'subtype']
#             )
#             df.to_csv(output_path, index=False)
#             print(f"\n[+] Logs saved to: {output_path}")

#     # ================= START =================
#     def start(self):
#         print(f"[*] Ghost-WIDS Engine Active on {self.interface}...")

#         while True:
#             try:
#                 scapy.sniff(iface=self.interface, prn=self.handle_packet, store=0)
#             except Exception as e:
#                 print(f"\n[!] Interface Error: {e}")
#                 print("[*] Restarting sniffer in 3 seconds...")
#                 time.sleep(3)

#     def stop(self):
#         print("\n[*] Stopping Sniffer...")
#         self.save_data()


# # ================= MAIN =================
# if __name__ == "__main__":
#     interface = "wlan1mon"   # ⚠️ Make sure monitor mode is enabled
#     sniffer = GhostSniffer(interface)

#     mode = input("\nSelect Mode:\n1. Monitor All Devices\n2. Target Specific Device\nEnter choice: ")

#     if mode == "1":
#         sniffer.scan_mode = "all"

#         # 🔥 NEW FEATURE: CHANNEL SELECTION
#         channel = input("Enter Channel Number (1-13): ")

#         try:
#             channel = int(channel)
#             if 1 <= channel <= 13:
#                 os.system(f"iwconfig {interface} channel {channel}")
#                 print(f"[+] Locked to Channel {channel}")
#             else:
#                 print("[!] Invalid channel. Using default channel.")
#         except:
#             print("[!] Invalid input. Using default channel.")

#         print("[+] Running in GLOBAL mode")

#     elif mode == "2":
#         sniffer.scan_mode = "target"
#         devices = sniffer.scan_devices()

#         target = input("\nEnter Target MAC from above list: ").lower()
#         sniffer.target_device = target

#         print(f"[+] Target set: {target}")

#     else:
#         print("[!] Invalid choice. Defaulting to GLOBAL mode")

#     sniffer.start()


















# Third

# import scapy.all as scapy
# import pandas as pd
# import time
# import os
# import joblib
# import sqlite3
# import json

# try:
#     from core.challenger import send_null_probe
# except ImportError:
#     from challenger import send_null_probe


# class GhostSniffer:
#     def __init__(self, interface):
#         self.interface = interface
#         self.state_table = {}
#         self.data_log = []
#         self.packet_count = 0

#         # 🔥 Attack State Tracking
#         self.last_attack_time = 0
#         self.attack_active = False
#         self.last_attack_device = None

#         # Paths
#         self.base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
#         self.db_path = os.path.join(self.base_dir, "data", "alerts.db")

#         if not os.path.exists(os.path.join(self.base_dir, "data")):
#             os.makedirs(os.path.join(self.base_dir, "data"))

#         self._init_db()

#         # Load AI Model
#         model_path = os.path.join(self.base_dir, "models", "isolation_forest.pkl")
#         try:
#             self.model = joblib.load(model_path)
#             print("[+] Layer 2 AI Model loaded successfully.")
#         except Exception:
#             self.model = None
#             print(f"[!] Warning: AI Model not found at {model_path}. Running L1 only.")

#     def _init_db(self):
#         conn = sqlite3.connect(self.db_path)
#         cursor = conn.cursor()
#         cursor.execute('''CREATE TABLE IF NOT EXISTS alerts 
#                           (id INTEGER PRIMARY KEY AUTOINCREMENT, 
#                            timestamp TEXT, src TEXT, dst TEXT, 
#                            rssi INTEGER, layer_flagged TEXT)''')
#         conn.commit()
#         conn.close()

#     def log_alert(self, src, dst, rssi, layer):
#         try:
#             conn = sqlite3.connect(self.db_path)
#             cursor = conn.cursor()
#             cursor.execute(
#                 "INSERT INTO alerts (timestamp, src, dst, rssi, layer_flagged) VALUES (?, ?, ?, ?, ?)",
#                 (time.strftime('%Y-%m-%d %H:%M:%S'), src, dst, rssi, layer)
#             )
#             conn.commit()
#             conn.close()
#         except Exception as e:
#             print(f"[!] Database Error: {e}")

#     def get_rssi(self, pkt):
#         try:
#             return pkt.dBm_AntSignal
#         except:
#             return -50

#     def handle_packet(self, pkt):
#         self.packet_count += 1

#         if self.packet_count % 10 == 0:
#             print(f"\r[*] Monitoring... Packets seen: {self.packet_count}", end="", flush=True)

#         if not pkt.haslayer(scapy.Dot11) or pkt.SC is None:
#             return

#         src = pkt.addr2
#         dst = pkt.addr3 if pkt.addr3 else pkt.addr1

#         if not src or not dst:
#             return

#         # 🚫 Ignore broadcast noise
#         if dst == "ff:ff:ff:ff:ff:ff":
#             return

#         current_seq = pkt.SC >> 4
#         rssi = self.get_rssi(pkt)
#         timestamp = time.time()

#         # -------- DATA LOG --------
#         self.data_log.append([timestamp, src, dst, current_seq, rssi, pkt.type, pkt.subtype])

#         # -------- FLAGS --------
#         layer1_flag = False
#         layer2_flag = False
#         layer3_flag = False

#         # -------- LAYER 1 --------
#         if pkt.haslayer(scapy.Dot11Deauth):
#             if (src, dst) in self.state_table:
#                 prev_seq = self.state_table[(src, dst)]
#                 diff = (current_seq - prev_seq) % 4096

#                 if diff > 5:
#                     layer1_flag = True

#                     # -------- LAYER 2 --------
#                     if self.model:
#                         try:
#                             features = pd.DataFrame([[rssi, current_seq]], columns=['rssi', 'seq'])
#                             prediction = self.model.predict(features)

#                             if prediction[0] == -1:
#                                 layer2_flag = True
#                         except:
#                             pass

#                     # -------- LAYER 3 --------
#                     if layer1_flag and layer2_flag:
#                         print(f"\n[!!!] GHOST ATTACK DETECTED [L1+L2] !!!")
#                         print(f"      Target: {dst} | RSSI: {rssi}dBm")

#                         send_null_probe(target_mac=dst, ap_mac=src, interface=self.interface)
#                         layer3_flag = True

#                         self.log_alert(src, dst, rssi, "L1+L2+L3 Hybrid")

#                         # 🔴 Attack State Update
#                         self.attack_active = True
#                         self.last_attack_time = time.time()
#                         self.last_attack_device = dst

#         # -------- STATE UPDATE --------
#         self.state_table[(src, dst)] = current_seq

#         # -------- LIVE JSON --------
#         try:
#             live_path = os.path.join(self.base_dir, "data", "live.json")
#             live_data = []

#             for entry in self.data_log[-50:]:
#                 ts, s, d, seq, sig, t, st = entry

#                 status = "🟢 Normal"

#                 # 🔴 Mark attacked device
#                 if self.attack_active and (time.time() - self.last_attack_time < 8):
#                     if d == self.last_attack_device:
#                         status = "🔴 Attack"
#                     elif layer1_flag:
#                         status = "🟡 Suspicious"

#                 live_data.append({
#                     "time": ts,
#                     "src": s,
#                     "dst": d,
#                     "seq": seq,
#                     "rssi": sig,
#                     "status": status
#                 })

#             with open(live_path, "w") as f:
#                 json.dump(live_data, f)

#         except Exception as e:
#             print(f"[!] Live JSON Error: {e}")

#         # -------- DEBUG --------
#         if layer1_flag or layer2_flag or layer3_flag:
#             print("\n--- Tri-Layer Analysis ---")
#             print(f"L1: {'❌ Jump' if layer1_flag else '✅'}")
#             print(f"L2: {'⚠️' if layer2_flag else '✅'}")
#             print(f"L3: {'✔' if layer3_flag else '❌'}")
#             print("--------------------------")

#         # -------- STATUS FILE --------
#         try:
#             status_path = os.path.join(self.base_dir, "data", "status.json")

#             if self.attack_active and (time.time() - self.last_attack_time < 8):
#                 status = "UNDER_ATTACK"
#             else:
#                 status = "NORMAL"
#                 self.attack_active = False

#             with open(status_path, "w") as f:
#                 json.dump({
#                     "status": status,
#                     "time": time.time()
#                 }, f)

#         except Exception as e:
#             print(f"[!] Status Error: {e}")

#     def save_data(self):
#         if self.data_log:
#             output_path = os.path.join(self.base_dir, "data", "training_capture.csv")
#             df = pd.DataFrame(
#                 self.data_log,
#                 columns=['ts', 'src', 'dst', 'seq', 'rssi', 'type', 'subtype']
#             )
#             df.to_csv(output_path, index=False)
#             print(f"\n[+] Logs saved to: {output_path}")

#     def start(self):
#         print(f"[*] Ghost-WIDS Engine Active on {self.interface}...")

#         while True:
#             try:
#                 scapy.sniff(iface=self.interface, prn=self.handle_packet, store=0)
#             except Exception as e:
#                 print(f"\n[!] Interface Error: {e}")
#                 print("[*] Restarting sniffer in 3 seconds...")
#                 time.sleep(3)

#     def stop(self):
#         print("\n[*] Stopping Sniffer...")
#         self.save_data()


# if __name__ == "__main__":
#     # ⚠️ Use monitor mode interface
#     sniffer = GhostSniffer("wlan")
#     sniffer.start()