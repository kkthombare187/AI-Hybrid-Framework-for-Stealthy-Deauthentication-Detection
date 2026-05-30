# # from flask import Flask, render_template, jsonify, request
# # import sqlite3
# # import os
# # import time
# # import json

# # app = Flask(__name__)

# # BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# # DB_PATH = os.path.join(BASE_DIR, "data", "alerts.db")

# # # ================== STATUS API ==================
# # @app.route('/api/stats')
# # def stats():
# #     status_file = os.path.join(BASE_DIR, "data", "status.json")

# #     status = "🟢 Normal"

# #     if os.path.exists(status_file):
# #         with open(status_file) as f:
# #             data = json.load(f)

# #             if data["status"] == "UNDER_ATTACK" and (time.time() - data["time"] < 5):
# #                 status = "🔴 Under Attack"

# #     conn = sqlite3.connect(DB_PATH)
# #     cursor = conn.cursor()
# #     cursor.execute("SELECT COUNT(*) FROM alerts")
# #     total = cursor.fetchone()[0]
# #     conn.close()

# #     return jsonify({
# #         "total_alerts": total,
# #         "today_alerts": total,
# #         "status": status
# #     })


# # # ================== LIVE DATA ==================
# # @app.route('/api/live')
# # def live():
# #     path = os.path.join(BASE_DIR, "data", "live.json")

# #     if not os.path.exists(path):
# #         return jsonify([])

# #     with open(path) as f:
# #         return jsonify(json.load(f))


# # # ================== ALERT LOG ==================
# # @app.route('/api/alerts')
# # def get_alerts():
# #     conn = sqlite3.connect(DB_PATH)
# #     conn.row_factory = sqlite3.Row
# #     cursor = conn.cursor()

# #     cursor.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 50")
# #     alerts = [dict(row) for row in cursor.fetchall()]

# #     conn.close()
# #     return jsonify(alerts)


# # # ================== DEVICE SCAN ==================


# # # ================== CONTROL MODE ==================
# # @app.route('/api/set_mode', methods=['POST'])
# # def set_mode():
# #     data = request.json

# #     mode = data.get("mode")   # "all" or "target"
# #     target = data.get("target", "")

# #     control_file = os.path.join(BASE_DIR, "data", "control.json")

# #     with open(control_file, "w") as f:
# #         json.dump({
# #             "mode": mode,
# #             "target": target,
# #             "time": time.time()
# #         }, f)

# #     return jsonify({"status": "ok"})


# # # ================== EXPORT CSV ==================
# # @app.route('/api/export')
# # def export_csv():
# #     path = os.path.join(BASE_DIR, "data", "alerts.db")
# #     return jsonify({"message": "Export feature can be added"})


# # # ================== DELETE LOGS ==================
# # @app.route('/api/delete')
# # def delete_logs():
# #     conn = sqlite3.connect(DB_PATH)
# #     cursor = conn.cursor()

# #     cursor.execute("DELETE FROM alerts")
# #     conn.commit()
# #     conn.close()

# #     return jsonify({"status": "deleted"})


# # # ================== HOME ==================
# # @app.route('/')
# # def index():
# #     return render_template('index.html')


# # # ================== RUN ==================
# # if __name__ == '__main__':
# #     app.run(debug=True, port=5000)


from flask import Flask, render_template, jsonify, request, send_file
import sqlite3
import os
import time
import json
import csv

app = Flask(__name__)

# ================= PATH =================
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(BASE_DIR, "data")
DB_PATH = os.path.join(DATA_DIR, "alerts.db")

# Ensure data folder exists
if not os.path.exists(DATA_DIR):
    os.makedirs(DATA_DIR)

# ================== STATUS API ==================
@app.route('/api/stats')
def stats():
    status_file = os.path.join(DATA_DIR, "status.json")

    status = "🟢 Normal"
    total = 0
    today = 0

    # -------- STATUS --------
    if os.path.exists(status_file):
        with open(status_file) as f:
            data = json.load(f)

            if data["status"] == "UNDER_ATTACK" and (time.time() - data["time"] < 8):
                status = "🔴 Under Attack"

    # -------- DATABASE SAFE --------
    if os.path.exists(DB_PATH):
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()

        cursor.execute("SELECT COUNT(*) FROM alerts")
        total = cursor.fetchone()[0]

        # Today alerts
        today_date = time.strftime('%Y-%m-%d')
        cursor.execute("SELECT COUNT(*) FROM alerts WHERE timestamp LIKE ?", (today_date + "%",))
        today = cursor.fetchone()[0]

        conn.close()

    return jsonify({
        "total_alerts": total,
        "today_alerts": today,
        "status": status
    })


# ================== LIVE DATA ==================
@app.route('/api/live')
def live():
    path = os.path.join(DATA_DIR, "live.json")

    if not os.path.exists(path):
        return jsonify([])

    try:
        with open(path) as f:
            return jsonify(json.load(f))
    except:
        return jsonify([])


# ================== ALERT LOG ==================
@app.route('/api/alerts')
def get_alerts():
    if not os.path.exists(DB_PATH):
        return jsonify([])

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 50")
    alerts = [dict(row) for row in cursor.fetchall()]

    conn.close()
    return jsonify(alerts)


# ================== CONTROL MODE ==================
@app.route('/api/set_mode', methods=['POST'])
def set_mode():
    data = request.json

    mode = data.get("mode", "all")
    target = data.get("target", "")

    control_file = os.path.join(DATA_DIR, "control.json")

    with open(control_file, "w") as f:
        json.dump({
            "mode": mode,
            "target": target,
            "time": time.time()
        }, f)

    return jsonify({"status": "ok"})


# ================== EXPORT CSV ==================
@app.route('/api/export')
def export_csv():
    if not os.path.exists(DB_PATH):
        return "No data available"

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM alerts")
    rows = cursor.fetchall()
    conn.close()

    file_path = os.path.join(DATA_DIR, "export.csv")

    with open(file_path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["ID", "Time", "Source", "Target", "RSSI", "Layer"])
        writer.writerows(rows)

    return send_file(file_path, as_attachment=True)


# ================== DELETE LOGS ==================
@app.route('/api/delete', methods=['POST'])
def delete_logs():
    if os.path.exists(DB_PATH):
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()

        cursor.execute("DELETE FROM alerts")
        conn.commit()
        conn.close()

    return jsonify({"status": "deleted"})


# ================== SCAN DEVICES ==================
@app.route('/api/scan')
def scan_devices():
    path = os.path.join(DATA_DIR, "scan.json")

    if not os.path.exists(path):
        return jsonify({})

    try:
        with open(path) as f:
            return jsonify(json.load(f))
    except:
        return jsonify({})

# ================== HOME ==================
@app.route('/')
def index():
    return render_template('index.html')


# ================== RUN ==================
if __name__ == '__main__':
    app.run(debug=True, port=5000)















# from flask import Flask, render_template, jsonify, request, send_file
# import sqlite3
# import os
# import time
# import json
# import csv
# import threading
# import subprocess

# app = Flask(__name__)

# # ================= PATH =================
# BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# DATA_DIR = os.path.join(BASE_DIR, "data")
# DB_PATH = os.path.join(DATA_DIR, "alerts.db")

# os.makedirs(DATA_DIR, exist_ok=True)

# # ================= START SNIFFER =================
# def start_sniffer():
#     try:
#         print("[*] Starting Sniffer Engine...")
#         subprocess.Popen(
#             ["sudo", "PYTHONPATH=.", "python3", "core/sniffer.py"],
#             cwd=BASE_DIR
#         )
#     except Exception as e:
#         print(f"[!] Failed to start sniffer: {e}")

# # Start sniffer in background (only once)
# threading.Thread(target=start_sniffer, daemon=True).start()


# # ================== STATUS API ==================
# @app.route('/api/stats')
# def stats():
#     status_file = os.path.join(DATA_DIR, "status.json")

#     status = "🟢 Normal"
#     total = 0
#     today = 0

#     if os.path.exists(status_file):
#         with open(status_file) as f:
#             data = json.load(f)

#             if data["status"] == "UNDER_ATTACK" and (time.time() - data["time"] < 8):
#                 status = "🔴 Under Attack"

#     if os.path.exists(DB_PATH):
#         conn = sqlite3.connect(DB_PATH)
#         cursor = conn.cursor()

#         cursor.execute("SELECT COUNT(*) FROM alerts")
#         total = cursor.fetchone()[0]

#         today_date = time.strftime('%Y-%m-%d')
#         cursor.execute("SELECT COUNT(*) FROM alerts WHERE timestamp LIKE ?", (today_date + "%",))
#         today = cursor.fetchone()[0]

#         conn.close()

#     return jsonify({
#         "total_alerts": total,
#         "today_alerts": today,
#         "status": status
#     })


# # ================== LIVE DATA ==================
# @app.route('/api/live')
# def live():
#     path = os.path.join(DATA_DIR, "live.json")

#     if not os.path.exists(path):
#         return jsonify([])

#     try:
#         with open(path) as f:
#             return jsonify(json.load(f))
#     except:
#         return jsonify([])


# # ================== ALERT LOG ==================
# @app.route('/api/alerts')
# def get_alerts():
#     if not os.path.exists(DB_PATH):
#         return jsonify([])

#     conn = sqlite3.connect(DB_PATH)
#     conn.row_factory = sqlite3.Row
#     cursor = conn.cursor()

#     cursor.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 50")
#     alerts = [dict(row) for row in cursor.fetchall()]

#     conn.close()
#     return jsonify(alerts)


# # ================== CONTROL MODE ==================
# @app.route('/api/set_mode', methods=['POST'])
# def set_mode():
#     data = request.json

#     mode = data.get("mode", "all")
#     target = data.get("target", "")

#     control_file = os.path.join(DATA_DIR, "control.json")

#     with open(control_file, "w") as f:
#         json.dump({
#             "mode": mode,
#             "target": target,
#             "time": time.time()
#         }, f)

#     return jsonify({"status": "ok"})


# # ================== EXPORT CSV ==================
# @app.route('/api/export')
# def export_csv():
#     if not os.path.exists(DB_PATH):
#         return "No data available"

#     conn = sqlite3.connect(DB_PATH)
#     cursor = conn.cursor()

#     cursor.execute("SELECT * FROM alerts")
#     rows = cursor.fetchall()
#     conn.close()

#     file_path = os.path.join(DATA_DIR, "export.csv")

#     with open(file_path, "w", newline="") as f:
#         writer = csv.writer(f)
#         writer.writerow(["ID", "Time", "Source", "Target", "RSSI", "Layer"])
#         writer.writerows(rows)

#     return send_file(file_path, as_attachment=True)


# # ================== DELETE LOGS ==================
# @app.route('/api/delete', methods=['POST'])
# def delete_logs():
#     if os.path.exists(DB_PATH):
#         conn = sqlite3.connect(DB_PATH)
#         cursor = conn.cursor()

#         cursor.execute("DELETE FROM alerts")
#         conn.commit()
#         conn.close()

#     return jsonify({"status": "deleted"})


# # ================== HOME ==================
# @app.route('/')
# def index():
#     return render_template('index.html')


# # ================== RUN ==================
# if __name__ == '__main__':
#     app.run(debug=True, port=5000)