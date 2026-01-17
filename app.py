import os
import ssl
from flask import Flask, render_template, jsonify, request, send_file
from core.detection_engine import DetectionEngine 
# --- NEW IMPORT: Semantic Engine ---
from core.saii_engine import SAIIEngine 
from datetime import datetime
import json
import csv
from io import BytesIO, StringIO
import threading 

# Initialize App
app = Flask(__name__)
engine = DetectionEngine() 
# --- INITIALIZE SAII ENGINE ---
saii_engine = SAIIEngine()

# --- Application Routes ---

@app.route("/")
def index():
    return render_template("dashboard.html")


@app.route("/monitor")
def monitor():
    return render_template("monitor.html")


@app.route("/processor")
def processor():
    return render_template("processor.html")

# --- NEW ROUTE: Semantic Detector ---
@app.route("/semantic")
def semantic():
    return render_template("semantic.html")

@app.route("/about")
def about():
    return render_template("about.html")


# --- API Routes ---

@app.route("/api/control", methods=["POST"])
def control_traffic():
    action = request.json.get("action")
    if action == "start":
        engine.start_generator()
        return jsonify({"status": "started", "message": f"Traffic Generator Active (Hybrid Detection System) with {len(engine.threads)} threads."})
    elif action == "stop":
        engine.stop_generator()
        return (
            jsonify({"status": "stopped", "message": "Traffic Generator Halted"}),
            202,
        )
    elif action == "clear":
        engine.clear_packets()
        return jsonify({"status": "cleared", "message": "Buffer Cleared"}), 202
    return jsonify({"error": "Invalid action"}), 400


@app.route("/api/packets")
def get_packets():
    return jsonify(engine.get_packets())


# --- NEW API: Semantic Intent Analysis ---
@app.route("/api/analyze_intent", methods=["POST"])
def analyze_intent():
    """Analyzes a URL string using the SAII engine to predict attacker intent."""
    data = request.json
    url = data.get("url")

    if not url:
        return jsonify({"error": "URL parameter is missing."}), 400

    # Call the SAII engine for analysis
    result = saii_engine.analyze_url(url)
    
    if result.get("error"):
        return jsonify(result), 400
        
    return jsonify(result)


# --- IP Range Processor API ---
@app.route("/api/process_ip_range", methods=["POST"])
def process_ip_range():
    data = request.json
    start_ip = data.get("start_ip")
    end_ip = data.get("end_ip")

    if not start_ip or not end_ip:
        return jsonify({"error": "Start IP and End IP are required."}), 400

    # Call the method on the DetectionEngine
    status, packets = engine.generate_simulated_ipdr_data(start_ip, end_ip)

    if status.get("error"):
        return jsonify(status), 400

    # Add the results to the main buffer to see them on the Monitor page
    with engine.lock:
        for packet in packets:
            engine.packet_buffer.append(packet)
        # Prune older packets if buffer is too large (using the new 10000 limit)
        if len(engine.packet_buffer) > 10000: 
            engine.packet_buffer = engine.packet_buffer[-10000:]

    return jsonify(
        {
            "status": "success",
            "message": status.get("message"),
            "results": packets,
            "count": len(packets),
            "total_generated": status.get("total_generated", len(packets)),
            "filtered_count": status.get("filtered_count", len(packets))
        }
    )


# --- Export JSON API ---
@app.route("/api/export_packets", methods=["GET"])
def export_packets():
    packets = engine.get_packets()
    if not packets:
        return jsonify({"message": "No packets in buffer to export."}), 404

    data_to_export = json.dumps(packets, indent=4)
    buffer = BytesIO()
    buffer.write(data_to_export.encode("utf-8"))
    buffer.seek(0)

    return send_file(
        buffer,
        as_attachment=True,
        download_name=f'sentinel-export-{datetime.now().strftime("%Y%m%d_%H%M%S")}.json',
        mimetype="application/json",
    )


# --- Export CSV API (Updated for Explainability) ---
@app.route("/api/export_packets_csv", methods=["GET"])
def export_packets_csv():
    packets = engine.get_packets()
    if not packets:
        return jsonify({"message": "No packets in buffer to export."}), 404

    # Define the fields for the CSV header (must match keys in the packet dictionary)
    fieldnames = [
        "id",
        "timestamp",
        "source",
        "destination",
        "protocol",
        "port",
        "length",
        "severity",
        "type",
        "is_successful",
        "rule_hit",
        "ml_score",          
        "info",
        "prevention_action",
        "detection_log_source", 
        "detection_log_reason",
        "detection_log_score_basis"
    ]

    # Process packets to flatten the detection_log dictionary for CSV export
    packets_for_csv = []
    for p in packets:
        flat_p = p.copy()
        if 'detection_log' in p:
            flat_p['detection_log_source'] = p['detection_log'].get('source', 'N/A')
            flat_p['detection_log_reason'] = p['detection_log'].get('reason', 'N/A')
            flat_p['detection_log_score_basis'] = p['detection_log'].get('score_basis', 'N/A')
        packets_for_csv.append(flat_p)


    # Use StringIO to build the CSV in memory
    output = StringIO()
    writer = csv.DictWriter(
        output, fieldnames=fieldnames, extrasaction="ignore"
    )

    writer.writeheader()
    writer.writerows(packets_for_csv) # Use the flattened list

    # Create an in-memory buffer for the file
    buffer = BytesIO(output.getvalue().encode("utf-8"))
    buffer.seek(0)

    return send_file(
        buffer,
        as_attachment=True,
        download_name=f'sentinel-export-{datetime.now().strftime("%Y%m%d_%H%M%S")}.csv',
        mimetype="text/csv",
    )

# --- WAF Prevention API (MODIFIED to log reason) ---
@app.route("/api/block_ip", methods=["POST"])
def block_ip():
    """Simulates sending a command to a WAF to block a source IP and logs the reason."""
    data = request.json
    ip_address = data.get("ip_address")
    duration = data.get("duration", "1 hour")
    packet_data = data.get("packet_data", {})
    reason = packet_data.get('detection_log', {}).get('reason', 'Manual Block')
    action = data.get('action', 'BLOCK_IP')

    if not ip_address:
        return jsonify({"error": "IP address is required for blocking."}), 400

    # 1. Log the block in the engine's internal list
    engine.add_blocked_ip_log(ip_address, packet_data, reason, action)

    # 2. Simulate WAF action (print to console)
    print(f"[PREVENTION] CRITICAL: IP {ip_address} BLOCKED for {duration} at the WAF perimeter. Reason: {reason}")

    return jsonify(
        {
            "status": "blocked",
            "ip": ip_address,
            "message": f"IP {ip_address} successfully blocked at the WAF perimeter (Action: {action}). Rule active for {duration}.",
        }
    ), 200

# --- NEW API: Get Blocked IP Log ---
@app.route("/api/blocked_ips", methods=["GET"])
def get_blocked_ips():
    """Retrieves the list of currently blocked IPs with reasons."""
    return jsonify(engine.get_blocked_ips())


# --- NEW ADVANCED API: Ingest Threat Intelligence Feed ---
@app.route("/api/ingest_threat_feed", methods=["POST"])
def ingest_threat_feed():
    """Accepts a list of IP addresses from an external feed and updates the engine's IoC list."""
    data = request.json
    ip_list = data.get("ip_addresses")

    if not ip_list or not isinstance(ip_list, list):
        return jsonify({"error": "Invalid input. Expected 'ip_addresses' as a list."}), 400

    count = engine.update_threat_intelligence(ip_list)

    return jsonify(
        {
            "status": "success",
            "message": f"Successfully ingested {len(ip_list)} IPs. Added {count} new unique Indicators of Compromise.",
            "new_ioc_count": count,
        }
    ), 200


# --- SIMULATED ADVANCED API: Trigger Forensic Sweep (SOAR Action) ---
@app.route("/api/soar_forensic_sweep", methods=["POST"])
def soar_forensic_sweep():
    """Simulates an automated SOAR action to perform forensic analysis on a blocked IP."""
    data = request.json
    ip_address = data.get("ip_address")

    if not ip_address:
        return jsonify({"error": "IP address is required."}), 400

    # In a real system, this would trigger a job to query historical data across systems (SIEM/Data Lake)
    print(f"[SOAR] AUTOMATED ACTION: Initiating historical forensic sweep for blocked IP: {ip_address}")

    return jsonify(
        {
            "status": "triggered",
            "message": f"SOAR playbook executed: Historical IPDR query initiated for {ip_address}. Check audit logs in 30 seconds."
        }
    ), 202


if __name__ == "__main__":
    # SSL Context for HTTPS (optional)
    cert_path = "certs/cert.pem"
    key_path = "certs/key.pem"
    context = None

    if os.path.exists(cert_path) and os.path.exists(key_path):
        context = (cert_path, key_path)
        print("[+] SSL certificates found. Running with HTTPS.")
    else:
        print("[!] SSL certificates not found. Running without HTTPS (HTTP only).")
        print("[!] To enable HTTPS, run: python gen_certs.py")

    # Start the detection engine automatically on server start
    engine.start_generator()

    print("\n[+] Sentinel-X Platform Running...")
    # FIX: Check the status of the first thread in the list, since 'engine.thread' no longer exists.
    if engine.threads:
        print(f"[+] Hybrid Detection System running: {engine.threads[0].is_alive()}")
    else:
        print("[!] Hybrid Detection System not running: Generator threads failed to start.")

    try:
        # Note: Set debug=False for production use, but debug=True can be helpful during dev.
        # We set it to False to mimic the console output you shared.
        if context:
            app.run(host="0.0.0.0", port=5000, ssl_context=context, debug=False)
        else:
            app.run(host="0.0.0.0", port=5000, debug=False)
    except Exception as e:
        print(f"Error starting server: {e}")
        engine.stop_generator()