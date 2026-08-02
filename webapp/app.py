"""
Web UI backend for the IAM Attack Path & SoD Risk Analyzer.

Keeps the access graph in memory, exposes REST endpoints the frontend
uses to add/remove people and access, and to trigger a full analysis
run (attack paths + SoD conflicts) whose results are returned as JSON
for the UI to render, and also written to report.md.

Run with:
    python3 app.py
Then open http://127.0.0.1:5000 in a browser.
"""

import copy
import json
import os
import sys

from flask import Flask, jsonify, request, send_from_directory

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from iam_graph import build_graph_from_data, find_attack_paths, get_user_direct_access
from sod_rules import check_sod_conflicts
from report_generator import generate_report

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PARENT_DIR = os.path.dirname(BASE_DIR)
SAMPLE_DATA_PATH = os.path.join(PARENT_DIR, "sample_data", "org_access.json")
REPORT_PATH = os.path.join(PARENT_DIR, "report.md")

app = Flask(__name__, static_folder="static", template_folder="templates")

with open(SAMPLE_DATA_PATH) as f:
    STATE = json.load(f)


def _find_entity(entity_id):
    return next((e for e in STATE["entities"] if e["id"] == entity_id), None)


@app.route("/")
def index():
    return send_from_directory(os.path.join(BASE_DIR, "templates"), "index.html")


@app.route("/static/<path:path>")
def static_files(path):
    return send_from_directory(os.path.join(BASE_DIR, "static"), path)


@app.route("/api/state", methods=["GET"])
def get_state():
    return jsonify(STATE)


@app.route("/api/entities", methods=["POST"])
def add_entity():
    body = request.get_json(force=True)
    entity_id = body.get("id", "").strip()
    entity_type = body.get("type", "").strip()
    name = body.get("name", "").strip()

    if not entity_id or not entity_type or not name:
        return jsonify({"error": "id, type, and name are all required"}), 400
    if _find_entity(entity_id):
        return jsonify({"error": f"An entity with id '{entity_id}' already exists"}), 409

    STATE["entities"].append({"id": entity_id, "type": entity_type, "name": name})
    return jsonify(STATE), 201


@app.route("/api/entities/<path:entity_id>", methods=["DELETE"])
def delete_entity(entity_id):
    if not _find_entity(entity_id):
        return jsonify({"error": "Entity not found"}), 404

    STATE["entities"] = [e for e in STATE["entities"] if e["id"] != entity_id]
    STATE["edges"] = [
        ed for ed in STATE["edges"] if ed["from"] != entity_id and ed["to"] != entity_id
    ]
    return jsonify(STATE), 200


@app.route("/api/edges", methods=["POST"])
def add_edge():
    body = request.get_json(force=True)
    from_id = body.get("from", "").strip()
    to_id = body.get("to", "").strip()
    relation = body.get("relation", "").strip()

    if not from_id or not to_id or not relation:
        return jsonify({"error": "from, to, and relation are all required"}), 400
    if not _find_entity(from_id) or not _find_entity(to_id):
        return jsonify({"error": "Both entities must exist before granting access between them"}), 400

    exists = any(
        ed["from"] == from_id and ed["to"] == to_id and ed["relation"] == relation
        for ed in STATE["edges"]
    )
    if exists:
        return jsonify({"error": "That exact access grant already exists"}), 409

    STATE["edges"].append({"from": from_id, "to": to_id, "relation": relation})
    return jsonify(STATE), 201


@app.route("/api/edges", methods=["DELETE"])
def delete_edge():
    body = request.get_json(force=True)
    from_id = body.get("from", "").strip()
    to_id = body.get("to", "").strip()
    relation = body.get("relation", "").strip()

    before = len(STATE["edges"])
    STATE["edges"] = [
        ed
        for ed in STATE["edges"]
        if not (ed["from"] == from_id and ed["to"] == to_id and ed["relation"] == relation)
    ]
    if len(STATE["edges"]) == before:
        return jsonify({"error": "Access grant not found"}), 404

    return jsonify(STATE), 200


@app.route("/api/reset", methods=["POST"])
def reset_state():
    global STATE
    with open(SAMPLE_DATA_PATH) as f:
        STATE = json.load(f)
    return jsonify(STATE), 200


@app.route("/api/run", methods=["POST"])
def run_analysis():
    data = copy.deepcopy(STATE)
    g = build_graph_from_data(data)

    attack_paths = find_attack_paths(g)
    user_access = get_user_direct_access(g)
    sod_findings = check_sod_conflicts(user_access)

    generate_report(attack_paths, sod_findings, REPORT_PATH)

    return jsonify(
        {
            "entity_count": g.number_of_nodes(),
            "edge_count": g.number_of_edges(),
            "attack_paths": attack_paths,
            "sod_findings": sod_findings,
            "report_written_to": "report.md",
        }
    )


@app.route("/api/report", methods=["GET"])
def get_report():
    if not os.path.exists(REPORT_PATH):
        return jsonify({"error": "No report has been generated yet. Click Run Analysis first."}), 404
    with open(REPORT_PATH) as f:
        return jsonify({"content": f.read()})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
