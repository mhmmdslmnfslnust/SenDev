"""Sample target application.

This is a small, deliberately imperfect Flask service that plays the role of
"the app being shipped" through the secure CI/CD pipeline. Its job is to give
the pipeline's scanners something real to analyze on every push/PR.
"""
from flask import Flask, request, jsonify

from legacy_search import search_users

app = Flask(__name__)


@app.get("/health")
def health():
    return jsonify(status="ok")


@app.get("/users/search")
def users_search():
    query = request.args.get("q", "")
    # Delegates to a legacy helper that contains an intentional SQL
    # injection flaw (see legacy_search.py) used to demonstrate SAST
    # detection in the pipeline.
    results = search_users(query)
    return jsonify(results=results)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
