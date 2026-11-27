
from flask import Flask, render_template, request, jsonify
from detector.analyzer import analyze_text

app = Flask(__name__)

# Maximum request size: 1 MB
app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/api/scan", methods=["POST"])
def scan_content():
    try:
        data = request.get_json(silent=True)

        if not isinstance(data, dict):
            return jsonify({
                "success": False,
                "error": "Invalid request format."
            }), 400

        text = data.get("text")

        if not isinstance(text, str) or not text.strip():
            return jsonify({
                "success": False,
                "error": "Please enter text to scan."
            }), 400

        if len(text) > 50000:
            return jsonify({
                "success": False,
                "error": "Text exceeds the 50,000 character limit."
            }), 413

        result = analyze_text(text)

        if not result["success"]:
            return jsonify(result), 400

        return jsonify(result), 200

    except Exception:
        app.logger.exception("Scanning failed")

        return jsonify({
            "success": False,
            "error": "An unexpected error occurred during analysis."
        }), 500


@app.errorhandler(413)
def request_too_large(error):
    return jsonify({
        "success": False,
        "error": "Request is too large."
    }), 413


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
