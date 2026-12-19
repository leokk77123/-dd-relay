import hashlib
import hmac
import json
import os
import threading
import time
from flask import Flask, jsonify, request

app = Flask(__name__)

# 환경변수로 설정할 값들 (호스팅 사이트 환경변수에 그대로 넣으면 돼)
WEBHOOK_SECRET = os.environ.get("QB_WEBHOOK_SECRET", "여기에_퀵뱅크_웹훅_시크릿")
RELAY_TOKEN = os.environ.get("RELAY_TOKEN", "마크서버랑_맞출_비밀토큰")

lock = threading.Lock()
pending_payments = []   # 마크 서버가 가져갈 대기 목록
seen_ids = set()        # 중복 지급 방지용 ID 목록


def verify_signature(raw_body: bytes, sig_header: str, secret: str) -> bool:
    if not sig_header or not secret:
        return False
    parts = {}
    for item in sig_header.split(","):
        if "=" in item:
            k, v = item.strip().split("=", 1)
            parts[k] = v
    t = parts.get("t")
    v1 = parts.get("v1")
    if not t or not v1:
        return False
    try:
        if abs(time.time() - int(t)) > 300:  # 5분 지난 요청 거절
            return False
    except ValueError:
        return False

    signed_payload = f"{t}.".encode("utf-8") + raw_body
    expected = hmac.new(
        secret.encode("utf-8"), signed_payload, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(expected, v1)


@app.route("/webhook", methods=["POST"])
def quickbank_webhook():
    raw_body = request.get_data()  # 원문 그대로 받아야 서명이 맞음
    sig_header = request.headers.get("QB-Signature", "")
    delivery_id = request.headers.get("QB-Delivery-Id", "")
    event_header = request.headers.get("QB-Event", "")

    if not verify_signature(raw_body, sig_header, WEBHOOK_SECRET):
        return jsonify({"ok": False, "error": "invalid signature"}), 400

    try:
        data = json.loads(raw_body.decode("utf-8"))
    except Exception:
        return jsonify({"ok": False, "error": "invalid json"}), 400

    event = data.get("event") or event_header
    if event not in ("payment.matched", "payment.unmatched"):
        # account.verified 등은 무시하고 정상 응답만 반환
        return jsonify({"ok": True, "ignored": event}), 200

    payment_id = str(data.get("payment_id", ""))
    dedupe_key = delivery_id or payment_id
    depositor = str(data.get("depositor_name", "")).strip()
    amount = int(data.get("amount", 0))

    if not depositor or amount <= 0:
        return jsonify({"ok": False, "error": "missing depositor or amount"}), 400

    with lock:
        if dedupe_key and dedupe_key in seen_ids:
            return jsonify({"ok": True, "duplicate": True}), 200
        if dedupe_key:
            seen_ids.add(dedupe_key)

        pending_payments.append({
            "depositor": depositor,
            "amount": amount,
            "payment_id": payment_id,
            "event": event,
        })

    return jsonify({"ok": True}), 200


@app.route("/poll", methods=["GET"])
def poll_payments():
    token = request.args.get("token", "")
    if not hmac.compare_digest(token, RELAY_TOKEN):
        return jsonify({"ok": False, "error": "unauthorized"}), 401

    with lock:
        items = list(pending_payments)
        pending_payments.clear()

    # 마크 Skript에서 파싱하기 쉽게 한 줄에 하나씩 "입금자명|금액" 형태로 내려줌
    lines = [f"{item['depositor']}|{item['amount']}" for item in items]
    return "\n".join(lines), 200, {"Content-Type": "text/plain; charset=utf-8"}


@app.route("/health", methods=["GET"])
def health():
    return "ok", 200


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
