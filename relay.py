import hmac
import hashlib
import os
import time
from collections import deque
from flask import Flask, request, jsonify

app = Flask(__name__)

# Render 환경변수
WEBHOOK_SECRET = os.environ.get("PM_WEBHOOK_SECRET", os.environ.get("QB_WEBHOOK_SECRET", "")).strip()
RELAY_TOKEN = os.environ.get("RELAY_TOKEN", "").strip()

# 마크 서버가 /poll로 가져갈 대기열 (중복 방지용 최근 ID 저장)
queue = deque()
seen_ids = set()


def verify_signature(raw_body: bytes, sig_header: str, secret: str) -> bool:
    if not secret or not sig_header:
        return False
    try:
        parts = {}
        for item in sig_header.split(","):
            k, v = item.split("=", 1)
            parts[k.strip()] = v.strip()
        ts = parts.get("t", "")
        v1 = parts.get("v1", "")
        if not ts.isdigit() or len(v1) != 64:
            return False
        # 양방향 5분(300초) 이내 확인
        if abs(int(time.time()) - int(ts)) > 300:
            return False
        signed_payload = ts.encode("utf-8") + b"." + raw_body
        expected = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, v1)
    except Exception:
        return False


@app.route("/health", methods=["GET"])
def health():
    return "ok", 200


@app.route("/webhook", methods=["POST"])
def webhook():
    raw_body = request.get_data()
    sig_header = request.headers.get("X-Webhook-Signature", "")
    trace_id = request.headers.get("X-Trace-Id", "")

    # 1. 서명 검증 (PM_WEBHOOK_SECRET이 설정된 경우)
    if WEBHOOK_SECRET:
        if not verify_signature(raw_body, sig_header, WEBHOOK_SECRET):
            print(f"[WEBHOOK] 서명 검증 실패 | sig={sig_header} | trace={trace_id}", flush=True)
            return jsonify({"error": "invalid signature"}), 401

    try:
        data = request.get_json(force=True, silent=True) or {}
    except Exception:
        data = {}

    print(f"[WEBHOOK 수신] {data}", flush=True)

    # 2. 중복 방지 (id 기준)
    event_id = str(data.get("id") or trace_id or "")
    if event_id and event_id in seen_ids:
        return jsonify({"ok": True, "duplicate": True}), 200

    # 3. 테스트 이벤트면 정상 응답만 주고 통과
    event_type = str(data.get("event", ""))
    if event_type == "webhook.test":
        return jsonify({"ok": True, "test": True}), 200

    # 4. 입금자명 / 금액 추출 (resource 내부 우선 확인)
    res = data.get("resource") if isinstance(data.get("resource"), dict) else data
    depositor = (
        res.get("depositor_name")
        or res.get("depositor")
        or res.get("sender_name")
        or res.get("sender")
        or res.get("name")
        or res.get("orderer_name")
        or ""
    )
    depositor = str(depositor).strip()

    raw_amount = res.get("amount") or res.get("price") or res.get("deposit_amount")
    try:
        amount = int(float(raw_amount)) if raw_amount is not None else 0
    except Exception:
        amount = 0

    if depositor and amount > 0:
        if event_id:
            seen_ids.add(event_id)
            if len(seen_ids) > 2000:
                seen_ids.clear()
        queue.append(f"{depositor}|{amount}")
        print(f"[대기열 추가] {depositor}|{amount}", flush=True)

    return jsonify({"ok": True}), 200


@app.route("/poll", methods=["GET"])
def poll():
    token = request.args.get("token", "").strip()
    if RELAY_TOKEN and token != RELAY_TOKEN:
        return "unauthorized", 401

    items = []
    while queue:
        items.append(queue.popleft())

    return "\n".join(items), 200


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 10000))
    app.run(host="0.0.0.0", port=port)
