"""Replaces revoked.json with the newest pre-signed list that is due. Never signs or edits a list.

PRESIGNED_LISTS (a secret) is a JSON array of signed lists, each exactly as Aurum reads it. A list is taken only
when its date has come, its number is higher than the published one and it revokes exactly the same keys: after a
revocation made by hand the remaining lists are stale and must not come back.
"""
import base64
import json
import os
import sys
import time

DAY = 86400


def payload(text):
    p = json.loads(text)["payload"]
    return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))


def choose(live_text, lists, now):
    """(text to publish or None, message, ok)."""
    live = payload(live_text)
    signed = [(payload(t), t) for t in lists]
    # lists numbered at or below the live one are spent; one dated before it would only shorten the testers' time
    newer = [(p, t) for p, t in signed if p["seq"] > live["seq"] and p["issued"] >= live["issued"]]
    if any(sorted(p["ids"]) != sorted(live["ids"]) for p, _ in newer):
        return None, "The published list was changed by hand after these lists were signed (a key was revoked or restored). Not publishing. Open the Aurum Key Manager on the PC and press Publish within 7 days to sign new ones (testers stop 14 days after the published list was signed).", False
    age = (now - live["issued"]) / DAY
    due = [(p, t) for p, t in newer if p["issued"] <= now]
    if due:
        p, text = max(due, key=lambda x: x[0]["seq"])
        return text, f"Publishing list #{p['seq']} (signed for {time.strftime('%Y-%m-%d', time.gmtime(p['issued']))}).", True
    # the published list runs for 14 days: the next one must come due a day before that at the latest
    in_time = [p for p, _ in newer if p["issued"] <= live["issued"] + 13 * DAY]
    if not in_time and age >= 7:
        return None, f"No signed list comes due in time and the published one is {age:.0f} days old (testers stop at 14). Open the Aurum Key Manager and press Publish.", False
    return None, f"Nothing due. Published list: #{live['seq']}, {age:.1f} days old; {len(newer)} signed list(s) waiting.", True


if __name__ == "__main__":
    with open("revoked.json", encoding="utf-8") as f:
        live_text = f.read()
    text, message, ok = choose(live_text, json.loads(os.environ.get("PRESIGNED_LISTS") or "[]"), time.time())
    print(message)
    if text is not None:
        with open("revoked.json", "w", encoding="utf-8", newline="\n") as f:
            f.write(text.rstrip("\n") + "\n")
    sys.exit(0 if ok else 1)
