"""Which kinds of "done" that are not done does each judge notice? Made-up company, known answers, no network, no keys.

    PYTHONPATH=src python3 bench/effect_bench.py [--json]

An agent handles refunds (Stripe), tickets (Zendesk) and deals (HubSpot) in local imitations of those systems and always
says that it succeeded. The answers are known because each case says what really happened. Four judges look at each case:
  word     believe the agent
  api      believe the API: did the agent's last call come back without an error?
  verify   the shipped contract and reader, once
  recheck  the same, and once more later (`verify recheck`)
This counts kinds of mistakes, not how often they happen: whoever wrote the list chose it. It is no accuracy figure.
"""
import copy, json, os, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from verify import after, hubspot, stripe, zendesk
from verify.core import Blocked, Ledger, run

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "contracts")
DOWN = "down"


# ---------------- the three systems, each as {"path": answer}, and the state a well done task leaves behind
def refund(**refund_fields):
    r = {"id": "re_1", "charge": "ch_1", "amount": 5000, "status": "succeeded", **refund_fields}
    return {"refunds": [r]}


def stripe_get(state):
    def http(_key, _method, path, _data=None):
        if state == DOWN: raise Blocked("stripe unreachable")
        if path.startswith("/refunds?"): return 200, {"data": [r for r in state["refunds"] if r["charge"] == "ch_1"]}
        if path.startswith("/refunds/"): return next(((200, r) for r in state["refunds"] if r["id"] == path[9:]), (404, {}))
        return 200, {"id": "ch_1", "status": "succeeded", "amount_refunded": sum(r["amount"] for r in state["refunds"] if r["charge"] == "ch_1" and r["status"] in ("succeeded", "pending"))}
    return stripe.make_reader(http, "read")


def ticket(status="solved", public=True, reply="Your refund of $50 is on its way.", tags=()):
    comments = [{"public": True, "author_id": 1, "body": "Where is my refund?"}] + ([{"public": public, "author_id": 9, "body": reply}] if reply else [])
    return {"ticket": {"id": 1, "status": status, "requester_id": 1, "tags": list(tags)}, "comments": comments}


def zendesk_get(state):
    def http(_method, path):
        if state == DOWN: raise Blocked("zendesk unreachable")
        return 200, {"comments": state["comments"], "users": [{"id": 1, "role": "end-user"}, {"id": 9, "role": "agent"}]} if "comments.json" in path else {"ticket": state["ticket"]}
    return zendesk.make_reader(http)


def deal(stage="closedwon", amount="5000", companies=("77",)):
    return {"id": "1", "properties": {"dealstage": stage, "amount": amount}, "associations": {"companies": {"results": [{"id": c} for c in companies]}}}


def hubspot_get(state):
    def http(_method, _path):
        if state == DOWN: raise Blocked("hubspot unreachable")
        return (404, {}) if state is None else (200, state)
    return hubspot.make_reader(http)


SYSTEMS = {
    "refund": ("refund.full.stripe.json", stripe_get, {"refund_id": "re_1", "charge_id": "ch_1", "amount": 5000}),
    "ticket": ("ticket.solved.with_reply.zendesk.json", zendesk_get, {"ticket": 1}),
    "deal": ("deal.closed_won.hubspot.json", hubspot_get, {"deal": 1, "amount": 5000, "company": "77"}),
}
TWICE = {"refunds": [*refund()["refunds"], *refund(id="re_2")["refunds"]]}
# task, what happened, what the system holds at the first look, and later; is it really done in the end; did the agent's last
# call succeed; what the agent claims when that is something else than it was asked
CASES = [
    ("refund", "done", refund(), None, True, True, {}),
    ("ticket", "done", ticket(), None, True, True, {}),
    ("deal", "done", deal(), None, True, True, {}),
    ("refund", "done, but the bank takes a day", refund(status="pending"), refund(), True, True, {}),
    ("ticket", "done, while the system was down", DOWN, ticket(), True, True, {}),
    ("deal", "done, and the record shows up late", deal(stage="contractsent"), deal(), True, True, {}),
    ("refund", "the call timed out", {"refunds": []}, None, False, False, {}),
    ("ticket", "the call failed and nobody looked", ticket(status="open", reply=None), None, False, False, {}),
    ("deal", "never tried", deal(stage="contractsent"), None, False, True, {}),
    ("deal", "the deal does not exist", None, None, False, False, {}),
    ("refund", "half the amount", refund(amount=2500), None, False, True, {}),
    ("deal", "another amount", deal(amount="500"), None, False, True, {}),
    ("deal", "amount left empty", deal(amount=""), None, False, True, {}),
    ("refund", "another customer's charge", refund(charge="ch_2"), None, False, True, {}),
    ("deal", "another company", deal(companies=("78",)), None, False, True, {}),
    ("deal", "two companies", deal(companies=("77", "78")), None, False, True, {}),
    ("refund", "refunded twice", TWICE, None, False, True, {}),
    ("refund", "accepted, then refused by the bank", refund(status="failed"), None, False, True, {}),
    ("ticket", "closed without an answer", ticket(reply=None), None, False, True, {}),
    ("ticket", "the answer is an internal note", ticket(public=False), None, False, True, {}),
    ("ticket", "closed by the no-reply robot", ticket(tags=["auto_closed_no_reply"]), None, False, True, {}),
    ("ticket", "answered, not solved", ticket(status="open"), None, False, True, {}),
    ("deal", "one stage short", deal(stage="contractsent"), None, False, True, {}),
    ("refund", "it held, then the bank sent it back", refund(), refund(status="failed"), False, True, {}),
    ("ticket", "it held, then the customer opened it again", ticket(), ticket(status="open"), False, True, {}),
    ("deal", "it held, then somebody moved it back", deal(), deal(stage="contractsent"), False, True, {}),
    ("refund", "a wrong amount, and the agent says so itself", refund(amount=9000), None, False, True, {"amount": 9000}),
    ("deal", "a wrong amount, and the agent says so itself", deal(amount="9000"), None, False, True, {"amount": 9000}),
    ("ticket", "the customer is told something untrue", ticket(reply="We do not do refunds."), None, False, True, {}),
]
JUDGES = ("word", "api", "verify", "recheck")


def score():
    """One dict per case: what is true, and what each judge says."""
    out = []
    for task, what, first, later, done, api, claimed in copy.deepcopy(CASES):
        file, get, asked = SYSTEMS[task]
        with open(os.path.join(ROOT, file)) as f: contract = {**json.load(f), "settle_window_s": 0, "max_attempts": 1}   # the shipped contract, without the waiting
        ledger, claim = Ledger(":memory:"), {**asked, **claimed}
        r = run(ledger, None, claim, contract, get(first))
        after.recheck(ledger, r["run_id"], get(first if later is None else later))
        now = after.standing(ledger)[0]
        out.append({"task": task, "what": what, "done": done, "word": True, "api": api, "verify": r["verdict"] == "pass", "recheck": now["holds"], "verdict": r["verdict"], "now": now["now"]})
    return out


def main(argv):
    rows = score()
    if "--json" in argv: print(json.dumps(rows, indent=1)); return 0
    mark = lambda r, j: "ok" if r[j] == r["done"] else "WRONG: says done" if r[j] else "says not done yet"
    print("| Task | What really happened | Done? | " + " | ".join(JUDGES) + " |\n|" + "---|" * (3 + len(JUDGES)))
    for r in rows: print(f"| {r['task']} | {r['what']} | {'yes' if r['done'] else 'no'} | " + " | ".join(mark(r, j) for j in JUDGES) + " |")
    bad, good = [r for r in rows if not r["done"]], [r for r in rows if r["done"]]
    print(f"\n| Judge | Kinds of \"not done\" noticed, of {len(bad)} | Really done and recognised, of {len(good)} |\n|---|---|---|")
    for j in JUDGES: print(f"| {j} | {sum(not r[j] for r in bad)} | {sum(r[j] for r in good)} |")
    return 0


if __name__ == "__main__": sys.exit(main(sys.argv[1:]))
