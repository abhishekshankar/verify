"""Load and validate outcome contracts (JSON). Rules from the outcome contract schema v0.1."""
import json, re, string
from . import rest, sql
from .core import OPS, TARGETS, TEN_YEARS, checks

REQUIRED = ("id", "version", "owner", "target_system", "subject_ref", "postconditions",
            "required_level", "settle_window_s", "max_attempts", "scope")
KNOWN = {*REQUIRED, "preconditions", "forbidden", "any_of", "attribution", "pii_fields", "stable_for_s", "subject_present", "source", "description", "notes"}
CHECK_KEYS = {"path", "op", "value", "target", "description", "notes"}
LEVELS = ("L1", "L2", "L3", "L4")
METHODS = ("causal", "contractual", "temporal")


def _number(v): return isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 0


def _value(op, v):
    """What is wrong with a check's value, or None."""
    if op == "in" and not (isinstance(v, list) and v): return "value must be a list with something in it"
    if op == "matches":
        if not isinstance(v, str) or not v: return "value must be a pattern"
        if v.startswith("{") and v.endswith("}"): return "the pattern must be written in the contract: with one from the claim, the actor decides what matches"
        try: re.compile(v)
        except re.error as e: return f"value is not a pattern ({e})"
    if op == "within" and not (isinstance(v, dict) and set(v) == {"seconds", "of"} and _number(v["seconds"]) and isinstance(v["of"], str)):
        return 'value must be {"seconds": 86400, "of": "{acted_at}"}'


def _shape(c):
    """What is wrong with the optional parts, before anything walks through them."""
    errs, states, a = [], c.get("any_of", []), c.get("attribution")
    errs += [f"unknown field {k!r}: a misspelled one would be silently ignored (free text goes in description or notes)" for k in c if k not in KNOWN]
    for g in ("preconditions", "postconditions", "forbidden"):
        if not isinstance(c.get(g, []), (list, tuple)) or not all(isinstance(x, dict) for x in c.get(g, [])): errs.append(f"{g} must be a list of checks")
    if not isinstance(states, list) or not all(isinstance(s, dict) and isinstance(s.get("name"), str) and s["name"] and isinstance(s.get("checks"), list)
                                               and s["checks"] and all(isinstance(x, dict) for x in s["checks"]) for s in states):
        errs.append('any_of must list the valid end states: {"name": "refunded", "checks": [...]}, each with at least one check')
    elif any(set(s) - {"name", "checks", "description", "notes"} for s in states): errs.append("any_of: an end state takes name and checks (and description, notes); what must not be there goes in forbidden, for all of them")
    elif len({s["name"] for s in states}) < len(states): errs.append("any_of: two end states have one name")
    if "attribution" in c and not (isinstance(a, dict) and a.get("method") in METHODS and isinstance(a.get("checks"), list) and a["checks"] and all(isinstance(x, dict) for x in a["checks"])
                              and not set(a) - {"method", "checks", "assumes"} and isinstance(a.get("assumes", ""), str)):
        errs.append(f"attribution takes a method ({', '.join(METHODS)}), the checks that show it, and assumes (text)")
    return errs


def validate(c):
    """Return a list of problems; empty means valid. Rejected at registration, never at runtime."""
    if not isinstance(c, dict): return ["a contract is a JSON object"]
    errs = [f"missing field: {f}" for f in REQUIRED if f not in c and not (f == "postconditions" and c.get("any_of"))]
    if errs: return errs
    for f in ("id", "version", "owner", "target_system", "subject_ref", "subject_present"):
        if f in c and not isinstance(c[f], str) and not (f in ("version", "owner") and type(c[f]) in (int, float)): return [f"{f} must be text"]
    if not isinstance(c["scope"], (list, tuple)) or not all(isinstance(p, str) for p in c["scope"]): return ["scope must list the fields that may be read"]
    try: names = [n for _, n, _, _ in string.Formatter().parse(c["subject_ref"]) if n is not None]
    except ValueError as e: return [f"subject_ref: {e}"]
    if any(not n or n.isdecimal() or set(n) & set(".[") for n in names): return ["subject_ref: each {name} must be a claim field"]
    errs = _shape(c)
    if errs: return errs
    if not c.get("postconditions") and not c.get("any_of"): errs.append("postconditions must not be empty (or name the valid end states in any_of)")
    if c["required_level"] not in LEVELS: errs.append(f"required_level must be one of {LEVELS}")
    if not isinstance(c["max_attempts"], int) or c["max_attempts"] < 1: errs.append("max_attempts must be an int >= 1")
    if not isinstance(c["settle_window_s"], (int, float)) or not 0 <= c["settle_window_s"] <= TEN_YEARS: errs.append("settle_window_s must be >= 0, and no more than ten years")
    if "stable_for_s" in c and not (_number(c["stable_for_s"]) and 0 < c["stable_for_s"] <= TEN_YEARS): errs.append("stable_for_s must be a number of seconds above 0, at most ten years")
    if c["required_level"] == "L4" and "stable_for_s" not in c: errs.append("required_level L4 needs stable_for_s: that an effect lasts is seen only by reading again later (verify recheck)")
    scope = set(c["scope"])
    for where, chk in checks(c):
        if not all(isinstance(chk.get(k), (str, type(None))) for k in ("op", "path")): errs.append(f"{where}: op and path must be text"); continue
        if chk.get("op") not in OPS: errs.append(f"{where}: unknown op {chk.get('op')!r}")
        elif "value" not in chk and chk["op"] not in ("exists", "absent"): errs.append(f"{where}: value is missing")
        elif _value(chk["op"], chk.get("value")): errs.append(f"{where}: {_value(chk['op'], chk['value'])}")
        if chk.get("path") not in scope: errs.append(f"{where}: path {chk.get('path')!r} not in scope")
        errs += [f"{where}: unknown field {k!r}" for k in chk if k not in CHECK_KEYS]
        if chk.get("target") == "durable_effect": errs.append(f"{where}: durable_effect is scored from re-checks, with stable_for_s: one readback cannot see that an effect lasts")
        elif "target" in chk and where.startswith(("any_of", "attribution")): errs.append(f"{where}: a target cannot be scored here: which of several end states was meant, or who did it, is not right or wrong")
        elif "target" in chk and chk["target"] not in TARGETS: errs.append(f"{where}: target must be one of {', '.join(TARGETS)}")
    a = c.get("attribution")
    if a and a["method"] == "causal" and not any(isinstance(x.get("value"), str) and x["value"].startswith("{") and x.get("op") == "eq" for x in a["checks"]):
        errs.append("attribution causal needs a check that the record carries the action's own mark, such as {\"path\": \"refund.request_id\", \"op\": \"eq\", \"value\": \"{request_id}\"}")
    if a and a["method"] != "causal" and not any(x.get("op") == "within" for x in a["checks"]):
        errs.append(f"attribution {a['method']} needs a check with op within: how long after the action it still counts")
    hidden = c.get("pii_fields", [])
    if not isinstance(hidden, list) or not set(map(str, hidden)) <= set(map(str, scope)): errs.append("pii_fields must list fields that are in scope")
    sp = c.get("subject_present")
    if sp and sp not in scope: errs.append(f"subject_present {sp!r} not in scope")
    if c["target_system"] in ("rest", "sql"):
        errs += (rest if c["target_system"] == "rest" else sql).problems(c)
        if not sp: errs.append("subject_present is required: the field that is there when the record is")
    return errs


class BadContract(ValueError): pass

def read(path):
    try:
        with open(path, encoding="utf-8-sig") as f: return json.load(f)
    except (ValueError, RecursionError) as e: raise BadContract(f"{path}: not JSON ({e})")


def load(path):
    c = read(path); errs = validate(c)
    if errs: raise BadContract(f"{path}: invalid contract:\n  " + "\n  ".join(errs))
    return c
