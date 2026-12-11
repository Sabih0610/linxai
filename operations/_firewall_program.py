"""Root-side read-only firewall report for one TCP/UDP port (requirement 19).

Run by the broker as `/usr/bin/python3 -I -c FIREWALL_PROGRAM <port> <protocol>` only after
OS authorization. It reads the nftables ruleset (which also holds ufw and iptables-nft rules on
Ubuntu 24.04) and `ufw status`, changes nothing, and prints one bounded JSON report: base-chain
policies, rules that name the port, matching ufw lines and a plain verdict.
"""

FIREWALL_PROGRAM = r'''
import json, re, subprocess, sys
port, protocol = int(sys.argv[1]), sys.argv[2]
if not 1 <= port <= 65535 or protocol not in ("tcp", "udp"): sys.exit(2)

def run(argv):
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=10, shell=False, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"})
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout[:4194304] if r.returncode == 0 else None

def names_port(right):
    if isinstance(right, int): return right == port
    if isinstance(right, dict):
        if "set" in right: return any(names_port(v) for v in right["set"])
        if "range" in right and len(right["range"]) == 2 and all(isinstance(v, int) for v in right["range"]):
            return right["range"][0] <= port <= right["range"][1]
    if isinstance(right, list): return any(names_port(v) for v in right)
    return False

VERDICTS = ("accept", "drop", "reject", "jump", "goto", "return", "queue")
report = {"port": port, "protocol": protocol, "backends": [], "chains": [], "rules": [], "ufw": [], "verdict": ""}
text = run(["/usr/sbin/nft", "-j", "list", "ruleset"])
if text is not None:
    report["backends"].append("nftables")
    items = json.loads(text).get("nftables", [])
    for item in items:
        chain = item.get("chain")
        if chain and chain.get("hook") in ("input", "forward", "output", "prerouting") and len(report["chains"]) < 16:
            report["chains"].append({k: chain.get(k) for k in ("family", "table", "name", "hook", "policy")})
    for item in items:
        rule = item.get("rule")
        if not rule: continue
        matched, verdict = False, None
        for expr in rule.get("expr", []):
            match = expr.get("match") if isinstance(expr, dict) else None
            if match:
                left = (match.get("left") or {}).get("payload") or {}
                if left.get("field") == "dport" and left.get("protocol") in (protocol, "th") and match.get("op") in ("==", "in") and names_port(match.get("right")):
                    matched = True
            for name in VERDICTS:
                if isinstance(expr, dict) and name in expr:
                    verdict = name + (" " + str((expr[name] or {}).get("target")) if name in ("jump", "goto") and isinstance(expr[name], dict) else "")
        if matched and len(report["rules"]) < 16:
            report["rules"].append({"family": rule.get("family"), "table": rule.get("table"), "chain": rule.get("chain"),
                                    "handle": rule.get("handle"), "verdict": verdict or "continue"})
ufw = run(["/usr/sbin/ufw", "status", "verbose"])
if ufw is not None:
    report["backends"].append("ufw")
    pattern = re.compile(r"(^|[\s,:])" + str(port) + r"(/" + protocol + r")?(\s|,|$)")
    lines = ufw.splitlines()
    report["ufw"] = [line.strip()[:120] for line in lines[:4] if line.strip()][:4]
    report["ufw"] += [line.strip()[:120] for line in lines[4:2048] if pattern.search(line)][:8]
if not report["backends"]:
    print(json.dumps({"error": "neither nft nor ufw could be read"})); sys.exit(3)
blocking = [r for r in report["rules"] if r["verdict"].split()[0] in ("drop", "reject")]
allowing = [r for r in report["rules"] if r["verdict"] == "accept"]
input_drop = [c for c in report["chains"] if c.get("hook") == "input" and c.get("policy") == "drop"]
if blocking:
    report["verdict"] = f"{len(blocking)} rule(s) drop or reject {protocol} port {port}"
elif allowing:
    report["verdict"] = f"{len(allowing)} rule(s) accept {protocol} port {port}"
elif input_drop:
    report["verdict"] = f"no rule names port {port}; an input chain drops by default, so inbound {protocol} {port} is blocked"
else:
    report["verdict"] = f"no rule names port {port}; input chains accept by default"
print(json.dumps(report, sort_keys=True))     # lists are capped above, so this stays under 8 KiB
'''
