"""Root-side read-only firewall report for one TCP/UDP port (requirement 19).

Run by the broker as `/usr/bin/python3 -I -c FIREWALL_PROGRAM <port> <protocol>` only after
OS authorization. It reads the nftables ruleset (which also holds ufw and iptables-nft rules on
Ubuntu 24.04), `ufw status` and ufw's application profiles, changes nothing, and prints one
bounded JSON report: base-chain policies, rules that name the port, matching ufw lines, a
decision per IP version and a plain verdict.

The decision is for a NEW INBOUND connection to the port FROM ANOTHER MACHINE (audit RA-7,
11 Dec 2026: rules were counted from every chain without hook, policy or order). Every base
chain on the prerouting and input hooks is walked in rule order, following jumps; each rule is
"always applies", "never applies" (other protocol or port, loopback only, established-only) or
"cannot tell" (source address, interface, rate limit, iptables extension, anything unknown).
A chain yields the set of outcomes that are possible; the port is "accept" only when every
chain can only accept, "block" when some chain can only drop, and "undecided" otherwise. ufw's
own list (first match wins, then the default incoming policy) stands in for the ufw chains.
The report never turns a rule it does not understand into a decision.
"""

FIREWALL_PROGRAM = r'''
import configparser, glob, json, re, subprocess, sys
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

ACCEPT, BLOCK, FALL = "accept", "block", "fall"
NUMBER = {"tcp": 6, "udp": 17}
TRANSPORTS = ("tcp", "udp", "udplite", "sctp", "dccp", "icmp", "icmpv6", "igmp", "esp", "ah", "comp")

def any_of(values):
    values = list(values)
    return True if True in values else (None if None in values else False)

def port_test(right):
    """True/False when the value certainly does/does not include the port; None when unreadable (a named set)."""
    if type(right) is int: return right == port
    if isinstance(right, dict) and isinstance(right.get("set"), list): return any_of(port_test(v) for v in right["set"])
    if isinstance(right, dict) and isinstance(right.get("range"), list) and len(right["range"]) == 2 and all(type(v) is int for v in right["range"]):
        return right["range"][0] <= port <= right["range"][1]
    return None

def proto_test(right):
    if isinstance(right, str): return right == protocol if not right.startswith("@") else None
    if type(right) is int: return right == NUMBER[protocol]
    if isinstance(right, dict) and isinstance(right.get("set"), list): return any_of(proto_test(v) for v in right["set"])
    return None

def holds(expr, version):
    """One match of a rule against a new inbound connection to the port from another machine."""
    match = expr.get("match")
    if not isinstance(match, dict) or not isinstance(match.get("left"), dict) or match.get("op") not in ("==", "!=", "in"): return None
    left, right, result = match["left"], match.get("right"), None
    payload, meta, ct = left.get("payload"), left.get("meta"), left.get("ct")
    if isinstance(payload, dict):
        layer, field = payload.get("protocol"), payload.get("field")
        if layer in TRANSPORTS and layer != protocol: return False      # a match on another transport header never holds
        if layer == "ip" and version == 6 or layer == "ip6" and version == 4: return False
        if field == "dport" and layer in (protocol, "th"): result = port_test(right)
        elif (layer, field) in (("ip", "protocol"), ("ip6", "nexthdr")): result = proto_test(right)
    elif isinstance(meta, dict):
        key = meta.get("key")
        if key == "l4proto": result = proto_test(right)
        elif key == "nfproto" and right in ("ipv4", "ipv6"): result = right == "ipv%d" % version
        elif key in ("iifname", "iif") and right == "lo": result = False     # another machine never arrives on loopback
    elif isinstance(ct, dict) and ct.get("key") == "state":
        states = [right] if isinstance(right, str) else right.get("set") if isinstance(right, dict) else right
        if isinstance(states, list) and states and all(isinstance(s, str) for s in states): result = "new" in states
    if result is None: return None
    return (not result) if match["op"] == "!=" else result

QUIET = ("counter", "log", "comment", "mangle")                     # statements that never end a rule or change tracking
QUIET_TARGETS = ("LOG", "NFLOG", "MARK", "CONNMARK", "TCPMSS")

def classify(rule, version):
    """(applies, action, target): applies is True, False or None (cannot tell)."""
    applies, action, target, unknown = True, None, None, False
    exprs = rule.get("expr")
    if not isinstance(exprs, list): return None, "unknown", None
    for expr in exprs:
        if not isinstance(expr, dict) or len(expr) != 1: unknown = True; continue
        name, body = next(iter(expr.items()))
        if name == "match":
            value = holds(expr, version)
            if value is False: return False, None, None
            if value is None: applies = None
        elif name in ("accept", "drop", "reject"): action = ACCEPT if name == "accept" else BLOCK
        elif name == "return": action = "return"
        elif name in ("jump", "goto") and isinstance(body, dict) and isinstance(body.get("target"), str): action, target = name, body["target"]
        elif name == "continue" or name in QUIET: pass
        elif name == "xt" and isinstance(body, dict) and body.get("type") == "match": applies = None
        elif name == "xt" and isinstance(body, dict) and body.get("type") == "target" and body.get("name") in QUIET_TARGETS: pass
        elif name == "xt" and isinstance(body, dict) and body.get("type") == "target" and body.get("name") == "REJECT": action = BLOCK
        elif name in ("limit", "quota"): applies = None
        else: unknown = True                                        # dnat, redirect, queue, vmap, tproxy, anything newer
    if unknown: return None, "unknown", None
    return applies, action, target

class Walk:
    """ufw is None, or the outcomes ufw's own list allows (FALL: no listed rule certainly matched)."""
    def __init__(self, rules, version, ufw):
        self.rules, self.version, self.ufw, self.steps = rules, version, ufw, 0
        self.notes, self.why, self.ufw_seen, self.unknown = [], [], False, False
    def note(self, rule, text):
        entry = "%s %s chain %s rule handle %s %s" % (rule.get("family"), rule.get("table"), rule.get("chain"), rule.get("handle"), text)
        if entry not in self.notes and len(self.notes) < 8: self.notes.append(entry)
    def chain(self, key, stack=()):
        """Possible outcomes of one chain; FALL means it can end without a verdict."""
        if key in stack or len(stack) > 16: return {ACCEPT, BLOCK}
        out = set()
        for rule in self.rules.get(key, ()):
            self.steps += 1
            if self.steps > 20000: return {ACCEPT, BLOCK}
            applies, action, target = classify(rule, self.version)
            if applies is False or action is None: continue
            if action == "unknown":
                self.note(rule, "has a statement this report does not understand")
                self.unknown = True; out |= {ACCEPT, BLOCK}; continue
            if action in ("jump", "goto") and self.ufw is not None and target.startswith("ufw"):
                self.ufw_seen, action, result = True, "jump", set(self.ufw)      # ufw's own list answers for its chains
            elif action in (ACCEPT, BLOCK): result = {action}
            elif action == "return": result = {FALL}
            else:
                result = set(self.chain((key[0], key[1], target), stack + (key,)))
                if (key[0], key[1], target) in stack + (key,): self.note(rule, "is part of a jump loop")
            if applies is None and result - {FALL}:
                self.note(rule, "depends on a condition this report cannot evaluate (source, interface, rate or extension)")
            if applies is True and action in (ACCEPT, BLOCK):
                self.why.append((action, "%s by %s %s chain %s rule handle %s" % ("accepted" if action == ACCEPT else "dropped or rejected",
                                 rule.get("family"), rule.get("table"), rule.get("chain"), rule.get("handle"))))
            if action == "jump":
                out |= result - {FALL}
                if applies is True and FALL not in result: return out
            else:
                out |= result
                if applies is True: return out
        out.add(FALL)
        return out

def to_test(to, profiles):
    """Does a ufw `To` column cover the port? True, False or None (cannot tell)."""
    if re.fullmatch(r"Anywhere(/(tcp|udp))?", to): return "/" not in to or to.endswith("/" + protocol)
    parts = to.split()
    spec = re.fullmatch(r"(\d+(?::\d+)?(?:,\d+(?::\d+)?)*)(?:/(tcp|udp))?", parts[-1]) if parts else None
    if spec:
        if spec.group(2) not in (None, protocol): return False
        ranges = [[int(n) for n in item.split(":")] for item in spec.group(1).split(",")]
        if not any(r[0] <= port <= r[-1] for r in ranges): return False
        return True if len(parts) == 1 else None                    # "192.0.2.5 22/tcp": only to that address
    if to in profiles: return any_of(to_test(item.strip(), {}) for item in profiles[to].split("|"))
    return None                                                     # address only, unknown profile or a newer form

def ufw_profiles():
    found = {}
    for name in sorted(glob.glob("/etc/ufw/applications.d/*"))[:64]:
        try:
            with open(name, encoding="utf-8", errors="replace") as stream: text = stream.read(65536)
            parser = configparser.RawConfigParser(strict=False); parser.read_string(text)
            for section in parser.sections():
                if parser.has_option(section, "ports"): found[section] = parser.get(section, "ports")[:512]
        except (OSError, configparser.Error, UnicodeError):
            continue
    return found

UFW_RULE = re.compile(r"^(?P<to>.+?)\s+(?P<action>ALLOW|DENY|REJECT|LIMIT)(?:\s+(?P<dir>IN|OUT|FWD))?\s+(?P<source>.+?)\s*(?:#.*)?$")
UFW_BUILT_IN = {4: (68, 5353, 1900), 6: (546, 5353)}                # udp ports ufw's before-rules accept without listing

def ufw_layer(lines, version, profiles):
    """ufw's own list, first match wins: (outcomes with FALL when no listed rule certainly matched,
    outcomes of the default incoming policy, what decided, what could not be told)."""
    default = next((m.group(1) for line in lines[:16] for m in [re.match(r"Default:\s*(\w+) \(incoming\)", line.strip())] if m), None)
    after = {BLOCK} if default in ("deny", "reject") else {ACCEPT} if default == "allow" else {ACCEPT, BLOCK}
    out, why, notes = set(), [], []
    if default is None: notes.append("ufw's default incoming policy could not be read")
    for line in lines:
        m = UFW_RULE.match(line.strip())
        if not m or (m.group("dir") or "IN") != "IN": continue
        to, source = m.group("to").replace("(v6)", "").strip(), m.group("source").replace("(v6)", "").strip()
        v6_rule = "(v6)" in line or any(token.count(":") >= 2 for token in re.split(r"[\s,]+", to + " " + source))
        if v6_rule != (version == 6): continue
        scoped = re.search(r"\s+on\s+\S+$", to)
        applies = to_test(to[:scoped.start()] if scoped else to, profiles)
        if applies is False: continue
        if scoped or source != "Anywhere": applies = None
        action, shown = BLOCK if m.group("action") in ("DENY", "REJECT") else ACCEPT, " ".join(line.split())[:100]
        out.add(action)
        if applies is None:
            if len(notes) < 8: notes.append("ufw rule \"%s\" depends on a source, address, interface or profile this report cannot evaluate" % shown)
            continue
        why.append((action, "ufw rule \"%s\"%s" % (shown, " (rate limited)" if m.group("action") == "LIMIT" else "")))
        break
    else:
        out.add(FALL)
        if default: why += [(outcome, "ufw default: %s (incoming)" % default) for outcome in after]
        if protocol == "udp" and port in UFW_BUILT_IN[version] and ACCEPT not in out | after:
            out.add(ACCEPT); notes.append("ufw's built-in rules accept some DHCP, mDNS or UPnP traffic on this port")
    return out, after, why, notes

def decide(version, rules, bases, ufw_lines, profiles):
    """accept / block / undecided for one IP version, with the facts it rests on."""
    listed, after, why, notes = ufw_layer(ufw_lines, version, profiles) if ufw_lines is not None else (None, set(), [], [])
    walk = Walk(rules, version, listed)
    layers, managed, rewritten = [], False, False
    for base in bases:
        if base.get("family") not in (("ip", "inet") if version == 4 else ("ip6", "inet")) or base.get("hook") not in ("prerouting", "input"): continue
        key, walk.ufw_seen, walk.unknown = (base.get("family"), base.get("table"), base.get("name")), False, False
        out = walk.chain(key)
        # A prerouting statement this report cannot read (dnat, redirect, notrack) may send the
        # connection somewhere the input chains never see, so nothing below may decide.
        rewritten = rewritten or (base.get("hook") == "prerouting" and walk.unknown)
        if FALL in out:
            out.discard(FALL)
            if walk.ufw_seen: out |= after                          # ufw's default policy ends its own chains
            else:
                policy = BLOCK if base.get("policy") == "drop" else ACCEPT
                out.add(policy); walk.why.append((policy, "policy %s of %s %s chain %s" % ((base.get("policy") or "accept",) + key)))
        managed = managed or walk.ufw_seen
        layers.append(out)
    if listed is not None and not managed:                          # ufw is active but its chains are not in the nft listing
        layers.append((listed - {FALL}) | (after if FALL in listed else set()))
    if rewritten: result = "undecided"
    elif any(layer == {BLOCK} for layer in layers): result = BLOCK
    elif all(layer == {ACCEPT} for layer in layers): result = ACCEPT
    else: result = "undecided"
    if result == "undecided": return result, (notes + walk.notes) or ["the rules allow both outcomes"]
    basis = [text for outcome, text in why + walk.why if outcome == result]
    return result, basis or ["no nftables chain on the prerouting or input hook filters IPv%d" % version]

VERDICTS = ("accept", "drop", "reject", "jump", "goto", "return", "queue")
report = {"port": port, "protocol": protocol, "backends": [], "chains": [], "rules": [], "ufw": [], "verdict": "",
          "decision": "undecided", "ipv4": "undecided", "ipv6": "undecided", "basis": [],
          "scope": "a new inbound connection from another machine; whether a service listens on the port is not checked"}
rules, bases, readable, ufw_lines = {}, [], True, None
text = run(["/usr/sbin/nft", "-j", "list", "ruleset"])
if text is not None:
    report["backends"].append("nftables")
    try:
        items = json.loads(text).get("nftables", [])
        for item in items:
            chain = item.get("chain")
            if chain and chain.get("hook"): bases.append(chain)
            if chain and chain.get("hook") in ("input", "forward", "output", "prerouting") and len(report["chains"]) < 16:
                report["chains"].append({k: chain.get(k) for k in ("family", "table", "name", "hook", "policy")})
        for item in items:
            rule = item.get("rule")
            if not rule: continue
            rules.setdefault((rule.get("family"), rule.get("table"), rule.get("chain")), []).append(rule)
            matched, verdict = False, None
            for expr in rule.get("expr", []) if isinstance(rule.get("expr"), list) else []:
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
    except Exception:
        readable = False                                            # a ruleset this program cannot parse is never guessed at
ufw = run(["/usr/sbin/ufw", "status", "verbose"])
if ufw is not None:
    report["backends"].append("ufw")
    pattern = re.compile(r"(^|[\s,:])" + str(port) + r"(/" + protocol + r")?(\s|,|$)")
    lines = ufw.splitlines()[:2048]
    report["ufw"] = [line.strip()[:120] for line in lines[:4] if line.strip()][:4]
    report["ufw"] += [line.strip()[:120] for line in lines[4:] if pattern.search(line)][:8]
    if any(line.strip().lower() == "status: active" for line in lines[:4]): ufw_lines = lines
if not report["backends"]:
    print(json.dumps({"error": "neither nft nor ufw could be read"})); sys.exit(3)
profiles = ufw_profiles() if ufw_lines is not None else {}
for version in (4, 6):
    try:
        if not readable: raise ValueError("unreadable ruleset")
        if text is None and ufw_lines is None: result, basis = "undecided", ["nftables rules could not be read and ufw is not active"]
        else: result, basis = decide(version, rules, bases, ufw_lines, profiles)
    except Exception:
        result, basis = "undecided", ["the nftables ruleset has a structure this report does not understand"]
    if text is None and ufw_lines is not None: basis.insert(0, "nftables rules could not be read; this rests on ufw's own list alone")
    report["ipv%d" % version] = result
    report["basis"] += ["IPv%d: %s" % (version, entry[:160]) for entry in basis[:3]]
WORDS = {ACCEPT: "accepted", BLOCK: "blocked", "undecided": "cannot decide"}
v4, v6, subject = report["ipv4"], report["ipv6"], "inbound %s port %d" % (protocol, port)
if v4 == v6 and v4 != "undecided":
    report["decision"], report["verdict"] = v4, "%s is %s by the firewall rules for IPv4 and IPv6" % (subject, WORDS[v4])
elif v4 == v6:
    report["verdict"] = "cannot decide whether %s is open: %s" % (subject, (report["basis"] or ["the rules depend on conditions outside this report"])[0])
else:
    report["decision"] = "mixed" if "undecided" not in (v4, v6) else "undecided"
    report["verdict"] = "%s: IPv4 %s, IPv6 %s" % (subject, WORDS[v4], WORDS[v6])
    if report["decision"] == "undecided":
        report["verdict"] = "cannot decide whether %s is open for every caller: IPv4 %s, IPv6 %s" % (subject, WORDS[v4], WORDS[v6])
print(json.dumps(report, sort_keys=True))     # lists are capped above, so this stays under 8 KiB
'''
