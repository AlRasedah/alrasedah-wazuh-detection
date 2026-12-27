"""Replay the ERP test samples through a live manager's wazuh-logtest socket.

Run on the manager with the ERP files deployed:
    /var/ossec/framework/python/bin/python3 tests/logtest_replay.py tests [--soft] [TestClass ...]
"""
import json, socket, struct, sys, unittest
sys.path.insert(0, sys.argv[1])
import test_erp_detection as T

SOCK = "/var/ossec/queue/sockets/logtest"

def call(msg):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(SOCK)
    data = json.dumps(msg).encode()
    s.sendall(struct.pack("<I", len(data)) + data)
    size = struct.unpack("<I", s.recv(4))[0]
    buf = b""
    while len(buf) < size:
        buf += s.recv(size - len(buf))
    s.close()
    return json.loads(buf)

def flatten(d, p=""):
    out = {}
    for k, v in d.items():
        key = f"{p}.{k}" if p else k
        if isinstance(v, dict):
            out.update(flatten(v, key))
        elif isinstance(v, list):
            out[key] = json.dumps(v)
        else:
            out[key] = str(v)
    return out

LOG = []

class LogtestSim(T.WazuhSimulator):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.token = None

    def evaluate(self, line):
        params = {"event": line, "log_format": "syslog", "location": "erp-test"}
        if self.token:
            params["token"] = self.token
        r = call({"version": 1, "origin": {"name": "bridge", "module": "bridge"}, "command": "log_processing", "parameters": params})
        if r.get("error"):
            raise RuntimeError(r)
        d = r["data"]
        self.token = d.get("token", self.token)
        out = d.get("output", {})
        dec = out.get("decoder", {})
        dname = dec.get("parent") or dec.get("name")
        fields = flatten(out.get("data", {}))
        rule = out.get("rule")
        rdict = None
        if rule:
            rid = int(rule["id"])
            rdict = {"id": rid, "level": int(rule["level"]), "groups": rule.get("groups", []),
                     "stock": not (119200 <= rid <= 119399), "description": rule.get("description")}
        LOG.append({"line": line, "decoder": dname, "rule": rdict and rdict["id"], "level": rdict and rdict["level"]})
        return dname, fields, rdict

T.WazuhSimulator = LogtestSim
MISMATCH = []
if "--soft" in sys.argv:
    sys.argv.remove("--soft")
    def soft(self, line, expected_decoder, expected_rule_id):
        dec, fields, rule = self.sim.evaluate(line)
        got = rule and rule["id"]
        if dec != expected_decoder or got != expected_rule_id:
            MISMATCH.append({"test": self.id().split(".")[-1], "line": line[:160], "want": [expected_decoder, expected_rule_id], "got": [dec, got]})
        return fields
    T.TestERPDecodersAndRules.assertRule = soft

if __name__ == "__main__":
    suite = unittest.TestSuite()
    loader = unittest.TestLoader()
    for name in sys.argv[2:] or ["TestERPDecodersAndRules"]:
        suite.addTests(loader.loadTestsFromName(name, T))
    res = unittest.TextTestRunner(verbosity=2).run(suite)
    print("events sent:", len(LOG))
    for m in MISMATCH:
        print("MISMATCH", json.dumps(m))
    print("mismatches:", len(MISMATCH))
    sys.exit(0 if res.wasSuccessful() else 1)
