"""CloudGuard rules: each check looks for one common cloud security mistake."""
import json
import sys
from pathlib import Path

POINTS = {"HIGH": 15, "MEDIUM": 8, "LOW": 4}
CATEGORIES = ["Storage", "Identity", "Network", "Database", "Monitoring"]


def check(config):
    """Return a list of findings for one cloud configuration."""
    found = []

    def add(severity, category, resource, problem, fix):
        found.append({"severity": severity, "category": category,
                      "resource": str(resource), "problem": problem, "fix": fix})

    for b in config.get("storage", []):
        if b.get("public"):
            add("HIGH", "Storage", b["name"], "Storage is open to the public", "Turn off public access")
        if not b.get("encrypted"):
            add("MEDIUM", "Storage", b["name"], "Data is not encrypted", "Turn on encryption at rest")
        if not b.get("versioning"):
            add("LOW", "Storage", b["name"], "Versioning is off", "Turn on versioning to recover files")

    for u in config.get("users", []):
        if not u.get("mfa"):
            add("HIGH" if u.get("admin") else "MEDIUM", "Identity", u["name"],
                "Account has no MFA", "Enable multi-factor authentication")
        if "*" in u.get("permissions", []):
            add("HIGH", "Identity", u["name"], "User has every permission (*)",
                "Give only the permissions needed")
        if u.get("key_age_days", 0) > 90:
            add("MEDIUM", "Identity", u["name"], "Access key is older than 90 days", "Rotate the key")
        if u.get("last_login_days", 0) > 90:
            add("LOW", "Identity", u["name"], "Account unused for over 90 days", "Disable the account")

    for r in config.get("firewall", []):
        if r.get("source") == "0.0.0.0/0":
            port = r.get("port")
            if port in (22, 3389):
                add("HIGH", "Network", r["name"], f"Remote login port {port} is open to everyone",
                    "Allow only trusted IP addresses")
            elif port in (3306, 5432, 27017):
                add("HIGH", "Network", r["name"], f"Database port {port} is open to everyone",
                    "Allow only the application server")

    for d in config.get("databases", []):
        if d.get("public"):
            add("HIGH", "Database", d["name"], "Database has a public address", "Move it to a private network")
        if not d.get("encrypted"):
            add("MEDIUM", "Database", d["name"], "Database is not encrypted", "Turn on encryption")
        if not d.get("backups"):
            add("MEDIUM", "Database", d["name"], "Automatic backups are off", "Turn on daily backups")

    if not config.get("logging"):
        add("HIGH", "Monitoring", "account", "Activity logging is off", "Turn on audit logging")
    if not config.get("alerts"):
        add("LOW", "Monitoring", "account", "No security alerts", "Send alerts for risky actions")
    if config.get("min_password_length", 0) < 8:
        add("MEDIUM", "Identity", "account", "Passwords can be shorter than 8 characters",
            "Require at least 8 characters")

    order = list(POINTS)
    return sorted(found, key=lambda f: order.index(f["severity"]))


def score(found):
    return max(0, 100 - sum(POINTS[f["severity"]] for f in found))


def grade(value):
    return "A" if value >= 90 else "B" if value >= 75 else "C" if value >= 50 else "F"


if __name__ == "__main__":
    here = Path(__file__).parent
    source = Path(sys.argv[1]) if len(sys.argv) > 1 else here / "config.json"
    results = check(json.loads(source.read_text(encoding="utf-8")))
    for f in results:
        print(f"[{f['severity']}] {f['resource']}: {f['problem']} -> {f['fix']}")
    print(f"\nProblems: {len(results)}  Score: {score(results)}/100  Grade: {grade(score(results))}")
