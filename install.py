#!/usr/bin/env python3
import argparse
import os
import shutil
import subprocess
import time
from pathlib import Path


BASE = Path("/opt/account-monitor")
CADDYFILE = Path("/etc/caddy/Caddyfile")


def run(args, check=True):
    print("+", " ".join(str(x) for x in args), flush=True)
    return subprocess.run(args, check=check, text=True)


def write_utf8_no_bom(path, text):
    path.write_text(text, encoding="utf-8")


def ensure_caddy_site(domain):
    if not domain:
        return
    text = CADDYFILE.read_text(encoding="utf-8-sig")
    site = f"""
{domain} {{
\tencode gzip
\treverse_proxy 127.0.0.1:18089
}}
""".lstrip("\n")
    if domain not in text:
        backup = CADDYFILE.with_name(f"Caddyfile.before-account-monitor-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}")
        shutil.copy2(CADDYFILE, backup)
        text = text.rstrip() + "\n\n" + site
    write_utf8_no_bom(CADDYFILE, text)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--domain", default=os.environ.get("ACCOUNT_MONITOR_DOMAIN", "monitor.sjiaa.cc.cd"))
    parser.add_argument("--sub2api-url", default=os.environ.get("ACCOUNT_MONITOR_SUB2API_URL", "http://127.0.0.1:8080"))
    parser.add_argument("--admin-email", default=os.environ.get("ACCOUNT_MONITOR_ADMIN_EMAIL", ""))
    parser.add_argument("--admin-password", default=os.environ.get("ACCOUNT_MONITOR_ADMIN_PASSWORD", ""))
    parser.add_argument("--admin-api-key", default=os.environ.get("ACCOUNT_MONITOR_ADMIN_API_KEY", ""))
    args = parser.parse_args()

    for rel in ("data", "logs"):
        (BASE / rel).mkdir(parents=True, exist_ok=True)
    os.chmod(BASE, 0o700)

    run([
        "/usr/bin/python3",
        str(BASE / "app.py"),
        "--init",
        "--set",
        f"sub2api_url={args.sub2api_url}",
        "--set",
        f"admin_email={args.admin_email}",
        "--set",
        f"admin_password={args.admin_password}",
        "--set",
        f"admin_api_key={args.admin_api_key}",
    ])

    shutil.copy2(BASE / "account-monitor.service", "/etc/systemd/system/account-monitor.service")
    ensure_caddy_site(args.domain)
    run(["/usr/bin/caddy", "validate", "--config", str(CADDYFILE)])

    run(["/usr/bin/systemctl", "daemon-reload"])
    run(["/usr/bin/systemctl", "enable", "--now", "account-monitor.service"])
    run(["/usr/bin/systemctl", "reload", "caddy"])
    run(["/usr/bin/systemctl", "is-active", "account-monitor.service"])
    run(["/usr/bin/systemctl", "is-active", "caddy"])

    print("")
    print("Account Monitor installed.")
    print(f"Panel: https://{args.domain}/login")
    print(f"Credentials: {BASE / 'panel-credentials.txt'}")


if __name__ == "__main__":
    main()
