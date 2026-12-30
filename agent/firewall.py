import argparse
import os
import socket
import subprocess
import sys
import time
import urllib.error
from ipaddress import ip_address
from urllib.parse import urlsplit

from agent.common import request


def nft_script(ips):
    lines = ["table inet homesoc", "delete table inet homesoc"]
    if ips:
        lines.append("table inet homesoc {")
        lines.append("chain input { type filter hook input priority -10; policy accept;")
        for ip in ips:
            family = "ip6" if ip.version == 6 else "ip"
            lines.append(f"{family} saddr {ip} drop")
        lines += ["}", "}"]
    return "\n".join(lines) + "\n"


def block_linux(ips):
    subprocess.run(["nft", "-f", "-"], input=nft_script(ips), text=True, check=True)


def block_windows(ips):
    netsh = ["netsh", "advfirewall", "firewall"]
    # fails when there is no old rule, that's fine
    subprocess.run([*netsh, "delete", "rule", "name=HomeSOC"], stdout=subprocess.DEVNULL)
    if ips:
        remote = "remoteip=" + ",".join(str(ip) for ip in ips)
        rule = ["add", "rule", "name=HomeSOC", "dir=in", "action=block", remote]
        subprocess.run([*netsh, *rule], check=True, stdout=subprocess.DEVNULL)


def sync(url, key, current, apply, server_ip):
    wanted = request(url + "/api/blocks", key)["ips"]
    if wanted == current:
        return current

    ips = []
    for ip in map(ip_address, wanted):
        if str(ip) == server_ip:
            print("not blocking", ip, "because it is the server")
        else:
            ips.append(ip)
    apply(ips)
    request(url + "/api/blocks", key, {"ips": [str(ip) for ip in ips]})
    print("blocked now:", ", ".join(map(str, ips)) or "nothing")
    return wanted


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", required=True)
    args = parser.parse_args()
    key = os.environ.get("HOMESOC_KEY")
    if not key:
        raise SystemExit("set HOMESOC_KEY first")

    server_ip = socket.gethostbyname(urlsplit(args.url).hostname)
    apply = block_windows if sys.platform == "win32" else block_linux
    current = None
    print("waiting for blocks")
    while True:
        try:
            current = sync(args.url, key, current, apply, server_ip)
        except urllib.error.HTTPError as e:
            if e.code == 401:
                raise SystemExit("server says the key is wrong") from None
            print("server error", e.code)
        except subprocess.CalledProcessError:
            print("firewall command failed, run as root or administrator")
        except OSError as e:
            print("will retry:", e)
        time.sleep(5)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("stopped")