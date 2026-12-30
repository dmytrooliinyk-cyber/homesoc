import os
import secrets
import subprocess

USER = "homesoc-demo"
NAMES = ["admin", "test", "oracle", "git", "backup", "ubuntu"]


def ssh(source, user, password):
    options = ["StrictHostKeyChecking=no", "UserKnownHostsFile=/dev/null"]
    options += ["PubkeyAuthentication=no", "NumberOfPasswordPrompts=1"]
    cmd = ["sshpass", "-e", "ssh", "-b", source]
    for option in options:
        cmd += ["-o", option]
    cmd += [f"{user}@127.0.0.1", "true"]
    env = {**os.environ, "SSHPASS": password}
    return subprocess.run(cmd, env=env, capture_output=True).returncode == 0


def main():
    if os.geteuid() != 0:
        raise SystemExit("run it as root, it creates a temporary user")

    password = secrets.token_urlsafe(12)
    subprocess.run(["useradd", USER], check=True)
    try:
        subprocess.run(["chpasswd"], input=f"{USER}:{password}", text=True, check=True)

        print("1. brute force from 127.0.0.66")
        for i in range(10):
            ssh("127.0.0.66", USER, f"wrong{i}")

        print("2. user enumeration from 127.0.0.67")
        for name in NAMES:
            ssh("127.0.0.67", name, "123456")

        print("3. brute force that finds the password, from 127.0.0.68")
        for i in range(10):
            ssh("127.0.0.68", USER, f"wrong{i}")
        if not ssh("127.0.0.68", USER, password):
            print("   login did not work, is 127.0.0.68 blocked?")

        print("4. reading /etc/shadow with sudo")
        subprocess.run(["sudo", "cat", "/etc/shadow"], stdout=subprocess.DEVNULL, check=True)
    finally:
        # systemd may keep a process of this user for a few seconds after ssh
        subprocess.run(["userdel", "--force", USER], check=True)
    print("done, there should be 4 new alerts")


if __name__ == "__main__":
    main()