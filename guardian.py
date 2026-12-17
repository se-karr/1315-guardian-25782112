import yaml
import csv
import time
import os
import subprocess
from datetime import datetime
from netmiko import ConnectHandler
from concurrent.futures import ThreadPoolExecutor

PLAYBOOK = "deploy_golden.yaml"

with open("desired_state.yaml") as f:
    policy = yaml.safe_load(f)

with open("inventory.yaml") as f:
    inventory = yaml.safe_load(f)

xyz = policy["npm_xyz"]
poll_interval = policy["guardian"]["poll_interval"]
max_heal_attempts = policy["guardian"]["max_heal_attempts"]

csv_file = f"monitoring_log_{xyz}.csv"
report_file = f"incident_report_{xyz}.md"

devices = []
login = inventory["all"]["vars"]

for role, group in inventory["all"]["children"].items():
    for name, host in group["hosts"].items():
        devices.append({
            "name": name,
            "role": role,
            "netmiko": {
                "device_type": "cisco_ios",
                "host": host["ansible_host"],
                "username": login["ansible_user"],
                "password": login["ansible_password"]
            }
        })


def result(code, item, expected, actual, compliant):
    return {
        "code": code,
        "item": item,
        "expected": expected,
        "actual": actual,
        "status": "COMPLIANT" if compliant else "DRIFT"
    }


def check_hostname(conn, name):
    expected = f"{name}-{xyz}"
    actual = conn.find_prompt().strip().rstrip("#>")

    return result(
        "GS-01", "hostname",
        expected, actual, actual == expected
    )


def check_syslog(conn):
    expected = f"logging host {policy['syslog_server']}"
    output = conn.send_command(
        "show running-config | include logging host"
    )

    found = any(
        line.split()[:3] == expected.split()
        for line in output.splitlines()
    )

    actual = "present" if found else "missing"

    return result(
        "GS-02", "syslog",
        expected, actual, found
    )


def check_loopback(conn):
    lb = policy["router_policy"]["loopback"]
    name = lb["name"]

    expected = (
        f"up, {lb['ip']} {lb['mask']}, "
        f"{lb['description']}"
    )

    config = conn.send_command(
        f"show running-config interface {name}"
    )

    brief = conn.send_command(
        "show ip interface brief"
    )

    lines = [line.strip() for line in config.splitlines()]

    interface = next(
        (line.split() for line in brief.splitlines()
         if line.split() and line.split()[0] == name),
        None
    )

    if interface is None:
        actual = "missing"
        compliant = False

    elif "shutdown" in lines:
        actual = "shutdown"
        compliant = False

    else:
        errors = []

        if interface[-2:] != ["up", "up"]:
            errors.append("interface not up/up")

        if f"ip address {lb['ip']} {lb['mask']}" not in lines:
            errors.append("IP address mismatch")

        if f"description {lb['description']}" not in lines:
            errors.append("description mismatch")

        compliant = not errors
        actual = "OK" if compliant else ", ".join(errors)

    return result(
        "GS-03", name,
        expected, actual, compliant
    )


def check_vlan(conn):
    vlan = policy["switch_policy"]["critical_vlan"]
    vlan_id = str(vlan["id"])
    expected = vlan["name"]

    output = conn.send_command("show vlan brief")
    actual = "missing"

    for line in output.splitlines():
        parts = line.split()

        if len(parts) >= 2 and parts[0] == vlan_id:
            actual = parts[1]
            break

    return result(
        "GS-04", f"VLAN {vlan_id}",
        expected, actual, actual == expected
    )


def poll_device(device):
    name = device["name"]

    try:
        with ConnectHandler(**device["netmiko"]) as conn:
            checks = [
                check_hostname(conn, name),
                check_syslog(conn)
            ]

            if device["role"] == "routers":
                checks.append(check_loopback(conn))
            else:
                checks.append(check_vlan(conn))

        return name, checks

    except Exception as e:
        return name, [{
            "code": "-",
            "item": "SSH connection/check",
            "expected": "reachable",
            "actual": str(e),
            "status": "UNREACHABLE"
        }]


def poll_all():
    with ThreadPoolExecutor(max_workers=7) as pool:
        return list(pool.map(poll_device, devices))


def run_ansible(hosts):
    command = [
        "ansible-playbook",
        "-i", "inventory.yaml",
        PLAYBOOK,
        "--limit", ",".join(hosts)
    ]

    try:
        p = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=300
        )

        if "PLAY RECAP" in p.stdout:
            recap = "PLAY RECAP" + p.stdout.split(
                "PLAY RECAP"
            )[-1]
        else:
            recap = p.stdout

        if p.stderr:
            recap += "\n" + p.stderr

        return p.returncode, recap

    except subprocess.TimeoutExpired:
        return -1, "Ansible timeout"

    except OSError as e:
        return -1, str(e)


def write_report(message):
    with open(report_file, "a") as f:
        f.write(message + "\n")


def main():
    fields = [
        "timestamp", "cycle", "device", "code",
        "item", "expected", "actual", "status", "action"
    ]

    new_file = (
        not os.path.exists(csv_file)
        or os.path.getsize(csv_file) == 0
    )

    incident_id = 0

    if os.path.exists(report_file):
        with open(report_file) as f:
            incident_id = sum(
                line.startswith("## Incident #")
                for line in f
            )

    incident_open = False
    attempts = 0
    start_time = 0
    escalated = False
    previous_drift = set()

    with open(csv_file, "a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)

        if new_file:
            writer.writeheader()

        cycle = 0
        names = ", ".join(d["name"] for d in devices)

        print(
            f"[GUARDIAN-{xyz}] monitoring "
            f"{names} every {poll_interval}s"
        )

        try:
            while True:
                cycle += 1

                timestamp = datetime.now().strftime(
                    "%Y-%m-%d %H:%M:%S"
                )

                print(f"\n[{timestamp}] === cycle {cycle} ===")

                start = time.monotonic()
                results = poll_all()
                elapsed = time.monotonic() - start

                drifted = []
                unreachable = []
                action = "NONE"
                recovered = set()

                for name, checks in results:
                    for check in checks:
                        status = check["status"]

                        if status == "COMPLIANT":
                            print(
                                f"[OK] {name} {check['code']} "
                                f"{check['item']}"
                            )

                        elif status == "DRIFT":
                            print(
                                f"[DRIFT] {name} {check['code']} "
                                f"{check['item']}: "
                                f"expected {check['expected']}, "
                                f"actual {check['actual']}"
                            )

                            drifted.append((name, check))

                        else:
                            print(
                                f"[UNREACHABLE] {name}: "
                                f"{check['actual']}"
                            )

                            unreachable.append(name)

                print(
                    f"polled {len(devices)} devices "
                    f"in {elapsed:.1f}s"
                )

                if drifted:
                    if not incident_open:
                        incident_id += 1
                        incident_open = True
                        attempts = 0
                        escalated = False
                        start_time = time.monotonic()
                        previous_drift = set()

                        write_report(
                            f"\n## Incident #{incident_id} "
                            f"- detected {timestamp}"
                        )

                        write_report(
                            "| Device | Code | Item | Expected | Actual |"
                        )

                        write_report(
                            "|---|---|---|---|---|"
                        )

                        for name, check in drifted:
                            write_report(
                                f"| {name} | {check['code']} | "
                                f"{check['item']} | "
                                f"{check['expected']} | "
                                f"{check['actual']} |"
                            )

                    for name, check in drifted:
                        previous_drift.add(
                            (name, check["code"])
                        )

                    hosts = sorted({
                        name for name, check in drifted
                        if name not in unreachable
                    })

                    if hosts and attempts < max_heal_attempts:
                        attempts += 1
                        action = "TRIGGER_ANSIBLE"

                        command = (
                            f"ansible-playbook -i inventory.yaml "
                            f"{PLAYBOOK} --limit {','.join(hosts)}"
                        )

                        print(
                            f"[AUTO-HEAL] attempt "
                            f"{attempts}/{max_heal_attempts}: "
                            f"{command}"
                        )

                        exit_code, recap = run_ansible(hosts)

                        print(recap)
                        print(f"Exit code: {exit_code}")

                        write_report(
                            f"\n### Remediation attempt {attempts}"
                        )

                        write_report(f"`{command}`")
                        write_report(f"Exit code: {exit_code}")
                        write_report("```")
                        write_report(recap)
                        write_report("```")

                    elif attempts >= max_heal_attempts:
                        action = "ESCALATE_HUMAN"

                        print(
                            "[ESCALATE] auto-heal limit reached, "
                            "waiting for a human"
                        )

                        if not escalated:
                            write_report(
                                f"\n### Escalation ({timestamp})"
                            )

                            write_report(
                                f"Still drifting after "
                                f"{attempts} remediation attempts."
                            )

                            escalated = True

                elif incident_open and not unreachable:
                    recover_time = time.monotonic() - start_time
                    recovered = previous_drift.copy()

                    print(
                        f"[RECOVERED] incident #{incident_id} closed, "
                        f"time to recover {recover_time:.1f}s"
                    )

                    write_report(
                        f"\n### Verified recovered ({timestamp})"
                    )

                    write_report(
                        f"Time to recover: {recover_time:.1f} s "
                        f"after {attempts} attempt(s)."
                    )

                    incident_open = False
                    attempts = 0
                    escalated = False
                    previous_drift.clear()

                for name, checks in results:
                    for check in checks:
                        row_action = "NONE"

                        if check["status"] == "DRIFT":
                            row_action = action

                        elif (
                            check["status"] == "COMPLIANT"
                            and (name, check["code"]) in recovered
                        ):
                            row_action = "VERIFIED_RECOVERED"

                        writer.writerow({
                            "timestamp": timestamp,
                            "cycle": cycle,
                            "device": name,
                            **check,
                            "action": row_action
                        })

                f.flush()
                time.sleep(poll_interval)

        except KeyboardInterrupt:
            print("\nGuardian stopped.")


if __name__ == "__main__":
    main()
