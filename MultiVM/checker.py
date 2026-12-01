__version__ = "1.0.0"
import subprocess
import sys
import json
import datetime
import os
import smtplib

import ssl

from pathlib import Path
from audit import ubuntu_checklist
from audit import centos_checklist
from email.mime.text import MIMEText

# Report directory is relative to this script, not to the author's home dir.
REPORTS_DIR = Path(__file__).resolve().parent / "audit_reports"


def get_id_distro():
    """Read /etc/os-release manually to determine the Linux distribution ID.

    This replaces platform.freedesktop_os_release() to support older Python versions.
    """
    try:
        with open("/etc/os-release", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("ID="):
                    return line.split("=")[1].strip().strip('"').lower()
    except OSError:
        return "unknown"
    return "unknown"


def run_remote(vm, command):
    """Run a command inside a VM via vagrant ssh and return the CompletedProcess."""
    return subprocess.run(
        ["vagrant", "ssh", vm, "-c", command],
        capture_output=True,
        text=True,
    )


def run_or_fail(vm, command, failed_fixes, label):
    """Run a remediation command; record a failure when its exit code is non-zero."""
    result = run_remote(vm, command)
    if result.returncode != 0:
        reason = result.stderr.strip() or f"returncode {result.returncode}"
        failed_fixes.append(f"{label}: {reason}")
    return result


# Main routing switch using the CLI flag barrier
if "--inside-vm" in sys.argv:
    # --- THIS ROOM EXECUTES ONLY INSIDE THE VIRTUAL MACHINES ---
    distro = get_id_distro()

    if "ubuntu" in distro:
        results = ubuntu_checklist()

    elif "centos" in distro or "rhel" in distro:
        results = centos_checklist()
    else:
        results = f"Incorrect OS: Distribution '{distro}' is not supported."

    json_report = json.dumps(results, indent=2)
    print(json_report)

else:
    # --- THIS ROOM EXECUTES ONLY ON YOUR LIVE HOST COMPUTER ---
    print("Orchestrator started. Raising and auditing virtual infrastructure...")

    # 1. Fire up and audit the Ubuntu Web Server (web01)
    print("\n--- Auditing web01 (Ubuntu) ---")
    subprocess.run(["vagrant", "up", "web01"])
    web01_json = run_remote(
        "web01", "sudo python3 /vagrant/checker.py --inside-vm 2>/dev/null"
    )
    print(
        "STDOUT:",
        web01_json.stdout,
        "STDERR:",
        web01_json.stderr,
        "RETURNCODE:",
        web01_json.returncode,
    )
    web01_output = json.loads(web01_json.stdout)

    # 2. Fire up and audit the CentOS Database Server (db01)
    print("\n--- Auditing db01 (CentOS) ---")
    subprocess.run(["vagrant", "up", "db01"])
    db01_json = run_remote(
        "db01", "sudo python3 /vagrant/checker.py --inside-vm 2>/dev/null"
    )
    print(
        "STDOUT:",
        db01_json.stdout,
        "STDERR:",
        db01_json.stderr,
        "RETURNCODE:",
        db01_json.returncode,
    )
    db01_output = json.loads(db01_json.stdout)

    # 3. Creating nested dictionary with outputs from the VMs
    vm_output = {"web01": {"web01": web01_output}, "db01": {"db01": db01_output}}

    # Setting up --json flag and saving report.json on the local host
    if "--json" in sys.argv:
        now = datetime.datetime.now()
        timestamp = now.strftime("%b-%d-%Y")
        REPORTS_DIR.mkdir(exist_ok=True)
        report_filepath = REPORTS_DIR / f"{timestamp} audit_report.json"
        print(timestamp)

        with open(report_filepath, "w", encoding="utf-8") as report:
            json.dump(vm_output, report)
    else:
        print("Invalid output.")

    print("\nAll virtual environments audited successfully.")

    if "--notify" in sys.argv:
        from dotenv import load_dotenv

        env_file = Path(__file__).resolve().parent.parent / ".env"
        load_dotenv(env_file)
        json_report = json.dumps(vm_output, indent=2)

        subject = "Audit report"
        body = json_report
        sender = os.environ["EMAIL_FROM"]
        recipients = os.environ["EMAIL_TO"]
        password = os.environ["SMTP_PASSWORD"]

        def send_email(subject, body, sender, recipients, password):
            msg = MIMEText(body)
            msg["Subject"] = subject
            msg["From"] = sender
            msg["To"] = recipients
            # create_default_context() loads system CA certificates and
            # verifies the SMTP server certificate and hostname.
            context = ssl.create_default_context()
            with smtplib.SMTP_SSL(
                os.environ["SMTP_SERVER"],
                int(os.environ["SMTP_PORT"]),
                context=context,
            ) as smtp_server:
                smtp_server.login(sender, password)
                smtp_server.sendmail(sender, recipients, msg.as_string())
            print("Message sent!")

        send_email(subject, body, sender, recipients, password)

    if "--fix" in sys.argv:
        now = datetime.datetime.now()
        timestamp = now.strftime("%b-%d-%Y")
        report_path = REPORTS_DIR / f"{timestamp} audit_report.json"

        # Only remediate from a report generated today: an old report would
        # describe state that may have already changed.
        if not report_path.exists():
            print(
                f"ERROR: no report for today ({report_path}). "
                "Run with --json first to generate a fresh report."
            )
            sys.exit(1)

        with open(report_path, "r", encoding="utf-8") as read_content:
            results = json.load(read_content)

        failed_fixes = []
        # Unique backup suffix, so two fixes in one run do not overwrite
        # each other's .bak file.
        backup_suffix = now.strftime(".bak.%H%M%S")

        for key, value in results.items():
            for args, item in value.items():
                for x, y in item.items():
                    if not (isinstance(y, dict) and y["needs_fix"] is True):
                        continue
                    if x == "firewall":
                        if key == "web01":
                            run_or_fail(
                                key,
                                "sudo ufw allow 22/tcp && sudo ufw --force enable",
                                failed_fixes,
                                f"{key}/firewall",
                            )
                        elif key == "db01":
                            run_or_fail(
                                key,
                                "sudo systemctl enable --now firewalld",
                                failed_fixes,
                                f"{key}/firewall",
                            )
                    elif x == "fail2ban":
                        if key == "web01":
                            run_or_fail(
                                key,
                                "sudo DEBIAN_FRONTEND=noninteractive apt install fail2ban -y && sudo systemctl enable --now fail2ban",
                                failed_fixes,
                                f"{key}/fail2ban",
                            )
                        elif key == "db01":
                            run_or_fail(
                                key,
                                "sudo dnf install epel-release -y && sudo dnf install fail2ban -y && sudo systemctl enable --now fail2ban",
                                failed_fixes,
                                f"{key}/fail2ban",
                            )
                    elif x in ("sshd", "password"):
                        option = (
                            "PermitRootLogin"
                            if x == "sshd"
                            else "PasswordAuthentication"
                        )
                        # Chain: edit with unique backup -> validate config
                        # (sshd -t) -> only then reload the daemon.
                        run_or_fail(
                            key,
                            (
                                f"sudo sed -i{backup_suffix} -E "
                                f"'s/^#?{option}.*/{option} no/' /etc/ssh/sshd_config "
                                "&& sudo sshd -t && sudo systemctl reload sshd"
                            ),
                            failed_fixes,
                            f"{key}/{x}",
                        )
                    elif x == "restrict":
                        run_or_fail(
                            key,
                            "sudo chmod 600 /etc/shadow",
                            failed_fixes,
                            f"{key}/restrict",
                        )
                    elif x == "update":
                        if key == "web01":
                            run_or_fail(
                                key,
                                "sudo DEBIAN_FRONTEND=noninteractive apt update && sudo DEBIAN_FRONTEND=noninteractive apt upgrade -y",
                                failed_fixes,
                                f"{key}/update",
                            )
                        elif key == "db01":
                            run_or_fail(
                                key,
                                "sudo dnf upgrade -y",
                                failed_fixes,
                                f"{key}/update",
                            )

        if failed_fixes:
            print("\nSome fixes failed:")
            for failure in failed_fixes:
                print(f"  - {failure}")
            sys.exit(1)
        print("\nAll remediations applied successfully.")
