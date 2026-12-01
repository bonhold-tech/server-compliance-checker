__version__ = "1.0.0"
import os
import subprocess
import datetime
import sys

import pwd
import grp
import stat as stat_module

from pathlib import Path

SSHD_FILEPATH = Path("/etc/ssh/sshd_config")
MISSING_FILE = "File not found."


def file_verify(filepath, expected_line, expected_value):
    """Open a file and check if a specific key line matches the expected value.

    Skips commented lines starting with '#'. Returns 'Pass' or 'Fail'.
    """
    with open(filepath, "r", encoding="utf-8") as permission:
        for line in permission:
            if expected_line.lower() in line.lower():
                if not line.strip().startswith("#"):
                    if expected_value.lower() in line.lower():
                        return "Pass"
                    else:
                        return "Fail"
        return "Fail"


def check_shadow(allowed_modes, allowed_groups):
    """Check /etc/shadow permissions and ownership.

    allowed_modes: set of acceptable permission triples, e.g. {0o600, 0o640}.
    allowed_groups: set of acceptable group names (differs between distros).
    Returns (needs_fix, comment, state) with None when undeterminable.
    """
    try:
        shadow_stat = os.stat("/etc/shadow")
    except FileNotFoundError as e:
        return True, f"Cannot access /etc/shadow: {e}", "Error"
    except PermissionError as e:
        return None, f"Cannot access /etc/shadow: {e}", "Unknown"

    # Extract only the permission bits (last 9 bits of st_mode),
    # so special bits (setuid/setgid/sticky) do not affect the result.
    mode = stat_module.S_IMODE(shadow_stat.st_mode)
    mode_str = format(mode, "03o")

    try:
        owner = pwd.getpwuid(shadow_stat.st_uid).pw_name
    except KeyError:
        owner = f"uid:{shadow_stat.st_uid}"

    try:
        group = grp.getgrgid(shadow_stat.st_gid).gr_name
    except KeyError:
        group = f"gid:{shadow_stat.st_gid}"

    if mode in allowed_modes and owner == "root" and group in allowed_groups:
        return (
            False,
            f"Restrictions correct ({mode_str}, {owner}:{group}).",
            "No further action required.",
        )
    return (
        True,
        (
            f"Incorrect restrictions: {mode_str} {owner}:{group}. "
            "Expected mode from "
            f"{sorted(format(m, '03o') for m in allowed_modes)}, owner root, "
            f"group in {sorted(allowed_groups)}."
        ),
        "Further action required.",
    )


def ubuntu_checklist():
    """Execute the full security compliance audit checklist tailored for Ubuntu systems."""
    ubuntu_results = {}

    # Read the effective sshd configuration once.
    # sshd -T applies Include files and the "first obtained value wins" rule,
    # so the result matches what the running server actually uses.
    sshd_options = {}
    sshd_error = None
    try:
        sshd_t = subprocess.run(["sshd", "-T"], capture_output=True, text=True)
        if sshd_t.returncode != 0 or not sshd_t.stdout.strip():
            sshd_error = sshd_t.stderr.strip() or "sshd -T returned no output."
        else:
            for line in sshd_t.stdout.splitlines():
                parts = line.split(maxsplit=1)
                if len(parts) == 2:
                    sshd_options[parts[0]] = parts[1].strip()
    except FileNotFoundError as e:
        sshd_error = f"sshd not found: {e}"

    # Report keys must match the --fix handlers in checker.py:
    # "sshd" -> PermitRootLogin, "password" -> PasswordAuthentication
    sshd_checks = {
        "sshd": ("permitrootlogin", "PermitRootLogin"),
        "password": ("passwordauthentication", "PasswordAuthentication"),
    }

    for report_key, (option, label) in sshd_checks.items():
        value = sshd_options.get(option)

        if sshd_error:
            needs_fix = None
            comment = f"Could not read effective sshd config: {sshd_error}"
            state = "Unknown"
        elif value is None:
            needs_fix = None
            comment = f"{label} not found in sshd -T output."
            state = "Unknown"
        elif value == "no":
            needs_fix = False
            comment = f"{label} turned off."
            state = "No further action required."
        else:
            needs_fix = True
            comment = f"{label} is set to '{value}'."
            state = "Action required."

        ubuntu_results[report_key] = {
            "needs_fix": needs_fix,
            "comment": comment,
            "state": state,
        }

    # Checking OS identity
    try:
        ubuntu_os = file_verify("/etc/os-release", "NAME", "Ubuntu")
        ubuntu_results["os"] = ubuntu_os
    except FileNotFoundError:
        ubuntu_results["os"] = MISSING_FILE

    # Verifying Firewall status via UFW
    try:
        ubuntu_ufw = subprocess.run(["ufw", "status"], capture_output=True, text=True)
        print("Firewall status:", ubuntu_ufw.stdout, file=sys.stderr)
        if ubuntu_ufw.returncode != 0 or not ubuntu_ufw.stdout.strip():
            ufw_needs_fix = None
            ufw_comment = ubuntu_ufw.stderr
            ufw_active_state = "unknown value."
        else:
            first = ubuntu_ufw.stdout.splitlines()[0]
            value = first.split(":", 1)[-1].strip()

            if value == "active":
                ufw_needs_fix = False
                ufw_comment = "ufw enabled."
                ufw_active_state = "Firewall active (running)"
            elif value == "inactive":
                ufw_needs_fix = True
                ufw_comment = "ufw disabled."
                ufw_active_state = "Firewall inactive (dead)"
            else:
                ufw_needs_fix = None
                ufw_comment = "ufw status not recognised."
                ufw_active_state = value

        ubuntu_results["firewall"] = {
            "needs_fix": ufw_needs_fix,
            "comment": ufw_comment,
            "state": ufw_active_state,
        }

    except FileNotFoundError as e:
        ubuntu_results["firewall"] = {
            "needs_fix": True,
            "comment": f"ufw not found {e}",
            "state": "Error",
        }

    # Checking restrictiveness of file permissions and ownership for /etc/shadow
    # Ubuntu 20.04 defaults: 0640 root\:shadow. 0400 and 0600 are also safe.
    ubuntu_results["restrict"] = dict(
        zip(
            ("needs_fix", "comment", "state"),
            check_shadow({0o400, 0o600, 0o640}, {"root", "shadow"}),
        )
    )

    # Checking fail2ban service operational state
    try:
        ubuntu_fail2ban = subprocess.run(
            ["systemctl", "status", "fail2ban"], capture_output=True, text=True
        )
        print("File2ban status:", ubuntu_fail2ban.stdout, file=sys.stderr)
        ubuntu_split = ubuntu_fail2ban.stdout.splitlines()

        if "could not be found" in ubuntu_fail2ban.stderr:
            fail2ban_needs_fix = True
            fail2ban_comment = "Unit fail2ban.service could not be found."
            fail2ban_active_state = "not installed"
        else:
            print("Fail2ban installed.", file=sys.stderr)
            fail2ban_needs_fix = True
            fail2ban_comment = (
                "Could not determine fail2ban status from systemctl output."
            )
            fail2ban_active_state = "Unknown"

            for line in ubuntu_split:
                if "active" in line.lower():
                    if "active (running)" in line.lower():
                        fail2ban_needs_fix = False
                        fail2ban_comment = "Unit fail2ban.service installed."
                        fail2ban_active_state = "Fail2ban active"
                    else:
                        fail2ban_needs_fix = True
                        fail2ban_comment = (
                            "Unit fail2ban.service installed but inactive."
                        )
                        fail2ban_active_state = "Fail2ban inactive (dead)."
                    break

        ubuntu_results["fail2ban"] = {
            "needs_fix": fail2ban_needs_fix,
            "comment": fail2ban_comment,
            "state": fail2ban_active_state,
        }
    except FileNotFoundError as e:
        ubuntu_results["fail2ban"] = {
            "needs_fix": True,
            "comment": f"fail2ban not found {e}",
            "state": "Error",
        }

    # Checking system update availability
    ubuntu_update = subprocess.run(
        ["apt", "list", "--upgradable"], capture_output=True, text=True
    )
    ubuntu_update_list = []
    if ubuntu_update.returncode != 0:
        update_needs_fix = None
        update_comment = (
            ubuntu_update.stderr.strip() or "Command failed with no error output."
        )
        update_status = "unknown value."
    else:
        for row in ubuntu_update.stdout.splitlines():
            if "/" in row:
                ubuntu_update_list.append(row)
        update_list_length = len(ubuntu_update_list)
        if update_list_length >= 1:
            update_needs_fix = True
            update_comment = f"There are {update_list_length} updates available."
            update_status = "Updates available."
        else:
            update_needs_fix = False
            update_comment = "OS updated"
            update_status = "No further action required."

    ubuntu_results["update"] = {
        "needs_fix": update_needs_fix,
        "comment": update_comment,
        "state": update_status,
    }

    # Checking if the 'consultant' account has an expiration date set
    ubuntu_env = dict(os.environ, LC_ALL="C")
    ubuntu_accexpiry = subprocess.run(
        ["chage", "-l", "consultant"], capture_output=True, text=True, env=ubuntu_env
    )
    consultant_needs_fix = True
    consultant_comment = "Could not determin expiration status."
    consultant_status = "Action required, please check if account exists."
    if ubuntu_accexpiry.returncode != 0 or not ubuntu_accexpiry.stdout.strip():
        consultant_needs_fix = None
        consultant_comment = ubuntu_accexpiry.stderr
        consultant_status = "unknown value."
    else:
        ubuntu_accsplit = ubuntu_accexpiry.stdout.splitlines()
        ubuntu_now = datetime.datetime.now()
        for line in ubuntu_accsplit:
            if "account expires" in line.lower():
                if "never" in line.lower():
                    consultant_needs_fix = True
                    consultant_comment = "Fail. Account never expires."
                    consultant_status = "Please set an expiration date."
                else:
                    try:
                        ubuntu_colon = line.split(":")
                        ubuntu_index = ubuntu_colon[1]
                        ubuntu_split = ubuntu_index.strip()
                        ubuntu_consultant = datetime.datetime.strptime(
                            ubuntu_split, "%b %d, %Y"
                        )
                        if ubuntu_consultant >= ubuntu_now:
                            consultant_needs_fix = False
                            consultant_comment = (
                                "Pass. Account has expiration date set."
                            )
                            consultant_status = (
                                f"Account expiration date:{ubuntu_consultant}"
                            )
                        else:
                            consultant_needs_fix = True
                            consultant_comment = "Please check the account and if has expired, please remove it from our system."
                            consultant_status = f"Account expired:{ubuntu_consultant}"
                    except ValueError as e:
                        consultant_needs_fix = None
                        consultant_comment = f"Invalid date format in {e}"
                        consultant_status = "Error"

    ubuntu_results["consultant"] = {
        "needs_fix": consultant_needs_fix,
        "comment": consultant_comment,
        "state": consultant_status,
    }

    return ubuntu_results


def centos_checklist():
    """Execute the full security compliance audit checklist tailored for CentOS systems."""

    centos_results = {}

    # Read the effective sshd configuration once.
    # sshd -T applies Include files and the "first obtained value wins" rule,
    # so the result matches what the running server actually uses.
    # (Pattern ported from ubuntu_checklist.)
    sshd_options = {}
    sshd_error = None
    try:
        sshd_t = subprocess.run(["sshd", "-T"], capture_output=True, text=True)
        if sshd_t.returncode != 0 or not sshd_t.stdout.strip():
            sshd_error = sshd_t.stderr.strip() or "sshd -T returned no output."
        else:
            for line in sshd_t.stdout.splitlines():
                parts = line.split(maxsplit=1)
                if len(parts) == 2:
                    sshd_options[parts[0]] = parts[1].strip()
    except FileNotFoundError as e:
        sshd_error = f"sshd not found: {e}"

    # Report keys must match the --fix handlers in checker.py:
    # "sshd" -> PermitRootLogin, "password" -> PasswordAuthentication
    sshd_checks = {
        "sshd": ("permitrootlogin", "PermitRootLogin"),
        "password": ("passwordauthentication", "PasswordAuthentication"),
    }

    for report_key, (option, label) in sshd_checks.items():
        value = sshd_options.get(option)

        if sshd_error:
            needs_fix = None
            comment = f"Could not read effective sshd config: {sshd_error}"
            state = "Unknown"
        elif value is None:
            needs_fix = None
            comment = f"{label} not found in sshd -T output."
            state = "Unknown"
        elif value == "no":
            needs_fix = False
            comment = f"{label} turned off."
            state = "No further action required."
        else:
            needs_fix = True
            comment = f"{label} is set to '{value}'."
            state = "Action required."

        centos_results[report_key] = {
            "needs_fix": needs_fix,
            "comment": comment,
            "state": state,
        }

    # Checking OS identity
    try:
        centos = file_verify("/etc/os-release", "NAME", "CentOS")
        centos_results["os"] = centos
    except FileNotFoundError:
        centos_results["os"] = MISSING_FILE

    # Verifying Firewall status via firewalld
    try:
        centos_firewalld = subprocess.run(
            ["systemctl", "status", "firewalld"], capture_output=True, text=True
        )

        if "active (running)" in centos_firewalld.stdout:
            firewalld_needs_fix = False
            firewalld_comment = "firewalld enabled."
            firewalld_active_state = "Firewall active (running)"
        else:
            firewalld_needs_fix = True
            firewalld_comment = "firewalld disabled."
            firewalld_active_state = "Firewall inactive (dead)"

        centos_results["firewall"] = {
            "needs_fix": firewalld_needs_fix,
            "comment": firewalld_comment,
            "state": firewalld_active_state,
        }

    except FileNotFoundError as e:
        centos_results["firewall"] = {
            "needs_fix": True,
            "comment": f"firewalld not found {e}",
            "state": "Error",
        }

    # Checking restrictiveness of file permissions and ownership for /etc/shadow
    # CentOS Stream 9 may ship 0000 or 0600 root\:root - verify on db01.
    centos_results["restrict"] = dict(
        zip(
            ("needs_fix", "comment", "state"),
            check_shadow({0o000, 0o400, 0o600}, {"root", "shadow"}),
        )
    )

    # Checking fail2ban service operational state
    try:
        centos_fail2ban = subprocess.run(
            ["systemctl", "status", "fail2ban"], capture_output=True, text=True
        )
        centos_split = centos_fail2ban.stdout.splitlines()
        if "could not be found" in centos_fail2ban.stderr:
            fail2ban_needs_fix = True
            fail2ban_comment = "Unit fail2ban.service could not be found."
            fail2ban_active_state = "not installed"
        else:
            fail2ban_needs_fix = True
            fail2ban_comment = (
                "Could not determine fail2ban status from systemctl output."
            )
            fail2ban_active_state = "Unknown"

            for line in centos_split:
                if "active" in line.lower():
                    if "active (running)" in line.lower():
                        fail2ban_needs_fix = False
                        fail2ban_comment = "Unit fail2ban.service installed."
                        fail2ban_active_state = "Fail2ban active"
                    else:
                        fail2ban_needs_fix = True
                        fail2ban_comment = (
                            "Unit fail2ban.service installed but inactive."
                        )
                        fail2ban_active_state = "Fail2ban inactive (dead)."
                    break
        centos_results["fail2ban"] = {
            "needs_fix": fail2ban_needs_fix,
            "comment": fail2ban_comment,
            "state": fail2ban_active_state,
        }
    except FileNotFoundError as e:
        centos_results["fail2ban"] = {
            "needs_fix": True,
            "comment": f"fail2ban not found {e}",
            "state": "Error",
        }

    # Checking system update availability via security channel
    # dnf check-update exit codes (man dnf, EXIT CODES):
    #   0   -> no updates available
    #   100 -> updates available
    #   1   -> the command itself failed (error)
    centos_update = subprocess.run(
        ["dnf", "check-update", "--security"], capture_output=True, text=True
    )

    if centos_update.returncode == 100:
        update_needs_fix = True
        update_comment = "There are updates available."
        update_list = [row for row in centos_update.stdout.splitlines() if "/" in row]
        update_status = f"{len(update_list)} updates available."
    elif centos_update.returncode == 0:
        update_needs_fix = False
        update_comment = "OS updated"
        update_status = "No further action required."
    else:
        update_needs_fix = None
        update_comment = (
            centos_update.stderr.strip() or "Failed during checking process."
        )
        update_status = "unknown value."

    centos_results["update"] = {
        "needs_fix": update_needs_fix,
        "comment": update_comment,
        "state": update_status,
    }

    # Checking if the 'consultant' account has an expiration date set
    # (Pattern ported from ubuntu_checklist: LC_ALL=C + ValueError handling.)
    centos_env = dict(os.environ, LC_ALL="C")
    centos_accexpiry = subprocess.run(
        ["chage", "-l", "consultant"], capture_output=True, text=True, env=centos_env
    )
    consultant_needs_fix = True
    consultant_comment = "Could not determine expiration status."
    consultant_status = "Action required, please check if account exists."

    if centos_accexpiry.returncode != 0 or not centos_accexpiry.stdout.strip():
        consultant_needs_fix = None
        consultant_comment = centos_accexpiry.stderr
        consultant_status = "unknown value."
    else:
        centos_accsplit = centos_accexpiry.stdout.splitlines()
        centos_now = datetime.datetime.now()
        for line in centos_accsplit:
            if "account expires" in line.lower():
                if "never" in line.lower():
                    consultant_needs_fix = True
                    consultant_comment = "Fail. Account never expires."
                    consultant_status = "Please set an expiration date."
                else:
                    try:
                        centos_colon = line.split(":")
                        centos_index = centos_colon[1]
                        centos_split = centos_index.strip()
                        centos_consultant = datetime.datetime.strptime(
                            centos_split, "%b %d, %Y"
                        )
                        if centos_consultant >= centos_now:
                            consultant_needs_fix = False
                            consultant_comment = (
                                "Pass. Account has expiration date set."
                            )
                            consultant_status = (
                                f"Account expiration date:{centos_consultant}"
                            )
                        else:
                            consultant_needs_fix = True
                            consultant_comment = "Please check the account and if has expired, please remove it from our system."
                            consultant_status = f"Account expired:{centos_consultant}"
                    except ValueError as e:
                        consultant_needs_fix = None
                        consultant_comment = f"Invalid date format in {e}"
                        consultant_status = "Error"

    centos_results["consultant"] = {
        "needs_fix": consultant_needs_fix,
        "comment": consultant_comment,
        "state": consultant_status,
    }

    return centos_results


if __name__ == "__main__":
    ubuntu_checklist()
    centos_checklist()
