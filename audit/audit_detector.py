import argparse
from pathlib import Path


DATA_DIR = Path(__file__).resolve().parent / "data"
RULE_DEFAULTS = {
    "audit01": (DATA_DIR / "payroll-audit-raw.log", "/root/payroll-demo.txt"),
    "audit02": (
        DATA_DIR / "payroll-delete-raw.log",
        "/home/ade/cipher-audit02/payroll-register.txt",
    ),
}
DEFAULT_SAMPLE = "audit02"
DEFAULT_LOG, PROTECTED_FILE = RULE_DEFAULTS[DEFAULT_SAMPLE]
ALLOWED_USER_IDS = ["1000"]


def analyse_audit(log_file=DEFAULT_LOG, show_summary=False, *, protected_file=None):
    if protected_file is None:
        protected_file = PROTECTED_FILE
    records = []
    with open(log_file, "r", encoding="utf-8") as file:
        for line in file:
            line = line.strip()
            if line:
                records.append(line)

    # Group the records that describe the same audit event.
    events = {}
    for record in records:
        if "msg=audit(" in record:
            after_marker = record.split("msg=audit(", 1)[1]
            event_id = after_marker.split(")", 1)[0]
            if event_id not in events:
                events[event_id] = []
            events[event_id].append(record)

    if show_summary:
        print("Audit records loaded:", len(records))
        print("Audit events found:", len(events))
        for event_id, event_records in events.items():
            print("Event:", event_id, "| Records:", len(event_records))

    alerts = []
    for event_id, event_records in events.items():
        fields = {}
        found_protected_file = False
        found_deleted_path = False

        for record in event_records:
            if record.startswith("type=SYSCALL "):
                for piece in record.split():
                    if "=" in piece:
                        name, value = piece.split("=", 1)
                        fields[name] = value

            elif record.startswith("type=PATH "):
                pieces = record.split()
                if f'name="{protected_file}"' in pieces or f"name={protected_file}" in pieces:
                    found_protected_file = True
                    if "nametype=DELETE" in pieces:
                        found_deleted_path = True

        login_user = fields.get("auid", "")
        is_arm64 = fields.get("arch") == "c00000b7"
        syscall = fields.get("syscall")
        syscall_name = fields.get("SYSCALL", syscall)
        is_file_open = syscall_name == "openat" or (is_arm64 and syscall == "56")
        is_file_delete = syscall_name in ("unlink", "unlinkat") or (
            is_arm64 and syscall == "35"
        )

        if (
            found_protected_file
            and is_file_open
            and fields.get("success") == "yes"
            and fields.get("euid") == "0"
            and login_user.isdecimal()
            and login_user != "4294967295"
            and login_user not in ALLOWED_USER_IDS
        ):
            rule_id = "AUDIT-01"
            message = "Unexpected privileged file access"
        elif found_deleted_path and is_file_delete and fields.get("success") == "yes":
            rule_id = "AUDIT-02"
            message = "Protected file deleted"
        else:
            continue

        operation = syscall_name
        if syscall_name == syscall and is_arm64:
            if is_file_open:
                operation = "openat"
            elif is_file_delete:
                operation = "unlinkat"

        alerts.append({
            "rule_id": rule_id,
            "message": message,
            "event_id": event_id,
            "login_user_id": login_user or None,
            "file_path": protected_file,
            "effective_user_id": fields.get("euid"),
            "operation": operation,
            "result": "Success",
        })

    return alerts


def format_audit_alert(alert):
    login_user = alert["login_user_id"]
    if login_user in ("4294967295", "-1", "unset"):
        login_user = "Unset"
    effective_user = alert["effective_user_id"]
    if effective_user == "0":
        effective_user = "0 (root)"

    details = [
        ("File", alert["file_path"]),
        ("Login UID", login_user or "Unknown"),
        ("Effective UID", effective_user or "Unknown"),
        ("Operation", alert["operation"]),
        ("Result", alert["result"]),
    ]
    if alert["rule_id"] == "AUDIT-01":
        details.append(("Policy match", "Login UID outside the approved list"))

    details.extend([
        ("Audit event ID", alert["event_id"]),
        ("Evidence", "SYSCALL and PATH records"),
    ])
    lines = [f"{alert['rule_id']} | {alert['message']}", ""]
    for label, value in details:
        lines.append(f"{label:<17}{value}")
    return "\n".join(lines)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Analyse a Linux Audit log.")
    parser.add_argument("--rule", choices=("audit01", "audit02"), required=True)
    parser.add_argument("--log", type=Path, help="defaults to the saved log for the rule")
    parser.add_argument("--protected-file", help="defaults to the usual path for the rule")
    args = parser.parse_args()

    default_log, default_protected = RULE_DEFAULTS[args.rule]
    log_path = args.log or default_log
    protected_file = args.protected_file or default_protected

    try:
        if log_path.stat().st_size == 0:
            parser.exit(1, f"Audit log is empty: {log_path}\n")
        alerts = analyse_audit(log_path, show_summary=True, protected_file=protected_file)
    except OSError as error:
        parser.exit(1, f"Cannot read audit log: {error}\n")

    rule_id = f"AUDIT-{args.rule[-2:]}"
    matches = [alert for alert in alerts if alert["rule_id"] == rule_id]

    for alert in matches:
        print()
        print(format_audit_alert(alert))
    print("Total audit alerts:", len(matches))
