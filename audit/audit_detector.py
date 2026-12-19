# argparse reads command-line options when the detector is run directly.
import argparse
# Path helps the program locate files without hard-coding the project folder.
from pathlib import Path


# Find the data folder relative to this Python file.
DATA_DIR = Path(__file__).resolve().parent / "data"
# Each rule has a default log file and the protected path to check.
# The two values are stored together as a tuple.
RULE_DEFAULTS = {
    "audit01": (DATA_DIR / "payroll-audit-raw.log", "/root/payroll-demo.txt"),
    "audit02": (
        DATA_DIR / "payroll-delete-raw.log",
        "/home/ade/cipher-audit02/payroll-register.txt",
    ),
}
# Fallback values for function calls that do not specify a log or protected file.
DEFAULT_SAMPLE = "audit02"
DEFAULT_LOG, PROTECTED_FILE = RULE_DEFAULTS[DEFAULT_SAMPLE]
# List of approved login user IDs. Log fields are read as strings.
ALLOWED_USER_IDS = ["1000"]


# Read and analyse the audit log, returning a list of alert dictionaries.
# show_summary is optional; protected_file is a keyword-only argument.
def analyse_audit(log_file=DEFAULT_LOG, show_summary=False, *, protected_file=None):
    # Use the default protected file if the caller did not supply one.
    if protected_file is None:
        protected_file = PROTECTED_FILE
    # Read non-empty lines into a list. Each line is an audit record.
    records = []
    with open(log_file, "r", encoding="utf-8") as file:
        for line in file:
            # Remove leading/trailing whitespace before checking the line.
            line = line.strip()
            if line:
                records.append(line)

    # Group the records that describe the same audit event.
    events = {}
    for record in records:
        # Extract the event ID from the audit marker.
        if "msg=audit(" in record:
            after_marker = record.split("msg=audit(", 1)[1]
            event_id = after_marker.split(")", 1)[0]
            # Create a list for this ID the first time it appears.
            if event_id not in events:
                events[event_id] = []
            # Store related records together, even if they have different record types.
            events[event_id].append(record)

    # Optional diagnostic output: show how many records and grouped events were loaded.
    if show_summary:
        print("Audit records loaded:", len(records))
        print("Audit events found:", len(events))
        for event_id, event_records in events.items():
            print("Event:", event_id, "| Records:", len(event_records))

    # Store only events that match one of the detection rules.
    alerts = []
    for event_id, event_records in events.items():
        # Reset the extracted fields and file indicators for each new event.
        fields = {}
        found_protected_file = False
        found_deleted_path = False

        for record in event_records:
            # SYSCALL records describe the operation, its result and the user information.
            if record.startswith("type=SYSCALL "):
                for piece in record.split():
                    if "=" in piece:
                        # Split each field at the first equals sign into a key and a value.
                        name, value = piece.split("=", 1)
                        fields[name] = value

            # PATH records identify the files involved in this event.
            elif record.startswith("type=PATH "):
                pieces = record.split()
                # Check for the configured protected path in either of the supported formats.
                if f'name="{protected_file}"' in pieces or f"name={protected_file}" in pieces:
                    found_protected_file = True
                    # Record whether the matching path is marked as deleted.
                    if "nametype=DELETE" in pieces:
                        found_deleted_path = True

        # Read the original login identity, using an empty string if it is missing.
        login_user = fields.get("auid", "")
        # Check the architecture because numeric system call IDs depend on it.
        is_arm64 = fields.get("arch") == "c00000b7"
        syscall = fields.get("syscall")
        # Prefer the decoded syscall name, with the numeric field as a fallback.
        syscall_name = fields.get("SYSCALL", syscall)
        # Classify recognised file-open and file-deletion operations.
        is_file_open = syscall_name == "openat" or (is_arm64 and syscall == "56")
        is_file_delete = syscall_name in ("unlink", "unlinkat") or (
            is_arm64 and syscall == "35"
        )

        # AUDIT-01: check the event against the policy for unexpected privileged
        # access to a protected file. All conditions must be true.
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
        # AUDIT-02: a successful deletion of the monitored path is worth reporting.
        elif found_deleted_path and is_file_delete and fields.get("success") == "yes":
            rule_id = "AUDIT-02"
            message = "Protected file deleted"
        # Events that do not match either rule are not added to the alert list.
        else:
            continue

        # Convert recognised numeric syscall IDs into readable operation names.
        operation = syscall_name
        if syscall_name == syscall and is_arm64:
            if is_file_open:
                operation = "openat"
            elif is_file_delete:
                operation = "unlinkat"

        # Build a structured alert containing the relevant event evidence.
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

    # Return the collected alerts to the caller (main.py or the standalone CLI).
    return alerts


# Format one alert for display. This does not change the detection decision.
def format_audit_alert(alert):
    login_user = alert["login_user_id"]
    # Show the audit system's unset-user representations as a readable label.
    if login_user in ("4294967295", "-1", "unset"):
        login_user = "Unset"
    effective_user = alert["effective_user_id"]
    # Label the effective root user clearly in the output.
    if effective_user == "0":
        effective_user = "0 (root)"

    # Organise each evidence label and value as a pair.
    details = [
        ("File", alert["file_path"]),
        ("Login UID", login_user or "Unknown"),
        ("Effective UID", effective_user or "Unknown"),
        ("Operation", alert["operation"]),
        ("Result", alert["result"]),
    ]
    # Include the access-policy explanation only for the privileged-access rule.
    if alert["rule_id"] == "AUDIT-01":
        details.append(("Policy match", "Login UID outside the approved list"))

    # Add the event ID and the record types supporting the alert.
    details.extend([
        ("Audit event ID", alert["event_id"]),
        ("Evidence", "SYSCALL and PATH records"),
    ])
    # Start with the alert heading, then align the evidence labels.
    lines = [f"{alert['rule_id']} | {alert['message']}", ""]
    for label, value in details:
        lines.append(f"{label:<17}{value}")
    # Join all output lines into one string for the caller to print.
    return "\n".join(lines)


# The standalone CLI runs only when this file is executed directly.
# Importing it from main.py makes the functions available without running this block.
if __name__ == "__main__":
    # Define the available command-line options and their allowed values.
    parser = argparse.ArgumentParser(description="Analyse a Linux Audit log.")
    parser.add_argument("--rule", choices=("audit01", "audit02"), required=True)
    parser.add_argument("--log", type=Path, help="defaults to the saved log for the rule")
    parser.add_argument("--protected-file", help="defaults to the usual path for the rule")
    # Read the options supplied by the user.
    args = parser.parse_args()

    # Look up the selected rule's defaults. Explicit options take priority.
    default_log, default_protected = RULE_DEFAULTS[args.rule]
    log_path = args.log or default_log
    protected_file = args.protected_file or default_protected

    # Check and analyse the selected log, handling file-related errors.
    try:
        # An empty log is an input error, not a successful negative test.
        if log_path.stat().st_size == 0:
            parser.exit(1, f"Audit log is empty: {log_path}\n")
        alerts = analyse_audit(log_path, show_summary=True, protected_file=protected_file)
    # Report an unreadable or missing log and exit with an error status.
    except OSError as error:
        parser.exit(1, f"Cannot read audit log: {error}\n")

    # Convert the chosen rule name into its alert ID, for example AUDIT-01.
    rule_id = f"AUDIT-{args.rule[-2:]}"
    # Keep only alerts for the selected rule. The analyser can identify either rule.
    matches = [alert for alert in alerts if alert["rule_id"] == rule_id]

    # Display each matching alert and then report their total.
    for alert in matches:
        print()
        print(format_audit_alert(alert))
    print("Total audit alerts:", len(matches))

