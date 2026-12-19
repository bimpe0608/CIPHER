# Import tools for command-line arguments
import argparse

# Import tools for reading JSON configuration
import json

# Import tools for handling file paths
from pathlib import Path

# Import the SSH detection function
from ssh.ssh_parser import run_ssh_detection

# Import the audit detection module
from audit import audit_detector


# Define a function to validate positive integer values
def positive_int(value):

    # Convert the supplied value into an integer
    number = int(value)

    # Reject zero and negative values
    if number <= 0:
        raise argparse.ArgumentTypeError("Value must be greater than zero")

    return number


# Define a function to run the audit detection module
def run_audit(rule_choice):

    print("\nRunning Audit Detection")

    # Select the requested audit rules
    rule_names = (
        sorted(audit_detector.RULE_DEFAULTS)
        if rule_choice == "all"
        else [rule_choice]
    )

    alerts = []

    # Run each selected audit rule
    for name in rule_names:

        # Get the default log and protected file
        log_file, protected_file = audit_detector.RULE_DEFAULTS[name]

        # Analyse the audit log, skipping this rule if the log is missing,
        # unreadable or empty so the rest of CIPHER can still finish
        try:
            if log_file.stat().st_size == 0:
                print(f"\nSkipped {name}: audit log is empty ({log_file.name})")
                continue

            found = audit_detector.analyse_audit(
                log_file,
                protected_file=protected_file
            )

        except OSError as error:
            print(f"\nSkipped {name}: cannot read audit log ({error})")
            continue

        # Keep alerts belonging to the selected rule
        rule_id = f"AUDIT-{name[-2:]}"
        matches = [
            alert for alert in found
            if alert["rule_id"] == rule_id
        ]

        # Display the alerts
        for alert in matches:
            print()
            print(audit_detector.format_audit_alert(alert))

        alerts.extend(matches)

    print("\nTotal audit alerts:", len(alerts))

    return alerts


# Define the main command-line interface
def main():

    # Create the argument parser
    parser = argparse.ArgumentParser(
        description="CIPHER - Defensive Security Monitoring Tool"
    )

    # Define the selected module
    parser.add_argument(
        "--module",
        choices=["ssh", "audit", "all"],
        default="all",
        help="Select the detection module"
    )

    # Define the selected audit rule
    parser.add_argument(
        "--audit-rule",
        choices=["audit01", "audit02", "all"],
        default="all",
        help="Select the audit detection rule"
    )

    # Allow the user to supply an offline SSH log file
    parser.add_argument(
        "--log-file",
        type=str,
        help="Analyse SSH events from a supplied log file instead of the live journal"
    )

    # SSH-01 configuration options
    parser.add_argument("--ssh01-threshold", type=positive_int)
    parser.add_argument("--ssh01-window", type=positive_int)

    # SSH-02 configuration options
    parser.add_argument("--ssh02-threshold", type=positive_int)
    parser.add_argument("--ssh02-window", type=positive_int)

    # SSH-03 configuration options
    parser.add_argument("--ssh03-threshold", type=positive_int)
    parser.add_argument("--ssh03-window", type=positive_int)

    # SSH-04 configuration options
    parser.add_argument("--ssh04-threshold", type=positive_int)
    parser.add_argument("--ssh04-window", type=positive_int)

    # SSH-05 configuration options
    parser.add_argument("--ssh05-threshold", type=positive_int)
    parser.add_argument("--ssh05-window", type=positive_int)

    # Read the supplied command-line arguments
    args = parser.parse_args()

    ssh_alerts = []
    audit_alerts = []

    # Load SSH configuration only when SSH detection is selected
    if args.module in ["ssh", "all"]:

        # Locate the configuration file relative to this script
        config_path = Path(__file__).parent / "config" / "settings.json"

        # Load the saved configuration
        try:
            with config_path.open("r") as config_file:
                settings = json.load(config_file)

        except (OSError, json.JSONDecodeError) as error:
            parser.error(f"Could not load configuration: {error}")

        # Retrieve the SSH configuration
        ssh_config = settings.get("ssh")

        if not isinstance(ssh_config, dict):
            parser.error("Invalid or missing SSH configuration")

        # Validate the configuration for all five SSH detection rules
        for rule_id in ["SSH-01", "SSH-02", "SSH-03", "SSH-04", "SSH-05"]:

            # Check that the detection rule exists
            rule_config = ssh_config.get(rule_id)

            if not isinstance(rule_config, dict):
                parser.error(f"Invalid or missing configuration for {rule_id}")

            # Check that threshold and window values are positive integers
            for setting in ["threshold", "window_minutes"]:
                value = rule_config.get(setting)

                if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
                    parser.error(
                        f"Invalid {setting} for {rule_id}: must be a positive integer"
                    )

        # Map command-line arguments to configuration settings
        overrides = {
            "SSH-01": (args.ssh01_threshold, args.ssh01_window),
            "SSH-02": (args.ssh02_threshold, args.ssh02_window),
            "SSH-03": (args.ssh03_threshold, args.ssh03_window),
            "SSH-04": (args.ssh04_threshold, args.ssh04_window),
            "SSH-05": (args.ssh05_threshold, args.ssh05_window)
        }

        # Apply supplied command-line overrides
        for rule_id, values in overrides.items():

            # Separate the threshold and time-window values
            threshold, window = values

            # Skip settings that were not supplied
            if threshold is not None:
                ssh_config[rule_id]["threshold"] = threshold

            if window is not None:
                ssh_config[rule_id]["window_minutes"] = window

    # Display the application startup message
    print("\nStarting CIPHER")
    print("Selected module:", args.module)

    # Run the SSH detection module when selected
    if args.module in ["ssh", "all"]:

        print("\nRunning SSH Detection")

        ssh_alerts = run_ssh_detection(
            ssh_config,
            args.log_file
        )

        print("Total SSH alerts:", len(ssh_alerts))

    # Run the audit detection module when selected
    if args.module in ["audit", "all"]:

        audit_alerts = run_audit(args.audit_rule)

    # Combine the results from both modules
    all_alerts = ssh_alerts + audit_alerts

    # Display the final execution summary
    print("\nCIPHER execution completed.")
    print("Total SSH alerts:", len(ssh_alerts))
    print("Total Audit alerts:", len(audit_alerts))
    print("Total alerts:", len(all_alerts))


# Run the application when this file is executed directly
if __name__ == "__main__":
    main()
