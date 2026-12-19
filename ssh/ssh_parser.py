# Import datetime tools for working with dates and times
from datetime import datetime, timedelta

# Import subprocess to execute Linux journal commands
import subprocess

def run_ssh_detection(config=None, log_file=None):
    # Run SSH log analysis and return structured alerts

    # Use default configuration when none is supplied
    if config is None:
        config = {}

    # Display the application name and startup message
    print("Welcome to Cipher")
    print("SSH Log Analysis Started")

    # Check whether an offline log file was supplied
    if log_file:

        # Read SSH authentication events from the supplied test file
        try:
            with open(log_file, "r") as file:
                log_entries = file.readlines()

        except OSError as error:
            print("Error reading SSH test file:", error)
            return []

        # Display the selected input source
        print("Input source: Offline test file")
        print("File:", log_file)

    else:

        # Retrieve genuine SSH authentication events from the Ubuntu system journal
        result = subprocess.run(
            ["journalctl", "-u", "ssh", "--since", "today", "-o", "short"],
            capture_output=True,
            text=True
        )

        # Check whether journalctl executed successfully
        if result.returncode != 0:
            print("Error retrieving SSH logs:", result.stderr)
            raise SystemExit(1)

        # Store the retrieved journal entries
        log_entries = result.stdout.splitlines()

        # Display the selected input source
        print("Input source: Live Ubuntu journal")

    # Check whether any SSH log entries were retrieved
    if not log_entries:
        print("No SSH log entries were found.")
        return []

    # Initialise a counter to track the total number of failed logins
    failed_count = 0

    # Create an empty dictionary to track failed login attempts by IP address
    # The IP address will be the key and the number of failures will be the value
    failed_by_ip = {}

    #Store the timestamps of failed login attempts for each IP address
    failed_times_by_ip = {}

    # Store invalid username attempts for each source IP
    invalid_users_by_ip = {}

    # Store all account targeting attempts for SSH-03
    # Each source IP will contain a list of usernames and their timestamps
    account_attempts_by_ip = {}

    # Store successful login attempts for SSH-04
    # Each source IP will contain usernames and their successful login timestamps
    successful_logins_by_ip = {}

    # Store failed login attempts grouped by target username
    distributed_attempts_by_username = {}

    # Read and process each retrieved journal entry
    for line in log_entries:

        # Split the log entry into individual words for easier extraction
        parts = line.split()

        # Check whether the current log entry contains a failed password attempt
        if "Failed password" in line:

            # Extract the date and time from the SSH log entry
            timestamp_text = " ".join(parts[:3])

            # Parse the timestamp using 2026 as the year for our sample logs
            timestamp = datetime.strptime(
                f"{timestamp_text} 2026",
                "%b %d %H:%M:%S %Y"
            )

            print(timestamp)

            # Increase the total failed login counter by one
            failed_count = failed_count + 1

            # Find the position of the word "for" in the log entry
            for_index = parts.index("for")

            # Check whether this is an attempt using an invalid username
            if parts[for_index + 1] == "invalid":

                # For invalid-user entries, the actual username is three positions after "for"
                username = parts[for_index + 3]
            else:

                # For normal failed-login entries, the username is immediately after "for"
                username = parts[for_index + 1]

            # Find the position of the word "from"
            from_index = parts.index("from")

            # Extract the source IP address immediately after "from"
            ip_address = parts[from_index + 1]

            # Record all failed account attempts for SSH-03
            if ip_address not in account_attempts_by_ip:
                account_attempts_by_ip[ip_address] = []

            # Store the username and timestamp for this attempt
            account_attempts_by_ip[ip_address].append((username, timestamp))

            # SSH-05: Create an evidence list for this username if it does not exist
            if username not in distributed_attempts_by_username:
                distributed_attempts_by_username[username] = []

            # SSH-05: Record the source IP address and timestamp of this failed attempt
            distributed_attempts_by_username[username].append((ip_address, timestamp))

            # Record invalid username attempts for SSH-02
            if "invalid user" in line:

                # Create an empty list for a new source IP
                if ip_address not in invalid_users_by_ip:
                    invalid_users_by_ip[ip_address] = []

                # Store the attempted username and its timestamp
                invalid_users_by_ip[ip_address].append((username, timestamp))

            # Check whether this IP address has already been recorded
            if ip_address in failed_by_ip:

                # If it exists, increase its failed login count by one
                failed_by_ip[ip_address] += 1
            else:

                # If it is a new IP address, create an entry with a count of one
                failed_by_ip[ip_address] = 1

            # Store the timestamp of this failed login under its source IP
            if ip_address not in failed_times_by_ip:
                failed_times_by_ip[ip_address] = []

            failed_times_by_ip[ip_address].append(timestamp)

            # Display the failed login details
            print("\nFailed login")
            print("Username:", username)
            print("Source IP:", ip_address)

        # Check whether the current log entry represents a successful login
        elif "Accepted password" in line:

            # Extract and parse the successful login timestamp
            timestamp_text = " ".join(parts[:3])
            timestamp = datetime.strptime(
                f"{timestamp_text} 2026",
                "%b %d %H:%M:%S %Y"
            )

            # Find the position of "for" and extract the username
            for_index = parts.index("for")
            username = parts[for_index + 1]

            # Find the position of "from" and extract the source IP address
            from_index = parts.index("from")
            ip_address = parts[from_index + 1]

            # Create an empty list for a new source IP
            if ip_address not in successful_logins_by_ip:
                successful_logins_by_ip[ip_address] = []

            # Store the successful username and timestamp
            successful_logins_by_ip[ip_address].append((username, timestamp))

            # Display the successful login details
            print("\nSuccessful login")
            print("Username:", username)
            print("Source IP:", ip_address)

    # Display the total number of failed login attempts after processing all entries
    print("\nTotal failed login attempts:", failed_count)

    # Display the number of failed attempts associated with each IP address
    print("\nFailed attempts by IP:")

    # Go through the dictionary and display each IP address with its failure count
    for ip, count in failed_by_ip.items():
        print(ip, ":", count)

    # Display the timestamps collected for each source IP
    print("\nFailed login timestamps by IP:")

    for ip, timestamps in failed_times_by_ip.items():
        print("\nIP Address:", ip)

        for time in timestamps:
            print(time)

    # Display invalid username attempts collected for SSH-02
    print("\n--- INVALID USERNAME EVIDENCE ---")

    for ip, attempts in invalid_users_by_ip.items():
        print("\nSource IP:", ip)

        for username, timestamp in attempts:
            print("Username:", username, "| Timestamp:", timestamp)


    # ==========================================
    # SSH DETECTION SIGNATURE 1
    # Repeated SSH Authentication Failures
    # ==========================================

    # Load SSH-01 configuration or use default values
    ssh01_config = config.get("SSH-01", {})
    ATTEMPT_THRESHOLD = ssh01_config.get("threshold", 5)
    TIME_WINDOW = timedelta(minutes=ssh01_config.get("window_minutes", 60))

    # Load SSH-02 configuration or use default values
    ssh02_config = config.get("SSH-02", {})
    INVALID_USER_THRESHOLD = ssh02_config.get("threshold", 3)
    INVALID_USER_TIME_WINDOW = timedelta(minutes=ssh02_config.get("window_minutes", 60))

    # Load SSH-03 configuration or use default values
    ssh03_config = config.get("SSH-03", {})
    ACCOUNT_TARGET_THRESHOLD = ssh03_config.get("threshold", 5)
    ACCOUNT_TARGET_TIME_WINDOW = timedelta(minutes=ssh03_config.get("window_minutes", 60))

    # Load SSH-04 configuration or use default values
    ssh04_config = config.get("SSH-04", {})
    SUCCESS_AFTER_FAILURE_THRESHOLD = ssh04_config.get("threshold", 5)
    SUCCESS_AFTER_FAILURE_TIME_WINDOW = timedelta(minutes=ssh04_config.get("window_minutes", 60))

    # Load SSH-05 configuration or use default values
    ssh05_config = config.get("SSH-05", {})
    DISTRIBUTED_IP_THRESHOLD = ssh05_config.get("threshold", 5)
    DISTRIBUTED_IP_TIME_WINDOW = timedelta(minutes=ssh05_config.get("window_minutes", 60))

    # Store all alerts generated by the SSH detection signatures
    alerts = []

    # Display the SSH threat detection results
    print("\n--- SSH THREAT DETECTION ---")

    # Examine the failed login timestamps for each source IP
    for ip, timestamps in failed_times_by_ip.items():

        # Sort timestamps from earliest to latest
        timestamps.sort()

        # Start checking from the first timestamp
        for start_index in range(len(timestamps)):

            # Calculate the end of the 60-minute window
            window_end = timestamps[start_index] + TIME_WINDOW

            # Count attempts that fall inside this time window
            attempts_in_window = 0

            for timestamp in timestamps[start_index:]:
                if timestamp <= window_end:
                    attempts_in_window += 1
                else:
                    break

            # Check whether the number of attempts reaches our threshold
            if attempts_in_window >= ATTEMPT_THRESHOLD:
                # Store the SSH-01 detection as a structured alert
                alerts.append({
                    "rule_id": "SSH-01",
                    "source_ip": ip,
                    "description": "Repeated authentication failures",
                    "evidence_count": attempts_in_window,
                    "window_minutes": int(TIME_WINDOW.total_seconds() // 60),
                    "window_start": timestamps[start_index].isoformat(),
                    "window_end": window_end.isoformat()
                })

                print("\n[WARNING] Suspicious SSH Activity")
                print("Source IP:", ip)
                print("Failed Attempts Within 60 Minutes:", attempts_in_window)
                print("Recommendation: Administrator investigation required.")

                # Stop checking this IP after detecting suspicious activity
                break


    # SSH-02: Invalid Username Probing Detection
    print("\n--- SSH-02: INVALID USERNAME PROBING ---")

    # Examine invalid username attempts from each source IP
    for ip, attempts in invalid_users_by_ip.items():

        # Sort attempts chronologically using their timestamps
        attempts.sort(key=lambda item: item[1])

        # Examine a time window starting at each attempt
        for start_index in range(len(attempts)):

            # Get the timestamp of the first attempt in this window
            window_start = attempts[start_index][1]

            # Calculate the end of the detection window
            window_end = window_start + INVALID_USER_TIME_WINDOW

            # Store distinct usernames found within this window
            unique_usernames = set()

            # Examine attempts that fall within the current window
            for username, timestamp in attempts[start_index:]:

                if timestamp <= window_end:
                    unique_usernames.add(username)
                else:
                    break

            # Check whether the distinct username threshold is reached
            if len(unique_usernames) >= INVALID_USER_THRESHOLD:

                # Store the SSH-02 detection as a structured alert
                alerts.append({
                    "rule_id": "SSH-02",
                    "source_ip": ip,
                    "description": "Invalid username probing",
                    "evidence_count": len(unique_usernames),
                    "usernames": sorted(unique_usernames),
                    "window_minutes": int(INVALID_USER_TIME_WINDOW.total_seconds() // 60),
                    "window_start": attempts[start_index][1].isoformat(),
                    "window_end": window_end.isoformat()
                })

                print("\n[WARNING] Possible SSH Username Probing")
                print("Source IP:", ip)
                print("Distinct Invalid Usernames:", len(unique_usernames))
                print("Usernames Attempted:", ", ".join(sorted(unique_usernames)))
                print("Time Window: 60 minutes")
                print("Recommendation: Investigate the source IP and attempted usernames.")

                # Stop checking this IP after detecting suspicious activity
                break

    # ==========================================
    # SSH-03 DETECTION SIGNATURE
    # Multiple Account Targeting
    # ==========================================

    print("\n--- SSH-03: MULTIPLE ACCOUNT TARGETING ---")

    # Examine account targeting attempts from each source IP
    for ip, attempts in account_attempts_by_ip.items():

        # Sort attempts chronologically using their timestamps
        attempts.sort(key=lambda item: item[1])

        # Examine a time window starting at each attempt
        for start_index in range(len(attempts)):

            # Get the timestamp of the first attempt in this window
            window_start = attempts[start_index][1]

            # Calculate the end of the detection window
            window_end = window_start + ACCOUNT_TARGET_TIME_WINDOW

            # Store distinct usernames found within this window
            unique_usernames = set()

            # Examine attempts that fall within the current window
            for username, timestamp in attempts[start_index:]:

                if timestamp <= window_end:
                    unique_usernames.add(username)
                else:
                    break

            # Check whether the distinct username threshold is reached
            if len(unique_usernames) >= ACCOUNT_TARGET_THRESHOLD:

                # Store the SSH-03 detection as a structured alert
                alerts.append({
                    "rule_id": "SSH-03",
                    "source_ip": ip,
                    "description": "Multiple account targeting",
                    "evidence_count": len(unique_usernames),
                    "usernames": sorted(unique_usernames),
                    "window_minutes": int(ACCOUNT_TARGET_TIME_WINDOW.total_seconds() // 60),
                    "window_start": attempts[start_index][1].isoformat(),
                    "window_end": window_end.isoformat()
                })

                print("\n[WARNING] Possible SSH Multiple Account Targeting")
                print("Source IP:", ip)
                print("Distinct Usernames Targeted:", len(unique_usernames))
                print("Usernames Attempted:", ", ".join(sorted(unique_usernames)))
                print("Time Window: 60 minutes")
                print("Recommendation: Investigate the source IP and targeted accounts.")

                # Stop checking this IP after detecting suspicious activity
                break

    # ==========================================
    # SSH-04 DETECTION SIGNATURE
    # Failed Logins Followed by Successful Login
    # ==========================================

    print("\n--- SSH-04: FAILED LOGINS FOLLOWED BY SUCCESS ---")

    # Examine successful login events from each source IP
    for ip, successful_attempts in successful_logins_by_ip.items():

        # Sort successful login events chronologically
        successful_attempts.sort(key=lambda item: item[1])

        # Examine each successful login individually
        for successful_username, successful_timestamp in successful_attempts:

            # Find earlier successful logins for the same username
            previous_successes = [
                timestamp
                for username, timestamp in successful_attempts
                if username == successful_username
                and timestamp < successful_timestamp
            ]

            # Identify the most recent previous successful login
            previous_success = max(previous_successes, default=None)

            # Retrieve failed login attempts from the same source IP
            failed_attempts = account_attempts_by_ip.get(ip, [])

            # Store timestamps of matching failed login attempts
            matching_failures = []

            # Examine the failed attempts from this IP
            for failed_username, failed_timestamp in failed_attempts:

                # Check whether the username matches and failure occurred before success
                if (failed_username == successful_username
                        and failed_timestamp < successful_timestamp):

                    # Ignore failures occurring before the previous successful login
                    if previous_success is not None and failed_timestamp <= previous_success:
                        continue

                    # Calculate the time difference between failure and success
                    time_difference = successful_timestamp - failed_timestamp

                    # Keep failures occurring within the preceding 60 minutes
                    if time_difference <= SUCCESS_AFTER_FAILURE_TIME_WINDOW:
                        matching_failures.append(failed_timestamp)

            # Check whether the required number of failures occurred
            if len(matching_failures) >= SUCCESS_AFTER_FAILURE_THRESHOLD:

                # Store the SSH-04 detection as a structured alert
                alerts.append({
                    "rule_id": "SSH-04",
                    "source_ip": ip,
                    "description": "Failed logins followed by successful login",
                    "username": successful_username,
                    "evidence_count": len(matching_failures),
                    "window_minutes": int(SUCCESS_AFTER_FAILURE_TIME_WINDOW.total_seconds() // 60),
                    "window_start": min(matching_failures).isoformat(),
                    "window_end": successful_timestamp.isoformat()
                })

                print("\n[WARNING] Possible SSH Authentication Success After Repeated Failures")
                print("Source IP:", ip)
                print("Username:", successful_username)
                print("Failed Attempts Before Success:", len(matching_failures))
                print("Successful Login Time:", successful_timestamp)
                print("Time Window: 60 minutes")
                print("Recommendation: Investigate the authentication sequence and verify whether the login was legitimate.")

    # ==========================================
    # SSH-05 DETECTION SIGNATURE
    # Distributed Login Attempts
    # ==========================================

    # Display the SSH-05 detection section
    print("\n--- SSH-05: DISTRIBUTED LOGIN ATTEMPTS ---")

    # Examine failed login attempts grouped by username
    for username, attempts in distributed_attempts_by_username.items():

        # Sort attempts chronologically using their timestamps
        attempts.sort(key=lambda item: item[1])

        # Examine each attempt as the beginning of a possible 60-minute window
        for start_index in range(len(attempts)):

            # Set the beginning of the current time window
            window_start = attempts[start_index][1]

            # Calculate the end of the 60-minute window
            window_end = window_start + DISTRIBUTED_IP_TIME_WINDOW

            # Create a set to store distinct source IP addresses
            unique_ips = set()

            # Examine attempts within the current time window
            for ip_address, timestamp in attempts[start_index:]:

                # Check whether the attempt falls within the current time window
                if timestamp <= window_end:

                    # Add the source IP to the set
                    unique_ips.add(ip_address)

                # Stop examining attempts once the time window has ended
                else:
                    break

            # Check whether the number of distinct IP addresses reaches the threshold
            if len(unique_ips) >= DISTRIBUTED_IP_THRESHOLD:

                # Store the SSH-05 detection as a structured alert
                alerts.append({
                    "rule_id": "SSH-05",
                    "source_ip": None,
                    "description": "Distributed login attempts",
                    "username": username,
                    "evidence_count": len(unique_ips),
                    "source_ips": sorted(unique_ips),
                    "window_minutes": int(DISTRIBUTED_IP_TIME_WINDOW.total_seconds() // 60),
                    "window_start": attempts[start_index][1].isoformat(),
                    "window_end": window_end.isoformat()
                })

                # Display an alert for possible distributed login activity
                print("\n[WARNING] Possible Distributed SSH Login Attempts")
                print("Target Username:", username)
                print("Distinct Source IP Addresses:", len(unique_ips))
                print("Source IPs:", ", ".join(sorted(unique_ips)))
                print("Time Window: 60 minutes")
                print("Recommendation: Investigate the distributed authentication attempts.")

                # Stop checking further windows for this username after detection
                break

    # Display all structured SSH alerts generated by the detection signatures
    print("\n--- STRUCTURED SSH ALERTS ---")

    for alert in alerts:
        print(alert)

    # Return all generated SSH alerts to the calling application
    return alerts


if __name__ == "__main__":
    run_ssh_detection()
