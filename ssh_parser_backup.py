# Import datetime tools for working with dates and times
from datetime import datetime, timedelta

# Display the application name and startup message
print("Welcome to Cipher")
print("SSH Log Analysis Started")

# Open the sample SSH log file in read mode
file = open("test_logs.txt", "r")

# Initialise a counter to track the total number of failed logins
failed_count = 0

# Create an empty dictionary to track failed login attempts by IP address
# The IP address will be the key and the number of failures will be the value
failed_by_ip = {}

#Store the timestamps of failed login attempts for each IP address
failed_times_by_ip = {}

# Store invalid username attempts for each source IP
invalid_users_by_ip = {}

# Read and process the log file one line at a time
for line in file:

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
        
        # Find the position of "for" and extract the username
        for_index = parts.index("for")
        username = parts[for_index + 1]
        
        # Find the position of "from" and extract the source IP address
        from_index = parts.index("from")
        ip_address = parts[from_index + 1]
        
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

# Close the log file after processing is complete
file.close()

# ==========================================
# SSH DETECTION SIGNATURE 1
# Repeated SSH Authentication Failures
# ==========================================

#Define the detection threshold and time window
ATTEMPT_THRESHOLD = 5
TIME_WINDOW = timedelta(minutes=60)

# SSH-02: Invalid Username Probing configuration
INVALID_USER_THRESHOLD = 3
INVALID_USER_TIME_WINDOW = timedelta(minutes=60)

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

            print("\n[WARNING] Possible SSH Username Probing")
            print("Source IP:", ip)
            print("Distinct Invalid Usernames:", len(unique_usernames))
            print("Usernames Attempted:", ", ".join(sorted(unique_usernames)))
            print("Time Window: 60 minutes")
            print("Recommendation: Investigate the source IP and attempted usernames.")

            # Stop checking this IP after detecting suspicious activity
            break
