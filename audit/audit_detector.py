from pathlib import Path

# Find the log in the data folder in the audit folder.
log_file = Path(__file__).resolve().parent / "data" / "payroll-audit-raw.log"

# Create an empty list to store the records
records = []

# Open the file for reading
with open(log_file, "r", encoding="utf-8") as file:
    for line in file:

        # Remove spaces and newline characters from the ends
        line = line.strip()

        # Only keep lines that are not empty
        if line:
            records.append(line)

print("Audit records loaded:", len(records))

# Store related records together under their event ID
events = {}

for record in records:
    if "msg=audit(" in record:

        # Extract the timestamp and event number
        after_marker = record.split("msg=audit(", 1)[1]
        event_id = after_marker.split(")", 1)[0]

        # Start a list for an event we have not seen before
        if event_id not in events:
            events[event_id] = []

        # Put this record into the matching event's list
        events[event_id].append(record)

print("Audit events found:", len(events))

for event_id in events:
    print("Event:", event_id, "| Records:", len(events[event_id]))

# # Go through each event
# for event_id in events:
#     # Go through each event
#     for event_id in events:
#
#         # Examine the records belonging to this event
#         for record in events[event_id]:
#
#             # Only examine the system call record
#             if record.startswith("type=SYSCALL "):
#
#                 # Store field names and their values
#                 fields = {}
#
#                 # Separate the record into pieces at whitespace
#                 for piece in record.split():
#
#                     # Look for pieces such as auid=1001
#                     if "=" in piece:
#                         name, value = piece.split("=", 1)
#                         fields[name] = value
#
#                 # Get the details we need
#                 login_user = fields.get("auid", "unknown")
#                 effective_user = fields.get("euid", "unknown")
#                 success = fields.get("success", "unknown")
#
#                 # Display those details for this event
#                 print("Event:", event_id)
#                 print("Login user ID:", login_user)
#                 print("Effective user ID:", effective_user)
#                 print("Success:", success)
#                 print()
#             elif record.startswith("type=PATH "):
#                 print("File record for event:", event_id)
#                 print(record)

protected_file = "/root/payroll-demo.txt"
allowed_user_ids = ["1000"]  # admin user ID
alert_count = 0

for event_id in events:
    fields = {}
    found_protected_file = False

    # Gather the details for this event.
    for record in events[event_id]:
        if record.startswith("type=SYSCALL "):
            for piece in record.split():
                if "=" in piece:
                    name, value = piece.split("=", 1)
                    fields[name] = value

        elif record.startswith("type=PATH "):
            if f' name="{protected_file}"' in record:
                found_protected_file = True

    login_user = fields.get("auid", "")
    is_file_open = fields.get("SYSCALL") == "openat" or (
        fields.get("arch") == "c00000b7" and fields.get("syscall") == "56"
    )

    # Check the rule after reading all the records for this event.
    if (
        found_protected_file
        and is_file_open
        and fields.get("success") == "yes"
        and fields.get("euid") == "0"
        and login_user.isdecimal()
        and login_user != "4294967295"
        and login_user not in allowed_user_ids
    ):
        alert_count += 1
        print("AUDIT-01 | Unexpected privileged file access")
        print("Event:", event_id, "| Login user ID:", login_user)
        print("File:", protected_file)

print("Total audit alerts:", alert_count)



