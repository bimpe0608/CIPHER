# Store the location of the log file
log_file = "data/payroll-audit-raw.log"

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