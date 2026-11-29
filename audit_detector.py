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