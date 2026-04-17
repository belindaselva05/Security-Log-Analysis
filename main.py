from collections import defaultdict
import datetime

# Read log file
with open("logs.txt", "r") as file:
    logs = file.readlines()

failed_logins = defaultdict(int)

print("Suspicious Activity Report:\n")

# Analyze logs
for log in logs:
    if "Failed login" in log:
        ip = log.split()[-1]
        failed_logins[ip] += 1

    if "Access to /admin" in log:
        print(f"WARNING: Unauthorized admin access -> {log.strip()}")

# Alert for multiple failed logins
for ip, count in failed_logins.items():
    if count >= 3:
        print(f"ALERT: {ip} has {count} failed login attempts")

# Total summary
total_failed = sum(failed_logins.values())
print(f"\nTotal Failed Login Attempts: {total_failed}")

# Save report to file (UTF-8 FIX)
with open("report.txt", "w", encoding="utf-8") as f:
    f.write("Security Log Analysis Report\n")
    f.write("Generated on: " + str(datetime.datetime.now()) + "\n\n")

    for ip, count in failed_logins.items():
        if count >= 3:
            f.write(f"{ip} - {count} failed login attempts\n")

    f.write(f"\nTotal Failed Login Attempts: {total_failed}\n")

print("\nReport saved as report.txt")