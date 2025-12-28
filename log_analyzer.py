import re #for Regex
import sys #for command line arguments
import os #for file operations
import datetime #for date and time
from urllib.parse import unquote #for URL decode
from patterns import ATTACK_PATTERNS as patterns , SEVERITY_LEVELS as sev_levels


if(len(sys.argv) != 2):
    print("Usage: python log_analyzer.py <log_file>")
    sys.exit(1)

if sys.argv[1] == "-h" or sys.argv[1] == "--help":
    print("To investigate log files and anomalies in those files. \n Usage: python log_analyzer.py <log_file>")
    sys.exit(0)

log_file = sys.argv[1]

if log_file.endswith(".log") == False:
    print("Please provide a log file")
    sys.exit(1)

if not os.path.exists(log_file):
    print("Log file does not exist")
    sys.exit(1)

if __name__=="__main__":
    total_line =0
    total_threat =0
    rapor_lines =""
    threats_by_type = {}
    attacker_ip={}
    compiled_patterns = {attack: [re.compile(p, re.IGNORECASE) for p in plist] for attack, plist in patterns.items()}
    with open(log_file, "r") as file:
        for lines, line in enumerate(file):
            found = False
            total_line = total_line +1
            decoded_line = unquote(line)
            for attack_type, pattern in compiled_patterns.items():
                if found:
                    break
                for pt in pattern:
                    if pt.search(decoded_line):
                        print(str(lines + 1) + ".Line: " + line.strip() + "  Attack: " + attack_type)
                        severity = sev_levels.get(attack_type, "UNKNOWN")
                        found = True
                        rapor_lines = rapor_lines + (str(lines + 1) + ".Line: " +"Severity: " + severity + " " + line.strip() + "  Attack: " + attack_type + "\n")
                        threats_by_type[attack_type] = threats_by_type.get(attack_type, 0) + 1
                        total_threat = total_threat +1
                        attacker_ip[line.split("-")[0].strip()] = attacker_ip.get(line.split("-")[0].strip(), 0) + 1
                        break
                    
    print("Total Count:" +str(total_line))
    print("Total Threat:" + str(total_threat))
    print("Threats by type:")
    for attack_type, count in threats_by_type.items():
        print("  " + attack_type + ": " + str(count))                   
    with open("rapor.txt", "a") as dosya:
        dosya.write("Analyzer Start : " + str(datetime.datetime.now()))
        dosya.write("\n")
        dosya.write("Total Count:" +str(total_line))
        dosya.write("\n")
        dosya.write("Total Threat:" + str(total_threat))
        dosya.write("\n")
        dosya.write("Threats by type:")
        dosya.write("\n")
        for attack_type, count in threats_by_type.items():
            dosya.write(attack_type + ": " + str(count))
            dosya.write("\n")
        dosya.write("\n")
        dosya.write("Attacker IP:")
        dosya.write("\n")
        for ip, count in attacker_ip.items():
            dosya.write(ip + ": " + str(count))
            dosya.write("\n")
        dosya.write("\n")
        dosya.write(rapor_lines)
        dosya.write("\n")
        dosya.write("************************************")
        dosya.write("\n")

        