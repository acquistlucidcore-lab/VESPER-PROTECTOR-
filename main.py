import os, sys, re, json, hashlib, argparse, subprocess, shutil, tempfile, time
from pathlib import Path
from datetime import datetime

APP = "VESPER PROTECTOR"
EXTENSIONS = {".exe",".dll",".sys",".scr",".bat",".cmd",".ps1",".vbs",".js",".py",".hta",".msi",".jar",".lnk",".zip",".7z",".rar",".docm",".xlsm"}
MAX_TEXT = 5 * 1024 * 1024

# Patterns identify suspicious indicators only. Values are never printed or stored.
PATTERNS = [
    ("Discord webhook indicator", re.compile(rb"https?://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/[0-9]{5,}/[A-Za-z0-9._-]{15,}", re.I), "HIGH"),
    ("Telegram bot-token-like indicator", re.compile(rb"\b[0-9]{6,12}:[A-Za-z0-9_-]{30,}\b"), "HIGH"),
    ("Discord bot-token-like indicator", re.compile(rb"(?i)\b(?:mfa\.[A-Za-z0-9_-]{20,}|[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{20,})\b"), "HIGH"),
    ("Private key marker", re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "CRITICAL"),
    ("Possible API key/secret assignment", re.compile(rb"(?i)(?:api[_-]?key|client[_-]?secret|access[_-]?token|password)\s*[:=]\s*['\"][^'\"\r\n]{8,}['\"]"), "MEDIUM"),
    ("Suspicious PowerShell download/execute pattern", re.compile(rb"(?i)(?:DownloadString|Invoke-WebRequest).{0,200}(?:Invoke-Expression|IEX)"), "HIGH"),
    ("Encoded PowerShell command indicator", re.compile(rb"(?i)powershell(?:\.exe)?\s+.{0,80}-(?:enc|encodedcommand)\b"), "MEDIUM"),
    ("Suspicious persistence reference", re.compile(rb"(?i)(?:CurrentVersion\\Run|ScheduledTasks|schtasks\s+/create|New-Service)"), "MEDIUM"),
    ("Credential/browser data access indicator", re.compile(rb"(?i)(?:Login Data|Cookies|Local State|Login Data\. Forensic)"), "MEDIUM"),
    ("Potential process injection API", re.compile(rb"(?i)(?:VirtualAllocEx|WriteProcessMemory|CreateRemoteThread)"), "MEDIUM"),
]

def banner():
    print("\033[95m" + r"""
 __      __ ___  ___ ___ ___ ___
 \ \    / /| __|| __/ __| __|   \
  \ \/\/ / | _| | _|\__ \ _|| |) |
   \_/\_/  |___||___|___/___|___/
          P R O T E C T O R
""" + "\033[0m")
    print(" Advanced Windows Threat & Indicator Scanner\n")

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024*1024), b""):
            h.update(chunk)
    return h.hexdigest()

def scan_file(path):
    findings = []
    try:
        size = path.stat().st_size
        digest = sha256(path)
        if size <= MAX_TEXT:
            data = path.read_bytes()
            for name, pattern, severity in PATTERNS:
                matches = list(pattern.finditer(data))
                if matches:
                    findings.append({"category": name, "severity": severity,
                                     "count": len(matches),
                                     "evidence": "Indicator matched; secret/value redacted."})
        # Heuristic only: executable/script extensions are not inherently malicious.
        return {"path": str(path), "size": size, "sha256": digest,
                "findings": findings, "status": "SUSPICIOUS" if findings else "NO INDICATOR FOUND"}
    except (PermissionError, OSError) as e:
        return {"path": str(path), "status": "ERROR", "error": str(e)}

def defender_status():
    if os.name != "nt":
        return "Microsoft Defender status available only on Windows."
    try:
        cmd = ["powershell", "-NoProfile", "-Command",
               "Get-MpComputerStatus | Select-Object -ExpandProperty AntivirusEnabled"]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        return ("AntivirusEnabled: " + p.stdout.strip()) if p.returncode == 0 else "Defender status unavailable."
    except Exception:
        return "Defender status unavailable."

def defender_quick_scan():
    if os.name != "nt":
        return "Quick scan is supported on Windows only."
    try:
        p = subprocess.run(["powershell","-NoProfile","-Command","Start-MpScan -ScanType QuickScan"],
                           capture_output=True, text=True, timeout=900)
        return "Microsoft Defender quick scan requested." if p.returncode == 0 else "Defender scan could not be started: " + p.stderr[:300]
    except Exception as e:
        return "Defender scan error: " + str(e)

def scan_target(target):
    target = Path(target).expanduser().resolve()
    results = []
    if target.is_file():
        files = [target]
    elif target.is_dir():
        files = (p for p in target.rglob("*") if p.is_file())
    else:
        raise FileNotFoundError(f"Target does not exist: {target}")
    for i, p in enumerate(files, 1):
        if p.suffix.lower() not in EXTENSIONS and not target.is_file():
            continue
        result = scan_file(p)
        results.append(result)
        status = result.get("status")
        print(f"[{i}] {status}: {p}")
        for finding in result.get("findings", []):
            print(f"    [{finding['severity']}] {finding['category']} ({finding['count']} match(es))")
    return results

def save_report(results, output="vesper_report.json"):
    report = {"tool": APP, "generated": datetime.now().astimezone().isoformat(),
              "note": "Heuristic indicator scan; not a guarantee of malware absence. Secret values are redacted.",
              "results": results}
    Path(output).write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\nReport saved: {Path(output).resolve()}")

def main():
    banner()
    parser = argparse.ArgumentParser(description=APP)
    parser.add_argument("target", nargs="?", help="File or folder to scan")
    parser.add_argument("--defender-status", action="store_true")
    parser.add_argument("--defender-quick-scan", action="store_true")
    parser.add_argument("--report", default="vesper_report.json")
    args = parser.parse_args()

    if args.defender_status:
        print(defender_status())
    if args.defender_quick_scan:
        print(defender_quick_scan())
    target = args.target
    if not target and not (args.defender_status or args.defender_quick_scan):
        target = input("Enter file/folder path to scan: ").strip().strip('"')
    if target:
        print("\n[+] Starting scan...\n")
        results = scan_target(target)
        save_report(results, args.report)
        total = len(results)
        flagged = sum(1 for x in results if x.get("findings"))
        print(f"\nCompleted. Files checked: {total} | Flagged: {flagged}")
    print("\nNote: No files are deleted or modified. Review findings and use Microsoft Defender for remediation.")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nScan cancelled by user.")
        sys.exit(130)
    except Exception as exc:
        print(f"\nFatal error: {exc}")
        sys.exit(1)
