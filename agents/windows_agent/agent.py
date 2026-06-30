import os
import sys
import time
import json
import socket
import hashlib
import requests
from datetime import datetime

# Keep track of already scanned process PIDs to detect only *new* processes
_seen_pids = set()

def calculate_sha256(filepath: str) -> str:
    """Calculate SHA256 of executable if readable."""
    if not filepath or not os.path.exists(filepath):
        return ""
    try:
        h = hashlib.sha256()
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return ""

class WindowsEDRAgent:
    def __init__(self, server_url: str, api_key: str, interval: int = 2):
        self.server_url = server_url.rstrip("/")
        self.api_key = api_key
        self.interval = interval
        self.hostname = socket.gethostname()
        self.queue_file = os.path.expandvars("%TEMP%\\trustflow_edr_queue.json")
        self.headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json"
        }
        self._load_offline_queue()

    def _load_offline_queue(self):
        if os.path.exists(self.queue_file):
            try:
                with open(self.queue_file, "r") as f:
                    self.offline_queue = json.load(f)
            except Exception:
                self.offline_queue = []
        else:
            self.offline_queue = []

    def _save_offline_queue(self):
        try:
            with open(self.queue_file, "w") as f:
                json.dump(self.offline_queue, f, indent=2)
        except Exception as e:
            print(f"[-] Failed to write offline queue: {e}")

    def collect_telemetry(self) -> list:
        """Scan active Windows processes."""
        events = []
        try:
            import psutil
        except ImportError:
            print("[!] psutil is not installed. Run 'pip install psutil'.")
            return events

        # Initialize seen PIDs on first run so we don't dump hundreds of existing processes
        global _seen_pids
        is_first_run = len(_seen_pids) == 0

        for proc in psutil.process_iter(['pid', 'name', 'username', 'cmdline', 'exe', 'ppid', 'connections']):
            try:
                pid = proc.info['pid']
                if pid in _seen_pids:
                    continue
                _seen_pids.add(pid)
                
                # Skip reporting existing PIDs on first run (just baseline)
                if is_first_run:
                    continue

                # Resolve parent process name
                parent_name = ""
                if proc.info['ppid']:
                    try:
                        parent_name = psutil.Process(proc.info['ppid']).name()
                    except Exception:
                        pass

                # Resolve active connections
                conns = []
                for conn in proc.info.get('connections') or []:
                    if conn.status == 'ESTABLISHED':
                        conns.append({
                            "local_ip": conn.laddr.ip if conn.laddr else "",
                            "local_port": conn.laddr.port if conn.laddr else 0,
                            "remote_ip": conn.raddr.ip if conn.raddr else "",
                            "remote_port": conn.raddr.port if conn.raddr else 0,
                            "status": conn.status
                        })

                exe_path = proc.info.get('exe') or ""
                sha256 = calculate_sha256(exe_path)
                cmdline = " ".join(proc.info.get('cmdline') or [])

                event = {
                    "hostname": self.hostname,
                    "username": proc.info.get('username') or "SYSTEM",
                    "timestamp": datetime.utcnow().isoformat() + "Z",
                    "process_name": proc.info.get('name') or "",
                    "parent_process": parent_name,
                    "command_line": cmdline,
                    "pid": pid,
                    "sha256": sha256,
                    "network_connections": conns,
                    "event_type": "process_creation"
                }
                
                # Tag special Event Type if PowerShell execution
                if "powershell" in (proc.info.get('name') or "").lower():
                    event["event_type"] = "powershell"

                events.append(event)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
            except Exception as e:
                print(f"[-] Telemetry collection error for pid: {e}")
                
        return events

    def send_events(self, events: list):
        """Batch events, attempt sending, or cache in offline queue if offline."""
        if not events and not self.offline_queue:
            return

        all_events = self.offline_queue + events
        self.offline_queue = []

        batch_size = 50
        failed_events = []

        for i in range(0, len(all_events), batch_size):
            batch = all_events[i:i+batch_size]
            url = f"{self.server_url}/api/edr/telemetry"
            try:
                resp = requests.post(url, headers=self.headers, json={"events": batch}, timeout=10)
                if resp.status_code == 200:
                    print(f"[+] Sent batch of {len(batch)} events to TrustFlow")
                else:
                    print(f"[-] TrustFlow rejected batch (status: {resp.status_code})")
                    failed_events.extend(batch)
            except Exception as e:
                print(f"[-] Server connection failed, caching {len(batch)} events: {e}")
                failed_events.extend(batch)

        if failed_events:
            self.offline_queue.extend(failed_events)
            self._save_offline_queue()
        else:
            if os.path.exists(self.queue_file):
                try:
                    os.remove(self.queue_file)
                except Exception:
                    pass

    def run(self):
        print(f"[+] Starting TrustFlow Windows EDR Agent on '{self.hostname}'")
        print(f"[+] Target Server: {self.server_url}")
        
        while True:
            try:
                events = self.collect_telemetry()
                self.send_events(events)
            except KeyboardInterrupt:
                print("\n[+] EDR agent stopped.")
                break
            except Exception as e:
                print(f"[-] EDR agent runner error: {e}")
            time.sleep(self.interval)

if __name__ == "__main__":
    server = os.getenv("TRUSTFLOW_SERVER", "http://localhost:8000")
    key = os.getenv("TRUSTFLOW_API_KEY", "test-api-key")
    agent = WindowsEDRAgent(server_url=server, api_key=key)
    agent.run()
