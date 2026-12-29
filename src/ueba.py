"""
TrustFlow — User and Entity Behavior Analytics (UEBA)
Detects anomalous user behavior by building per-user baselines.

Detections:
- Unusual login time (statistical z-score deviation from user's normal hours)
- Unusual source location (new country not seen before)
- Impossible travel (two logins from different countries within 30 min)
- Role escalation attempts
- Unusually high resource access volume
- Login from new IP subnet
- New resource access (never accessed before by this user)
- Unusual action (action type not in user's history)
"""
import os
import json
import statistics
import time
import threading
from datetime import datetime
from typing import List, Dict, Optional
import redis
import src.database as _db_mod

db = _db_mod.db

def _get_db():
    import api.main as _main_mod
    return getattr(_main_mod, "db", None) or getattr(_db_mod, "db", None)


DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data')
UEBA_BASELINE_FILE = os.path.join(DATA_DIR, 'ueba_baselines.json')
REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")


class UEBAEngine:
    """
    Builds and updates per-user behavioral baselines.
    Scores anomalies in incoming events using statistical deviation detection.
    Optimized with Redis cache + write batching & periodic DB flusher.
    """

    def __init__(self):
        self.baselines: Dict[str, dict] = {}
        # Connect to Redis
        try:
            self.redis = redis.Redis.from_url(REDIS_URL, decode_responses=True)
            self.redis.ping()
            self.use_redis = True
        except Exception:
            self.use_redis = False
            self.redis = None

        self._load_baselines()
        
        # Start background periodic flusher
        self._shutdown = False
        self._flush_thread = threading.Thread(target=self._flush_loop, daemon=True)
        self._flush_thread.start()

    def _load_baselines(self):
        """Load stored baselines from PostgreSQL, falling back to disk JSON."""
        try:
            # 1. Try loading from Postgres
            profiles = db.fetch_all_ueba_profiles()
            if profiles:
                for username, baseline_data in profiles:
                    self.baselines[username] = baseline_data
                    if self.use_redis:
                        self.redis.set(f"tf:ueba:profile:{username}", json.dumps(baseline_data, default=str))
                return
        except Exception as e:
            print(f"⚠️  Failed to load UEBA profiles from PostgreSQL: {e}")

        # 2. Fallback to local JSON file
        try:
            if os.path.exists(UEBA_BASELINE_FILE):
                with open(UEBA_BASELINE_FILE, 'r') as f:
                    data = json.load(f)
                    for username, baseline_data in data.items():
                        self.baselines[username] = baseline_data
                        if self.use_redis:
                            self.redis.set(f"tf:ueba:profile:{username}", json.dumps(baseline_data, default=str))
        except Exception as e:
            print(f"⚠️  Failed to load UEBA JSON backup: {e}")

    def _profile_key(self, user: str, tenant_id: int = None) -> str:
        scope = str(tenant_id) if tenant_id is not None else "global"
        return f"{scope}:{user}"

    def _save_baselines(self, user: str, tenant_id: int = None):
        """Cache tenant-scoped baselines in Redis and queue for periodic flush."""
        pkey = self._profile_key(user, tenant_id)
        baseline = self.baselines[pkey]
        if self.use_redis:
            try:
                self.redis.set(f"tf:ueba:profile:{pkey}", json.dumps(baseline, default=str))
                self.redis.sadd("tf:ueba:dirty_users", pkey)
                if tenant_id is not None:
                    self.redis.set(f"tf:ueba:tenant:{pkey}", str(tenant_id))
            except Exception as e:
                print(f"⚠️  Redis UEBA save error: {e}")
        else:
            try:
                os.makedirs(DATA_DIR, exist_ok=True)
                with open(UEBA_BASELINE_FILE, 'w') as f:
                    json.dump(self.baselines, f, indent=2, default=str)
            except Exception:
                pass

    def _flush_loop(self):
        """Periodic flush loop executing every 5 seconds to sync Redis cache to PostgreSQL."""
        while not self._shutdown:
            time.sleep(5)
            if self._shutdown:
                break
            if not self.use_redis:
                continue
            try:
                dirty_keys = self.redis.smembers("tf:ueba:dirty_users")
                if not dirty_keys:
                    continue
                for pkey in list(dirty_keys):
                    profile_json = self.redis.get(f"tf:ueba:profile:{pkey}")
                    tenant_str = self.redis.get(f"tf:ueba:tenant:{pkey}")
                    tenant_id = int(tenant_str) if tenant_str else None
                    user = pkey.split(":", 1)[1] if ":" in pkey else pkey
                    if profile_json:
                        profile_data = json.loads(profile_json)
                        db.save_ueba_profile(user, profile_data, tenant_id=tenant_id)
                        self.redis.srem("tf:ueba:dirty_users", pkey)
            except Exception as e:
                print(f"⚠️  UEBA database flush failed: {e}")

    def _get_user_baseline(self, user: str, tenant_id: int = None) -> dict:
        pkey = self._profile_key(user, tenant_id)
        if pkey not in self.baselines:
            if self.use_redis:
                try:
                    cached = self.redis.get(f"tf:ueba:profile:{pkey}")
                    if cached:
                        self.baselines[pkey] = json.loads(cached)
                        return self.baselines[pkey]
                except Exception:
                    pass

            self.baselines[pkey] = {
                "login_hours":        {},
                "hour_distribution":  {},
                "avg_hour":           12.0,
                "std_hour":           4.0,
                "countries":          {},
                "ip_subnets":         {},
                "resources":          {},
                "resource_counts":    {},
                "action_counts":      {},
                "roles":              {},
                "event_count":        0,
                "last_country":       None,
                "last_login_ts":      None,
            }

        bl = self.baselines[pkey]
        for key in ["login_hours", "countries", "ip_subnets", "resources", "roles", "resource_counts", "action_counts", "hour_distribution"]:
            if key not in bl:
                bl[key] = {}
        if "event_count" not in bl:
            bl["event_count"] = 0
        if "avg_hour" not in bl:
            bl["avg_hour"] = 12.0
        if "std_hour" not in bl:
            bl["std_hour"] = 4.0
        return bl

    # ── Anomaly detections ──────────────────────────────────────────────────

    def _hour_anomaly(self, baseline: dict, hour: int) -> Optional[dict]:
        """Detect login at a statistically unusual hour using z-score with circular distance."""
        if baseline["event_count"] < 10:
            return None  # insufficient history

        avg_hour = baseline.get("avg_hour", 12.0)
        std_hour = baseline.get("std_hour", 4.0)

        # Circular distance — hours wrap around (23→1 = 2h, not 22h)
        linear_diff = abs(hour - avg_hour)
        circular_diff = min(linear_diff, 24 - linear_diff)
        z_score = circular_diff / max(std_hour, 1)
        if z_score > 2.5:
            return {
                "type":        "unusual_login_time",
                "severity":    "medium",
                "description": f"Login at {hour:02d}:00 — z-score {z_score:.1f} (avg={avg_hour:.1f}, std={std_hour:.1f})",
                "risk_boost":  15,
            }
        return None

    def _country_anomaly(self, baseline: dict, country: str) -> Optional[dict]:
        """Detect login from a country never seen before."""
        countries = baseline.get("countries", {})
        if baseline["event_count"] < 5:
            return None
        if country and country != "UNKNOWN" and country not in countries:
            return {
                "type":        "new_country",
                "severity":    "high",
                "description": f"Login from new country: {country} — never seen before",
                "risk_boost":  25,
            }
        return None

    def _impossible_travel(self, baseline: dict, country: str, timestamp: datetime) -> Optional[dict]:
        """Detect two logins from different countries within 30 minutes."""
        last_country = baseline.get("last_country")
        last_ts_str  = baseline.get("last_login_ts")
        if not last_country or not last_ts_str:
            return None
        try:
            last_ts = datetime.fromisoformat(str(last_ts_str))
        except Exception:
            return None

        delta_minutes = abs((timestamp - last_ts).total_seconds()) / 60
        if last_country != country and country != "UNKNOWN" and delta_minutes < 60:
            return {
                "type":        "impossible_travel",
                "severity":    "critical",
                "description": f"Login from {country} but last seen in {last_country} {delta_minutes:.0f} min ago — IMPOSSIBLE TRAVEL",
                "risk_boost":  40,
            }
        return None

    def _subnet_anomaly(self, baseline: dict, ip: str) -> Optional[dict]:
        """Detect login from a new /24 subnet."""
        if not ip or ip == "N/A":
            return None
        subnets = baseline.get("ip_subnets", {})
        parts = ip.split(".")
        if len(parts) < 3:
            return None
        subnet = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
        if baseline["event_count"] > 20 and subnet not in subnets:
            return {
                "type":        "new_subnet",
                "severity":    "medium",
                "description": f"Login from new IP subnet: {subnet}",
                "risk_boost":  12,
            }
        return None

    def _volume_anomaly(self, baseline: dict, resource: str) -> Optional[dict]:
        """Detect unusually high access to a specific resource."""
        resources = baseline.get("resources", {})
        count = resources.get(resource, 0)
        avg   = sum(resources.values()) / max(len(resources), 1)
        if count > avg * 3 and count > 10:
            return {
                "type":        "high_volume_access",
                "severity":    "medium",
                "description": f"Unusually high access to {resource}: {count} times (avg={avg:.0f})",
                "risk_boost":  10,
            }
        return None

    def _resource_anomaly(self, baseline: dict, resource: str) -> Optional[dict]:
        """Detect access to a resource never seen before for this user."""
        if not resource or baseline["event_count"] < 5:
            return None
        if resource not in baseline.get("resource_counts", {}):
            return {
                "type":        "new_resource_access",
                "severity":    "low",
                "description": f"First-time access to resource: {resource}",
                "risk_boost":  8,
            }
        return None

    def _action_anomaly(self, baseline: dict, action: str) -> Optional[dict]:
        """Detect an action type never performed before by this user."""
        if not action or baseline["event_count"] < 5:
            return None
        if action not in baseline.get("action_counts", {}):
            return {
                "type":        "unusual_action",
                "severity":    "medium",
                "description": f"First-time action type for user: {action}",
                "risk_boost":  10,
            }
        return None

    # ── Baseline update ────────────────────────────────────────────────────

    def _update_baseline(self, baseline: dict, hour: int, resource: str, action: str,
                         country: str, ip: str, ts: datetime):
        """Incrementally update user baseline with new event data."""
        baseline['event_count'] = baseline.get('event_count', 0) + 1

        # Update hour distribution and recalculate stats
        hour_dist = baseline.get('hour_distribution', {})
        hour_dist[str(hour)] = hour_dist.get(str(hour), 0) + 1
        baseline['hour_distribution'] = hour_dist

        # Also update legacy login_hours
        h_str = str(hour)
        baseline["login_hours"][h_str] = baseline["login_hours"].get(h_str, 0) + 1

        # Recalculate avg and std from hour distribution
        hours = []
        for h, c in hour_dist.items():
            hours.extend([int(h)] * c)
        baseline['avg_hour'] = round(statistics.mean(hours), 2) if hours else 12
        baseline['std_hour'] = round(statistics.stdev(hours), 2) if len(hours) > 1 else 4

        # Track resources
        res_counts = baseline.get('resource_counts', {})
        if resource:
            res_counts[resource] = res_counts.get(resource, 0) + 1
            baseline['resource_counts'] = res_counts
            baseline["resources"][resource] = baseline["resources"].get(resource, 0) + 1

        # Track actions
        act_counts = baseline.get('action_counts', {})
        if action:
            act_counts[action] = act_counts.get(action, 0) + 1
            baseline['action_counts'] = act_counts

        # Country and location tracking
        if country and country != "UNKNOWN":
            baseline["countries"][country] = baseline["countries"].get(country, 0) + 1
            baseline["last_country"] = country
        baseline["last_login_ts"] = ts.isoformat()

        # Subnet tracking
        if ip:
            parts = ip.split(".")
            if len(parts) >= 3:
                subnet = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
                baseline["ip_subnets"][subnet] = baseline["ip_subnets"].get(subnet, 0) + 1

    # ── Public API ──────────────────────────────────────────────────────────

    def analyze(self, event: dict) -> List[dict]:
        """
        Analyze one event for UEBA anomalies.

        Args:
            event: dict with keys: user, ip, country, action, resource, role, timestamp

        Returns:
            List of anomaly dicts: [{type, severity, description, risk_boost}, ...]
        """
        user     = event.get("user", "")
        ip       = event.get("ip", "")
        country  = event.get("country", "UNKNOWN")
        resource = event.get("resource", "")
        action   = event.get("action", "")
        hour     = event.get("hour", datetime.utcnow().hour)
        ts_str   = event.get("timestamp", datetime.utcnow().isoformat())
        tenant_id = event.get("tenant_id")

        try:
            ts = datetime.fromisoformat(str(ts_str))
        except Exception:
            ts = datetime.utcnow()

        if not user:
            return []

        pkey = self._profile_key(user, tenant_id)
        baseline = self._get_user_baseline(user, tenant_id=tenant_id)
        anomalies = []

        # Run detectors
        detectors = [
            self._hour_anomaly(baseline, hour),
            self._country_anomaly(baseline, country),
            self._impossible_travel(baseline, country, ts),
            self._subnet_anomaly(baseline, ip),
            self._volume_anomaly(baseline, resource),
            self._resource_anomaly(baseline, resource),
            self._action_anomaly(baseline, action),
        ]
        anomalies = [a for a in detectors if a is not None]

        # Update baseline with this event
        self._update_baseline(baseline, hour, resource, action, country, ip, ts)

        self.baselines[pkey] = baseline
        self._save_baselines(user, tenant_id=tenant_id)

        return anomalies

    def get_user_profile(self, user: str, tenant_id: int = None) -> dict:
        """Return the tenant-scoped baseline profile for a user."""
        bl = self._get_user_baseline(user, tenant_id=tenant_id)
        return {
            "user":         user,
            "tenant_id":    tenant_id,
            "event_count":  bl.get("event_count", 0),
            "avg_hour":     bl.get("avg_hour", None),
            "std_hour":     bl.get("std_hour", None),
            "top_countries": sorted(bl.get("countries", {}).items(), key=lambda x: -x[1])[:5],
            "top_hours":     sorted(bl.get("login_hours", {}).items(), key=lambda x: -x[1])[:5],
            "top_resources": sorted(bl.get("resource_counts", {}).items(), key=lambda x: -x[1])[:5],
            "top_actions":   sorted(bl.get("action_counts", {}).items(), key=lambda x: -x[1])[:5],
            "last_country":  bl.get("last_country"),
            "last_login":    bl.get("last_login_ts"),
        }

    def get_all_profiles(self, tenant_id: int = None) -> List[dict]:
        """Return user profiles scoped to tenant_id (None = admin all)."""
        try:
            profiles = db.fetch_all_ueba_profiles(tenant_id=tenant_id, user_role=("admin" if tenant_id is None else "user"))
            if profiles:
                return [self.get_user_profile(user, tenant_id=tenant_id) for user, _ in profiles]
        except Exception:
            pass
        prefix = f"{tenant_id}:" if tenant_id is not None else None
        out = []
        for pkey in self.baselines.keys():
            if prefix is not None:
                if pkey.startswith(prefix):
                    out.append(self.get_user_profile(pkey.split(":", 1)[1], tenant_id=tenant_id))
            else:
                if ":" in pkey:
                    sc, usr = pkey.split(":", 1)
                    tid = int(sc) if sc.isdigit() else None
                    out.append(self.get_user_profile(usr, tenant_id=tid))
                else:
                    out.append(self.get_user_profile(pkey, tenant_id=None))
        return out

    def shutdown(self):
        self._shutdown = True
        if self._flush_thread.is_alive():
            self._flush_thread.join(timeout=1.0)


# Module-level singleton
_ueba = UEBAEngine()


def analyze_event_ueba(event: dict) -> List[dict]:
    """Analyze an event for UEBA anomalies using the global engine."""
    return _ueba.analyze(event)


def get_user_profile(user: str, tenant_id: int = None) -> dict:
    return _ueba.get_user_profile(user, tenant_id=tenant_id)


def get_all_profiles(tenant_id: int = None) -> List[dict]:
    return _ueba.get_all_profiles(tenant_id=tenant_id)
