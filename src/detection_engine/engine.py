import os
import re
import threading
import urllib.parse
import yaml
from datetime import datetime, timedelta

class RuleEngine:
    def __init__(self, rules_dir=None):
        if rules_dir is None:
            rules_dir = os.path.join(os.path.dirname(__file__), 'rules')
        self.rules_dir = rules_dir
        self.rules = {}
        self.rule_mtimes = {}
        self._lock = threading.RLock()
        self.load_rules()

    def load_rules(self):
        """Load and parse all rules in the rules directory."""
        if not os.path.exists(self.rules_dir):
            os.makedirs(self.rules_dir, exist_ok=True)
            return

        new_rules = {}
        new_mtimes = {}
        for filename in os.listdir(self.rules_dir):
            if filename.endswith(('.yaml', '.yml')):
                filepath = os.path.join(self.rules_dir, filename)
                try:
                    mtime = os.path.getmtime(filepath)
                    new_mtimes[filename] = mtime
                    
                    with open(filepath, 'r') as f:
                        rule_data = yaml.safe_load(f)
                    
                    if not rule_data or 'id' not in rule_data:
                        print(f"⚠️ Skip invalid rule in {filename}: Missing 'id'")
                        continue

                    # Precompile regex patterns for performance
                    if 'conditions' in rule_data:
                        for cond in rule_data['conditions']:
                            if cond.get('operator') == 'regex' and 'patterns' in cond:
                                cond['_compiled'] = [re.compile(p, re.IGNORECASE) for p in cond['patterns']]
                            elif cond.get('operator') == 'regex' and 'pattern' in cond:
                                cond['_compiled'] = [re.compile(cond['pattern'], re.IGNORECASE)]

                    new_rules[rule_data['id']] = rule_data
                except Exception as e:
                    print(f"❌ Error loading rule file {filename}: {e}")

        self.rules = new_rules
        self.rule_mtimes = new_mtimes
        print(f"⚙️ Loaded {len(self.rules)} detection rules from {self.rules_dir}")

    def check_hot_reload(self):
        """Check if any rule file has been updated/added/deleted and reload."""
        if not os.path.exists(self.rules_dir):
            return

        need_reload = False
        current_files = set(f for f in os.listdir(self.rules_dir) if f.endswith(('.yaml', '.yml')))
        
        # Check for new or modified files
        for filename in current_files:
            filepath = os.path.join(self.rules_dir, filename)
            try:
                mtime = os.path.getmtime(filepath)
                if filename not in self.rule_mtimes or self.rule_mtimes[filename] != mtime:
                    need_reload = True
                    break
            except OSError:
                pass

        # Check for deleted files
        if not need_reload and set(self.rule_mtimes.keys()) != current_files:
            need_reload = True

        if need_reload:
            with self._lock:
                print("🔄 Detection rules change detected. Hot reloading rules...")
                self.load_rules()

    def evaluate(self, event: dict, db=None) -> list:
        """
        Evaluate the event against all loaded rules.
        Returns a list of triggered rule match dictionaries.
        """
        # Always check for updates before evaluating
        self.check_hot_reload()

        triggered_matches = []
        for rule_id, rule in self.rules.items():
            try:
                if self._evaluate_rule(rule, event, db):
                    triggered_matches.append({
                        "triggered": True,
                        "rule_id": rule['id'],
                        "name": rule['name'],
                        "severity": rule.get('severity', 'LOW').upper(),
                        "attack_type": rule.get('attack_type', 'unknown'),
                        "mitre_technique": rule.get('mitre_technique', ''),
                        "explanation": self._format_explanation(rule, event)
                    })
            except Exception as e:
                print(f"❌ Error evaluating rule {rule_id}: {e}")

        return triggered_matches

    def _evaluate_rule(self, rule: dict, event: dict, db) -> bool:
        """Helper to check if a single rule triggers for the event."""
        # 1. Evaluate standard field conditions
        if 'conditions' in rule:
            for cond in rule['conditions']:
                if not self._evaluate_condition(cond, event):
                    return False  # All conditions must match (AND)

        # 2. Evaluate aggregation/stateful check
        if 'aggregation' in rule:
            if not db:
                return False  # Stateful checks need database
            if not self._evaluate_aggregation(rule['aggregation'], event, db):
                return False

        # If we got here, all conditions/aggregations passed
        return True

    def _evaluate_condition(self, cond: dict, event: dict) -> bool:
        field = cond.get('field')
        operator = cond.get('operator', 'contains')
        
        # Get raw value from event; URL-decode resource/command_line to catch %3Cscript / encoded SQLi
        val = event.get(field)
        if val is None:
            return False
        raw_str = str(val)
        if field in ('resource', 'command_line', 'action'):
            try:
                raw_str = urllib.parse.unquote(raw_str)
            except Exception:
                pass
        val_str = raw_str.lower()

        if operator == 'contains':
            target = cond.get('value', '').lower()
            return target in val_str

        elif operator == 'equals':
            target = cond.get('value', '').lower()
            return val_str == target

        elif operator == 'regex':
            compiled_regexes = cond.get('_compiled', [])
            for rx in compiled_regexes:
                if rx.search(val_str):
                    return True
            return False

        elif operator == 'is_failure':
            return val_str in ('failure', 'error', 'fail', 'denied') or (
                val_str.isdigit() and not (200 <= int(val_str) < 400)
            )

        return False

    def _evaluate_aggregation(self, agg: dict, event: dict, db) -> bool:
        """Perform database aggregation check (e.g. brute force check)."""
        field = agg.get('field')
        value = agg.get('value')
        window_str = agg.get('window', '5m')
        threshold = agg.get('threshold', 5)
        group_by = agg.get('group_by', 'ip')

        # Translate window string to timedelta
        match = re.match(r'(\d+)([smh])', window_str)
        if not match:
            return False
        amount, unit = int(match.group(1)), match.group(2)
        if unit == 's':
            delta = timedelta(seconds=amount)
        elif unit == 'm':
            delta = timedelta(minutes=amount)
        else:
            delta = timedelta(hours=amount)

        # Resolve group_by value
        group_val = event.get(group_by)
        if not group_val:
            return False

        # Query database for matching events (STRICTLY tenant-scoped!)
        from src.database import LogEvent
        ts_session_factory = getattr(db, 'TsSession', db.Session)
        session = ts_session_factory()
        try:
            start_time = datetime.utcnow() - delta

            # Count historical events matching the aggregation criteria
            query = session.query(LogEvent).filter(
                getattr(LogEvent, group_by) == group_val,
                LogEvent.timestamp >= start_time
            )
            tenant_id = event.get('tenant_id')
            if tenant_id is not None:
                query = query.filter(LogEvent.tenant_id == tenant_id)

            # Apply additional filters
            if field == 'status' and value == 'failure':
                query = query.filter(LogEvent.status == 'failure')
            elif field:
                query = query.filter(getattr(LogEvent, field) == value)

            # Count recent occurrences
            recent_count = query.count()
            
            # Since this is evaluated *during* pipeline execution before insert,
            # we check if historical count + 1 (current event) >= threshold
            return (recent_count + 1) >= threshold
        except Exception as e:
            print(f"❌ Error evaluating aggregation for rule: {e}")
            return False
        finally:
            session.close()

    def _format_explanation(self, rule: dict, event: dict) -> str:
        """Format explanation text using rule details and event values."""
        name = rule['name']
        ip = event.get('ip', 'N/A')
        user = event.get('user', 'N/A')
        action = event.get('action', 'N/A')
        resource = event.get('resource', 'N/A')
        
        desc = rule.get('description', '')
        if 'aggregation' in rule:
            agg = rule['aggregation']
            return f"Stateful detection '{name}': {desc} (IP: {ip}, User: {user}) within {agg.get('window', '5m')} threshold."
        
        return f"Rule match '{name}': {desc} triggered by {user} from {ip} on {action} {resource}."
