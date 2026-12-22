import numpy as np
import pandas as pd
import logging
import ntpath
import re

from ml.detector import minmax_normalize_scores

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

RULES = {
    'network': {
        'high_packet_rate':    {'weight': 0.8, 'label': 'High Packet Rate'},
        'long_flow_duration':  {'weight': 0.6, 'label': 'Long Flow Duration'},
        'large_byte_transfer': {'weight': 0.7, 'label': 'Large Byte Transfer'},
        'low_packet_size':     {'weight': 0.4, 'label': 'Low Packet Size'},
    },
    'system_log': {
        'failed_logon_event': {'weight': 0.25, 'label': 'Failed Logon Event (4625; review, not proof of attack)'},
        'sysmon_akagi_parent': {'weight': 0.75, 'label': 'Elevated Process With Akagi Parent (Sysmon 1; review)'},
        'audit_log_cleared':   {'weight': 0.9, 'label': 'Security Audit Log Cleared'},
        'service_installed':   {'weight': 0.6, 'label': 'Service Installation Requires Review'},
        'high_failed_logins':  {'weight': 0.9, 'label': 'High Failed Logins'},
        'odd_login_hour':      {'weight': 0.6, 'label': 'Odd Hour Login'},
        'privilege_escalation':{'weight': 1.0, 'label': 'Privilege Escalation'},
    },
    'file': {
        'executable_in_temp':  {'weight': 0.8, 'label': 'Executable in Temp'},
        'large_file_created':  {'weight': 0.5, 'label': 'Large File Created'},
        'hidden_file':         {'weight': 0.7, 'label': 'Hidden File Detected'},
    },
    'registry': {
        'autorun_entry':       {'weight': 0.9, 'label': 'Autorun Entry Added'},
        'suspicious_key':      {'weight': 0.8, 'label': 'Suspicious Registry Key'},
    }
}

class RiskScorer:

    # Default fusion weights for the ML anomaly component and the domain-rule
    # component. They sum to 1.0 and are exposed as constructor parameters so they
    # can be tuned per deployment. The 0.6 / 0.4 split is an empirical default, not
    # a learned optimum: it favours the unsupervised detector while letting expert
    # forensic rules meaningfully raise or confirm a score.
    # Refs: J. Kittler, M. Hatef, R. P. W. Duin, J. Matas, "On Combining Classifiers",
    #       IEEE TPAMI 20(3), 1998 (weighted-sum combination of classifier outputs);
    #       NIST SP 800-30 Rev.1, "Guide for Conducting Risk Assessments" (risk as a
    #       function of combined likelihood/impact factors).
    DEFAULT_ML_WEIGHT = 0.6
    DEFAULT_RULE_WEIGHT = 0.4

    def __init__(self, ml_weight=DEFAULT_ML_WEIGHT, rule_weight=DEFAULT_RULE_WEIGHT, network_thresholds=None):
        self.ml_weight = ml_weight
        self.rule_weight = rule_weight
        self.network_thresholds = network_thresholds or {
            'Flow Packets/s':10000, 'Flow Duration':100000000,
            'Flow Bytes/s':1000000, 'Packet Length Mean':10}
        if set(self.network_thresholds) != {'Flow Packets/s','Flow Duration','Flow Bytes/s','Packet Length Mean'} or any(
                not isinstance(v,(int,float)) or isinstance(v,bool) or not np.isfinite(v) or v < 0
                for v in self.network_thresholds.values()):
            raise ValueError('Invalid network heuristic thresholds')

    def detect_artifact_type(self, row):
        def has_value(col):
            value = row.get(col)
            if isinstance(value, str):
                return value.strip() != ''
            return pd.notna(value) if value is not None else False

        explicit = row.get('artifact_type')
        if isinstance(explicit, str) and explicit.strip().lower() in RULES:
            return explicit.strip().lower()

        if any(has_value(c) for c in ('Flow Duration','Flow Packets/s','Flow Bytes/s','Packet Length Mean')):
            return 'network'
        elif any(has_value(c) for c in ('EventID','LogonType')):
            return 'system_log'
        elif any(has_value(c) for c in ('FileName','FileExtension')):
            return 'file'
        elif any(has_value(c) for c in ('RegistryKey','RegistryValue')):
            return 'registry'
        else:
            return 'network'

    def apply_rules(self, row, artifact_type='network'):
        rule_score = 0.0
        matched_rules = []

        try:
            if artifact_type == 'network':
                if row.get('Flow Packets/s', 0) > self.network_thresholds['Flow Packets/s']:
                    rule_score += RULES['network']['high_packet_rate']['weight']
                    matched_rules.append(RULES['network']['high_packet_rate']['label'])
                if row.get('Flow Duration', 0) > self.network_thresholds['Flow Duration']:
                    rule_score += RULES['network']['long_flow_duration']['weight']
                    matched_rules.append(RULES['network']['long_flow_duration']['label'])
                if row.get('Flow Bytes/s', 0) > self.network_thresholds['Flow Bytes/s']:
                    rule_score += RULES['network']['large_byte_transfer']['weight']
                    matched_rules.append(RULES['network']['large_byte_transfer']['label'])
                if 'Packet Length Mean' in row and row['Packet Length Mean'] < self.network_thresholds['Packet Length Mean']:
                    rule_score += RULES['network']['low_packet_size']['weight']
                    matched_rules.append(RULES['network']['low_packet_size']['label'])

            elif artifact_type == 'system_log':
                # Event identity is an indicator, not proof of malicious intent.
                event = str(row.get('EventID', '')).removesuffix('.0')
                provider = str(row.get('Provider') or '').casefold()
                for number, rule in (('1102', 'audit_log_cleared'), ('7045', 'service_installed')):
                    expected = ({'microsoft-windows-eventlog', 'microsoft-windows-security-auditing'}
                                if number == '1102' else {'service control manager'})
                    if event == number and (not provider or provider in expected):
                        rule_score += RULES['system_log'][rule]['weight']
                        matched_rules.append(RULES['system_log'][rule]['label'])
                if event == '4625' and (not provider or provider == 'microsoft-windows-security-auditing'):
                    rule_score += RULES['system_log']['failed_logon_event']['weight']
                    matched_rules.append(RULES['system_log']['failed_logon_event']['label'])
                parent = ntpath.basename(str(row.get('ParentImage') or '')).casefold()
                command = str(row.get('ParentCommandLine') or '')
                if (provider == 'microsoft-windows-sysmon' and event == '1'
                        and parent in {'akagi.exe', 'akagi64.exe', 'akagi_64.exe', 'akagi32.exe', 'akagi_32.exe'}
                        and str(row.get('IntegrityLevel') or '').casefold() in {'high', 'system'}
                        and row.get('Image') and re.search(r'(?i)\bakagi(?:_?(?:32|64))?\.exe["\s]+\d+\b', command)):
                    rule_score += RULES['system_log']['sysmon_akagi_parent']['weight']
                    matched_rules.append(RULES['system_log']['sysmon_akagi_parent']['label'])
                if row.get('FailedLogins', 0) > 5:
                    rule_score += RULES['system_log']['high_failed_logins']['weight']
                    matched_rules.append(RULES['system_log']['high_failed_logins']['label'])
                if row.get('LoginHour', 12) < 6 or row.get('LoginHour', 12) > 22:
                    rule_score += RULES['system_log']['odd_login_hour']['weight']
                    matched_rules.append(RULES['system_log']['odd_login_hour']['label'])
                if row.get('PrivilegeLevel', '') == 'SYSTEM':
                    rule_score += RULES['system_log']['privilege_escalation']['weight']
                    matched_rules.append(RULES['system_log']['privilege_escalation']['label'])

            elif artifact_type == 'file':
                # A verified content indicator merits MEDIUM review (25/100),
                # independent of rule severity claims. This is policy, not ML confidence.
                if row.get('scan_status') == 'MATCHED' and row.get('yara_matches'):
                    rule_score += 0.25
                    matched_rules.extend('YARA: ' + hit['rule'] for hit in row['yara_matches'])
                path = str(row.get('FilePath', ''))
                path_parts = path.replace('\\', '/').lower().split('/')
                if any(part in {'temp', 'tmp'} for part in path_parts[:-1]) and path_parts[-1].endswith('.exe'):
                    rule_score += RULES['file']['executable_in_temp']['weight']
                    matched_rules.append(RULES['file']['executable_in_temp']['label'])
                if row.get('FileSizeBytes', 0) > 100000000:
                    rule_score += RULES['file']['large_file_created']['weight']
                    matched_rules.append(RULES['file']['large_file_created']['label'])
                if str(row.get('FileName', '')).startswith('.'):
                    rule_score += RULES['file']['hidden_file']['weight']
                    matched_rules.append(RULES['file']['hidden_file']['label'])

            elif artifact_type == 'registry':
                key = str(row.get('RegistryKey', ''))
                if any(part in {'run', 'runonce', 'autorun'} for part in key.replace('/', '\\').lower().split('\\')):
                    rule_score += RULES['registry']['autorun_entry']['weight']
                    matched_rules.append(RULES['registry']['autorun_entry']['label'])
                if any(s in key.lower() for s in ('cmd','powershell','wscript','temp')):
                    rule_score += RULES['registry']['suspicious_key']['weight']
                    matched_rules.append(RULES['registry']['suspicious_key']['label'])

        except (KeyError, TypeError) as e:
            logger.warning(f"Rule evaluation error at row: {e}")

        rule_score = min(rule_score, 1.0)
        return rule_score, matched_rules

    def get_anomaly_score_normalized(self, raw_scores):
        # Batch min-max normalization to [0, 100] (see ml.detector). Accepts an
        # array of decision-function scores; kept for backwards compatibility.
        return minmax_normalize_scores(raw_scores)

    def compute_risk_score(self, anomaly_score, rule_score):
        # Weighted-sum (convex combination) fusion of the two normalized signals.
        # anomaly_score is already on a 0-100 scale; rule_score is 0-1 so it is
        # scaled to 0-100 before weighting. Weights are configurable (see __init__).
        risk = (anomaly_score * self.ml_weight) + (rule_score * 100 * self.rule_weight)
        return round(min(risk, 100), 2)

    def assign_priority(self, risk_score):
        # Project triage policy bands; these are not CVSS vulnerability ratings.
        if risk_score >= 75:
            return 'CRITICAL'
        elif risk_score >= 50:
            return 'HIGH'
        elif risk_score >= 25:
            return 'MEDIUM'
        else:
            return 'LOW'

    def score_dataframe(self, df_clean, anomaly_scores):
        print("[+] Scoring artifacts...")
        total_records = len(df_clean)
        columns = list(df_clean.columns)

        # Normalize the whole batch of decision-function scores once (min-max to
        # [0, 100]) instead of applying a per-row sigmoid.
        normalized_scores = minmax_normalize_scores(anomaly_scores)

        record_ids = np.arange(total_records, dtype=np.int64)
        artifact_types = [None] * total_records
        anomaly_score_values = np.empty(total_records, dtype=np.float64)
        rule_score_values = np.empty(total_records, dtype=np.float64)
        risk_score_values = np.empty(total_records, dtype=np.float64)
        priorities = [None] * total_records
        matched_rules_list = [None] * total_records

        for i, row_values in enumerate(df_clean.itertuples(index=False, name=None)):
            row_dict = dict(zip(columns, row_values))
            artifact_type = self.detect_artifact_type(row_dict)
            a_score = float(normalized_scores[i])
            r_score, rules = self.apply_rules(row_dict, artifact_type)
            risk = self.compute_risk_score(a_score, r_score)

            artifact_types[i] = artifact_type
            anomaly_score_values[i] = round(a_score, 2)
            rule_score_values[i] = round(r_score * 100, 2)
            risk_score_values[i] = risk
            priorities[i] = self.assign_priority(risk)
            matched_rules_list[i] = ', '.join(rules) if rules else 'None'

            if i % 100000 == 0:
                print(f"[+] Processed {i}/{total_records} records...")

        df_results = pd.DataFrame({
            'record_id': record_ids,
            'artifact_type': artifact_types,
            'anomaly_score': anomaly_score_values,
            'rule_score': rule_score_values,
            'risk_score': risk_score_values,
            'priority': priorities,
            'matched_rules': matched_rules_list
        })

        df_results = df_results.sort_values('risk_score', ascending=False)
        print("[+] Scoring complete")
        return df_results

    def score_records(self, records, anomaly_scores=None, pe_malicious_floor=50, network_score_kind='anomaly'):
        """Score a list of artifact dicts (from the ingestion parsers).

        When `anomaly_scores` is provided (one raw IsolationForest score per
        network record), the full 60/40 fusion applies. Other evidence uses only
        source-specific rules, with risk == rule_score on a 0-100 scale.
        # Formula: Rules-only interim risk | Ref: rule engine, see FORMULAS.md#rules-only-risk
        """
        if not 0 <= pe_malicious_floor <= 100:
            raise ValueError('PE malicious priority floor must be 0..100')
        scored = []
        normalized = None
        if anomaly_scores is not None:
            if len(anomaly_scores) != len(records):
                raise ValueError('Anomaly scores must align with network records.')
            if any(self.detect_artifact_type(row) != 'network' for row in records):
                raise ValueError('Network anomaly scores cannot score non-network artifacts.')
            if network_score_kind == 'supervised':
                values = np.asarray(anomaly_scores, dtype=float)
                if not np.isfinite(values).all() or ((values < 0) | (values > 1)).any():
                    raise ValueError('Supervised scores must be finite and in [0,1].')
                normalized = values * 100
            elif network_score_kind == 'anomaly':
                normalized = minmax_normalize_scores(anomaly_scores)
            else:
                raise ValueError('Unknown network score semantics')
        for i, row in enumerate(records):
            artifact_type = self.detect_artifact_type(row)
            r_score, rules = self.apply_rules(row, artifact_type)
            if anomaly_scores is not None:
                a_score = float(normalized[i])
                risk = self.compute_risk_score(a_score, r_score)
                anomaly_out = round(a_score, 2) if network_score_kind == 'anomaly' else None
            else:
                anomaly_out = None
                risk = round(min(r_score * 100, 100), 2)
            explanation = ('Existing network anomaly/rule scoring policy.' if anomaly_scores is not None
                           else 'Existing evidence rules; no network anomaly model applied.')
            if anomaly_scores is not None and network_score_kind == 'supervised':
                explanation = 'Network review risk uses the configured ML/rule weights with the direct uncalibrated tree score; higher attack scores increase risk.'
            pe_ml = row.get('pe_ml') or {}
            if artifact_type == 'file' and pe_ml.get('status') == 'CLASSIFIED':
                if pe_ml.get('prediction') == 'malicious':
                    # Independent review floor, not an additive duplicate of YARA.
                    risk = max(risk, pe_malicious_floor)
                    explanation = f'PE model predicts malicious: review floor {pe_malicious_floor}; final risk is max(existing rule risk, floor). Prediction requires investigation.'
                else:
                    explanation = 'PE model predicts benign; existing forensic rule risk is retained. No guarantee of safety.'
            scored.append({
                **row,
                "artifact_type": artifact_type,
                "anomaly_score": anomaly_out,
                "rule_score": round(r_score * 100, 2),
                "risk_score": risk,
                "priority": self.assign_priority(risk),
                "risk_explanation": explanation,
                "matched_rules": ', '.join(rules) if rules else 'None',
            })
        scored.sort(key=lambda a: a["risk_score"], reverse=True)
        return scored
