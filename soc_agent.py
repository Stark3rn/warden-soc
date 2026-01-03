import time
import json
from telemetry_collector import TelemetryCollector
from detection_rules import HighCPURule, HighNetworkTrafficRule, SuspiciousProcessRule, HighMemoryUsageRule

class SOCAgent:
    def __init__(self):
        self.collector = TelemetryCollector()
        self.rules = []
        self.alerts = []
        self.log_file = "soc_alerts.log"
        self.json_log_file = "soc_alerts.json"
        
        self.initialize_rules()
    
    def initialize_rules(self):
        self.rules.append(HighCPURule(threshold=80.0))
        self.rules.append(HighNetworkTrafficRule(threshold_mb=500))
        self.rules.append(SuspiciousProcessRule())
        self.rules.append(HighMemoryUsageRule(threshold=85.0))
        print(f"[SOC Agent] {len(self.rules)} règles de détection initialisées")
    
    def analyze_snapshot(self, snapshot):
        triggered_alerts = []
        
        for rule in self.rules:
            alert = rule.evaluate(snapshot)
            if alert:
                triggered_alerts.append(alert)
                self.alerts.append(alert)
                self.log_alert(alert)
        
        return triggered_alerts
    
    def log_alert(self, alert):
        with open(self.log_file, 'a', encoding='utf-8') as f:
            f.write(str(alert))
            f.write("\n")
        
        alert_dict = {
            'timestamp': alert.timestamp.isoformat(),
            'rule_name': alert.rule_name,
            'severity': alert.severity,
            'description': alert.description,
            'evidence': alert.evidence,
            'recommendation': alert.recommendation
        }
        
        with open(self.json_log_file, 'a', encoding='utf-8') as f:
            json.dump(alert_dict, f, ensure_ascii=False)
            f.write("\n")
    
    def run_single_analysis(self):
        print("\n[SOC Agent] Collecte en cours...")
        snapshot = self.collector.collect_snapshot()
        
        print(snapshot)
        
        print("[SOC Agent] Analyse avec les règles de détection...")
        alerts = self.analyze_snapshot(snapshot)
        
        if alerts:
            print(f"\n[!] {len(alerts)} alerte(s) déclenchée(s):")
            for alert in alerts:
                print(alert)
        else:
            print("\n[OK] Aucune anomalie détectée")
        
        return snapshot
    
    def run_continuous_monitoring(self, interval=10):
        print(f"\n[SOC Agent] Démarrage de la surveillance continue (intervalle: {interval}s)")
        print("[SOC Agent] Appuyez sur Ctrl+C pour arrêter\n")
        
        try:
            while True:
                snapshot = self.collector.collect_snapshot()
                print(f"\n[{snapshot.timestamp.strftime('%H:%M:%S')}] Analyse système...")
                
                alerts = self.analyze_snapshot(snapshot)
                
                if alerts:
                    print(f"[!] {len(alerts)} alerte(s) déclenchée(s)")
                    for alert in alerts:
                        print(f"  - [{alert.severity}] {alert.rule_name}")
                else:
                    print("[OK] Système normal")
                
                time.sleep(interval)
                
        except KeyboardInterrupt:
            print("\n\n[SOC Agent] Surveillance arrêtée par l'utilisateur")
            print(f"[SOC Agent] Total d'alertes générées: {len(self.alerts)}")
    
    def export_system_state(self, filename="system_state.txt"):
        print(f"\n[SOC Agent] Export de l'état système vers {filename}...")
        
        snapshot = self.collector.collect_snapshot()
        
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(str(snapshot))
            f.write("\n\n=== Top Processus Détaillés ===\n")
            for i, proc in enumerate(snapshot.top_processes, 1):
                f.write(f"\n{i}. {proc.name} (PID: {proc.pid})\n")
                f.write(f"   Utilisateur: {proc.username}\n")
                f.write(f"   CPU: {proc.cpu_percent}%\n")
                f.write(f"   Mémoire: {proc.memory_percent:.2f}%\n")
        
        print(f"[SOC Agent] Export terminé: {filename}")
    
    def show_statistics(self):
        if not self.alerts:
            print("\n[SOC Agent] Aucune alerte enregistrée")
            return
        
        print(f"\n=== Statistiques SOC ===")
        print(f"Total d'alertes: {len(self.alerts)}")
        
        severity_count = {}
        for alert in self.alerts:
            severity_count[alert.severity] = severity_count.get(alert.severity, 0) + 1
        
        print("\nPar sévérité:")
        for severity, count in severity_count.items():
            print(f"  - {severity}: {count}")
        
        rule_count = {}
        for alert in self.alerts:
            rule_count[alert.rule_name] = rule_count.get(alert.rule_name, 0) + 1
        
        print("\nPar règle:")
        for rule, count in rule_count.items():
            print(f"  - {rule}: {count}")