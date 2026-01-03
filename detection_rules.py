from abc import ABC, abstractmethod
import time
from alert import Alert


class DetectionRule(ABC):
    
    def __init__(self, name, description):
        self.name = name
        self.description = description
    
    @abstractmethod
    def evaluate(self, snapshot):
        pass


class HighCPURule(DetectionRule):
    def __init__(self, threshold=80.0):
        super().__init__(
            name="High CPU Usage Detection",
            description=f"Détecte une utilisation CPU > {threshold}%"
        )
        self.threshold = threshold
        self.violations = 0
    
    def evaluate(self, snapshot):
        if snapshot.cpu_percent > self.threshold:
            self.violations += 1
            
            if self.violations >= 2:
                top_procs = []
                for i, proc in enumerate(snapshot.top_processes[:3]):
                    top_procs.append(f"{proc.name} (PID {proc.pid}): {proc.cpu_percent}%")
                
                evidence = {
                    "cpu_usage": f"{snapshot.cpu_percent}%",
                    "threshold": f"{self.threshold}%",
                    "top_processes": ", ".join(top_procs),
                    "consecutive_violations": self.violations
                }
                
                alert = Alert(
                    rule_name=self.name,
                    severity="HIGH",
                    description=f"Utilisation CPU élevée détectée: {snapshot.cpu_percent}%",
                    evidence=evidence,
                    recommendation="Investiguer les processus consommateurs. Vérifier si un cryptominer ou DoS est en cours."
                )
                
                self.violations = 0 
                return alert
        else:
            self.violations = 0
        
        return None


class HighNetworkTrafficRule(DetectionRule):
    def __init__(self, threshold_mb=500):
        super().__init__(
            name="High Network Traffic Detection",
            description=f"Détecte un trafic sortant > {threshold_mb} MB"
        )
        self.threshold_bytes = threshold_mb * 1024 * 1024
        self.previous_bytes_sent = None
    
    def evaluate(self, snapshot):
        if self.previous_bytes_sent is None:
            self.previous_bytes_sent = snapshot.network_bytes_sent
            return None
        
        bytes_sent_delta = snapshot.network_bytes_sent - self.previous_bytes_sent
        self.previous_bytes_sent = snapshot.network_bytes_sent
        
        if bytes_sent_delta > self.threshold_bytes:
            mb_sent = bytes_sent_delta / (1024 * 1024)
            
            evidence = {
                "bytes_sent": f"{bytes_sent_delta} octets",
                "mb_sent": f"{mb_sent:.2f} MB",
                "threshold": f"{self.threshold_bytes / (1024 * 1024)} MB"
            }
            
            alert = Alert(
                rule_name=self.name,
                severity="MEDIUM",
                description=f"Pic de trafic réseau sortant détecté: {mb_sent:.2f} MB",
                evidence=evidence,
                recommendation="Vérifier les connexions réseau actives. Possible exfiltration de données."
            )
            
            return alert
        
        return None


class SuspiciousProcessRule(DetectionRule):
    def __init__(self):
        super().__init__(
            name="Suspicious Process Detection",
            description="Détecte des processus avec des noms suspects ou comportement anormal"
        )
        self.suspicious_names = ['nc', 'netcat', 'nmap']
        self.high_cpu_threshold = 90.0
    
    def evaluate(self, snapshot):
        for proc in snapshot.top_processes:
            for suspicious_name in self.suspicious_names:
                if suspicious_name.lower() in proc.name.lower():
                    evidence = {
                        "process_name": proc.name,
                        "pid": proc.pid,
                        "username": proc.username,
                        "cpu_usage": f"{proc.cpu_percent}%",
                        "memory_usage": f"{proc.memory_percent}%",
                        "reason": "Nom de processus suspect"
                    }
                    
                    alert = Alert(
                        rule_name=self.name,
                        severity="CRITICAL",
                        description=f"Processus suspect détecté: {proc.name}",
                        evidence=evidence,
                        recommendation=f"Terminer le processus PID {proc.pid} et investiguer son origine."
                    )
                    
                    return alert
            
            # Vérifier processus avec CPU anormalement élevé
            if proc.cpu_percent > self.high_cpu_threshold:
                # Calculer l'âge du processus (approximatif)
                current_time = time.time()
                proc_age_seconds = current_time - proc.create_time
                proc_age_minutes = proc_age_seconds / 60
                
                # Si processus récent avec CPU très élevé
                if proc_age_minutes < 10:
                    evidence = {
                        "process_name": proc.name,
                        "pid": proc.pid,
                        "username": proc.username,
                        "cpu_usage": f"{proc.cpu_percent}%",
                        "process_age": f"{proc_age_minutes:.1f} minutes",
                        "reason": "Processus récent avec CPU très élevé"
                    }
                    
                    alert = Alert(
                        rule_name=self.name,
                        severity="MEDIUM",
                        description=f"Processus récent avec CPU anormal: {proc.name}",
                        evidence=evidence,
                        recommendation=f"Investiguer le processus {proc.name} (PID {proc.pid}). Possible activité malveillante."
                    )
                    
                    return alert
        
        return None


class HighMemoryUsageRule(DetectionRule):
    def __init__(self, threshold=85.0):
        super().__init__(
            name="High Memory Usage Detection",
            description=f"Détecte une utilisation mémoire > {threshold}%"
        )
        self.threshold = threshold
    
    def evaluate(self, snapshot):
        if snapshot.memory_percent > self.threshold:
            # Identifier les processus consommant le plus de mémoire
            top_mem_procs = []
            sorted_procs = sorted(snapshot.top_processes, key=lambda p: p.memory_percent, reverse=True)
            for proc in sorted_procs[:3]:
                top_mem_procs.append(f"{proc.name} (PID {proc.pid}): {proc.memory_percent:.1f}%")
            
            evidence = {
                "memory_usage": f"{snapshot.memory_percent}%",
                "available_mb": f"{snapshot.memory_available_mb:.2f} MB",
                "threshold": f"{self.threshold}%",
                "top_processes": ", ".join(top_mem_procs)
            }
            
            alert = Alert(
                rule_name=self.name,
                severity="MEDIUM",
                description=f"Utilisation mémoire élevée: {snapshot.memory_percent}%",
                evidence=evidence,
                recommendation="Vérifier les processus gourmands en mémoire. Possible fuite mémoire ou attaque."
            )
            
            return alert
        
        return None