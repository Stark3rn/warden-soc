from datetime import datetime

class Alert:
    def __init__(self, rule_name, severity, description, evidence, recommendation):
        self.timestamp = datetime.now()
        self.rule_name = rule_name
        self.severity = severity  # "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"
        self.description = description
        self.evidence = evidence
        self.recommendation = recommendation
    
    def __str__(self):
        result = "\n" + "="*80 + "\n"
        result += f"[{self.severity}] {self.rule_name}\n"
        result += f"Timestamp: {self.timestamp.strftime('%Y-%m-%d %H:%M:%S')}\n"
        result += "="*80 + "\n"
        result += f"Description:\n  {self.description}\n\n"
        result += "Evidence:\n"
        for key, value in self.evidence.items():
            result += f"  - {key}: {value}\n"
        result += f"\nRecommendation:\n  {self.recommendation}\n"
        result += "="*80 + "\n"
        return result