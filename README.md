# Warden SOC

Agent SOC Python utilisant PSUtils.

## Installation

```bash
python3 -m pip install psutil --break-system-packages
```

## Lancement

```bash
python3 main.py
```

## Fichiers du projet

- `main.py` - Programme principal avec menu
- `soc_agent.py` - Agent SOC
- `telemetry_collector.py` - Collecte des informations systèmes (cpu, memoire...)
- `system_snapshot.py` - Module de prise de snapshots système
- `detection_rules.py` - Règles de détection (classe abstraite + règles concrètes avec héritage)
- `alert.py` - Modèle d'alerte

## Fonctionnalités

Le menu propose :
1. Analyse ponctuelle du système
2. Surveillance continue (mode daemon)
3. Export de l'état système
4. Statistiques des alertes
5. Quitter

## Règles de détection

L'agent détecte 4 types d'anomalies :

1. **CPU élevé** (> 80%)
2. **Trafic réseau anormal** (> 500 MB sortant) - Possible exfiltration
3. **Processus suspects** - Noms suspects (netcat, nmap...) ou comportement anormal
4. **Mémoire élevée** (> 85%) - Possible fuite mémoire

## Logs générés

- `soc_alerts.log` - Alertes en format texte
- `soc_alerts.json` - Alertes en format JSON

## Architecture POO

```
DetectionRule (classe abstraite)
    ├── HighCPURule
    ├── HighNetworkTrafficRule
    ├── SuspiciousProcessRule
    └── HighMemoryUsageRule
```

Toutes les règles héritent de la classe abstraite `DetectionRule` et implémentent la méthode `evaluate()`.

## Ajouter une nouvelle règle

1. Créer une classe dans `detection_rules.py` qui hérite de `DetectionRule`
2. Implémenter la méthode `evaluate(snapshot)`
3. Ajouter la règle dans `SOCAgent.initialize_rules()`

Exemple (pseudo-code):
```python
class MaRegle(DetectionRule):
    def __init__(self):
        super().__init__(name="Ma Règle", description="Description")
    
    def evaluate(self, snapshot):
        if condition_anormale:
            return Alert(...)
        return None
```# warden-soc
