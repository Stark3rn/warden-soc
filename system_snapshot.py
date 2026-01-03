from datetime import datetime

class ProcessInfo:
    def __init__(self, pid, name, username, cpu_percent, memory_percent, create_time):
        self.pid = pid
        self.name = name
        self.username = username
        self.cpu_percent = cpu_percent
        self.memory_percent = memory_percent
        self.create_time = create_time

class SystemSnapshot:
    def __init__(self, cpu_percent, memory_percent, memory_available_mb, 
                 disk_percent, disk_free_gb, network_bytes_sent, 
                 network_bytes_recv, top_processes):
        self.timestamp = datetime.now()
        self.cpu_percent = cpu_percent
        self.memory_percent = memory_percent
        self.memory_available_mb = memory_available_mb
        self.disk_percent = disk_percent
        self.disk_free_gb = disk_free_gb
        self.network_bytes_sent = network_bytes_sent
        self.network_bytes_recv = network_bytes_recv
        self.top_processes = top_processes
    
    def __str__(self):
        result = f"\n=== Snapshot Systeme [{self.timestamp.strftime('%Y-%m-%d %H:%M:%S')}] ===\n"
        result += f"CPU: {self.cpu_percent}%\n"
        result += f"Mémoire: {self.memory_percent}% (Disponible: {self.memory_available_mb:.2f} MB)\n"
        result += f"Disque: {self.disk_percent}% (Libre: {self.disk_free_gb:.2f} GB)\n"
        result += f"Réseau: Envoyé={self.network_bytes_sent} octets, Reçu={self.network_bytes_recv} octets\n"
        result += f"Top Processus: {len(self.top_processes)} processus surveillés\n"
        return result