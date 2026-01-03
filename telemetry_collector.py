import psutil
from system_snapshot import SystemSnapshot, ProcessInfo

class TelemetryCollector:    
    def __init__(self):
        self.top_processes_count = 10
    
    def collect_cpu_info(self):
        return psutil.cpu_percent(interval=1)
    
    def collect_memory_info(self):
        mem = psutil.virtual_memory()
        mem_percent = mem.percent
        mem_available = mem.available / (1024 * 1024)  # Conversion en MB
        return mem_percent, mem_available
    
    def collect_disk_info(self):
        disk = psutil.disk_usage('/')
        disk_percent = disk.percent
        disk_free = disk.free / (1024 * 1024 * 1024)  # Conversion en GB
        return disk_percent, disk_free
    
    def collect_network_info(self):
        net = psutil.net_io_counters()
        return net.bytes_sent, net.bytes_recv
    
    def collect_top_processes(self):
        processes = []
        
        for proc in psutil.process_iter():
            try:
                pinfo = proc.as_dict(attrs=['pid', 'name', 'username', 'cpu_percent', 'memory_percent', 'create_time'])
                
                process_info = ProcessInfo(
                    pid=pinfo['pid'],
                    name=pinfo['name'],
                    username=pinfo['username'] if pinfo['username'] else 'unknown',
                    cpu_percent=pinfo['cpu_percent'] if pinfo['cpu_percent'] else 0.0,
                    memory_percent=pinfo['memory_percent'] if pinfo['memory_percent'] else 0.0,
                    create_time=pinfo['create_time'] if pinfo['create_time'] else 0.0
                )
                processes.append(process_info)
                
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        
        processes.sort(key=lambda p: p.cpu_percent, reverse=True)
        return processes[:self.top_processes_count]
    
    def collect_snapshot(self):
        cpu = self.collect_cpu_info()
        mem_percent, mem_available = self.collect_memory_info()
        disk_percent, disk_free = self.collect_disk_info()
        net_sent, net_recv = self.collect_network_info()
        processes = self.collect_top_processes()
        
        snapshot = SystemSnapshot(
            cpu_percent=cpu,
            memory_percent=mem_percent,
            memory_available_mb=mem_available,
            disk_percent=disk_percent,
            disk_free_gb=disk_free,
            network_bytes_sent=net_sent,
            network_bytes_recv=net_recv,
            top_processes=processes
        )
        
        return snapshot