import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from models import db, ScanResult, SecurityAlert
import json
from collections import defaultdict


class PortScanner:
    def __init__(self, max_threads=100):
        self.max_threads = max_threads
        self.scan_history = defaultdict(list)  # 用于异常检测

    def tcp_connect_scan(self, target_ip, port, timeout=1.0):
        """TCP全连接扫描"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((target_ip, port))
            sock.close()
            return port, result == 0
        except Exception as e:
            return port, False

    def scan_ports(self, target_ip, port_range, scan_type='TCP', max_threads=None):
        """多线程端口扫描"""
        if max_threads is None:
            max_threads = self.max_threads

        start_time = time.time()

        # 解析端口范围
        ports = self.parse_port_range(port_range)

        open_ports = []
        closed_ports = []

        # 使用线程池进行并发扫描
        with ThreadPoolExecutor(max_workers=max_threads) as executor:
            futures = []
            for port in ports:
                if scan_type == 'TCP':
                    futures.append(executor.submit(self.tcp_connect_scan, target_ip, port))

            for future in as_completed(futures):
                port, is_open = future.result()
                if is_open:
                    open_ports.append(port)
                else:
                    closed_ports.append(port)

        duration = time.time() - start_time

        # 检测异常扫描行为
        self.detect_port_scan(target_ip, len(ports), duration)

        return {
            'target_ip': target_ip,
            'port_range': port_range,
            'scan_type': scan_type,
            'open_ports': open_ports,
            'closed_ports': closed_ports,
            'scan_duration': duration,
            'timestamp': datetime.now().isoformat()
        }

    def parse_port_range(self, port_range_str):
        """解析端口范围字符串"""
        ports = []
        if ',' in port_range_str:
            port_parts = port_range_str.split(',')
            for part in port_parts:
                if '-' in part:
                    start, end = map(int, part.split('-'))
                    ports.extend(range(start, end + 1))
                else:
                    ports.append(int(part))
        elif '-' in port_range_str:
            start, end = map(int, port_range_str.split('-'))
            ports = list(range(start, end + 1))
        else:
            ports = [int(port_range_str)]

        return ports

    def detect_port_scan(self, target_ip, port_count, scan_duration):
        """检测端口扫描行为"""
        current_time = time.time()

        # 记录扫描行为
        self.scan_history[target_ip].append({
            'timestamp': current_time,
            'port_count': port_count,
            'duration': scan_duration
        })

        # 清理过期记录（1分钟前的）
        self.scan_history[target_ip] = [
            record for record in self.scan_history[target_ip]
            if current_time - record['timestamp'] <= 60
        ]

        # 检测逻辑：在1分钟内扫描超过100个端口
        total_ports_scanned = sum(record['port_count'] for record in self.scan_history[target_ip])

        if total_ports_scanned > 100:
            self.create_security_alert(
                target_ip=target_ip,
                alert_type='port_scan',
                alert_level='high',
                description=f'检测到端口扫描行为，在1分钟内扫描了{total_ports_scanned}个端口'
            )

    def create_security_alert(self, target_ip, alert_type, alert_level, description):
        """创建安全告警"""
        alert = SecurityAlert(
            alert_type=alert_type,
            alert_level=alert_level,
            description=description,
            target_ip=target_ip,
            port_count=0  # 这里可以根据需要设置
        )
        db.session.add(alert)
        db.session.commit()


# 创建全局扫描器实例
port_scanner = PortScanner(max_threads=100)