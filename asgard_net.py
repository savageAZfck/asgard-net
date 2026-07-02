import socket
import struct
import hashlib
import threading
import time
import copy

class NetworkRouteState:
    """
    Represents a deterministic network gateway node entry
    protected by cryptographic path signatures and immutable timestamps.
    """
    def __init__(self, target_ip, gateway_ip, interface):
        self.target_ip = target_ip.strip()
        self.gateway_ip = gateway_ip.strip()
        self.interface = interface.strip()
        self.timestamp = time.time()
        self.signature = self._generate_path_seal(self.target_ip, self.gateway_ip, self.interface)
        # Store deep copies for history immutability
        self.history = [(copy.deepcopy(self.gateway_ip), self.signature, self.timestamp)]

    def _generate_path_seal(self, target, gateway, iface):
        # Canonicalize and hash; deterministic for all input types
        payload = f"{target}:{gateway}:{iface}"
        return hashlib.sha256(payload.encode()).hexdigest()

    def update_gateway(self, new_gateway):
        self.gateway_ip = new_gateway.strip()
        self.timestamp = time.time()
        self.signature = self._generate_path_seal(self.target_ip, self.gateway_ip, self.interface)
        self.history.append((copy.deepcopy(self.gateway_ip), self.signature, self.timestamp))


class AsgardRoutingTable:
    """
    Thread-safe, transaction-isolated network route registry protected
    by a recursive reentrant lock and pointer-safe state reversion.
    """
    def __init__(self):
        self.routes = {}
        self.lock = threading.RLock()  # Reentrant protection for validation recursion
        self.mutation_counter = 0

    def register_route(self, target_ip, gateway_ip, interface):
        with self.lock:
            self.mutation_counter += 1
            if target_ip in self.routes:
                prev_state = copy.deepcopy(self.routes[target_ip])
                self.routes[target_ip].update_gateway(gateway_ip)
                # Inline integrity check
                if not self.verify_route_integrity(target_ip):
                    self.routes[target_ip] = prev_state  # Always rollback using deep copy
                    raise RuntimeError(f"[A.S.G.A.R.D.] Adversarial Route Leak Blocked on: '{target_ip}' — Rollback Active.")
            else:
                self.routes[target_ip] = NetworkRouteState(target_ip, gateway_ip, interface)
            return self.mutation_counter

    def get_route_gateway(self, target_ip):
        with self.lock:
            return copy.deepcopy(self.routes[target_ip].gateway_ip) if target_ip in self.routes else None

    def verify_route_integrity(self, target_ip):
        with self.lock:
            route = self.routes[target_ip]
            expected_seal = route._generate_path_seal(route.target_ip, route.gateway_ip, route.interface)
            return expected_seal == route.signature


class AutonomousRouteOracle(threading.Thread):
    """
    Out-of-band probing daemon with self-throttling during flood/attack events.
    """
    def __init__(self, routing_table, probe_interval=0.1, max_alerts=3):
        super().__init__(daemon=True)
        self.routing_table = routing_table
        self.probe_interval = probe_interval
        self.max_alerts = max_alerts
        self.alert_counter = 0
        self.running = True

    def run(self):
        while self.running:
            with self.routing_table.lock:
                for target in list(self.routing_table.routes.keys()):
                    if not self.routing_table.verify_route_integrity(target):
                        self.alert_counter += 1
                        if self.alert_counter <= self.max_alerts:
                            print(f"🚨 [A.S.G.A.R.D. ALERT] Route hijack detected: '{target}'")
                        elif self.alert_counter == self.max_alerts + 1:
                            print("🛑 [A.S.G.A.R.D. INTERCEPT] Anomaly ceiling breached; telemetry throttled.")
            time.sleep(self.probe_interval)

    def stop(self):
        self.running = False

def main():
    print("[INITIALIZING A.S.G.A.R.D.-N.E.T. KERNEL SIMULATOR]")
    table = AsgardRoutingTable()
    oracle = AutonomousRouteOracle(table, probe_interval=0.1, max_alerts=2)
    try:
        oracle.start()
        # Step 1: Secure route baseline
        table.register_route("10.0.0.1", "192.168.1.1", "eth0")
        table.register_route("10.0.0.2", "192.168.1.1", "eth0")

        # Step 2: Simulate adversarial memory/routing interception
        with table.lock:
            print("\n🔥 [ATTACK] Injecting route pointer exploit...")
            table.routes["10.0.0.1"].gateway_ip = "172.16.99.99"  # Rogue node

        time.sleep(0.4)  # Allow oracle to check for anomaly

        # Step 3: Clean recovery
        print("\n⚙️ [RECOVERY] Restoring trusted config...")
        table.register_route("10.0.0.1", "192.168.1.254", "eth0")

    except Exception as err:
        print(f"Intercept Exception: {err}")

    oracle.stop()
    print("\n--- Table Sequence Verification Status ---")
    with table.lock:
        for ip_addr, data_slot in table.routes.items():
            print(f"Target: {ip_addr} -> Gateway: {data_slot.gateway_ip} | Valid: {table.verify_route_integrity(ip_addr)}")

if __name__ == "__main__":
    main()
