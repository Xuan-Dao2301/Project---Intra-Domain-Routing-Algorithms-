####################################################
# DVrouter.py
# Name:
# HUID:
#####################################################

from router import Router
from packet import Packet
import json

INFINITY = 16


class DVrouter(Router):
    """Distance vector routing protocol implementation."""

    def __init__(self, addr, heartbeat_time):
        Router.__init__(self, addr)  # Initialize base class - DO NOT REMOVE
        self.heartbeat_time = heartbeat_time
        self.last_time = 0

        self.port_to_endpoint = {}
        self.endpoint_to_port = {}
        self.neighbors = {}

        # Neighbor address -> distance vector advertised by that neighbor
        self.neighbor_dvs = {}

        # This router's distance vector and forwarding state
        self.dist_vector = {self.addr: 0}
        self.forwarding_table = {}
        self.next_hop = {}

    def _cap_cost(self, cost):
        if cost >= INFINITY:
            return INFINITY
        return cost

    def _all_destinations(self):
        dests = {self.addr}
        for dv in self.neighbor_dvs.values():
            dests.update(dv.keys())
        dests.update(self.neighbors.keys())
        return dests

    def _recompute(self):
        """Bellman-Ford update; return True if distance vector changed."""
        old_vector = dict(self.dist_vector)
        new_vector = {self.addr: 0}
        new_table = {}
        new_next_hop = {}

        for dest in self._all_destinations():
            if dest == self.addr:
                continue

            best_cost = INFINITY
            best_neighbor = None

            for neighbor, link_cost in self.neighbors.items():
                if dest == neighbor:
                    total = link_cost
                else:
                    neighbor_dist = self.neighbor_dvs.get(neighbor, {}).get(dest, INFINITY)
                    total = self._cap_cost(link_cost + neighbor_dist)
                if total < best_cost:
                    best_cost = total
                    best_neighbor = neighbor

            new_vector[dest] = best_cost
            if best_neighbor is not None and best_cost < INFINITY:
                new_table[dest] = self.endpoint_to_port[best_neighbor]
                new_next_hop[dest] = best_neighbor

        self.dist_vector = new_vector
        self.forwarding_table = new_table
        self.next_hop = new_next_hop

        return new_vector != old_vector

    def _make_dv_packet(self, neighbor):
        """Build distance vector advertisement with poison reverse for neighbor."""
        advertised = {}
        for dest, cost in self.dist_vector.items():
            if dest == self.addr:
                continue
            if self.next_hop.get(dest) == neighbor:
                advertised[dest] = INFINITY
            else:
                advertised[dest] = cost

        content = json.dumps({"distances": advertised})
        return Packet(Packet.ROUTING, self.addr, None, content=content)

    def _broadcast_dv(self):
        """Send this router's distance vector to all neighbors."""
        for port in list(self.port_to_endpoint.keys()):
            neighbor = self.port_to_endpoint[port]
            self.send(port, self._make_dv_packet(neighbor))

    def handle_packet(self, port, packet):
        """Process incoming packet."""
        if packet.is_traceroute:
            dst = packet.dst_addr
            if dst in self.forwarding_table:
                self.send(self.forwarding_table[dst], packet)
        else:
            try:
                data = json.loads(packet.content)
            except Exception:
                return

            if "distances" not in data:
                return

            neighbor = packet.src_addr
            if neighbor == self.addr or neighbor not in self.neighbors:
                return

            received = {
                dest: self._cap_cost(cost)
                for dest, cost in data["distances"].items()
            }

            if received == self.neighbor_dvs.get(neighbor):
                return

            self.neighbor_dvs[neighbor] = received
            if self._recompute():
                self._broadcast_dv()

    def handle_new_link(self, port, endpoint, cost):
        """Handle new link."""
        if port in self.port_to_endpoint:
            old_endpoint = self.port_to_endpoint[port]
            self.endpoint_to_port.pop(old_endpoint, None)
            self.neighbors.pop(old_endpoint, None)
            self.neighbor_dvs.pop(old_endpoint, None)

        self.port_to_endpoint[port] = endpoint
        self.endpoint_to_port[endpoint] = port
        self.neighbors[endpoint] = cost

        self._recompute()
        self._broadcast_dv()

    def handle_remove_link(self, port):
        """Handle removed link."""
        if port not in self.port_to_endpoint:
            return

        endpoint = self.port_to_endpoint.pop(port)
        self.endpoint_to_port.pop(endpoint, None)
        self.neighbors.pop(endpoint, None)
        self.neighbor_dvs.pop(endpoint, None)

        self._recompute()
        self._broadcast_dv()

    def handle_time(self, time_ms):
        """Handle current time."""
        if time_ms - self.last_time >= self.heartbeat_time:
            self.last_time = time_ms
            self._broadcast_dv()

    def __repr__(self):
        """Representation for debugging in the network visualizer."""
        return (
            f"DVrouter(addr={self.addr}, "
            f"dist={self.dist_vector}, "
            f"table={self.forwarding_table})"
        )
