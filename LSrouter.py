####################################################
# LSrouter.py
# Name:
# HUID:
#####################################################

from router import Router
from packet import Packet
import json
import heapq


class LSrouter(Router):
    """Link state routing protocol implementation."""

    def __init__(self, addr, heartbeat_time):
        Router.__init__(self, addr)  # Initialize base class - DO NOT REMOVE

        self.heartbeat_time = heartbeat_time
        self.last_time = 0

        # port -> endpoint address
        self.port_to_endpoint = {}

        # endpoint address -> port
        self.endpoint_to_port = {}

        # Direct links of this router: endpoint -> cost
        self.neighbors = {}

        # Sequence number for this router's link-state advertisement
        self.seq_num = 0

        # Link-state database:
        # node -> {"seq": sequence_number, "links": {neighbor: cost}}
        self.lsdb = {}

        # destination -> outgoing port
        self.forwarding_table = {}

        self._update_own_link_state()

    def _update_own_link_state(self):
        """Update this router's own link-state entry."""
        self.lsdb[self.addr] = {
            "seq": self.seq_num,
            "links": dict(self.neighbors)
        }

    def _make_lsp(self):
        """Create a link-state packet."""
        content = {
            "origin": self.addr,
            "seq": self.seq_num,
            "links": self.neighbors
        }

        return Packet(
            Packet.ROUTING,
            self.addr,
            None,
            content=json.dumps(content)
        )

    def _broadcast_own_lsp(self):
        """Send this router's link state to all neighbors."""
        packet = self._make_lsp()

        for port in list(self.port_to_endpoint.keys()):
            self.send(port, packet)

    def _flood_packet(self, packet, incoming_port):
        """Forward received routing packet to all neighbors except sender."""
        for port in list(self.port_to_endpoint.keys()):
            if port != incoming_port:
                self.send(port, packet)

    def _recompute_forwarding_table(self):
        """Run Dijkstra and rebuild forwarding table."""

        graph = {}

        # Build graph from LSDB
        for node, entry in self.lsdb.items():
            graph.setdefault(node, {})

            for neighbor, cost in entry["links"].items():
                graph.setdefault(neighbor, {})
                graph[node][neighbor] = cost

        # Dijkstra from self.addr
        dist = {self.addr: 0}
        prev = {}
        pq = [(0, self.addr)]

        while pq:
            current_dist, node = heapq.heappop(pq)

            if current_dist != dist[node]:
                continue

            for neighbor, cost in graph.get(node, {}).items():
                new_dist = current_dist + cost

                if neighbor not in dist or new_dist < dist[neighbor]:
                    dist[neighbor] = new_dist
                    prev[neighbor] = node
                    heapq.heappush(pq, (new_dist, neighbor))

        # Build destination -> output port
        new_table = {}

        for dst in dist:
            if dst == self.addr:
                continue

            current = dst

            # Move backward until current is the first hop after self.addr
            while current in prev and prev[current] != self.addr:
                current = prev[current]

            # current is now first hop
            if current in self.endpoint_to_port:
                new_table[dst] = self.endpoint_to_port[current]

        self.forwarding_table = new_table

    def handle_packet(self, port, packet):
        """Process incoming packet."""

        if packet.is_traceroute:
            dst = packet.dst_addr

            if dst in self.forwarding_table:
                out_port = self.forwarding_table[dst]
                self.send(out_port, packet)

        else:
            try:
                data = json.loads(packet.content)
            except Exception:
                return

            if "origin" not in data or "seq" not in data or "links" not in data:
                return

            origin = data["origin"]
            seq = data["seq"]
            links = data["links"]

            # Ignore our own LSP if it comes back
            if origin == self.addr:
                return

            old_entry = self.lsdb.get(origin)

            # Only accept newer information
            if old_entry is None or seq > old_entry["seq"]:
                self.lsdb[origin] = {
                    "seq": seq,
                    "links": links
                }

                self._recompute_forwarding_table()
                self._flood_packet(packet, port)

    def handle_new_link(self, port, endpoint, cost):
        """Handle new link."""

        # If port already existed, remove old endpoint first
        if port in self.port_to_endpoint:
            old_endpoint = self.port_to_endpoint[port]
            self.endpoint_to_port.pop(old_endpoint, None)
            self.neighbors.pop(old_endpoint, None)

        self.port_to_endpoint[port] = endpoint
        self.endpoint_to_port[endpoint] = port
        self.neighbors[endpoint] = cost

        self.seq_num += 1
        self._update_own_link_state()
        self._recompute_forwarding_table()
        self._broadcast_own_lsp()

    def handle_remove_link(self, port):
        """Handle removed link."""

        if port not in self.port_to_endpoint:
            return

        endpoint = self.port_to_endpoint.pop(port)

        self.endpoint_to_port.pop(endpoint, None)
        self.neighbors.pop(endpoint, None)

        self.seq_num += 1
        self._update_own_link_state()
        self._recompute_forwarding_table()
        self._broadcast_own_lsp()

    def handle_time(self, time_ms):
        """Handle current time."""

        if time_ms - self.last_time >= self.heartbeat_time:
            self.last_time = time_ms
            self._broadcast_own_lsp()

    def __repr__(self):
        """Representation for debugging in the network visualizer."""
        return (
            f"LSrouter(addr={self.addr}, "
            f"neighbors={self.neighbors}, "
            f"table={self.forwarding_table})"
        )