"""
SafeChat — Custom Adjacency List Graph
Maps user-to-user conversation relationships.
Supports BFS for contact discovery and blocked-user propagation.
"""
from collections import deque


class UserNode:
    """Represents a chat user as a graph vertex."""

    def __init__(self, username: str, display_name: str = ""):
        self.username = username
        self.display_name = display_name or username
        self.message_count = 0
        self.is_blocked = False
        self.last_active = ""

    def __repr__(self):
        return f"UserNode('{self.username}', msgs={self.message_count})"


class UserGraph:
    """
    Custom adjacency list graph for user relationships.
    Undirected: edge A-B = A and B have exchanged messages.
    """

    def __init__(self):
        self._nodes = {}          # username → UserNode
        self._adjacency = {}      # username → set of neighbours
        self._edge_count = 0

    def add_user(self, username: str, display_name: str = "") -> UserNode:
        """Add user node if not present. Time complexity: O(1)"""
        if username not in self._nodes:
            self._nodes[username] = UserNode(username, display_name)
            self._adjacency[username] = set()
        return self._nodes[username]

    def get_user(self, username: str):
        """Get user node. Time complexity: O(1)"""
        return self._nodes.get(username)

    def add_conversation(self, user_a: str, user_b: str) -> None:
        """Add undirected edge. Time complexity: O(1)"""
        if user_a in self._nodes and user_b in self._nodes:
            if user_b not in self._adjacency[user_a]:
                self._adjacency[user_a].add(user_b)
                self._adjacency[user_b].add(user_a)
                self._edge_count += 1

    def get_contacts(self, username: str) -> list:
        """Return all users this user has chatted with. O(degree)"""
        return list(self._adjacency.get(username, set()))

    def bfs_contacts(self, start: str) -> list:
        """
        BFS from start user — finds all reachable contacts.
        Time complexity: O(V + E)
        """
        if start not in self._nodes:
            return []
        visited = set()
        queue = deque([start])
        result = []
        while queue:
            current = queue.popleft()
            if current in visited:
                continue
            visited.add(current)
            result.append(current)
            for neighbour in self._adjacency.get(current, set()):
                if neighbour not in visited:
                    queue.append(neighbour)
        return result

    def block_user(self, username: str) -> None:
        """Mark user as blocked. Time complexity: O(1)"""
        if username in self._nodes:
            self._nodes[username].is_blocked = True

    def unblock_user(self, username: str) -> None:
        """Unblock user. Time complexity: O(1)"""
        if username in self._nodes:
            self._nodes[username].is_blocked = False

    def is_blocked(self, username: str) -> bool:
        """Check if user is blocked. Time complexity: O(1)"""
        node = self._nodes.get(username)
        return node.is_blocked if node else False

    def increment_messages(self, username: str) -> None:
        """Increment message counter for user. Time complexity: O(1)"""
        if username in self._nodes:
            self._nodes[username].message_count += 1

    def node_count(self) -> int:
        return len(self._nodes)

    def edge_count(self) -> int:
        return self._edge_count

    def all_users(self) -> list:
        return list(self._nodes.values())

    def remove_user(self, username: str) -> bool:
        """Remove user and all edges. Time complexity: O(V)"""
        if username not in self._nodes:
            return False
        for neighbour in list(self._adjacency.get(username, set())):
            self._adjacency[neighbour].discard(username)
            self._edge_count -= 1
        del self._nodes[username]
        del self._adjacency[username]
        return True
