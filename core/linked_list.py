"""
SafeChat — Custom Doubly Linked List
Stores decrypted message history as a chain of MessageNodes.
Built entirely from scratch without using Python built-in list internally.
Time complexities documented per method.
"""


class MessageNode:
    """A single node storing one chat message."""

    def __init__(self, msg_id: int, sender: str, recipient: str,
                 content: str, timestamp: str, is_encrypted: bool = True):
        self.msg_id = msg_id
        self.sender = sender
        self.recipient = recipient
        self.content = content          # plaintext after decryption
        self.timestamp = timestamp
        self.is_encrypted = is_encrypted
        self.prev = None
        self.next = None

    def __repr__(self):
        return (f"MessageNode(id={self.msg_id}, from='{self.sender}', "
                f"to='{self.recipient}', ts='{self.timestamp}')")


class MessageList:
    """
    Custom doubly linked list for chat message history.
    O(1) head insertion keeps most recent message first.
    Supports forward and backward traversal for GUI rendering.
    """

    def __init__(self):
        self.head = None
        self.tail = None
        self._size = 0

    def prepend(self, msg_id: int, sender: str, recipient: str,
                content: str, timestamp: str,
                is_encrypted: bool = True) -> MessageNode:
        """Insert new message at head. Time complexity: O(1)"""
        node = MessageNode(msg_id, sender, recipient,
                           content, timestamp, is_encrypted)
        if self.head is None:
            self.head = node
            self.tail = node
        else:
            node.next = self.head
            self.head.prev = node
            self.head = node
        self._size += 1
        return node

    def append(self, msg_id: int, sender: str, recipient: str,
               content: str, timestamp: str,
               is_encrypted: bool = True) -> MessageNode:
        """Insert new message at tail. Time complexity: O(1)"""
        node = MessageNode(msg_id, sender, recipient,
                           content, timestamp, is_encrypted)
        if self.tail is None:
            self.head = node
            self.tail = node
        else:
            node.prev = self.tail
            self.tail.next = node
            self.tail = node
        self._size += 1
        return node

    def search_by_sender(self, sender: str) -> list:
        """Return all messages from sender. Time complexity: O(n)"""
        results = []
        current = self.head
        while current:
            if current.sender.lower() == sender.lower():
                results.append(current)
            current = current.next
        return results

    def search_by_keyword(self, keyword: str) -> list:
        """Search message content. Time complexity: O(n)"""
        results = []
        current = self.head
        while current:
            if keyword.lower() in current.content.lower():
                results.append(current)
            current = current.next
        return results

    def get_conversation(self, user_a: str, user_b: str) -> list:
        """Return messages between two users. Time complexity: O(n)"""
        results = []
        current = self.tail          # oldest first
        while current:
            if ((current.sender == user_a and current.recipient == user_b) or
                    (current.sender == user_b and current.recipient == user_a)):
                results.append(current)
            current = current.prev
        return results

    def delete_by_id(self, msg_id: int) -> bool:
        """Delete node by message id. Time complexity: O(n)"""
        current = self.head
        while current:
            if current.msg_id == msg_id:
                if current.prev:
                    current.prev.next = current.next
                else:
                    self.head = current.next
                if current.next:
                    current.next.prev = current.prev
                else:
                    self.tail = current.prev
                self._size -= 1
                return True
            current = current.next
        return False

    def to_list(self) -> list:
        """Convert to Python list (head→tail). O(n)"""
        result = []
        current = self.head
        while current:
            result.append(current)
            current = current.next
        return result

    def clear(self):
        """Clear all nodes. Time complexity: O(1)"""
        self.head = None
        self.tail = None
        self._size = 0

    def __len__(self):
        return self._size
