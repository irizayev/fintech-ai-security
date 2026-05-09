from dataclasses import dataclass, field
from typing import Optional


@dataclass
class User:
    id: int
    email: str
    password: str      # Plain-text — intentionally insecure for demo
    name: str
    role: str = "user" # "user" or "admin"


@dataclass
class Account:
    id: int
    owner_id: int
    account_number: str
    balance: float
    account_type: str  # "checking" or "savings"


@dataclass
class Transaction:
    id: int
    from_account_id: int
    to_account_id: int
    amount: float
    timestamp: float


class InMemoryDatabase:
    def __init__(self):
        self.users: dict[int, User] = {}
        self.accounts: dict[int, Account] = {}
        self.transactions: dict[int, Transaction] = {}
        self._seed()

    def _seed(self):
        self.users = {
            1: User(1, "alice@bank.com",   "password123",    "Alice Johnson", "user"),
            2: User(2, "bob@bank.com",     "pass456",        "Bob Smith",     "user"),
            3: User(3, "charlie@bank.com", "qwerty",         "Charlie Brown", "user"),
            4: User(4, "admin@bank.com",   "admin_secret_99","Admin User",    "admin"),
        }
        self.accounts = {
            1: Account(1, 1, "ACC-001", 5_000.00,   "checking"),
            2: Account(2, 1, "ACC-002", 15_000.00,  "savings"),
            3: Account(3, 2, "ACC-003", 150_000.00, "checking"),
            4: Account(4, 2, "ACC-004", 75_000.00,  "savings"),
            5: Account(5, 3, "ACC-005", 8_500.00,   "checking"),
            6: Account(6, 3, "ACC-006", 32_000.00,  "savings"),
        }

    def get_user_by_email(self, email: str) -> Optional[User]:
        for user in self.users.values():
            if user.email == email:
                return user
        return None

    def get_user(self, user_id: int) -> Optional[User]:
        return self.users.get(user_id)

    def get_account(self, account_id: int) -> Optional[Account]:
        return self.accounts.get(account_id)

    def get_user_accounts(self, user_id: int) -> list[Account]:
        return [a for a in self.accounts.values() if a.owner_id == user_id]


db = InMemoryDatabase()
