from dataclasses import dataclass
from typing import Optional


@dataclass
class User:
    id: int
    email: str
    password: str      # Plain-text — intentionally insecure for demo
    name: str
    role: str = "user"  # "user" or "admin"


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
    """
    Seed data matches Table 1 of the chapter (Section 3.1): 12 regular users
    with two accounts each (24 accounts total) + one admin with no accounts.
    Balances are taken verbatim from the table so Section 3 numbers and the
    live API stay in sync.
    """

    def __init__(self):
        self.users: dict[int, User] = {}
        self.accounts: dict[int, Account] = {}
        self.transactions: dict[int, Transaction] = {}
        self._seed()

    def _seed(self):
        self.users = {
            1:  User(1,  "alice@bank.com",   "password123",     "Alice Johnson",  "user"),
            2:  User(2,  "bob@bank.com",     "pass456",         "Bob Smith",      "user"),
            3:  User(3,  "charlie@bank.com", "qwerty",          "Charlie Brown",  "user"),
            4:  User(4,  "diana@bank.com",   "diana2024",       "Diana Prince",   "user"),
            5:  User(5,  "ethan@bank.com",   "ethan_pw",        "Ethan Hunt",     "user"),
            6:  User(6,  "fiona@bank.com",   "fiona123",        "Fiona Gallagher","user"),
            7:  User(7,  "george@bank.com",  "george_secure",   "George Miller",  "user"),
            8:  User(8,  "hannah@bank.com",  "hannah99",        "Hannah Baker",   "user"),
            9:  User(9,  "ivan@bank.com",    "ivan_pass",       "Ivan Drago",     "user"),
            10: User(10, "julia@bank.com",   "julia2024",       "Julia Roberts",  "user"),
            11: User(11, "kevin@bank.com",   "kevin_secret",    "Kevin Hart",     "user"),
            12: User(12, "laura@bank.com",   "laura_pw",        "Laura Palmer",   "user"),
            13: User(13, "admin@bank.com",   "admin_secret_99", "Admin User",     "admin"),
        }
        # (owner_id, checking_balance, savings_balance) — from Table 1
        balances = {
            1:  (5_000.00,   15_000.00),
            2:  (150_000.00, 75_000.00),
            3:  (8_500.00,   32_000.00),
            4:  (22_000.00,  48_000.00),
            5:  (3_200.00,   11_500.00),
            6:  (67_000.00,  9_800.00),
            7:  (134_000.00, 55_000.00),
            8:  (4_400.00,   19_000.00),
            9:  (88_000.00,  27_500.00),
            10: (6_100.00,   42_000.00),
            11: (16_700.00,  93_000.00),
            12: (2_900.00,   31_000.00),
        }
        self.accounts = {}
        acc_id = 1
        for user_id, (checking, savings) in balances.items():
            self.accounts[acc_id] = Account(
                acc_id, user_id, f"ACC-{acc_id:03d}", checking, "checking"
            )
            acc_id += 1
            self.accounts[acc_id] = Account(
                acc_id, user_id, f"ACC-{acc_id:03d}", savings, "savings"
            )
            acc_id += 1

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
