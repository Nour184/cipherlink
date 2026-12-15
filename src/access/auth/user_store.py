from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import json

from .password_auth import hash_password, verify_password
from src.constants import USERS_DB_PATH

class UserDB:

    def __init__(self, db_path: Path = USERS_DB_PATH):
        self.db_path = Path(db_path)
    
    def load_helper(self) -> dict[str, Any]:
        if not self.db_path.exists():
            return {}
        
        with self.db_path.open("r", encoding="utf-8") as file:
            data = json.load(file)
        return data if isinstance(data, dict) else {}

    def save_helper(self, users: dict[str, Any]) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self.db_path.open("w", encoding="utf-8") as file:
            json.dump(users, file, indent=2)
    
    def user_exists(self, username: str) -> bool:
        return username.strip() in self.load_helper()
    
    """ Register a new user if it doesn't already exist """
    def register_user(self, username: str, password: str) -> None:
        un_stripped = username.strip() #remove extra whitespaces
        if not un_stripped:
            raise ValueError("Error: username is empty.")
        if len(password) < 8:
            raise ValueError("Error: password must be at least 8 characters.")

        users = self.load_helper()
        if un_stripped in users:
            raise ValueError(f"Error: user {un_stripped} already exists.")
        
        salt_b16, hash_b16 = hash_password(password)
        users[un_stripped] = { 
            "salt_b16": salt_b16,
            "hash_b16": hash_b16,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        self.save_helper(users)

    def auth_user(self, username: str, password: str) -> bool:
        un_stripped = username.strip()
        users = self.load_helper()
        entry = users.get(un_stripped)
        if not entry:
            return False
        
        state = verify_password(password=password, salt_b16=entry["salt_b16"], stored_hash_b16=entry["hash_b16"])
        return state
