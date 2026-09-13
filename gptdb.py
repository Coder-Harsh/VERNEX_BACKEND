"""Backward-compatible database utility.

Use database.py for the active implementation. This module intentionally contains
no hard-coded database credentials.
"""
from database import (
    get_connection,
    create_tables,
    insert_passport_data,
    insert_visa_data,
    show_database_data,
    compare_visa_with_passport,
)

if __name__ == "__main__":
    print("Use `python database.py` for database setup/testing.")
