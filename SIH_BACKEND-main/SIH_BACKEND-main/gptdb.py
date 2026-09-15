import os
from datetime import date

import psycopg2
from dotenv import load_dotenv

load_dotenv()


# ---------------------------------------------------------
# DATABASE CONNECTION
# ---------------------------------------------------------

DB_CONFIG = {
    "host": "localhost",   #os.getenv("DB_HOST", "localhost"),
    "port": "5432",   #os.getenv("DB_PORT", "5432"),
    "dbname": "sih_database",   #os.getenv("DB_NAME", "sih_document_screening"),
    "user": "postgres",      #os.getenv("DB_USER", "postgres"),
    "password": "********",     #os.getenv("DB_PASSWORD"),
}


def get_connection():
    """Create and return a PostgreSQL connection."""
    return psycopg2.connect(**DB_CONFIG)


# ---------------------------------------------------------
# CREATE TABLES
# ---------------------------------------------------------

def create_tables():
    """Create passports and visas tables if they do not exist."""
    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute("""
            DROP TABLE visas;
            DROP TABLE passports;
            CREATE TABLE IF NOT EXISTS passports (
                passport_id VARCHAR(20) PRIMARY KEY,
                name VARCHAR(100) NOT NULL,
                nationality VARCHAR(50),
                date_of_birth DATE,
                gender VARCHAR(20),
                issue_date DATE,
                expiry_date DATE,
                issuing_authority VARCHAR(100)
            );
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS visas (
                visa_id SERIAL PRIMARY KEY,
                passport_id VARCHAR(20),
                visa_number VARCHAR(50) UNIQUE NOT NULL,
                visa_type VARCHAR(50),
                number_of_entries VARCHAR(30),
                stay_duration INTEGER,
                valid_from DATE,
                valid_until DATE,
                issuing_authority VARCHAR(100),
                printed_passport_number VARCHAR(20),

                CONSTRAINT fk_visa_passport
                    FOREIGN KEY (passport_id)
                    REFERENCES passports(passport_id)
            );
        """)

        connection.commit()
        print("Tables created successfully.")

    except Exception as error:
        if connection is not None:
            connection.rollback()
        print("Error creating tables:", error)

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()


# ---------------------------------------------------------
# INSERT PASSPORT DATA
# ---------------------------------------------------------

def insert_passport_data():
    """Insert or update the canonical passport record."""
    connection = None
    cursor = None

    query = """
        INSERT INTO passports (
            passport_id,
            name,
            nationality,
            date_of_birth,
            gender,
            issue_date,
            expiry_date,
            issuing_authority
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (passport_id)
        DO UPDATE SET
            name = EXCLUDED.name,
            nationality = EXCLUDED.nationality,
            date_of_birth = EXCLUDED.date_of_birth,
            gender = EXCLUDED.gender,
            issue_date = EXCLUDED.issue_date,
            expiry_date = EXCLUDED.expiry_date,
            issuing_authority = EXCLUDED.issuing_authority;
    """

    passport1 = (
        "U7481923",
        "ANITA SHARMA",
        "UTOPIAN",
        date(1992, 4, 14),
        "Female",
        date(2021, 1, 1),
        date(2030, 12, 31),
        "REPUBLIC OF UTOPIA",
    )
    passport2 = (
        "U2205671",
        "Rajesh Gupta",
        "Indian",
        date(1983,6,16),
        "Male",
        date(2023, 6, 21),
        date(2033, 6, 20),
        "Ministry of India",
    )
    

    try:
        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute(query, passport1)
        cursor.execute(query, passport2)
        connection.commit()

        print("Passport data inserted/updated successfully.")

    except Exception as error:
        if connection is not None:
            connection.rollback()
        print("Error inserting passport:", error)

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()


# ---------------------------------------------------------
# INSERT VISA DATA
# ---------------------------------------------------------

def insert_visa_data():
    """Insert or update all visa records."""
    connection = None
    cursor = None

    visas = [
        (
            "U7481923",
            "EV7583921",
            "eTourist",
            "Multiple",
            90,
            date(2026, 1, 1),
            date(2026, 12, 31),
            "MINISTRY OF UTOPIA",
            "U7481923",
        ),
        (
            "U2205671",
            "EV9012456",
            "Business",
            "Multiple",
            180,
            date(2026, 3, 1),
            date(2027, 2, 28),
            "MINISTRY OF UTOPIA",
            "U2205671",
        ),
        (
            "U7481923",
            "EV4471002",
            "eTourist",
            "Single",
            30,
            date(2024, 1, 1),
            date(2024, 6, 30),
            "MINISTRY OF UTOPIA",
            "U7481923",
        ),
    ]

    query = """
        INSERT INTO visas (
            passport_id,
            visa_number,
            visa_type,
            number_of_entries,
            stay_duration,
            valid_from,
            valid_until,
            issuing_authority,
            printed_passport_number
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (visa_number)
        DO UPDATE SET
            passport_id = EXCLUDED.passport_id,
            visa_type = EXCLUDED.visa_type,
            number_of_entries = EXCLUDED.number_of_entries,
            stay_duration = EXCLUDED.stay_duration,
            valid_from = EXCLUDED.valid_from,
            valid_until = EXCLUDED.valid_until,
            issuing_authority = EXCLUDED.issuing_authority,
            printed_passport_number = EXCLUDED.printed_passport_number;
    """

    try:
        connection = get_connection()
        cursor = connection.cursor()

        cursor.executemany(query, visas)
        connection.commit()

        print("Visa data inserted/updated successfully.")

    except Exception as error:
        if connection is not None:
            connection.rollback()
        print("Error inserting visa data:", error)

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()


# ---------------------------------------------------------
# VIEW STORED DATA
# ---------------------------------------------------------

def show_database_data():
    """Display passport and visa records with their relationship."""
    connection = None
    cursor = None

    query = """
        SELECT
            p.passport_id,
            p.name,
            p.nationality,
            p.date_of_birth,
            p.expiry_date AS passport_expiry,
            v.visa_number,
            v.visa_type,
            v.number_of_entries,
            v.stay_duration,
            v.valid_from,
            v.valid_until,
            v.printed_passport_number
        FROM passports p
        LEFT JOIN visas v
            ON p.passport_id = v.passport_id
        ORDER BY p.passport_id, v.visa_number;
    """

    try:
        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute(query)
        rows = cursor.fetchall()

        print("\n========== STORED PASSPORT/VISA DATA ==========")

        for row in rows:
            print(row)

        print("===============================================")

    except Exception as error:
        print("Error reading database:", error)

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()


# ---------------------------------------------------------
# VISA/PASSPORT COMPARISON
# ---------------------------------------------------------

def compare_visa_with_passport(visa_number):
    """Compare a visa's printed passport number with its linked passport."""
    connection = None
    cursor = None

    query = """
        SELECT
            v.visa_number,
            v.printed_passport_number,
            v.passport_id,
            p.name
        FROM visas v
        LEFT JOIN passports p
            ON v.passport_id = p.passport_id
        WHERE v.visa_number = %s;
    """

    try:
        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute(query, (visa_number,))
        result = cursor.fetchone()

        if result is None:
            print("Visa not found.")
            return

        visa_no, printed_number, linked_passport, name = result

        print("\n========== VISA/PASSPORT CHECK ==========")
        print("Visa number:", visa_no)
        print("Printed passport number:", printed_number)
        print("Database passport ID:", linked_passport)

        if linked_passport is None:
            print("RESULT: HIGH RISK / MISMATCH")
            print("Reason: No matching passport exists in the database.")

        elif printed_number == linked_passport:
            print("RESULT: MATCH")
            print("Passport holder:", name)

        else:
            print("RESULT: HIGH RISK / MISMATCH")
            print("Reason: Visa passport number does not match database.")

        print("=========================================")

    except Exception as error:
        print("Error during comparison:", error)

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            connection.close()


# ---------------------------------------------------------
# MAIN
# ---------------------------------------------------------

if __name__ == "__main__":
    print("Starting SIH PostgreSQL database setup...\n")

    create_tables()
    insert_passport_data()
    insert_visa_data()

    show_database_data()

    compare_visa_with_passport("EV9012456")

    print("\nDatabase setup and test completed.")
