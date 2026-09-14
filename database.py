"""
SIH Document Screening - Database Module
PostgreSQL connector and verification service for passport and visa documents.
"""

import os
import logging
from datetime import date, datetime
from typing import Optional, Dict, Any, Tuple, List

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    _env_path = os.path.join(os.path.dirname(__file__), ".env")
    if os.path.exists(_env_path):
        with open(_env_path, "r", encoding="utf-8") as _f:
            for _line in _f:
                _line = _line.strip()
                if _line and not _line.startswith("#") and "=" in _line:
                    _k, _v = _line.split("=", 1)
                    _k, _v = _k.strip(), _v.strip().strip("'\"")
                    if _k not in os.environ:
                        os.environ[_k] = _v

logger = logging.getLogger("sih.database")

# ---------------------------------------------------------
# DATABASE CONFIGURATION
# ---------------------------------------------------------

DATABASE_URL = os.getenv("DATABASE_URL")

DB_CONFIG = {
    "host": os.getenv("DB_HOST", "localhost"),
    "port": os.getenv("DB_PORT", "5432"),
    "dbname": os.getenv("DB_NAME", "sih_document_screening"),
    "user": os.getenv("DB_USER", "postgres"),
    "password": os.getenv("DB_PASSWORD", ""),
}

# Optional psycopg2 import to avoid crashing if binary not available
try:
    import psycopg2
    from psycopg2 import sql
    from psycopg2.extras import RealDictCursor
    PSYCOPG2_AVAILABLE = True
except ImportError:
    PSYCOPG2_AVAILABLE = False
    logger.warning("psycopg2 is not installed. Database functionality will be disabled.")


def get_connection():
    """Create and return a PostgreSQL connection. Supports DATABASE_URL (Render) or DB_CONFIG."""
    if not PSYCOPG2_AVAILABLE:
        raise RuntimeError("psycopg2 is not installed. Install psycopg2-binary.")
    
    # Priority 1: Render / Cloud DATABASE_URL connection string
    db_url = os.getenv("DATABASE_URL")
    if db_url:
        # Render sometimes provides postgres:// which psycopg2 prefers as postgresql://
        if db_url.startswith("postgres://"):
            db_url = db_url.replace("postgres://", "postgresql://", 1)
        return psycopg2.connect(db_url)

    # Priority 2: Discrete parameters
    config = dict(DB_CONFIG)
    try:
        config["port"] = int(config["port"])
    except (ValueError, TypeError):
        config["port"] = 5432
        
    return psycopg2.connect(**config)


def check_db_status() -> Dict[str, Any]:
    """Test connection to the PostgreSQL database and check table status."""
    if not PSYCOPG2_AVAILABLE:
        return {
            "connected": False,
            "error": "psycopg2 library not available",
            "host": DB_CONFIG["host"],
            "port": DB_CONFIG["port"],
            "dbname": DB_CONFIG["dbname"],
        }
    
    conn = None
    try:
        conn = get_connection()
        with conn.cursor() as cur:
            cur.execute("SELECT version();")
            version = cur.fetchone()[0]
            
            # Check existing tables
            cur.execute("""
                SELECT table_name FROM information_schema.tables 
                WHERE table_schema = 'public' AND table_name IN ('passports', 'visas');
            """)
            tables = [r[0] for r in cur.fetchall()]
            
            passport_count = 0
            visa_count = 0
            if "passports" in tables:
                cur.execute("SELECT COUNT(*) FROM passports;")
                passport_count = cur.fetchone()[0]
            if "visas" in tables:
                cur.execute("SELECT COUNT(*) FROM visas;")
                visa_count = cur.fetchone()[0]
                
        host_label = "Render/Cloud (DATABASE_URL)" if os.getenv("DATABASE_URL") else DB_CONFIG["host"]
        return {
            "connected": True,
            "host": host_label,
            "port": DB_CONFIG["port"],
            "dbname": DB_CONFIG["dbname"],
            "version": version,
            "tables": tables,
            "passports_count": passport_count,
            "visas_count": visa_count,
        }
    except Exception as err:
        err_text = str(err)
        host_label = "Render/Cloud (DATABASE_URL)" if os.getenv("DATABASE_URL") else f"{DB_CONFIG['host']}:{DB_CONFIG['port']}"
        if "Connection refused" in err_text or "10061" in err_text:
            clean_error = f"PostgreSQL is offline (connection refused at {host_label}). Start your PostgreSQL service to enable database checks."
        elif "password authentication failed" in err_text:
            clean_error = f"PostgreSQL authentication failed for user '{DB_CONFIG['user']}'. Check DB_PASSWORD in .env."
        elif "does not exist" in err_text and DB_CONFIG['dbname'] in err_text:
            clean_error = f"Database '{DB_CONFIG['dbname']}' does not exist. Run: CREATE DATABASE {DB_CONFIG['dbname']};"
        else:
            clean_error = err_text.strip()

        return {
            "connected": False,
            "error": clean_error,
            "host": host_label,
            "port": DB_CONFIG["port"],
            "dbname": DB_CONFIG["dbname"],
        }
    finally:
        if conn is not None:
            conn.close()


# ---------------------------------------------------------
# TABLE INITIALIZATION & SEEDING
# ---------------------------------------------------------

def create_tables() -> Dict[str, Any]:
    """Create passports and visas tables if they do not exist."""
    connection = None
    try:
        connection = get_connection()
        with connection.cursor() as cursor:
            cursor.execute("""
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
        return {"status": "success", "message": "Tables created successfully."}
    except Exception as error:
        if connection is not None:
            connection.rollback()
        return {"status": "error", "message": f"Error creating tables: {error}"}
    finally:
        if connection is not None:
            connection.close()


def insert_passport_data() -> Dict[str, Any]:
    """Insert canonical passport records."""
    connection = None
    query = """
        INSERT INTO passports (
            passport_id, name, nationality, date_of_birth,
            gender, issue_date, expiry_date, issuing_authority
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
    passport = [
        (
            "U7481923",
            "ANITA SHARMA",
            "UTOPIAN",
            date(1992, 4, 14),
            "Female",
            date(2021, 1, 1),
            date(2030, 12, 31),
            "MINISTRY OF UTOPIA",
        ),
        (
            "BA161910",
            "AYUSH",
            "INDIAN",
            date(2007, 7, 13),
            "Male",
            date(2026, 8, 14),
            date(2036, 8, 13),
            "MINISTRY OF INDIA",
        ),
        (
            "U5839241",
            "RAHUL VERMA",
            "UTOPIAN",
            date(1988, 7, 22),
            "Male",
            date(2020, 6, 15),
            date(2030, 6, 14),
            "MINISTRY OF UTOPIA",
        ),
        (
            "U6294718",
            "PRIYA MEHTA",
            "UTOPIAN",
            date(1995, 11, 3),
            "Female",
            date(2022, 2, 10),
            date(2032, 2, 9),
            "MINISTRY OF UTOPIA",
        ),
        (
            "U3918274",
            "ARJUN SINGH",
            "UTOPIAN",
            date(1990, 1, 18),
            "Male",
            date(2021, 8, 1),
            date(2031, 7, 31),
            "MINISTRY OF UTOPIA",
        ),
        (
            "U8173642",
            "NEHA KAPOOR",
            "UTOPIAN",
            date(1997, 5, 27),
            "Female",
            date(2023, 3, 20),
            date(2033, 3, 19),
            "MINISTRY OF UTOPIA",
        ),
        (
            "U4726195",
            "VIKAS MALHOTRA",
            "UTOPIAN",
            date(1985, 9, 12),
            "Male",
            date(2019, 11, 5),
            date(2029, 11, 4),
            "MINISTRY OF UTOPIA",
        ),
        (
            "U9362817",
            "SNEHA IYER",
            "UTOPIAN",
            date(1993, 12, 8),
            "Female",
            date(2022, 7, 14),
            date(2032, 7, 13),
            "MINISTRY OF UTOPIA",
        ),
        (
            "U2547391",
            "ROHAN GUPTA",
            "UTOPIAN",
            date(1989, 3, 30),
            "Male",
            date(2020, 10, 12),
            date(2030, 10, 11),
            "MINISTRY OF UTOPIA",
        ),
        (
            "U6814927",
            "KAVYA NAIR",
            "UTOPIAN",
            date(1996, 8, 19),
            "Female",
            date(2023, 1, 25),
            date(2033, 1, 24),
            "MINISTRY OF UTOPIA",
        ),
        (
            "U3195746",
            "ADITYA RAO",
            "UTOPIAN",
            date(1991, 6, 5),
            "Male",
            date(2021, 4, 18),
            date(2031, 4, 17),
            "MINISTRY OF UTOPIA",
        ),
    ]

    try:
        connection = get_connection()
        with connection.cursor() as cursor:
            cursor.execute(query, passport)
            connection.commit()
        return {"status": "success", "message": "Passport data inserted/updated successfully."}
    except Exception as error:
        if connection is not None:
            connection.rollback()
        return {"status": "error", "message": f"Error inserting passport: {error}"}
    finally:
        if connection is not None:
            connection.close()


def insert_visa_data() -> Dict[str, Any]:
    """
    Insert test visa specimens:
    1. EV7583921 -> genuine, linked to U7481923
    2. EV9012456 -> passport mismatch; printed number U2205671
    3. EV4471002 -> expired visa
    """
    connection = None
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
        (
            "BA161910",
            "EV7583921",
            "eTourist",
            "Multiple",
            90,
            date(2026, 1, 1),
            date(2026, 12, 31),
            "MINISTRY OF INDIA",
            "BA161910",
        ),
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
            "U5839241",
            "EV3847295",
            "eBusiness",
            "Multiple",
            180,
            date(2026, 2, 15),
            date(2027, 2, 14),
            "MINISTRY OF UTOPIA",
            "U5839241",
        ),
        (
            "U6294718",
            "EV6193847",
            "eTourist",
            "Double",
            60,
            date(2026, 3, 1),
            date(2026, 8, 29),
            "MINISTRY OF UTOPIA",
            "U6294718",
        ),
        (
            "U3918274",
            "EV8273641",
            "eMedical",
            "Multiple",
            120,
            date(2026, 1, 20),
            date(2026, 12, 31),
            "MINISTRY OF UTOPIA",
            "U3918274",
        ),
        (
            "U8173642",
            "EV4938276",
            "eTourist",
            "Multiple",
            90,
            date(2026, 4, 10),
            date(2027, 4, 9),
            "MINISTRY OF UTOPIA",
            "U8173642",
        ),
        (
            "U4726195",
            "EV7361928",
            "eBusiness",
            "Double",
            180,
            date(2026, 5, 1),
            date(2027, 4, 30),
            "MINISTRY OF UTOPIA",
            "U4726195",
        ),
        (
            "U9362817",
            "EV5829471",
            "eTourist",
            "Single",
            30,
            date(2026, 6, 15),
            date(2026, 7, 14),
            "MINISTRY OF UTOPIA",
            "U9362817",
        ),
        (
            "U2547391",
            "EV9182736",
            "eMedical",
            "Multiple",
            90,
            date(2026, 7, 1),
            date(2026, 9, 28),
            "MINISTRY OF UTOPIA",
            "U2547391",
        ),
        (
            "U6814927",
            "EV6473829",
            "eTourist",
            "Multiple",
            90,
            date(2026, 8, 5),
            date(2027, 8, 4),
            "MINISTRY OF UTOPIA",
            "U6814927",
        ),
        (
            "U3195746",
            "EV2948173",
            "eBusiness",
            "Multiple",
            180,
            date(2026, 9, 1),
            date(2027, 8, 31),
            "MINISTRY OF UTOPIA",
            "U3195746",
        ),
    ]

    query = """
        INSERT INTO visas (
            passport_id, visa_number, visa_type, number_of_entries,
            stay_duration, valid_from, valid_until, issuing_authority,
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
        with connection.cursor() as cursor:
            cursor.executemany(query, visas)
            connection.commit()
        return {"status": "success", "message": "Visa data inserted/updated successfully."}
    except Exception as error:
        if connection is not None:
            connection.rollback()
        return {"status": "error", "message": f"Error inserting visa data: {error}"}
    finally:
        if connection is not None:
            connection.close()


def init_db() -> Dict[str, Any]:
    """Convenience helper to create tables and seed default dataset."""
    t_res = create_tables()
    if t_res["status"] != "success":
        return t_res
    p_res = insert_passport_data()
    v_res = insert_visa_data()
    return {
        "status": "success",
        "tables": t_res["message"],
        "passport": p_res["message"],
        "visa": v_res["message"],
    }


# ---------------------------------------------------------
# QUERY & VERIFICATION HELPERS
# ---------------------------------------------------------

def get_passport(passport_id: str) -> Optional[Dict[str, Any]]:
    """Retrieve a passport record by passport_id."""
    connection = None
    try:
        connection = get_connection()
        with connection.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT * FROM passports WHERE passport_id = %s;", (passport_id.strip().upper(),))
            row = cur.fetchone()
            if row:
                return dict(row)
            return None
    except Exception as err:
        logger.error(f"Error querying passport {passport_id}: {err}")
        return None
    finally:
        if connection is not None:
            connection.close()


def get_visa(visa_number: str) -> Optional[Dict[str, Any]]:
    """Retrieve a visa record with linked passport information."""
    connection = None
    try:
        connection = get_connection()
        with connection.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("""
                SELECT 
                    v.*,
                    p.name as passport_holder_name,
                    p.nationality,
                    p.expiry_date as passport_expiry
                FROM visas v
                LEFT JOIN passports p ON v.passport_id = p.passport_id
                WHERE v.visa_number = %s;
            """, (visa_number.strip().upper(),))
            row = cur.fetchone()
            if row:
                return dict(row)
            return None
    except Exception as err:
        logger.error(f"Error querying visa {visa_number}: {err}")
        return None
    finally:
        if connection is not None:
            connection.close()


def verify_visa_in_db(
    visa_number: str,
    printed_passport_number: Optional[str] = None
) -> Dict[str, Any]:
    """
    Verify a visa document against the database:
    1. Checks if visa exists in the official registry.
    2. Compares the printed passport number with the database linked passport.
    3. Checks if the visa is expired based on database record.
    
    Returns structured verification dict with risk score adjustment.
    """
    try:
        rec = get_visa(visa_number)
        if not rec:
            return {
                "checked": True,
                "found": False,
                "status": "NOT_FOUND",
                "message": f"Visa '{visa_number}' was not found in the national visa database",
                "risk_adjustment": 0,
                "details": None,
            }

        db_passport_id = rec.get("passport_id")
        db_printed = rec.get("printed_passport_number")
        valid_until = rec.get("valid_until")
        today = date.today()

        # Check expiration in DB
        is_expired = valid_until and today > valid_until

        # Check passport link
        check_number = (printed_passport_number or db_printed or "").strip().upper()
        
        if db_passport_id is None:
            return {
                "checked": True,
                "found": True,
                "status": "UNLINKED_OR_SUSPECT",
                "message": f"Visa '{visa_number}' exists in DB but is not linked to any valid passport record (Printed: {db_printed})",
                "risk_adjustment": 45,
                "details": rec,
            }

        if check_number and check_number != db_passport_id:
            return {
                "checked": True,
                "found": True,
                "status": "PASSPORT_MISMATCH",
                "message": f"Visa printed passport ({check_number}) does NOT match registered passport ID ({db_passport_id})",
                "risk_adjustment": 50,
                "details": rec,
            }

        if is_expired:
            return {
                "checked": True,
                "found": True,
                "status": "EXPIRED",
                "message": f"Visa '{visa_number}' record in database expired on {valid_until}",
                "risk_adjustment": 40,
                "details": rec,
            }

        # Genuine match
        return {
            "checked": True,
            "found": True,
            "status": "VERIFIED_MATCH",
            "message": f"Visa '{visa_number}' verified against national database for passport {db_passport_id} ({rec.get('passport_holder_name')})",
            "risk_adjustment": -20,
            "details": rec,
        }

    except Exception as err:
        return {
            "checked": False,
            "found": False,
            "status": "ERROR",
            "message": f"Database verification unavailable: {err}",
            "risk_adjustment": 0,
            "details": None,
        }


def verify_passport_in_db(
    passport_id: str,
    extracted_name: Optional[str] = None
) -> Dict[str, Any]:
    """
    Verify a passport against the canonical database:
    1. Checks if passport exists.
    2. Cross-checks holder name if provided.
    3. Checks expiration date.
    """
    try:
        rec = get_passport(passport_id)
        if not rec:
            return {
                "checked": True,
                "found": False,
                "status": "NOT_FOUND",
                "message": f"Passport '{passport_id}' was not found in national registry",
                "risk_adjustment": 0,
                "details": None,
            }

        today = date.today()
        expiry_date = rec.get("expiry_date")
        is_expired = expiry_date and today > expiry_date

        if is_expired:
            return {
                "checked": True,
                "found": True,
                "status": "EXPIRED",
                "message": f"Passport '{passport_id}' in national registry expired on {expiry_date}",
                "risk_adjustment": 40,
                "details": rec,
            }

        # Check name if available
        if extracted_name:
            norm_db_name = rec["name"].upper().replace(" ", "")
            norm_ext_name = extracted_name.upper().replace(" ", "")
            if norm_ext_name not in norm_db_name and norm_db_name not in norm_ext_name:
                return {
                    "checked": True,
                    "found": True,
                    "status": "NAME_MISMATCH",
                    "message": f"Passport holder name '{extracted_name}' differs from database record '{rec['name']}'",
                    "risk_adjustment": 35,
                    "details": rec,
                }

        # Query all visas linked to this passport or containing this passport number
        linked_visas = []
        visa_summary = []
        conn = None
        try:
            conn = get_connection()
            with conn.cursor(cursor_factory=RealDictCursor) as v_cur:
                v_cur.execute("""
                    SELECT * FROM visas 
                    WHERE passport_id = %s OR printed_passport_number = %s
                    ORDER BY valid_until DESC;
                """, (passport_id, passport_id))
                linked_visas = [dict(r) for r in v_cur.fetchall()]
        except Exception as v_err:
            logger.warning(f"Could not retrieve linked visas for passport {passport_id}: {v_err}")
        finally:
            if conn is not None:
                conn.close()

        rec["linked_visas"] = linked_visas

        # Evaluate visa status for this passport
        has_active_visa = False
        has_expired_visa = False
        has_mismatch_visa = False

        for v in linked_visas:
            v_num = v.get("visa_number")
            v_until = v.get("valid_until")
            v_printed = (v.get("printed_passport_number") or "").strip().upper()
            v_linked = (v.get("passport_id") or "").strip().upper()

            if not v_linked or (v_printed and v_printed != v_linked):
                has_mismatch_visa = True
                visa_summary.append(f"Visa {v_num} has passport mismatch (Printed: {v_printed}, Registered: {v_linked or 'None'})")
            elif v_until and today > v_until:
                has_expired_visa = True
                visa_summary.append(f"Visa {v_num} expired on {v_until}")
            elif v_until and today <= v_until:
                has_active_visa = True
                visa_summary.append(f"Valid {v.get('visa_type', 'Visa')} {v_num} active until {v_until}")

        # Determine overall verdict
        if has_mismatch_visa:
            return {
                "checked": True,
                "found": True,
                "status": "VISA_PASSPORT_MISMATCH",
                "message": f"Passport '{passport_id}' registered to {rec['name']}, but associated visa has passport mismatch: {'; '.join(visa_summary)}",
                "risk_adjustment": 45,
                "details": rec,
            }
        elif has_active_visa:
            return {
                "checked": True,
                "found": True,
                "status": "VERIFIED_MATCH_WITH_ACTIVE_VISA",
                "message": f"Passport '{passport_id}' verified (Holder: {rec['name']}) with active visa in database ({'; '.join(visa_summary)})",
                "risk_adjustment": -30,
                "details": rec,
            }
        elif has_expired_visa:
            return {
                "checked": True,
                "found": True,
                "status": "VISA_EXPIRED",
                "message": f"Passport '{passport_id}' verified (Holder: {rec['name']}), but associated visa is expired: {'; '.join(visa_summary)}",
                "risk_adjustment": 25,
                "details": rec,
            }

        return {
            "checked": True,
            "found": True,
            "status": "VERIFIED_MATCH",
            "message": f"Passport '{passport_id}' successfully verified in national registry (Holder: {rec['name']}), no visa records on file",
            "risk_adjustment": -20,
            "details": rec,
        }

    except Exception as err:
        return {
            "checked": False,
            "found": False,
            "status": "ERROR",
            "message": f"Database verification unavailable: {err}",
            "risk_adjustment": 0,
            "details": None,
        }


def show_database_data():
    """Display passport and visa records with their relationship (terminal display)."""
    connection = None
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
        LEFT JOIN visas v ON p.passport_id = v.passport_id
        ORDER BY p.passport_id, v.visa_number;
    """
    try:
        connection = get_connection()
        with connection.cursor() as cursor:
            cursor.execute(query)
            rows = cursor.fetchall()
            print("\n========== STORED PASSPORT/VISA DATA ==========")
            for row in rows:
                print(row)
            print("===============================================")
    except Exception as error:
        print("Error reading database:", error)
    finally:
        if connection is not None:
            connection.close()


def compare_visa_with_passport(visa_number: str):
    """
    Legacy helper function for terminal verification tests.
    """
    res = verify_visa_in_db(visa_number)
    print("\n========== VISA/PASSPORT CHECK ==========")
    print("Visa number:", visa_number)
    print("Status:", res["status"])
    print("Message:", res["message"])
    print("Risk adjustment:", res["risk_adjustment"])
    print("=========================================")
    return res


if __name__ == "__main__":
    print("========== SIH PostgreSQL Database Utility ==========\n")
    status = check_db_status()
    
    if status.get("connected"):
        print(f"[SUCCESS] Connected to PostgreSQL ({status.get('host')}:{status.get('port')})")
        print("Existing tables:", status.get("tables"))
        print("\nInitializing tables and seed records...")
        init_res = init_db()
        print("Init result:", init_res)
        show_database_data()
        compare_visa_with_passport("EV9012456")
        compare_visa_with_passport("EV7583921")
    else:
        print("[INFO] PostgreSQL Status: OFFLINE")
        print(f"Details: {status.get('error')}\n")
        print("To connect PostgreSQL:")
        print("  1. Start the PostgreSQL service (default port 5432)")
        print("  2. Ensure a database named 'sih_document_screening' exists")
        print("  3. Set DB_PASSWORD in your .env file")
        print("  4. Re-run 'python database.py' to create tables and load sample visas\n")
        print("Note: The backend screening API (/api/upload) will continue to work")
        print("normally using OCR/MRZ heuristic detection in offline mode.")

    print("\n=====================================================")
