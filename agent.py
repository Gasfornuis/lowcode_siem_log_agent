import re
import os
import uuid
import time
import socket
import logging
import sys
from dotenv import load_dotenv
import psycopg2
from psycopg2 import pool

load_dotenv()

log_dir = os.path.join(os.path.expanduser("~"), ".log")
os.makedirs(log_dir, exist_ok=True)
log_file = os.path.join(log_dir, "log_parser.log")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(log_file),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger(__name__)

LOG_PATH = os.getenv("LOG_PATH", "/var/log/auth.log")
HOSTNAME = socket.gethostname()
LOCAL_IP = socket.gethostbyname(HOSTNAME)

DB_CONFIG = {
    "host": os.getenv("DB_HOST", "localhost"),
    "port": int(os.getenv("DB_PORT", 5432)),
    "database": os.getenv("DB_NAME", "siem"),
    "user": os.getenv("DB_USER", "postgres"),
    "password": os.getenv("DB_PASSWORD", ""),
    "connect_timeout": 5,
}

db_pool = None

def init_db_pool():
    global db_pool
    try:
        db_pool = psycopg2.pool.SimpleConnectionPool(
            1,
            5,
            **DB_CONFIG
        )
        logger.info("Database connection pool initialized")
        return True
    except Exception as e:
        logger.error(f"Failed to create database pool: {e}")
        return False

def get_db():
    max_retries = 3
    retry_delay = 1
    
    for attempt in range(max_retries):
        try:
            if db_pool is None:
                if not init_db_pool():
                    raise Exception("Pool initialization failed")
            
            conn = db_pool.getconn()
            conn.set_session(autocommit=False)
            return conn
        except Exception as e:
            logger.warning(f"Database connection attempt {attempt + 1}/{max_retries} failed: {e}")
            if attempt < max_retries - 1:
                time.sleep(retry_delay)
                retry_delay *= 2
            else:
                logger.error("Failed to connect to database after all retries")
                raise

def release_db(conn):
    try:
        if db_pool and conn:
            db_pool.putconn(conn)
    except Exception as e:
        logger.error(f"Error releasing connection: {e}")

PATTERNS = [
    ("failed_password", 5, re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+) port (\d+)")),
    ("accepted_login",  6, re.compile(r"Accepted \S+ for (\S+) from (\S+) port (\d+)")),
    ("invalid_user",    4, re.compile(r"Invalid user (\S+) from (\S+) port (\d+)")),
]

def parse(line):
    for event_type, severity, pattern in PATTERNS:
        m = pattern.search(line)
        if m:
            return {
                "event_type": event_type,
                "severity": severity,
                "username": m.group(1),
                "source_ip": m.group(2),
                "raw_message": line.strip(),
            }
    return None

def get_asset_id():
    conn = None
    try:
        conn = get_db()
        cur = conn.cursor()
        
        cur.execute("SELECT id FROM asset WHERE hostname = %s", (HOSTNAME,))
        row = cur.fetchone()
        
        if row:
            cur.close()
            conn.commit()
            return str(row[0])
        
        asset_id = str(uuid.uuid4())
        cur.execute(
            "INSERT INTO asset (id, hostname, ip_address, created_at) VALUES (%s, %s, %s, NOW())",
            (asset_id, HOSTNAME, LOCAL_IP)
        )
        conn.commit()
        cur.close()
        logger.info(f"Created new asset: {asset_id} for {HOSTNAME}")
        return asset_id
    except Exception as e:
        logger.error(f"Error getting asset ID: {e}")
        if conn:
            conn.rollback()
        raise
    finally:
        if conn:
            release_db(conn)

def save(event, asset_id):
    conn = None
    try:
        conn = get_db()
        cur = conn.cursor()
        
        event_id = str(uuid.uuid4())
        cur.execute("""
            INSERT INTO log_event (id, asset_id, event_time, severity, source_ip, username_attempted, raw_message, log_source_type)
            VALUES (%s, %s, NOW(), %s, %s, %s, %s, 'ssh')
        """, (event_id, asset_id, event["severity"], event["source_ip"], event["username"], event["raw_message"]))
        
        if event["event_type"] == "failed_password":
            alert_id = str(uuid.uuid4())
            cur.execute("""
                INSERT INTO alert (id, event_id, title, severity, status, created_at)
                VALUES (%s, %s, %s, 'critical', 'open', NOW())
            """, (alert_id, event_id, f"SSH brute force attempt from {event['source_ip']} targeting {event['username']}"))

        elif event["event_type"] == "invalid_user":
            alert_id = str(uuid.uuid4())
            cur.execute("""
                INSERT INTO alert (id, event_id, title, severity, status, created_at)
                VALUES (%s, %s, %s, 'high', 'open', NOW())
            """, (alert_id, event_id, f"Invalid user {event['username']} from {event['source_ip']}"))

        elif event["event_type"] == "accepted_login":
            alert_id = str(uuid.uuid4())
            cur.execute("""
                INSERT INTO alert (id, event_id, title, severity, status, created_at)
                VALUES (%s, %s, %s, 'high', 'open', NOW())
            """, (alert_id, event_id, f"Successful SSH login from {event['source_ip']} as {event['username']}"))

        conn.commit()
        cur.close()
        logger.info(f"[{event['event_type']}] {event['source_ip']} -> {event['username']}")
    
    except Exception as e:
        logger.error(f"Error saving event: {e}")
        if conn:
            conn.rollback()
    finally:
        if conn:
            release_db(conn)

def tail_file(filepath):
    try:
        with open(filepath, "r") as f:
            f.seek(0, 2)
            logger.info(f"Started watching {filepath}")
            
            while True:
                line = f.readline()
                
                if line:
                    yield line
                else:
                    try:
                        f.seek(f.tell())
                        time.sleep(0.5)
                    except (OSError, IOError):
                        logger.info("Log file rotated, reopening...")
                        try:
                            f.close()
                        except:
                            pass
                        for new_line in tail_file(filepath):
                            yield new_line
                        return
    
    except FileNotFoundError:
        logger.error(f"Log file not found: {filepath}")
        time.sleep(5)
        for line in tail_file(filepath):
            yield line
    except Exception as e:
        logger.error(f"Error tailing file: {e}")
        time.sleep(5)
        for line in tail_file(filepath):
            yield line

def main():
    logger.info(f"Starting log parser on {HOSTNAME} ({LOCAL_IP})")
    logger.info(f"Watching log file: {LOG_PATH}")
    
    if not init_db_pool():
        logger.error("Failed to initialize database, retrying in 5 seconds...")
        time.sleep(5)
        main()
        return
    
    try:
        asset_id = get_asset_id()
        logger.info(f"Using asset ID: {asset_id}")
    except Exception as e:
        logger.error(f"Failed to get asset ID: {e}, retrying in 5 seconds...")
        time.sleep(5)
        main()
        return
    
    try:
        for line in tail_file(LOG_PATH):
            event = parse(line)
            if event:
                save(event, asset_id)
    except KeyboardInterrupt:
        logger.info("Shutting down gracefully...")
    except Exception as e:
        logger.error(f"Unexpected error: {e}")
        time.sleep(5)
        main()

if __name__ == "__main__":
    main()
