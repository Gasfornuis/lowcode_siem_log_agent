import re
import os
import uuid
import time
import socket
import logging
from dotenv import load_dotenv
import psycopg2

load_dotenv()
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")

LOG_PATH = "/var/log/auth.log"
HOSTNAME = socket.gethostname()
LOCAL_IP = socket.gethostbyname(HOSTNAME)

db = psycopg2.connect(
    host=os.getenv("DB_HOST"),
    port=os.getenv("DB_PORT", 5432),
    dbname=os.getenv("DB_NAME"),
    user=os.getenv("DB_USER"),
    password=os.getenv("DB_PASSWORD"),
)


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
    with db.cursor() as cur:
        cur.execute("SELECT id FROM asset WHERE hostname = %s", (HOSTNAME,))
        row = cur.fetchone()
        if row:
            return str(row[0])
        asset_id = str(uuid.uuid4())
        cur.execute(
            "INSERT INTO asset (id, hostname, ip_address, created_at) VALUES (%s, %s, %s, NOW())",
            (asset_id, HOSTNAME, LOCAL_IP)
        )
    db.commit()
    return asset_id

def save(event, asset_id):
    with db.cursor() as cur:
        cur.execute("""
            INSERT INTO log_event (id, asset_id, event_time, severity, source_ip, username_attempted, raw_message, log_source_type)
            VALUES (%s, %s, NOW(), %s, %s, %s, %s, 'ssh')
            RETURNING id
        """, (str(uuid.uuid4()), asset_id, event["severity"], event["source_ip"], event["username"], event["raw_message"]))
        event_id = cur.fetchone()[0]

        if event["event_type"] in ("failed_password", "invalid_user"):
            cur.execute("""
                INSERT INTO alert (id, event_id, title, severity, status, created_at)
                VALUES (%s, %s, %s, 'high', 'open', NOW())
            """, (str(uuid.uuid4()), event_id, f"Failed SSH login from {event['source_ip']}"))

    db.commit()

asset_id = get_asset_id()
logging.info(f"Watching {LOG_PATH} on {HOSTNAME}")

with open(LOG_PATH, "r") as f:
    f.seek(0, 2)
    while True:
        line = f.readline()
        if not line:
            time.sleep(0.5)
            continue
        event = parse(line)
        if event:
            save(event, asset_id)
            logging.info(f"[{event['event_type']}] {event['source_ip']} -> {event['username']}")
