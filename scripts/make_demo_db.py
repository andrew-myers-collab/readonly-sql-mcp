"""Generate data/demo.db: a small synthetic order database. Same seed, same data."""

import random
import sqlite3
import sys
from datetime import date, timedelta
from pathlib import Path

DEFAULT_PATH = Path(__file__).resolve().parent.parent / "data" / "demo.db"

CUSTOMERS = ["Acme Distribution", "Globex Supply", "Initech Clinics", "Umbrella Labs",
             "Stark Dental Group", "Wayne Medical", "Hooli Health", "Vandelay Imports"]
REGIONS = ["North", "South", "East", "West"]
PRODUCTS = [("DEMO-1001", "Demo Widget, small", 4.50), ("DEMO-1002", "Demo Widget, large", 7.25),
            ("DEMO-2001", "Sample Gauze Pack", 2.10), ("DEMO-2002", "Sample Glove Box", 9.80),
            ("DEMO-3001", "Test Bur Kit", 24.00), ("DEMO-3002", "Test File Set", 31.50),
            ("DEMO-4001", "Mock Sterilizer Pouch", 0.85), ("DEMO-4002", "Mock Tray Liner", 1.40)]
STATUSES = ["OPEN", "PICKED", "SHIPPED", "SHIPPED", "SHIPPED", "CANCELLED"]


def build(path=DEFAULT_PATH, orders=500, seed=42):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.unlink(missing_ok=True)
    rng = random.Random(seed)
    conn = sqlite3.connect(path)
    conn.executescript("""
        CREATE TABLE customers (customer_id INTEGER PRIMARY KEY, name TEXT NOT NULL, region TEXT NOT NULL);
        CREATE TABLE products  (sku TEXT PRIMARY KEY, description TEXT NOT NULL, unit_price REAL NOT NULL);
        CREATE TABLE orders    (order_id INTEGER PRIMARY KEY, customer_id INTEGER NOT NULL REFERENCES customers,
                                order_date TEXT NOT NULL, status TEXT NOT NULL);
        CREATE TABLE order_lines (order_id INTEGER NOT NULL REFERENCES orders, line_no INTEGER NOT NULL,
                                  sku TEXT NOT NULL REFERENCES products, qty INTEGER NOT NULL,
                                  PRIMARY KEY (order_id, line_no));
        CREATE VIEW order_totals AS
            SELECT o.order_id, c.name AS customer, o.order_date, o.status,
                   ROUND(SUM(l.qty * p.unit_price), 2) AS total
            FROM orders o JOIN customers c USING (customer_id)
            JOIN order_lines l USING (order_id) JOIN products p USING (sku)
            GROUP BY o.order_id;
    """)
    conn.executemany("INSERT INTO customers VALUES (?,?,?)",
                     [(i + 1, n, rng.choice(REGIONS)) for i, n in enumerate(CUSTOMERS)])
    conn.executemany("INSERT INTO products VALUES (?,?,?)", PRODUCTS)
    start = date(2026, 1, 1)
    for oid in range(1, orders + 1):
        day = start + timedelta(days=rng.randrange(330))
        conn.execute("INSERT INTO orders VALUES (?,?,?,?)",
                     (oid, rng.randint(1, len(CUSTOMERS)), day.isoformat(), rng.choice(STATUSES)))
        for line in range(1, rng.randint(1, 4) + 1):
            conn.execute("INSERT INTO order_lines VALUES (?,?,?,?)",
                         (oid, line, rng.choice(PRODUCTS)[0], rng.randint(1, 50)))
    conn.commit()
    conn.close()
    return path


if __name__ == "__main__":
    out = build(sys.argv[1] if len(sys.argv) > 1 else DEFAULT_PATH)
    print(f"wrote {out}")
