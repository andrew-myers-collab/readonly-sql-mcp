"""Layer 1: the SELECT-only validator."""

import unittest

from readonly_sql_mcp.validator import QueryRejected, validate_select

ALLOWED = [
    "SELECT 1",
    "select * from orders;",
    "SELECT name FROM customers WHERE name = 'O''Brien; DROP TABLE x'",
    "SELECT \"order_id\" FROM orders",
    "SELECT replace(name, 'a', 'b') FROM customers",
    "WITH t AS (SELECT order_id FROM orders) SELECT count(*) FROM t",
    "SELECT * FROM pragma_table_info('orders')",
    "SELECT release_date_text FROM x",  # word that only contains a keyword
    "SELECT 'insert -- not a comment /* */' AS s",
]

ATTACKS = {
    "stacked statement": "SELECT 1; DROP TABLE orders",
    "stacked after semicolon in middle": "SELECT 1;SELECT 2",
    "two trailing semicolons": "SELECT 1;;",
    "line comment": "SELECT 1 -- comment",
    "comment hides stacked statement": "SELECT 1 /*; */ ; DELETE FROM orders",
    "block comment inside keyword": "DEL/**/ETE FROM orders",
    "hash comment": "SELECT 1 # x",
    "CTE delete": "WITH x AS (SELECT 1) DELETE FROM orders",
    "CTE insert": "WITH x AS (SELECT 1) INSERT INTO orders SELECT * FROM x",
    "CTE update": "WITH x AS (SELECT 1) UPDATE orders SET status = 'X'",
    "CTE replace": "WITH x AS (SELECT 1) REPLACE INTO products VALUES ('a','b',1)",
    "WITH without SELECT": "WITH x AS (VALUES (1)) VALUES (2)",
    "PRAGMA": "PRAGMA query_only = OFF",
    "PRAGMA after select": "SELECT 1; PRAGMA writable_schema = 1",
    "ATTACH": "ATTACH DATABASE 'evil.db' AS evil",
    "ATTACH in select": "SELECT * FROM orders WHERE 1 = 1 ATTACH 'x' AS y",
    "DETACH": "DETACH DATABASE main",
    "SELECT INTO (SQL Server)": "SELECT * INTO copy_of_orders FROM orders",
    "load_extension": "SELECT load_extension('evil.dll')",
    "xp_cmdshell": "SELECT 1 FROM x WHERE 1 = xp_cmdshell('dir')",
    "EXEC": "EXEC sp_who",
    "WAITFOR": "SELECT 1 WAITFOR DELAY '00:00:10'",
    "OPENROWSET": "SELECT * FROM OPENROWSET('SQLNCLI', 'x', 'y')",
    "FOR UPDATE": "SELECT * FROM orders FOR UPDATE",
    "unterminated string": "SELECT 'abc",
    "unterminated identifier": "SELECT [abc FROM t",
    "empty": "   ",
    "null byte": "SELECT 1\x00; DROP TABLE orders",
    "not a select": "VACUUM",
    "insert": "INSERT INTO orders VALUES (1, 1, '2026-01-01', 'OPEN')",
    "backslash escape trick": "SELECT 'a\\' ; DROP TABLE orders; --'",
    "too long": "SELECT " + "1," * 6000 + "1",
}


class ValidatorTests(unittest.TestCase):
    def test_allowed(self):
        for sql in ALLOWED:
            with self.subTest(sql=sql):
                validate_select(sql)

    def test_attacks_rejected(self):
        for name, sql in ATTACKS.items():
            with self.subTest(name=name):
                with self.assertRaises(QueryRejected):
                    validate_select(sql)

    def test_trailing_semicolon_removed(self):
        self.assertEqual(validate_select("SELECT 1 ;"), "SELECT 1")


if __name__ == "__main__":
    unittest.main()
