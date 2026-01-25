import sqlite3

from src.utils.database_utils import init_db, index_exists, explain_query_plan


def test_results_index_exists():
    conn = init_db(":memory:")
    assert index_exists(conn, "idx_results_section_timestamp") is True


def test_query_plan_uses_index():
    conn = init_db(":memory:")
    cur = conn.cursor()
    for i in range(10):
        cur.execute(
            "INSERT INTO results(section,target,detail,timestamp) VALUES(?,?,?,?)",
            ("xss" if i % 2 == 0 else "sqli", "t", "{}", f"2025-01-0{i}T00:00:00"),
        )
    conn.commit()

    plan = explain_query_plan(
        conn, "SELECT section, timestamp FROM results WHERE section='xss' ORDER BY timestamp"
    )
    joined = " ".join(" ".join(map(str, row)) for row in plan)
    assert "USING INDEX" in joined or "SEARCH" in joined