#!/bin/bash
# One-time compaction of SniffNetBar's SQLite databases.
#
# Applies the same retention the app now enforces at runtime, then VACUUMs
# each database with auto_vacuum=INCREMENTAL so later prunes return space to
# the OS. SniffNetBar (and its XPC service / helper) must not be running.
#
#   promotion_log.sqlite  keep 30 days, drop repeated unchanged decisions
#   behavioral.sqlite     keep 14 days of raw events (first-seen preserved)
#   anomaly.sqlite        keep 30 days of anomaly windows
#   trusted_ips.sqlite    drop trust_history rows that repeat the previous state
#
# Usage: Scripts/compact_databases.sh [data-dir]

set -euo pipefail

DEFAULT_DIR="$HOME/Library/Application Support/SniffNetBar"
DIR="${1:-$DEFAULT_DIR}"
cd "$DIR"

if [ "$(pwd -P)" = "$(cd "$DEFAULT_DIR" 2>/dev/null && pwd -P)" ] && pgrep -f "SniffNetBar.app/Contents/(MacOS|XPCServices)" >/dev/null; then
    echo "SniffNetBar is running. Quit it first." >&2
    exit 1
fi

NOW=$(date +%s)
CUT_EVENTS=$((NOW - 14 * 86400))
CUT_ANOMALY=$((NOW - 30 * 86400))
# promotion_log stores seconds since 2001-01-01 (NSDate reference date)
CUT_PROMO=$((NOW - 978307200 - 30 * 86400))

size() { du -h "$1" | cut -f1; }

step() { echo; echo "== $1 ($(size "$1"))"; }

finish() {
    sqlite3 "$1" "PRAGMA auto_vacuum=INCREMENTAL; VACUUM;" >/dev/null
    echo "   integrity: $(sqlite3 "$1" 'PRAGMA quick_check;')  -> $(size "$1")"
}

# --- promotion_log: copy kept rows into a fresh file (faster than deleting ~100M rows)
if [ -f promotion_log.sqlite ]; then
    step promotion_log.sqlite
    rm -f promotion_log.new.sqlite
    SCHEMA=$(sqlite3 promotion_log.sqlite ".schema --nosys")
    sqlite3 promotion_log.new.sqlite <<SQL
PRAGMA auto_vacuum=INCREMENTAL;
$SCHEMA
ATTACH 'promotion_log.sqlite' AS old;
INSERT INTO promotion_log
SELECT id, cluster_id, action, reason, confidence, factors_json, blockers_json,
       ai_assisted, ai_reasoning, evaluated_at, applied_at
FROM (
    SELECT *,
           LAG(action)      OVER w AS prev_action,
           LAG(ai_assisted) OVER w AS prev_ai
    FROM old.promotion_log
    WHERE evaluated_at >= $CUT_PROMO
    WINDOW w AS (PARTITION BY cluster_id ORDER BY evaluated_at)
)
WHERE prev_action IS NULL OR prev_action != action OR prev_ai != ai_assisted
   OR applied_at IS NOT NULL;
INSERT INTO user_overrides SELECT * FROM old.user_overrides;
DETACH old;
SQL
    rm -f promotion_log.sqlite-wal promotion_log.sqlite-shm
    mv promotion_log.new.sqlite promotion_log.sqlite
    finish promotion_log.sqlite
fi

# --- behavioral: preserve first-seen, then drop old events
if [ -f behavioral.sqlite ]; then
    step behavioral.sqlite
    sqlite3 behavioral.sqlite <<SQL
CREATE TABLE IF NOT EXISTS cluster_first_seen (cluster_id TEXT PRIMARY KEY, first_seen REAL NOT NULL);
INSERT INTO cluster_first_seen (cluster_id, first_seen)
SELECT cluster_id, MIN(start_ts) FROM events
WHERE cluster_id IS NOT NULL AND start_ts IS NOT NULL
GROUP BY cluster_id
ON CONFLICT(cluster_id) DO UPDATE SET first_seen = MIN(first_seen, excluded.first_seen);
CREATE INDEX IF NOT EXISTS idx_events_end ON events(end_ts);
DELETE FROM events WHERE end_ts < $CUT_EVENTS;
SQL
    finish behavioral.sqlite
fi

# --- anomaly windows
if [ -f anomaly.sqlite ]; then
    step anomaly.sqlite
    sqlite3 anomaly.sqlite <<SQL
DELETE FROM anomaly_windows WHERE window_start < $CUT_ANOMALY;
DELETE FROM anomaly_explanations WHERE window_start < $CUT_ANOMALY;
SQL
    finish anomaly.sqlite
fi

# --- trust_history duplicates (keep each state change)
if [ -f trusted_ips.sqlite ]; then
    step trusted_ips.sqlite
    sqlite3 trusted_ips.sqlite <<'SQL'
DELETE FROM trust_history WHERE id IN (
    SELECT id FROM (
        SELECT id, trusted, reason, auto_action, IFNULL(custom_reason_note, '') AS note,
               LAG(trusted)     OVER w AS p_trusted,
               LAG(reason)      OVER w AS p_reason,
               LAG(auto_action) OVER w AS p_auto,
               LAG(IFNULL(custom_reason_note, '')) OVER w AS p_note
        FROM trust_history
        WINDOW w AS (PARTITION BY ip ORDER BY id)
    )
    WHERE p_trusted IS NOT NULL
      AND trusted = p_trusted AND reason = p_reason
      AND auto_action = p_auto AND note = p_note
);
SQL
    finish trusted_ips.sqlite
fi

echo
du -sh "$DIR"
