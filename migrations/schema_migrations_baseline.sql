-- Records migrations 001 to 021 as applied, on a database that was migrated by
-- hand before Babbel kept track of its migrations. Babbel loads it once by
-- itself after checking that the schema matches 021. With
-- BABBEL_DB_AUTO_MIGRATE=false, load it once by hand after applying 021.
-- Running it again changes nothing.

CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INT       NOT NULL PRIMARY KEY,
    applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

INSERT IGNORE INTO schema_migrations (version) VALUES
    (1), (2), (3), (4), (5), (6), (7), (8), (9), (10), (11), (12), (13), (14), (15), (16), (17), (18), (19), (20), (21);
