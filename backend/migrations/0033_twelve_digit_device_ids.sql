-- Unify numeric device IDs to 12 digits by left-padding legacy numeric IDs with '0'.
-- All foreign keys referencing devices(id) are upgraded to ON UPDATE CASCADE while
-- preserving their existing ON DELETE semantics so ID padding cascades atomically.

DO $$
DECLARE
    fk RECORD;
    src_cols TEXT;
    ref_cols TEXT;
    on_del TEXT;
BEGIN
    FOR fk IN
        SELECT
            c.oid,
            c.conname,
            c.conrelid,
            c.conrelid::regclass AS tbl,
            c.conkey,
            c.confkey,
            c.confdeltype
        FROM pg_constraint c
        WHERE c.confrelid = 'devices'::regclass
          AND c.contype = 'f'
    LOOP
        SELECT string_agg(quote_ident(a.attname), ', ' ORDER BY k.ord)
          INTO src_cols
          FROM unnest(fk.conkey) WITH ORDINALITY AS k(attnum, ord)
          JOIN pg_attribute a ON a.attrelid = fk.conrelid AND a.attnum = k.attnum;

        SELECT string_agg(quote_ident(a.attname), ', ' ORDER BY k.ord)
          INTO ref_cols
          FROM unnest(fk.confkey) WITH ORDINALITY AS k(attnum, ord)
          JOIN pg_attribute a ON a.attrelid = 'devices'::regclass AND a.attnum = k.attnum;

        on_del := CASE fk.confdeltype
            WHEN 'a' THEN 'NO ACTION'
            WHEN 'r' THEN 'RESTRICT'
            WHEN 'c' THEN 'CASCADE'
            WHEN 'n' THEN 'SET NULL'
            WHEN 'd' THEN 'SET DEFAULT'
            ELSE 'NO ACTION'
        END;

        EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I', fk.tbl, fk.conname);
        EXECUTE format(
            'ALTER TABLE %s ADD CONSTRAINT %I FOREIGN KEY (%s) REFERENCES devices(%s) ON UPDATE CASCADE ON DELETE %s',
            fk.tbl,
            fk.conname,
            src_cols,
            ref_cols,
            on_del
        );
    END LOOP;
END $$;

ALTER TABLE devices DROP CONSTRAINT IF EXISTS devices_id_check;

-- Left-pad legacy numeric IDs (< 12 digits) with leading zeros so every numeric device ID is 12 digits.
UPDATE devices SET id = lpad(id, 12, '0') WHERE id ~ '^[0-9]{1,11}$';

-- Enforce 12-digit numeric IDs going forward while retaining historical AX-* rows if referenced by ON DELETE RESTRICT tables.
ALTER TABLE devices ADD CONSTRAINT devices_id_check
    CHECK (id ~ '^[0-9]{12}$' OR id ~ '^AX-[A-Za-z0-9_-]{6,120}$');
