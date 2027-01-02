-- Persist device operating system platform (`windows`, `macos`, `linux`, `android`, `ios`)
-- so desktop/mobile clients render distinct OS icons before establishing a direct session.
ALTER TABLE devices ADD COLUMN IF NOT EXISTS platform text;
