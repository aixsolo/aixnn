-- 允许 `headless_cli`（`aixnn-cli` 无头服务端）以标准 CTUN 设备形态自注册及历史设备回填：
-- 1. 0029 迁移在 `devices.form_factor` 上创建的匿名 CHECK 仅包含 ('desktop', 'linux_headless', 'android_wireless')，
--    未包含 `headless_cli`；同时 `devices_receiver_identity_check` 仅允许 `desktop` 的 `receiver_public_key` 为 NULL。
-- 2. 先通过 pg_constraint 动态清理 `devices` 表上所有涉及 `form_factor` 的历史 CHECK 约束，
--    再重建显式命名的约束，确保与 `POST /v1/devices/register` 及老设备自动升级路径完全一致。

DO $$
DECLARE
    chk RECORD;
BEGIN
    FOR chk IN
        SELECT conname
        FROM pg_constraint
        WHERE conrelid = 'devices'::regclass
          AND contype = 'c'
          AND pg_get_constraintdef(oid) LIKE '%form_factor%'
    LOOP
        EXECUTE format('ALTER TABLE devices DROP CONSTRAINT IF EXISTS %I', chk.conname);
    END LOOP;
END $$;

ALTER TABLE devices
    ADD CONSTRAINT devices_form_factor_check CHECK (
        form_factor IN ('desktop', 'headless_cli', 'linux_headless', 'android_wireless')
    ),
    ADD CONSTRAINT devices_receiver_identity_check CHECK (
        (form_factor IN ('desktop', 'headless_cli') AND receiver_public_key IS NULL)
        OR (
            form_factor NOT IN ('desktop', 'headless_cli')
            AND receiver_public_key IS NOT NULL
            AND octet_length(receiver_public_key) = 32
        )
    );
