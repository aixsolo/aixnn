//! Initialize the first eligible owner installation without replacing an existing choice.
use super::*;

/// A transfer affects two account policies. Serialize both in a fixed order, after
/// locking the transferring device and before changing any policy or grant state.
pub(super) async fn lock_transfer_accounts(
    tx: &mut Transaction<'_, Postgres>,
    former_owner: Uuid,
    new_owner: Uuid,
) -> ApiResult<()> {
    let mut accounts = [former_owner, new_owner];
    accounts.sort_unstable();
    for account in accounts {
        primary_device::lock_account(tx, account).await?;
    }
    Ok(())
}

/// Call after locking the device and account (in that order) and starting the owner
/// binding. Any existing selection, including a lost installation, blocks initialization.
pub(super) async fn initialize(
    tx: &mut Transaction<'_, Postgres>,
    account: Uuid,
    device: &str,
) -> ApiResult<()> {
    let inserted = sqlx::query::query(
        "INSERT INTO account_primary_devices(account_id,device_id,device_epoch,generation) \
         SELECT account_id,device_id,device_epoch,1 FROM primary_device_default_candidates \
         WHERE account_id=$1 AND device_id=$2 ON CONFLICT (account_id) DO NOTHING",
    )
    .bind(account)
    .bind(device)
    .execute(&mut **tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    if inserted.rows_affected() != 0 {
        audit_tx(
            tx,
            Some(account),
            Some(device),
            "primary_device.default_initialized",
            json!({"generation":1}),
        )
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request};
    use sqlx::migrate::Migrate;
    use tower::ServiceExt;

    const PASSWORD: &str = "local test password";

    async fn account(db: &PgPool, password_hash: &str) -> (Uuid, String) {
        let id = Uuid::new_v4();
        let token = opaque_token();
        sqlx::query::query(
            "INSERT INTO accounts(id,email,password_hash,email_verified_at) VALUES($1,$2,$3,now())",
        )
        .bind(id)
        .bind(format!("primary-default-{id}@example.test"))
        .bind(password_hash)
        .execute(db)
        .await
        .unwrap();
        sqlx::query::query("INSERT INTO sessions(token_hash,account_id,expires_at) VALUES($1,$2,now()+interval '1 hour')")
            .bind(token_hash(&token)).bind(id).execute(db).await.unwrap();
        (id, token)
    }

    async fn selected(db: &PgPool, account: Uuid) -> Option<(String, i64, i64)> {
        sqlx::query_as::query_as("SELECT device_id,device_epoch,generation FROM account_primary_devices WHERE account_id=$1")
            .bind(account).fetch_optional(db).await.unwrap()
    }

    async fn post(
        app: &Router,
        token: &str,
        path: &str,
        body: Value,
        expected: StatusCode,
    ) -> Value {
        let response = app
            .clone()
            .oneshot(
                Request::post(path)
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 65536)
            .await
            .unwrap();
        let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        assert_eq!(status, expected, "{path}: {json}");
        json
    }

    #[tokio::test]
    #[ignore = "requires a disposable DATABASE_URL PostgreSQL with permission to run migrations in a fresh schema"]
    async fn migration_and_owner_lifecycle_integration() {
        let base = PgConnectOptions::from_str(&std::env::var("DATABASE_URL").unwrap()).unwrap();
        let admin = PgPool::connect_with(base.clone()).await.unwrap();
        let schema = format!("primary_default_{}", Uuid::new_v4().simple());
        sqlx::query::query(&format!("CREATE SCHEMA {schema}"))
            .execute(&admin)
            .await
            .unwrap();
        let db = PgPool::connect_with(base.options([("search_path", format!("{schema},public"))]))
            .await
            .unwrap();
        let migrator = sqlx::migrate::Migrator::new(std::path::Path::new("./migrations"))
            .await
            .unwrap();
        let mut connection = db.acquire().await.unwrap();
        connection.ensure_migrations_table().await.unwrap();
        for migration in migrator.iter().filter(|m| m.version <= 37) {
            connection.apply(migration).await.unwrap();
        }
        drop(connection);
        let password_hash = hash_secret(PASSWORD).unwrap();
        let proof = opaque_token();
        let verifier = hash_secret(&proof).unwrap();
        let (historical, _) = account(&db, &password_hash).await;
        let (configured, _) = account(&db, &password_hash).await;
        let (unknown_history, _) = account(&db, &password_hash).await;
        sqlx::query::query(
            "UPDATE _sqlx_migrations SET installed_on=now()-interval '5 days' WHERE version=35",
        )
        .execute(&db)
        .await
        .unwrap();
        sqlx::query::query(
            "INSERT INTO devices(id,owner_account_id,install_proof_hash,status,form_factor,platform,created_at,claimed_at) VALUES \
             ('000000000001',$1,$4,'active','desktop','linux',now()-interval '8 days',now()-interval '7 days'), \
             ('000000000002',$1,$4,'active','desktop',NULL,now()-interval '8 days',now()-interval '7 days'), \
             ('000000000003',$1,$4,'active','headless_cli','linux',now()-interval '8 days',now()-interval '7 days'), \
             ('000000000004',$1,$4,'active','desktop','macos',now()-interval '8 days',now()-interval '2 days'), \
             ('000000000005',$1,$4,'active','desktop','android',now()-interval '9 days',now()-interval '2 days'), \
             ('000000000006',$1,$4,'active','desktop','ios',now()-interval '9 days',now()-interval '1 day'), \
             ('000000000007',$2,$4,'active','desktop','windows',now()-interval '4 days',now()-interval '2 days'), \
             ('000000000008',NULL,$4,'unclaimed','desktop','ios',now()-interval '4 days',NULL), \
             ('000000000009',$3,$4,'active','desktop','ios',now()-interval '4 days',NULL)",
        ).bind(historical).bind(configured).bind(unknown_history).bind(&verifier)
            .execute(&db).await.unwrap();
        sqlx::query::query("INSERT INTO device_presence(device_id,expires_at,updated_at,receiver_connection_id) VALUES('000000000004',now()-interval '1 day',now()-interval '1 day',$1)")
            .bind(Uuid::new_v4()).execute(&db).await.unwrap();
        let unavailable = ("000000000008".to_owned(), 3_i64, 7_i64);
        sqlx::query::query("INSERT INTO account_primary_devices(account_id,device_id,device_epoch,generation) VALUES($1,$2,$3,$4)")
            .bind(configured).bind(&unavailable.0).bind(unavailable.1).bind(unavailable.2)
            .execute(&db).await.unwrap();
        migrator.run(&db).await.unwrap();
        assert_eq!(
            selected(&db, historical).await,
            Some(("000000000004".into(), 1, 1))
        );
        assert_eq!(selected(&db, configured).await, Some(unavailable));
        assert_eq!(selected(&db, unknown_history).await, None);

        let (owner, owner_token) = account(&db, &password_hash).await;
        let (recipient, recipient_token) = account(&db, &password_hash).await;
        let mut state = crate::tests::test_app_state();
        state.db = db.clone();
        let app = router(state);
        let claim = async |id: &str, expected| {
            post(
                &app,
                &owner_token,
                &format!("/v1/devices/{id}/claim"),
                json!({"install_proof":proof}),
                expected,
            )
            .await
        };
        sqlx::query::query(
            "INSERT INTO devices(id,install_proof_hash,form_factor,platform) VALUES \
             ('000000000010',$1,'headless_cli','linux'),('000000000011',$1,'desktop',NULL), \
             ('000000000012',$1,'desktop','ios'),('000000000013',$1,'desktop','windows'), \
             ('000000000014',$1,'desktop','linux'),('000000000015',$1,'desktop','android')",
        )
        .bind(&verifier)
        .execute(&db)
        .await
        .unwrap();
        claim("000000000010", StatusCode::NO_CONTENT).await;
        claim("000000000011", StatusCode::NO_CONTENT).await;
        assert_eq!(selected(&db, owner).await, None);
        tokio::join!(
            claim("000000000012", StatusCode::NO_CONTENT),
            claim("000000000013", StatusCode::NO_CONTENT),
        );
        let first: String = sqlx::query_scalar::query_scalar("SELECT id FROM devices WHERE id IN ('000000000012','000000000013') ORDER BY claimed_at,id LIMIT 1")
            .fetch_one(&db).await.unwrap();
        assert_eq!(selected(&db, owner).await, Some((first.clone(), 2, 1)));
        let audit_details: Vec<Value> = sqlx::query_scalar::query_scalar("SELECT detail FROM audit_events WHERE actor_account_id=$1 AND kind='primary_device.default_initialized'")
            .bind(owner).fetch_all(&db).await.unwrap();
        assert_eq!(audit_details, vec![json!({"generation":1})]);

        // Signing into another account with the same installation proof
        // must neither claim a second time nor detach the current primary.
        post(
            &app,
            &recipient_token,
            &format!("/v1/devices/{first}/claim"),
            json!({"install_proof":proof}),
            StatusCode::CONFLICT,
        )
        .await;
        let blocked = post(
            &app,
            &owner_token,
            &format!("/v1/devices/{first}/transfer"),
            json!({"target_account_id":recipient,"expires_at":Utc::now()+Duration::hours(1)}),
            StatusCode::CONFLICT,
        )
        .await;
        assert_eq!(blocked["error"], "primary_device_switch_required");
        assert_eq!(selected(&db, owner).await, Some((first.clone(), 2, 1)));
        assert_eq!(selected(&db, recipient).await, None);

        claim("000000000014", StatusCode::NO_CONTENT).await;
        post(&app, &owner_token, "/v1/me/primary-device/set", json!({
            "device_id":first,"install_proof":proof,"target_device_id":"000000000014","password":PASSWORD
        }), StatusCode::NO_CONTENT).await;
        let explicit = ("000000000014".to_owned(), 2_i64, 2_i64);
        assert_eq!(selected(&db, owner).await, Some(explicit.clone()));
        // Simulate a lost installation without removing the selected epoch marker.
        sqlx::query::query("UPDATE devices SET install_proof_hash=$1 WHERE id=$2")
            .bind(hash_secret(&opaque_token()).unwrap())
            .bind(&explicit.0)
            .execute(&db)
            .await
            .unwrap();
        claim("000000000015", StatusCode::NO_CONTENT).await;
        assert_eq!(selected(&db, owner).await, Some(explicit.clone()));

        // Use a separate session for this installation. The former owner's
        // other login must remain usable after a successful transfer.
        let installation_token = opaque_token();
        sqlx::query::query(
            "INSERT INTO sessions(token_hash,account_id,installation_id,expires_at) \
             VALUES($1,$2,$3,now()+interval '1 hour')",
        )
        .bind(token_hash(&installation_token))
        .bind(owner)
        .bind(&first)
        .execute(&db)
        .await
        .unwrap();
        let lan = post(
            &app,
            &owner_token,
            "/v1/virtual-lans",
            json!({"name":"transfer test","duration_hours":1}),
            StatusCode::OK,
        )
        .await;
        let network = lan["id"].as_str().unwrap();
        post(
            &app,
            &owner_token,
            &format!("/v1/virtual-lans/{network}/devices"),
            json!({"device_id":first}),
            StatusCode::OK,
        )
        .await;
        sqlx::query::query(
            "INSERT INTO device_presence(device_id,expires_at) VALUES($1,now()+interval '1 minute')",
        )
        .bind(&first)
        .execute(&db)
        .await
        .unwrap();
        let transfer = post(
            &app,
            &owner_token,
            &format!("/v1/devices/{first}/transfer"),
            json!({
                "target_account_id":recipient,"expires_at":Utc::now()+Duration::hours(1)
            }),
            StatusCode::OK,
        )
        .await;
        let transfer_id = transfer["id"].as_str().unwrap();
        post(
            &app,
            &recipient_token,
            &format!("/v1/device-transfers/{transfer_id}/accept"),
            json!({"install_proof":proof}),
            StatusCode::NO_CONTENT,
        )
        .await;
        let ownership: (Uuid, bool, bool, bool, bool) = sqlx::query_as::query_as(
            "SELECT owner_account_id, \
             NOT EXISTS(SELECT FROM virtual_lan_devices WHERE device_id=$1), \
             NOT EXISTS(SELECT FROM device_presence WHERE device_id=$1), \
             EXISTS(SELECT FROM sessions WHERE token_hash=$2 AND revoked_at IS NOT NULL), \
             EXISTS(SELECT FROM sessions WHERE token_hash=$3 AND revoked_at IS NULL) \
             FROM devices WHERE id=$1 AND status='active'",
        )
        .bind(&first)
        .bind(token_hash(&installation_token))
        .bind(token_hash(&owner_token))
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(ownership, (recipient, true, true, true, true));
        assert_eq!(selected(&db, recipient).await, Some((first, 3, 1)));
        assert_eq!(selected(&db, owner).await, Some(explicit));

        db.close().await;
        sqlx::query::query(&format!("DROP SCHEMA {schema} CASCADE"))
            .execute(&admin)
            .await
            .unwrap();
    }
}
