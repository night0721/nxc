use crate::models::{FileRecord, UrlRecord, UserRecord, WebhookRecord};
use anyhow::Result;
use sqlx::{postgres::PgPoolOptions, PgPool};
use std::time::Duration;

#[derive(Clone)]
pub struct Db {
    pub pool: PgPool,
}

impl Db {
    pub async fn connect(database_url: &str) -> Result<Self> {
        let pool = PgPoolOptions::new()
            .max_connections(10)
            .acquire_timeout(Duration::from_secs(10))
            .connect(database_url)
            .await?;

        Ok(Self { pool })
    }

    // Placeholder helpers for later expansion; keep simple for now
    pub async fn get_user_by_oauth(
        &self,
        provider: &str,
        provider_id: &str,
    ) -> Result<Option<UserRecord>> {
        let user = sqlx::query_as!(
            UserRecord,
            r#"SELECT id, provider, provider_id, username, avatar_url, created_at
               FROM users
               WHERE provider = $1 AND provider_id = $2"#,
            provider,
            provider_id
        )
        .fetch_optional(&self.pool)
        .await?;

        Ok(user)
    }

    pub async fn insert_user(
        &self,
        provider: &str,
        provider_id: &str,
        username: &str,
        avatar_url: Option<&str>,
    ) -> Result<UserRecord> {
        let user = sqlx::query_as!(
            UserRecord,
            r#"INSERT INTO users (provider, provider_id, username, avatar_url)
               VALUES ($1, $2, $3, $4)
               RETURNING id, provider, provider_id, username, avatar_url, created_at"#,
            provider,
            provider_id,
            username,
            avatar_url
        )
        .fetch_one(&self.pool)
        .await?;

        Ok(user)
    }

    pub async fn get_user_by_id(&self, id: uuid::Uuid) -> Result<Option<UserRecord>> {
        let user = sqlx::query_as!(
            UserRecord,
            r#"SELECT id, provider, provider_id, username, avatar_url, created_at
               FROM users
               WHERE id = $1"#,
            id
        )
        .fetch_optional(&self.pool)
        .await?;

        Ok(user)
    }

    // The queries below are not checked at compile time, so the backend can be
    // built against a database that has not been migrated yet
    pub async fn insert_file(&self, file: &FileRecord) -> Result<FileRecord> {
        let rec = sqlx::query_as(
            r#"INSERT INTO files
                (id, owner_id, slug, path, mime_type, size_bytes, title, syntax, password_hash, delete_at, one_time, created_at)
               VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
               RETURNING *"#,
        )
        .bind(file.id)
        .bind(file.owner_id)
        .bind(&file.slug)
        .bind(&file.path)
        .bind(&file.mime_type)
        .bind(file.size_bytes)
        .bind(&file.title)
        .bind(&file.syntax)
        .bind(&file.password_hash)
        .bind(file.delete_at)
        .bind(file.one_time)
        .bind(file.created_at)
        .fetch_one(&self.pool)
        .await?;
        Ok(rec)
    }

    pub async fn get_file_by_slug(&self, slug: &str) -> Result<Option<FileRecord>> {
        let rec = sqlx::query_as(
            r#"SELECT * FROM files
               WHERE slug = $1 AND (delete_at IS NULL OR delete_at > now() AT TIME ZONE 'utc')"#,
        )
        .bind(slug)
        .fetch_optional(&self.pool)
        .await?;
        Ok(rec)
    }

    pub async fn list_files(&self, owner_id: Option<uuid::Uuid>) -> Result<Vec<FileRecord>> {
        // nothing without an owner as only authenticated users can see files
        let rows = sqlx::query_as(
            r#"SELECT * FROM files
               WHERE owner_id = $1 AND (delete_at IS NULL OR delete_at > now() AT TIME ZONE 'utc')
               ORDER BY created_at DESC"#,
        )
        .bind(owner_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn list_urls(&self, owner_id: Option<uuid::Uuid>) -> Result<Vec<UrlRecord>> {
        let rows = sqlx::query_as(
            r#"SELECT * FROM urls
               WHERE owner_id = $1 AND (expires_at IS NULL OR expires_at > now() AT TIME ZONE 'utc')
               ORDER BY created_at DESC"#,
        )
        .bind(owner_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn delete_file_by_slug(&self, slug: &str) -> Result<Option<FileRecord>> {
        let rec = sqlx::query_as("DELETE FROM files WHERE slug = $1 RETURNING *")
            .bind(slug)
            .fetch_optional(&self.pool)
            .await?;
        Ok(rec)
    }

    pub async fn delete_expired_files(&self) -> Result<Vec<FileRecord>> {
        let rows = sqlx::query_as(
            "DELETE FROM files WHERE delete_at <= now() AT TIME ZONE 'utc' RETURNING *",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    pub async fn insert_url(
        &self,
        owner_id: Option<uuid::Uuid>,
        slug: &str,
        target_url: &str,
        password_hash: Option<&str>,
        expires_at: Option<chrono::NaiveDateTime>,
        one_time: bool,
    ) -> Result<UrlRecord> {
        let rec = sqlx::query_as(
            r#"INSERT INTO urls (owner_id, slug, target_url, password_hash, expires_at, one_time)
               VALUES ($1,$2,$3,$4,$5,$6)
               RETURNING *"#,
        )
        .bind(owner_id)
        .bind(slug)
        .bind(target_url)
        .bind(password_hash)
        .bind(expires_at)
        .bind(one_time)
        .fetch_one(&self.pool)
        .await?;
        Ok(rec)
    }

    pub async fn get_url_by_slug(&self, slug: &str) -> Result<Option<UrlRecord>> {
        let rec = sqlx::query_as(
            r#"SELECT * FROM urls
               WHERE slug = $1 AND (expires_at IS NULL OR expires_at > now() AT TIME ZONE 'utc')"#,
        )
        .bind(slug)
        .fetch_optional(&self.pool)
        .await?;
        Ok(rec)
    }

    pub async fn delete_url_by_slug(&self, slug: &str) -> Result<Option<UrlRecord>> {
        let rec = sqlx::query_as("DELETE FROM urls WHERE slug = $1 RETURNING *")
            .bind(slug)
            .fetch_optional(&self.pool)
            .await?;
        Ok(rec)
    }

    pub async fn delete_expired_urls(&self) -> Result<()> {
        sqlx::query("DELETE FROM urls WHERE expires_at <= now() AT TIME ZONE 'utc'")
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn insert_webhook(&self, webhook: &WebhookRecord) -> Result<WebhookRecord> {
        let rec = sqlx::query_as!(
            WebhookRecord,
            r#"INSERT INTO webhooks
                (id, owner_id, target_url, secret, events, active, created_at)
               VALUES ($1,$2,$3,$4,$5,$6,$7)
               RETURNING id, owner_id, target_url, secret, events, active, created_at"#,
            webhook.id,
            webhook.owner_id,
            webhook.target_url,
            webhook.secret,
            &webhook.events,
            webhook.active,
            webhook.created_at
        )
        .fetch_one(&self.pool)
        .await?;
        Ok(rec)
    }

    pub async fn get_active_webhooks_for_event(
        &self,
        owner_id: Option<uuid::Uuid>,
        event: &str,
    ) -> Result<Vec<WebhookRecord>> {
        let recs = sqlx::query_as!(
            WebhookRecord,
            r#"SELECT id, owner_id, target_url, secret, events, active, created_at
               FROM webhooks
               WHERE owner_id = $1 AND active = true AND $2 = ANY(events)"#,
            owner_id,
            event
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(recs)
    }
}
