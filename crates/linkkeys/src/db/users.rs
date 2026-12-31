/// The account kind label for an account with or without an application id.
pub fn account_kind(application_id: Option<&str>) -> &'static str {
    if application_id.is_some() {
        "application"
    } else {
        "human"
    }
}

#[cfg(feature = "postgres")]
pub mod pg {
    use diesel::prelude::*;

    use crate::db::models::pg::{NewUserRow, UserRow};
    use crate::db::models::User;
    use crate::schema::pg::users;

    pub fn create(
        conn: &mut diesel::PgConnection,
        username: &str,
        display_name: &str,
        application_id: Option<&str>,
    ) -> QueryResult<User> {
        let new_row = NewUserRow {
            id: uuid::Uuid::now_v7(),
            username: username.to_string(),
            username_key: liblinkkeys::fold::fold(username),
            display_name: display_name.to_string(),
            kind: super::account_kind(application_id).to_string(),
            application_id: application_id.map(str::to_string),
        };

        diesel::insert_into(users::table)
            .values(&new_row)
            .get_result::<UserRow>(conn)
            .map(Into::into)
    }

    pub fn find_by_id(conn: &mut diesel::PgConnection, user_id: &str) -> QueryResult<User> {
        let id: uuid::Uuid = user_id
            .parse()
            .map_err(|_| diesel::result::Error::NotFound)?;
        users::table.find(id).first::<UserRow>(conn).map(Into::into)
    }

    pub fn find_by_username(conn: &mut diesel::PgConnection, username: &str) -> QueryResult<User> {
        users::table
            .filter(users::username_key.eq(liblinkkeys::fold::fold(username)))
            .first::<UserRow>(conn)
            .map(Into::into)
    }

    pub fn list_all(conn: &mut diesel::PgConnection) -> QueryResult<Vec<User>> {
        users::table
            .order(users::created_at.asc())
            .load::<UserRow>(conn)
            .map(|rows| rows.into_iter().map(Into::into).collect())
    }

    pub fn update_display_name(
        conn: &mut diesel::PgConnection,
        user_id: &str,
        new_display_name: &str,
    ) -> QueryResult<User> {
        let id: uuid::Uuid = user_id
            .parse()
            .map_err(|_| diesel::result::Error::NotFound)?;
        diesel::update(users::table.find(id).filter(users::purged_at.is_null()))
            .set((
                users::display_name.eq(new_display_name),
                users::updated_at.eq(liblinkkeys::timestamp::now_whole_milliseconds()),
            ))
            .get_result::<UserRow>(conn)
            .map(Into::into)
    }

    pub fn deactivate(conn: &mut diesel::PgConnection, user_id: &str) -> QueryResult<User> {
        let id: uuid::Uuid = user_id
            .parse()
            .map_err(|_| diesel::result::Error::NotFound)?;
        diesel::update(users::table.find(id))
            .set((
                users::is_active.eq(false),
                users::updated_at.eq(liblinkkeys::timestamp::now_whole_milliseconds()),
            ))
            .get_result::<UserRow>(conn)
            .map(Into::into)
    }

    pub fn purge_tombstone(
        conn: &mut diesel::PgConnection,
        user_id: &str,
        reason: Option<&str>,
    ) -> QueryResult<User> {
        let id: uuid::Uuid = user_id
            .parse()
            .map_err(|_| diesel::result::Error::NotFound)?;
        let now = liblinkkeys::timestamp::now_whole_milliseconds();
        diesel::update(users::table.find(id))
            .set((
                users::is_active.eq(false),
                users::display_name.eq("[purged]"),
                users::purged_at.eq(Some(now)),
                users::purge_reason.eq(reason),
                users::updated_at.eq(now),
            ))
            .get_result::<UserRow>(conn)
            .map(Into::into)
    }

    pub fn set_password_locked(
        conn: &mut diesel::PgConnection,
        user_id: &str,
        locked: bool,
    ) -> QueryResult<User> {
        let id: uuid::Uuid = user_id
            .parse()
            .map_err(|_| diesel::result::Error::NotFound)?;
        diesel::update(users::table.find(id).filter(users::purged_at.is_null()))
            .set((
                users::password_locked.eq(locked),
                users::updated_at.eq(liblinkkeys::timestamp::now_whole_milliseconds()),
            ))
            .get_result::<UserRow>(conn)
            .map(Into::into)
    }

    pub fn activate(conn: &mut diesel::PgConnection, user_id: &str) -> QueryResult<User> {
        let id: uuid::Uuid = user_id
            .parse()
            .map_err(|_| diesel::result::Error::NotFound)?;
        diesel::update(users::table.find(id).filter(users::purged_at.is_null()))
            .set((
                users::is_active.eq(true),
                users::updated_at.eq(liblinkkeys::timestamp::now_whole_milliseconds()),
            ))
            .get_result::<UserRow>(conn)
            .map(Into::into)
    }
}

#[cfg(feature = "sqlite")]
pub mod sqlite {
    use crate::db::db_time::DbText as _;
    use diesel::prelude::*;

    use crate::db::models::sqlite::{NewUserRow, UserRow};
    use crate::db::models::User;
    use crate::schema::sqlite::users;

    pub fn create(
        conn: &mut diesel::SqliteConnection,
        username: &str,
        display_name: &str,
        application_id: Option<&str>,
    ) -> QueryResult<User> {
        let new_row = NewUserRow {
            id: uuid::Uuid::now_v7().to_string(),
            username: username.to_string(),
            username_key: liblinkkeys::fold::fold(username),
            display_name: display_name.to_string(),
            kind: super::account_kind(application_id).to_string(),
            application_id: application_id.map(str::to_string),
        };
        let id = new_row.id.clone();

        diesel::insert_into(users::table)
            .values(&new_row)
            .execute(conn)?;

        users::table
            .filter(users::id.eq(&id))
            .first::<UserRow>(conn)
            .map(Into::into)
    }

    pub fn find_by_id(conn: &mut diesel::SqliteConnection, user_id: &str) -> QueryResult<User> {
        users::table
            .find(user_id)
            .first::<UserRow>(conn)
            .map(Into::into)
    }

    pub fn find_by_username(
        conn: &mut diesel::SqliteConnection,
        username: &str,
    ) -> QueryResult<User> {
        users::table
            .filter(users::username_key.eq(liblinkkeys::fold::fold(username)))
            .first::<UserRow>(conn)
            .map(Into::into)
    }

    pub fn list_all(conn: &mut diesel::SqliteConnection) -> QueryResult<Vec<User>> {
        users::table
            .order(users::created_at.asc())
            .load::<UserRow>(conn)
            .map(|rows| rows.into_iter().map(Into::into).collect())
    }

    pub fn update_display_name(
        conn: &mut diesel::SqliteConnection,
        user_id: &str,
        new_display_name: &str,
    ) -> QueryResult<User> {
        let now = liblinkkeys::timestamp::now_whole_milliseconds().to_db_text();
        diesel::update(
            users::table
                .find(user_id)
                .filter(users::purged_at.is_null()),
        )
        .set((
            users::display_name.eq(new_display_name),
            users::updated_at.eq(&now),
        ))
        .execute(conn)?;

        users::table
            .find(user_id)
            .filter(users::purged_at.is_null())
            .first::<UserRow>(conn)
            .map(Into::into)
    }

    pub fn set_password_locked(
        conn: &mut diesel::SqliteConnection,
        user_id: &str,
        locked: bool,
    ) -> QueryResult<User> {
        let now = liblinkkeys::timestamp::now_whole_milliseconds().to_db_text();
        diesel::update(
            users::table
                .find(user_id)
                .filter(users::purged_at.is_null()),
        )
        .set((
            users::password_locked.eq(i32::from(locked)),
            users::updated_at.eq(&now),
        ))
        .execute(conn)?;

        users::table
            .find(user_id)
            .filter(users::purged_at.is_null())
            .first::<UserRow>(conn)
            .map(Into::into)
    }

    pub fn deactivate(conn: &mut diesel::SqliteConnection, user_id: &str) -> QueryResult<User> {
        let now = liblinkkeys::timestamp::now_whole_milliseconds().to_db_text();
        diesel::update(users::table.find(user_id))
            .set((users::is_active.eq(0), users::updated_at.eq(&now)))
            .execute(conn)?;

        users::table
            .find(user_id)
            .first::<UserRow>(conn)
            .map(Into::into)
    }

    pub fn purge_tombstone(
        conn: &mut diesel::SqliteConnection,
        user_id: &str,
        reason: Option<&str>,
    ) -> QueryResult<User> {
        let now = liblinkkeys::timestamp::now_whole_milliseconds().to_db_text();
        diesel::update(users::table.find(user_id))
            .set((
                users::is_active.eq(0),
                users::display_name.eq("[purged]"),
                users::purged_at.eq(Some(&now)),
                users::purge_reason.eq(reason),
                users::updated_at.eq(&now),
            ))
            .execute(conn)?;

        users::table
            .find(user_id)
            .first::<UserRow>(conn)
            .map(Into::into)
    }

    pub fn activate(conn: &mut diesel::SqliteConnection, user_id: &str) -> QueryResult<User> {
        let now = liblinkkeys::timestamp::now_whole_milliseconds().to_db_text();
        diesel::update(
            users::table
                .find(user_id)
                .filter(users::purged_at.is_null()),
        )
        .set((users::is_active.eq(1), users::updated_at.eq(&now)))
        .execute(conn)?;

        users::table
            .find(user_id)
            .filter(users::purged_at.is_null())
            .first::<UserRow>(conn)
            .map(Into::into)
    }
}
