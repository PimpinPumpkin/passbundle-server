// Keykeeper: no save of a membership or a legacy contact puts back what an
// older copy of it had. Upstream saves both as whole rows, as the request read
// them, so a request that read one before another admin's change and saved it
// after put the old one back: a revoked member confirmed again (with the
// organization's key), a removed invitation or legacy contact added back, a
// role another admin gave taken away.
//
// - A save writes only the columns it changes (`MemberColumn`,
//   `ContactColumn`), under the row's lock, after comparing what decides
//   someone's access with what its request read (`MemberRead`,
//   `ContactRead`). On any difference, or when the row is gone, nothing is
//   saved, and the person is asked to reload and try again.
// - An edit's shared folders, groups, and custom role are written in the
//   same transaction as the membership (`MemberEdit`), so a refused edit
//   changes nothing.
//
// See DESIGN.md, "Key changes and imports: everything or nothing",
// "Memberships and legacy contacts from an old copy".

use std::collections::HashSet;

use chrono::Utc;
use diesel::prelude::*;

use crate::{
    api::{ApiResult, EmptyResult},
    db::{
        DbConn, DbConnInner,
        keykeeper_schema::{membership_permissions, revoked_until_accepted},
        schema::{collections, emergency_access, groups_users, users_collections, users_organizations},
        write_locked,
    },
    error::MapResult,
};

use super::{
    CollectionId, EmergencyAccess, GroupId, MemberHealth, Membership, MembershipId, MembershipStatus, SignedIn, User,
    UserId, keykeeper_folder_permissions::Grid, keykeeper_roles::CustomPermissions, keykeeper_stale_saves::lock_row,
};

/// A membership changed between its request's read and its save.
pub const MEMBERSHIP_CHANGED: &str =
    "This membership changed while this was being saved, so nothing was saved. Reload and try again.";

/// A legacy contact changed between its request's read and its save.
pub const CONTACT_CHANGED: &str =
    "This legacy contact changed while this was being saved, so nothing was saved. Reload and try again.";

/// The row isn't as its request read it, or it's gone.
#[derive(Debug)]
struct Changed;

impl std::fmt::Display for Changed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the row changed since its request read it")
    }
}

impl std::error::Error for Changed {}

fn changed() -> diesel::result::Error {
    diesel::result::Error::QueryBuilderError(Box::new(Changed))
}

/// A save's answer: `changed_meanwhile` when the row wasn't as read, an ended
/// session's when `check_signed_in` refused it, or `failed` for any other
/// error.
fn answer<T>(written: QueryResult<T>, changed_meanwhile: &str, failed: &str) -> ApiResult<T> {
    match written {
        Err(diesel::result::Error::QueryBuilderError(e)) if e.is::<Changed>() => err!(changed_meanwhile),
        written => super::answer(written, failed),
    }
}

/// A membership's save's answer, for the saves that write it elsewhere (a
/// family's count, keykeeper_family_people).
pub(super) fn answer_saved<T>(written: QueryResult<T>, failed: &str) -> ApiResult<T> {
    answer(written, MEMBERSHIP_CHANGED, failed)
}

// ---------------------------------------------------------------------------
// Memberships.

/// What decides a member's access, as their membership's request read it:
/// its status, type, and access to all items (or only some shared folders),
/// its custom role, and whether it's revoked until its person accepts their
/// role. A save compares it, under the row's lock, with what's stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberRead {
    status: i32,
    atype: i32,
    access_all: bool,
    role: Option<String>,
    held: bool,
}

impl MemberRead {
    /// Of a membership as its request read it, before it changes the copy.
    /// Its custom role and hold are read now.
    pub async fn of(member: &Membership, conn: &DbConn) -> ApiResult<Self> {
        let id = member.uuid.clone();
        let (role, held) =
            conn.run(move |conn| Self::role_and_hold(&id, conn)).await.map_res("Error reading a membership")?;
        Ok(Self {
            status: member.status,
            atype: member.atype,
            access_all: member.access_all,
            role,
            held,
        })
    }

    fn role_and_hold(id: &MembershipId, conn: &mut DbConnInner) -> QueryResult<(Option<String>, bool)> {
        let role = membership_permissions::table
            .filter(membership_permissions::membership_uuid.eq(id))
            .select(membership_permissions::permissions)
            .first::<String>(conn)
            .optional()?;
        let held = revoked_until_accepted::table
            .filter(revoked_until_accepted::membership_uuid.eq(id))
            .count()
            .get_result::<i64>(conn)?
            > 0;
        Ok((role, held))
    }

    /// As it's stored now, with the membership's row locked (`FOR UPDATE` on
    /// PostgreSQL), or None when it's gone.
    fn stored(id: &MembershipId, conn: &mut DbConnInner) -> QueryResult<Option<Self>> {
        let row = lock_row!(
            conn,
            users_organizations,
            users_organizations::uuid,
            id,
            (users_organizations::status, users_organizations::atype, users_organizations::access_all),
            (i32, i32, bool)
        )?;
        let Some((status, atype, access_all)) = row else {
            return Ok(None);
        };
        let (role, held) = Self::role_and_hold(id, conn)?;
        Ok(Some(Self {
            status,
            atype,
            access_all,
            role,
            held,
        }))
    }
}

/// A column of a membership that a save changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberColumn {
    /// Who invited them.
    InvitedBy,
    /// Access to all items, or only to some shared folders.
    AllItems,
    /// The organization's key, encrypted to them.
    OrgKey,
    Status,
    Type,
    /// Their user key for account recovery: written only from their own
    /// session (a save with `SignedIn`).
    RecoveryKey,
    /// The directory's ID for them.
    ExternalId,
}

/// The first lock of a membership's save on PostgreSQL: its person's account,
/// `FOR KEY SHARE`, the lock its rows' foreign keys take anyway, before the
/// membership's row, as every transaction that locks an account takes it
/// first. On SQLite the transaction holds the write lock already.
fn lock_person(user: &UserId, conn: &mut DbConnInner) -> QueryResult<()> {
    match conn {
        #[cfg(postgresql)]
        DbConnInner::Postgresql(pg) => crate::db::schema::users::table
            .filter(crate::db::schema::users::uuid.eq(user))
            .select(crate::db::schema::users::uuid)
            .for_key_share()
            .first::<UserId>(pg)
            .optional()
            .map(drop),
        #[cfg(sqlite)]
        DbConnInner::Sqlite(_) => {
            let _ = user;
            Ok(())
        }
    }
}

impl Membership {
    /// Writes `columns` from this copy, inside a transaction the caller holds,
    /// if what decides the member's access is still `read` under the row's
    /// lock. Otherwise nothing is written (`Changed`). The recovery key only
    /// with `signed_in`, the member's own session.
    pub(super) fn write_from(
        &self,
        read: &MemberRead,
        columns: &[MemberColumn],
        signed_in: bool,
        conn: &mut DbConnInner,
    ) -> QueryResult<()> {
        if MemberRead::stored(&self.uuid, conn)?.as_ref() != Some(read) {
            return Err(changed());
        }
        // One statement for each column, from the copy; the others are left
        // as they're stored.
        let row = || users_organizations::table.filter(users_organizations::uuid.eq(&self.uuid));
        for column in columns {
            match column {
                MemberColumn::InvitedBy => diesel::update(row())
                    .set(users_organizations::invited_by_email.eq(&self.invited_by_email))
                    .execute(conn)?,
                MemberColumn::AllItems => {
                    diesel::update(row()).set(users_organizations::access_all.eq(self.access_all)).execute(conn)?
                }
                MemberColumn::OrgKey => {
                    diesel::update(row()).set(users_organizations::akey.eq(&self.akey)).execute(conn)?
                }
                MemberColumn::Status => {
                    diesel::update(row()).set(users_organizations::status.eq(self.status)).execute(conn)?
                }
                MemberColumn::Type => {
                    diesel::update(row()).set(users_organizations::atype.eq(self.atype)).execute(conn)?
                }
                MemberColumn::RecoveryKey if signed_in => diesel::update(row())
                    .set(users_organizations::reset_password_key.eq(&self.reset_password_key))
                    .execute(conn)?,
                // Never without the member's session: the stored one stays.
                MemberColumn::RecoveryKey => 0,
                MemberColumn::ExternalId => {
                    diesel::update(row()).set(users_organizations::external_id.eq(&self.external_id)).execute(conn)?
                }
            };
        }
        Ok(())
    }

    /// Saves `columns` of a membership its request read as `read`, if what
    /// decides the member's access is still that, compared under the row's
    /// lock. Otherwise nothing is saved, and the answer asks to reload and try
    /// again: a removed membership never comes back.
    pub async fn save_from(&self, read: &MemberRead, columns: &[MemberColumn], conn: &DbConn) -> EmptyResult {
        self.save_from_with(read, columns, None, conn, |_| Ok(())).await
    }

    /// `save_from`, with `also` written in the same transaction after it
    /// (the end of a hold, an edit's shared folders and groups), and from the
    /// member's own session when `signed_in` is given, which then comes first
    /// (`check_signed_in`) and lets it write their recovery key. The member's
    /// revision date moves once it's saved, as upstream's save moved it.
    pub async fn save_from_with(
        &self,
        read: &MemberRead,
        columns: &[MemberColumn],
        signed_in: Option<&SignedIn>,
        conn: &DbConn,
        also: impl FnOnce(&mut DbConnInner) -> QueryResult<()> + Send,
    ) -> EmptyResult {
        let member = self;
        let written = conn
            .run(move |conn| {
                write_locked(
                    conn,
                    |conn| match signed_in {
                        Some(signed_in) => super::check_signed_in(signed_in, conn),
                        None => lock_person(&member.user_uuid, conn),
                    },
                    |conn| {
                        member.write_from(read, columns, signed_in.is_some(), conn)?;
                        also(conn)
                    },
                )
            })
            .await;
        answer(written, MEMBERSHIP_CHANGED, "Error saving a membership")?;
        // A save that wrote none of the membership's columns (a revoke of
        // someone already revoked, which only ends their hold) moves nothing,
        // as before.
        if columns.is_empty() {
            return Ok(());
        }
        self.after_saved(conn).await
    }

    /// What upstream's `save` does besides the row, once it's saved: the
    /// member's revision date, and a revoked member's own passwords' numbers
    /// once no organization sees them (keykeeper_member_health).
    pub(super) async fn after_saved(&self, conn: &DbConn) -> EmptyResult {
        User::update_uuid_revision(&self.user_uuid, conn).await;
        if self.status <= MembershipStatus::Revoked as i32 {
            MemberHealth::forget_unless_seen(&self.user_uuid, conn).await?;
        }
        Ok(())
    }

    /// The member's own enrollment in account recovery, from their session:
    /// their recovery key, nothing else from the copy, saved only if the
    /// session hasn't ended since it signed in and the membership is still
    /// there. It gives nobody access, so nothing else is compared.
    pub async fn save_signed_in(&self, signed_in: &SignedIn, conn: &DbConn) -> EmptyResult {
        let member = self;
        let written = conn
            .run(move |conn| {
                write_locked(
                    conn,
                    |conn| super::check_signed_in(signed_in, conn),
                    |conn| {
                        let id = lock_row!(
                            conn,
                            users_organizations,
                            users_organizations::uuid,
                            &member.uuid,
                            users_organizations::uuid,
                            MembershipId
                        )?;
                        if id.is_none() {
                            return Err(changed());
                        }
                        diesel::update(users_organizations::table.filter(users_organizations::uuid.eq(&member.uuid)))
                            .set(users_organizations::reset_password_key.eq(&member.reset_password_key))
                            .execute(conn)
                            .map(drop)
                    },
                )
            })
            .await;
        answer(written, MEMBERSHIP_CHANGED, "Error adding user to organization")?;
        User::update_uuid_revision(&self.user_uuid, conn).await;
        Ok(())
    }

    /// A membership the server made and hasn't saved (a join with the install
    /// command of someone nobody invited), added whole, from the member's
    /// session when it holds their recovery key, as upstream's save added it.
    /// One already there is never replaced.
    pub async fn add_signed_in(&self, signed_in: Option<&SignedIn>, conn: &DbConn) -> EmptyResult {
        let member = self;
        let written = conn
            .run(move |conn| {
                write_locked(
                    conn,
                    |conn| match signed_in {
                        Some(signed_in) => super::check_signed_in(signed_in, conn),
                        None => lock_person(&member.user_uuid, conn),
                    },
                    |conn| {
                        let id = lock_row!(
                            conn,
                            users_organizations,
                            users_organizations::uuid,
                            &member.uuid,
                            users_organizations::uuid,
                            MembershipId
                        )?;
                        if id.is_some() {
                            return Err(changed());
                        }
                        diesel::insert_into(users_organizations::table).values(member).execute(conn).map(drop)
                    },
                )
            })
            .await;
        answer(written, MEMBERSHIP_CHANGED, "Error adding user to organization")?;
        self.after_saved(conn).await
    }

    /// A removal's first lock, before it deletes the member's shared folders,
    /// groups, and link: the membership's row (`FOR UPDATE` on PostgreSQL),
    /// as a save takes it before those. A removal outside a transaction holds
    /// it only for the moment; inside one (a move to another MSP takes the old
    /// MSP's people out in one), until it ends, so a save of the membership
    /// and its removal go one at a time instead of each holding what the
    /// other waits for. On SQLite the transaction holds the write lock.
    pub(super) async fn lock_for_removal(&self, conn: &DbConn) -> EmptyResult {
        let id = self.uuid.clone();
        conn.run(move |conn| {
            lock_row!(
                conn,
                users_organizations,
                users_organizations::uuid,
                &id,
                users_organizations::uuid,
                MembershipId
            )
            .map(drop)
        })
        .await
        .map_res("Error removing user from organization")
    }

    /// An edit of the member: `columns` (their type, and access to all
    /// items) and what `edit` changes besides, in one transaction, compared as
    /// `save_from` compares.
    pub async fn save_edit(
        &self,
        read: &MemberRead,
        columns: &[MemberColumn],
        edit: &MemberEdit,
        conn: &DbConn,
    ) -> EmptyResult {
        let member = self;
        self.save_from_with(read, columns, None, conn, move |conn| edit.write(member, conn)).await
    }
}

/// Which of the member's shared folders an edit takes them out of before it
/// writes the ones it gives: all of the organization's, or, for a custom
/// role, only those it reaches.
pub enum GrantsRemoved {
    All,
    Within(HashSet<CollectionId>),
}

/// What an edit of a member changes besides their membership's row, each
/// part only when it's given: their shared folders (`grants`, each with its
/// grid, checked before), their groups (each the organization's, checked
/// before), and their custom role.
#[derive(Default)]
pub struct MemberEdit {
    pub grants: Option<(GrantsRemoved, Vec<(CollectionId, Grid)>)>,
    pub groups: Option<Vec<GroupId>>,
    pub role: RoleChange,
}

/// Whether an edit changes the member's custom role.
#[derive(Default)]
pub enum RoleChange {
    /// Left as it is.
    #[default]
    Keep,
    /// This one, or none.
    Set(Option<CustomPermissions>),
}

impl MemberEdit {
    /// Inside the membership's save, holding its row.
    fn write(&self, member: &Membership, conn: &mut DbConnInner) -> QueryResult<()> {
        if let Some((removed, grants)) = &self.grants {
            // Their grants to the organization's shared folders, as they are
            // now (`CollectionUser::find_by_organization_and_user_uuid`).
            let theirs: Vec<CollectionId> = users_collections::table
                .filter(users_collections::user_uuid.eq(&member.user_uuid))
                .inner_join(collections::table.on(collections::uuid.eq(users_collections::collection_uuid)))
                .filter(collections::org_uuid.eq(&member.org_uuid))
                .select(users_collections::collection_uuid)
                .order(users_collections::collection_uuid)
                .load(conn)?;
            for collection in theirs {
                if let GrantsRemoved::Within(reach) = removed
                    && !reach.contains(&collection)
                {
                    continue;
                }
                // Our grid's row goes with it (ON DELETE CASCADE).
                diesel::delete(
                    users_collections::table
                        .filter(users_collections::user_uuid.eq(&member.user_uuid))
                        .filter(users_collections::collection_uuid.eq(&collection)),
                )
                .execute(conn)?;
            }
            for (collection, grid) in grants {
                super::keykeeper_folder_permissions::write_user_grant(conn, &member.user_uuid, collection, grid)?;
            }
        }
        if let Some(groups) = &self.groups {
            diesel::delete(groups_users::table.filter(groups_users::users_organizations_uuid.eq(&member.uuid)))
                .execute(conn)?;
            for group in groups {
                // As upstream's GroupUser::save: one already there stays.
                let values =
                    (groups_users::users_organizations_uuid.eq(&member.uuid), groups_users::groups_uuid.eq(group));
                crate::on_its_database!(
                    conn,
                    diesel::insert_into(groups_users::table)
                        .values(values)
                        .on_conflict((groups_users::users_organizations_uuid, groups_users::groups_uuid))
                        .do_nothing()
                        .execute(conn)
                )?;
            }
        }
        if let RoleChange::Set(role) = &self.role {
            super::keykeeper_roles::write(&member.uuid, role.as_ref(), conn)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Legacy contacts.

impl EmergencyAccess {
    /// Writes `columns` from this copy, and when it was saved, holding the
    /// row's lock: one statement for each, the others left as they're stored.
    /// The key only with `signed_in`, the grantor's own session.
    fn write(&self, columns: &[ContactColumn], signed_in: bool, conn: &mut DbConnInner) -> QueryResult<()> {
        let row = || emergency_access::table.filter(emergency_access::uuid.eq(&self.uuid));
        for column in columns {
            match column {
                ContactColumn::Grantee => {
                    diesel::update(row()).set(emergency_access::grantee_uuid.eq(&self.grantee_uuid)).execute(conn)?
                }
                ContactColumn::Email => {
                    diesel::update(row()).set(emergency_access::email.eq(&self.email)).execute(conn)?
                }
                ContactColumn::Key if signed_in => {
                    diesel::update(row()).set(emergency_access::key_encrypted.eq(&self.key_encrypted)).execute(conn)?
                }
                // Never without the grantor's session: the stored one stays.
                ContactColumn::Key => 0,
                ContactColumn::Type => {
                    diesel::update(row()).set(emergency_access::atype.eq(self.atype)).execute(conn)?
                }
                ContactColumn::Status => {
                    diesel::update(row()).set(emergency_access::status.eq(self.status)).execute(conn)?
                }
                ContactColumn::WaitTime => {
                    diesel::update(row()).set(emergency_access::wait_time_days.eq(self.wait_time_days)).execute(conn)?
                }
                ContactColumn::AskedAt => diesel::update(row())
                    .set(emergency_access::recovery_initiated_at.eq(self.recovery_initiated_at))
                    .execute(conn)?,
                ContactColumn::RemindedAt => diesel::update(row())
                    .set(emergency_access::last_notification_at.eq(self.last_notification_at))
                    .execute(conn)?,
            };
        }
        diesel::update(row()).set(emergency_access::updated_at.eq(self.updated_at)).execute(conn).map(drop)
    }
}

/// What decides a legacy contact's access, as its request read it: its
/// status and type (view or takeover).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactRead {
    status: i32,
    atype: i32,
}

impl ContactRead {
    /// Of a legacy contact as its request read it, before it changes the copy.
    pub fn of(contact: &EmergencyAccess) -> Self {
        Self {
            status: contact.status,
            atype: contact.atype,
        }
    }
}

/// A column of a legacy contact that a save changes. When it was last saved
/// is always written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContactColumn {
    /// The contact's account.
    Grantee,
    /// The address an invitation went to.
    Email,
    /// The grantor's user key, encrypted to the contact: written only from
    /// the grantor's session (a save with `SignedIn`).
    Key,
    Type,
    Status,
    WaitTime,
    /// When the contact asked for access.
    AskedAt,
    /// When the grantor was last reminded.
    RemindedAt,
}

impl EmergencyAccess {
    /// Saves `columns` of a legacy contact its request read as `read`, if its
    /// status and type are still that, compared under the row's lock.
    /// Otherwise nothing is saved, and the answer asks to reload and try
    /// again: a removed contact never comes back. From the grantor's session
    /// when `signed_in` is given, which then comes first (`check_signed_in`)
    /// and lets it write the key. The grantor's revision date moves once it's
    /// saved, as upstream's save moves it.
    pub async fn save_from(
        &mut self,
        read: &ContactRead,
        columns: &[ContactColumn],
        signed_in: Option<&SignedIn>,
        conn: &DbConn,
    ) -> EmptyResult {
        self.updated_at = Utc::now().naive_utc();
        let contact = &*self;
        let written = conn
            .run(move |conn| {
                write_locked(
                    conn,
                    |conn| signed_in.map_or(Ok(()), |signed_in| super::check_signed_in(signed_in, conn)),
                    |conn| {
                        let stored = lock_row!(
                            conn,
                            emergency_access,
                            emergency_access::uuid,
                            &contact.uuid,
                            (emergency_access::status, emergency_access::atype),
                            (i32, i32)
                        )?;
                        if stored != Some((read.status, read.atype)) {
                            return Err(changed());
                        }
                        contact.write(columns, signed_in.is_some(), conn)
                    },
                )
            })
            .await;
        answer(written, CONTACT_CHANGED, "Error saving emergency access")?;
        User::update_uuid_revision(&self.grantor_uuid, conn).await;
        Ok(())
    }
}
