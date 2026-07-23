mod config;
mod fs;
mod group;
mod id;
mod passwd;
mod password;
mod shadow;
mod subid;

use std::{collections::BTreeSet, io::Write, process::ExitCode};

use anyhow::{Context, Result, anyhow, bail};
use log::{Level, LevelFilter};

use config::Config;
use fs::{atomic_write, read_or_default};
use group::Group;
use passwd::Passwd;
use password::HashedPassword;
use shadow::Shadow;
use subid::{SubId, SubIds};

/// Fallback path to the nologin binary.
///
/// This is used when `USERBORN_NO_LOGIN_DEFAULT_PATH` hasn't been set during compilation.
const NO_LOGIN_FALLBACK: &str = "/run/current-system/sw/bin/nologin";
/// Default path to the nologin binary.
///
/// This can be configured via a compile-time environment variable.
const NO_LOGIN_DEFAULT: Option<&'static str> = option_env!("USERBORN_NO_LOGIN_DEFAULT_PATH");
const DEFAULT_DIRECTORY: &str = "/etc";

fn main() -> ExitCode {
    // Setup the logger to use the kernel's `printk()` scheme so that systemd can interpret the
    // levels.
    env_logger::builder()
        .format(|buf, record| {
            writeln!(
                buf,
                "<{}>{}",
                match record.level() {
                    Level::Error => 3,
                    Level::Warn => 4,
                    Level::Info => 6,
                    Level::Debug | Level::Trace => 7,
                },
                record.args()
            )
        })
        .filter(None, LevelFilter::Info)
        .init();

    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            log::error!("{err:#}.");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let config_path = std::env::args()
        .nth(1)
        .ok_or(anyhow!("No config provided"))?;
    let directory = std::env::args().nth(2).unwrap_or(DEFAULT_DIRECTORY.into());
    let config = Config::from_file(config_path)?;

    let mutable_users = std::env::var("USERBORN_MUTABLE_USERS").is_ok_and(|s| s == "true");

    let previous_config = if mutable_users {
        log::info!("Mutable users are enabled.");

        let previous_config_path = std::env::var("USERBORN_PREVIOUS_CONFIG")
            .context("USERBORN_PREVIOUS_CONFIG is not set")?;
        log::debug!("Reading previous config from {previous_config_path}...");

        if let Ok(prev_config) = Config::from_file(&previous_config_path) {
            Some(prev_config)
        } else {
            log::warn!("Failed to read previous config. Using current config only...");
            // Using the current config means Userborn will not disable any user or drain any
            // group. This is mostly here to keep control flow easy.
            Some(config.clone())
        }
    } else {
        // None means Userborn takes full control over the DBs, disable any users and drain all
        // groups it doesn't know about.
        None
    };

    let group_path = format!("{directory}/group");
    let passwd_path = format!("{directory}/passwd");
    let shadow_path = format!("{directory}/shadow");
    let subuid_path = format!("{directory}/subuid");
    let subgid_path = format!("{directory}/subgid");

    let (mut group_db, group_rights) = read_or_default::<Group>(&group_path, 0o644);
    let (mut passwd_db, passwd_rights) = read_or_default::<Passwd>(&passwd_path, 0o644);
    let (mut shadow_db, shadow_rights) = read_or_default::<Shadow>(&shadow_path, 0o000);
    let (mut sub_ids, subid_rights) = {
        let (uid, ur) = read_or_default::<SubId>(&subuid_path, 0o644);
        let (gid, gr) = read_or_default::<SubId>(&subgid_path, 0o644);
        (SubIds { uid, gid }, (ur, gr))
    };

    update_users_and_groups(
        &config,
        previous_config.as_ref(),
        &mut group_db,
        &mut passwd_db,
        &mut shadow_db,
    );

    warn_about_weak_password_hashes(&shadow_db);

    // Compute subids in memory but hold any error until after passwd/group/shadow are on
    // disk, so a bad subid config or pre-existing overlap cannot block user/group
    // reconciliation.
    let subid_result = update_subids(&config, &mut sub_ids);

    log::debug!("Persisting files to disk...");
    // We should skip this if the files haven't actually changed
    // We should create backup files with an `-` appended to the filename.
    atomic_write(group_path, group_db.to_buffer(), &group_rights)?;
    atomic_write(passwd_path, passwd_db.to_buffer(), &passwd_rights)?;
    atomic_write(
        shadow_path,
        shadow_db.to_buffer_sorted(&passwd_db),
        &shadow_rights,
    )?;

    subid_result.context("Refusing to write /etc/subuid and /etc/subgid")?;
    atomic_write(subuid_path, sub_ids.uid.to_buffer(), &subid_rights.0)?;
    atomic_write(subgid_path, sub_ids.gid.to_buffer(), &subid_rights.1)?;

    Ok(())
}

/// Reconcile `/etc/sub{u,g}id` with the declared config.
///
/// Explicit ranges are written verbatim. For users with `auto_sub_id_range` set, an existing
/// auto-style range is carried over, otherwise a fresh non-overlapping one is allocated.
///
/// Entries for owners not in the config are kept so that subordinate id ranges can never be
/// reassigned to a different owner.
fn update_subids(config: &Config, sub_ids: &mut SubIds) -> Result<()> {
    // First pass: lay down all explicit ranges and carry over existing auto ranges, so the
    // second pass can allocate new auto ranges against the complete picture. Users without
    // any subid config are skipped so their existing on-disk entries are preserved verbatim.
    let mut needs_auto: Vec<&str> = Vec::new();
    for user in config.users.iter().filter(|u| u.has_sub_id_config()) {
        let mut uranges = user.sub_uid_ranges.clone();
        let mut granges = user.sub_gid_ranges.clone();

        // Auto ranges are mirrored to both files (see `SubIds::auto_range`).
        // Only the explicit ranges above are per-file.
        if user.auto_sub_id_range {
            if let Some(existing) = sub_ids.auto_range(&user.name) {
                uranges.push(existing);
                granges.push(existing);
            } else {
                needs_auto.push(&user.name);
            }
        }

        sub_ids.uid.set(&user.name, uranges);
        sub_ids.gid.set(&user.name, granges);
    }

    // Second pass: allocate fresh auto ranges in config order.
    // allocate() tolerates the duplicates from chaining both files.
    for name in needs_auto {
        let mut occupied: Vec<_> = sub_ids
            .uid
            .entries()
            .chain(sub_ids.gid.entries())
            .map(|e| e.range)
            .collect();
        occupied.sort_by_key(|r| r.start);

        let range = subid::allocate(subid::AUTO_BASE, subid::AUTO_COUNT, &occupied)
            .with_context(|| format!("Failed to allocate auto subordinate id range for {name}"))?;
        log::info!(
            "Allocated subordinate id range {} (count {}) for user {name}.",
            range.start,
            range.count,
        );

        for db in [&mut sub_ids.uid, &mut sub_ids.gid] {
            let mut v = db.ranges(name).to_vec();
            v.push(range);
            db.set(name, v);
        }
    }

    check_subid_overlap("subuid", &sub_ids.uid)?;
    check_subid_overlap("subgid", &sub_ids.gid)?;

    Ok(())
}

/// Reject subordinate id ranges that overlap across distinct owners.
///
/// The auto allocator never produces overlaps, so any overlap comes from explicit config or
/// pre-existing on-disk state. Either way it would let one user's unprivileged containers
/// access another's files, so it is treated as a hard error and the previous file contents
/// are left untouched.
fn check_subid_overlap(what: &str, db: &SubId) -> Result<()> {
    let entries: Vec<_> = db.entries().collect();
    if let Some((a, b)) = subid::find_overlap(&entries) {
        bail!(
            "{what}: range {}:{}:{} overlaps {}:{}:{}. \
             One user's unprivileged containers may access the other's. \
             Fix the explicit subUidRanges/subGidRanges in your config or \
             edit /etc/{what} manually",
            a.name,
            a.range.start,
            a.range.count,
            b.name,
            b.range.start,
            b.range.count,
        );
    }
    Ok(())
}

/// Create and update users and groups in the provided databases.
///
/// Doesn't actually write anything to disk, only mutates the databases in memory.
fn update_users_and_groups(
    config: &Config,
    previous_config: Option<&Config>,
    group_db: &mut Group,
    passwd_db: &mut Passwd,
    shadow_db: &mut Shadow,
) {
    let id_policy = IdPolicy::from_config(config);

    let mut groups_in_config: BTreeSet<&str> = BTreeSet::new();

    for group_config in &config.groups {
        groups_in_config.insert(&group_config.name);

        if let Some(existing_entry) = group_db.get_mut(&group_config.name) {
            let desired_members = if let Some(previous_config) = previous_config {
                // Group membership is the union:
                // (existing - previous_configured) ∪ current_configured
                // This preserves pre-existing members while allowing removal of
                // members that were previously managed by config.
                let previous_members = previous_config
                    .groups
                    .iter()
                    .find(|g| g.name == group_config.name)
                    .map(|g| &g.members);

                let without_previous_members = if let Some(previous_members) = previous_members {
                    existing_entry
                        .members()
                        .difference(previous_members)
                        .cloned()
                        .collect()
                } else {
                    existing_entry.members().clone()
                };

                without_previous_members
                    .union(&group_config.members)
                    .cloned()
                    .collect()
            } else {
                group_config.members.clone()
            };
            existing_entry.update(desired_members);
        } else if let Err(e) = create_group(group_config, group_db, &id_policy) {
            log::error!("Failed to create group {}: {e:#}", group_config.name);
        }
    }

    let mut users_in_config: BTreeSet<&str> = BTreeSet::new();
    let mut implicit_primary_groups: BTreeSet<&str> = BTreeSet::new();

    for user_config in &config.users {
        users_in_config.insert(&user_config.name);
        if user_config.group.is_none() {
            implicit_primary_groups.insert(&user_config.name);
        }

        if let Some(existing_entry) = passwd_db.get_mut(&user_config.name) {
            if let Err(e) = update_user(existing_entry, user_config, group_db, shadow_db) {
                log::error!("Failed to update user {}: {e:#}", user_config.name);
            }
        } else if let Err(e) = create_user(user_config, group_db, passwd_db, shadow_db, &id_policy)
        {
            log::error!("Failed to create user {}: {e:#}", user_config.name);
        }
    }

    // Find groups in the DB that are not in the config and empty them. Make sure to not empty
    // groups of users for who this is their implicit primary group.
    let previous_groups = previous_config.map(Config::group_names);
    for entry in group_db.entries_mut() {
        if previous_groups
            .as_ref()
            .is_none_or(|g| g.contains(entry.name()))
            && !groups_in_config.contains(entry.name())
        {
            let desired_members = if let Some(previous_config) = previous_config {
                let previous_members = previous_config
                    .groups
                    .iter()
                    .find(|g| g.name == entry.name())
                    .map(|g| &g.members);

                if let Some(previous_members) = previous_members {
                    let mut without_previous_members = entry
                        .members()
                        .difference(previous_members)
                        .cloned()
                        .collect::<BTreeSet<String>>();

                    if implicit_primary_groups.contains(entry.name()) {
                        without_previous_members.insert(entry.name().to_string());
                    }
                    without_previous_members
                } else {
                    entry.members().to_owned()
                }
            } else if implicit_primary_groups.contains(entry.name()) {
                BTreeSet::from([entry.name().to_owned()])
            } else {
                BTreeSet::new()
            };

            if entry.members() != &desired_members {
                log::info!("Draining users from group {}...", entry.name());
            }
            entry.update(desired_members);
        }
    }

    // Find users in the shadow DB that are not in the config and disable them.
    let previous_users = previous_config.map(Config::user_names);
    for entry in shadow_db.entries_mut() {
        if previous_users
            .as_ref()
            .is_none_or(|u| u.contains(entry.name()))
            && !users_in_config.contains(entry.name())
        {
            log::info!("Locking account for user {}...", entry.name());
            entry.lock_account();
        }
    }
}

/// Constraints for dynamic UID/GID allocation derived from the config.
///
/// Statically declared UIDs/GIDs must never be handed out by dynamic allocation, otherwise
/// creating the statically configured user/group would fail depending on config order.
struct IdPolicy {
    reserved_uids: BTreeSet<u32>,
    reserved_gids: BTreeSet<u32>,
    normal_uid_range: config::IdRange,
    normal_gid_range: config::IdRange,
}

impl IdPolicy {
    /// A user without an explicit group re-uses its UID as GID for its implicit primary group,
    /// so such static UIDs are also reserved as GIDs.
    fn from_config(config: &Config) -> Self {
        Self {
            normal_uid_range: config.normal_uid_range,
            normal_gid_range: config.normal_gid_range,
            reserved_uids: config.users.iter().filter_map(|u| u.uid).collect(),
            reserved_gids: config
                .groups
                .iter()
                .filter_map(|g| g.gid)
                .chain(
                    config
                        .users
                        .iter()
                        .filter(|u| u.group.is_none())
                        .filter_map(|u| u.uid),
                )
                .collect(),
        }
    }
}

/// Create a new group entry and add it to the database.
fn create_group(
    group_config: &config::Group,
    group_db: &mut Group,
    id_policy: &IdPolicy,
) -> Result<()> {
    let gid = if let Some(gid) = group_config.gid {
        gid
    } else {
        group_db
            .allocate_gid(
                group_config.is_normal,
                &id_policy.reserved_gids,
                id_policy.normal_gid_range,
            )
            .context("Failed to allocate new GID")?
    };

    let new_entry = group::Entry::new(group_config.name.clone(), gid, group_config.members.clone());

    let description = new_entry.describe();

    group_db
        .insert(&new_entry)
        .with_context(|| format!("Failed to add group entry {}", group_config.name))?;

    log::info!("Created group {description}.");

    Ok(())
}

/// Create a new user entry and add it to the database.
///
/// Creates an entry both in the passwd and the shadow database.
fn create_user(
    user_config: &config::User,
    group_db: &mut Group,
    passwd_db: &mut Passwd,
    shadow_db: &mut Shadow,
    id_policy: &IdPolicy,
) -> Result<()> {
    log::debug!("Creating new passwd entry for {}...", user_config.name);

    let uid = if let Some(uid) = user_config.uid {
        uid
    } else {
        passwd_db
            .allocate_uid(
                user_config.is_normal,
                &id_policy.reserved_uids,
                id_policy.normal_uid_range,
            )
            .context("Failed to allocate new UID")?
    };

    let gid = if let Some(ref primary_group) = user_config.group {
        resolve_group(primary_group, group_db)?
    } else {
        // If we cannot re-use the UID as GID (because it's already used), allocate a new GID.
        let gid = if group_db.contains_gid(uid) {
            None
        } else {
            Some(uid)
        };

        // No group was provided so create a new group with the same name of the user and re-use
        // the UID as GID.
        let group_config = config::Group {
            is_normal: user_config.is_normal,
            name: user_config.name.clone(),
            gid,
            members: BTreeSet::from([user_config.name.clone()]),
        };

        create_group(&group_config, group_db, id_policy)
            .with_context(|| format!("Failed to create group for user {}", user_config.name))?;
        uid
    };

    let new_entry = passwd::Entry::new(
        user_config.name.clone(),
        uid,
        gid,
        user_config.description.clone().unwrap_or_default(),
        user_config.home.clone().unwrap_or_default(),
        user_config
            .shell
            .clone()
            .unwrap_or(NO_LOGIN_DEFAULT.unwrap_or(NO_LOGIN_FALLBACK).into()),
    );

    let description = new_entry.describe();

    passwd_db.insert(&new_entry).with_context(|| {
        format!(
            "Failed to add entry to passwd database for user {}",
            user_config.name
        )
    })?;

    ensure_shadow(user_config, shadow_db)?;

    log::info!("Created user {description}.");
    Ok(())
}

/// Update an already existing user, directly mutating the passed entry.
fn update_user(
    existing_entry: &mut passwd::Entry,
    user_config: &config::User,
    group_db: &Group,
    shadow_db: &mut Shadow,
) -> Result<()> {
    log::debug!("Updating passwd entry for {}...", user_config.name);

    let gid = user_config.group.as_ref().and_then(|g| {
        if let Ok(gid) = resolve_group(g, group_db) {
            Some(gid)
        } else {
            log::error!(
                "Group {g} doesn't exist. Not updating primary group of user {}.",
                user_config.name
            );
            None
        }
    });

    existing_entry.update(
        gid,
        user_config.description.clone(),
        user_config.home.clone(),
        user_config.shell.clone(),
    );

    ensure_shadow(user_config, shadow_db)?;

    Ok(())
}

/// Resolve a string that can either be a group name or a GID to a proper GID.
///
/// Resolve GID from group name using the group database.
fn resolve_group(s: &str, group_db: &Group) -> Result<u32> {
    if let Ok(uid) = s.parse::<u32>() {
        Ok(uid)
    } else {
        let existing_group_entry = group_db.get(s).ok_or(anyhow!("Group {s} doesn't exist"))?;
        Ok(existing_group_entry.gid())
    }
}

/// Ensure that a shadow entry exists for the provided uses.
///
/// Updates an existing shadow entry or creates a new one.
fn ensure_shadow(user_config: &config::User, shadow_db: &mut Shadow) -> Result<()> {
    if let Some(existing_entry) = shadow_db.get_mut(&user_config.name) {
        log::debug!("Updating shadow entry for {}...", user_config.name);

        let hashed_password = HashedPassword::from_config(
            &user_config.password,
            Some(existing_entry.password()),
            &user_config.name,
        )?
        .and_then(|hashed_password| match hashed_password {
            HashedPassword::Override(s) => Some(s),
            HashedPassword::Initial(_) => None,
        });

        existing_entry.update(hashed_password, user_config.expires.as_deref())?;
    } else {
        log::debug!("Creating shadow entry for {}...", user_config.name);

        let hashed_password =
            HashedPassword::from_config(&user_config.password, None, &user_config.name)?.map(
                |hashed_password| match hashed_password {
                    HashedPassword::Override(s) | HashedPassword::Initial(s) => s,
                },
            );

        let new_entry = shadow::Entry::new(
            user_config.name.clone(),
            hashed_password,
            user_config.expires.as_deref(),
        )?;

        shadow_db.insert(&new_entry).with_context(|| {
            format!(
                "Failed to add entry to shadow database for user {}",
                user_config.name
            )
        })?;
    }
    Ok(())
}

/// Emit warnings for user entries that use weak password hashing schemes.
fn warn_about_weak_password_hashes(shadow_db: &Shadow) {
    for entry in shadow_db.entries() {
        if !entry.uses_secure_hash() {
            log::warn!(
                "User {} uses an insecure password hashing scheme. Update their password as soon as possible.",
                entry.name()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use expect_test::expect;

    fn gen0() -> Result<Config> {
        Ok(serde_json::from_value(serde_json::json!({
            "users": [
                {
                    "name": "root",
                    "uid": 0,
                },
                {
                    "isNormal": true,
                    "name": "normalo",
                    "home": "/home/normalo",
                    "shell": "/bin/bash",
                    "hashedPassword": "$y$j9T$BOO.gstYxWh8Lw.njfytQ/$K4sN06nBh0qFGegFS0hn5YkEOzzrr7woGHlSiUuCqS4", // "hello"
                    "expires": "2024-03-01",
                },
            ],
            "groups": [
                {
                    "name": "wheel",
                    "members": [ "normalo", ],
                },
            ],
        }))?)
    }

    fn gen1() -> Result<Config> {
        Ok(serde_json::from_value(serde_json::json!({
            "users": [
                {
                    "name": "root",
                    "uid": 0,
                },
                {
                    "isNormal": true,
                    "name": "normalo",
                    // This should update the shell to zsh
                    "shell": "/bin/zsh",
                    // This shouldn't change the hash as it hashes the same as the existing
                    // password
                    "password": "hello",
                    // This should update the expiration date
                    "expires": "2030-01-01",
                },
                {
                    "isNormal": false,
                    "name": "initial",
                    "initialHashedPassword": "$y$j9T$2e5ARUyMfmJ0nW9ZMPFg50$EGgRGQBqq0r/fxRlIRXL86K61o/ESEsIdVZYkyQvyN2",
                },
                {
                    // Userborn now takes ownership of the mutable user
                    "isNormal": true,
                    "name": "mutable",
                    // Userborn will change its password
                    "hashedPassword": "$y$j9T$JvMN.S5D/7iVsSOh.vK1S1$rWn2Uie/c85gD.gJQZCDHOok6SH.Eg.BR3o6zPIDPM.", // "mutable"
                },
            ],
            "groups": [
                {
                    "name": "wheel",
                    "members": [ "normalo", "initial" ],
                },
            ],
        }))?)
    }

    fn gen2() -> Result<Config> {
        Ok(serde_json::from_value(serde_json::json!({
            "users": [
                {
                    "name": "root",
                    "uid": 0,
                    "home": "/root",
                    // This shouldn't apply. The user should stay disabled.
                    "initialHashedPassword": "$y$j9T$IMBPYrUksH4dZME8IQZPZ0$J3P/05qML9xZYHhkkIv3rNvXOAyb.tN56dJo8lTf0TA",
                },
                {
                    // The users should keep the previous values even though they aren't present
                    // here anymore.
                    "name": "normalo",
                    "description": "I'm normal I swear",
                    // Dropping `expires` should clear the expiration date.
                    // This should change the password
                    "hashedPassword": "$y$j9T$CZSAJTLCfrBvcCgvOTY4W1$G7uzyX3O6K.DR8KJLL/oL.8EREPSRTIjBn76SpvcH4A",
                },
                // initial user should still exist even though we remove them from the config
            ],
            // wheel group should still exist even though we remove it from the config
        }))?)
    }

    fn useradd(
        name: &str,
        group_db: &mut Group,
        passwd_db: &mut Passwd,
        shadow_db: &mut Shadow,
    ) -> Result<()> {
        let uid = passwd_db.allocate_uid(true, &BTreeSet::new(), config::IdRange::default())?;
        passwd_db.insert(&passwd::Entry::new(
            name.into(),
            uid,
            uid,
            "I was created imperatively".into(),
            format!("/home/{name}"),
            "/bin/bash".into(),
        ))?;
        shadow_db.insert(&shadow::Entry::new(
            name.into(),
            Some("fake-pw-hash".into()),
            None,
        )?)?;
        group_db.insert(&group::Entry::new(
            name.into(),
            group_db.allocate_gid(true, &BTreeSet::new(), config::IdRange::default())?,
            BTreeSet::from([name.into()]),
        ))?;

        Ok(())
    }

    #[test]
    fn static_ids_reserved_before_dynamic_allocation() -> Result<()> {
        // Regression test for https://github.com/nikstur/userborn/issues/59
        let config: Config = serde_json::from_value(serde_json::json!({
            "groups": [],
            "users": [
                { "name": "aaa", "isNormal": true },
                { "name": "bbb", "isNormal": true, "uid": 1000 },
            ],
        }))?;

        let mut group_db = Group::default();
        let mut passwd_db = Passwd::default();
        let mut shadow_db = Shadow::default();

        update_users_and_groups(&config, None, &mut group_db, &mut passwd_db, &mut shadow_db);

        let expected_passwd = expect![[r#"
            bbb:x:1000:1000:::/run/current-system/sw/bin/nologin
            aaa:x:1001:1001:::/run/current-system/sw/bin/nologin
        "#]];
        expected_passwd.assert_eq(&passwd_db.to_buffer());

        let expected_group = expect![[r#"
            bbb:x:1000:bbb
            aaa:x:1001:aaa
        "#]];
        expected_group.assert_eq(&group_db.to_buffer());

        Ok(())
    }

    #[test]
    fn unreadable_hashed_password_file() -> Result<()> {
        // Regression test for https://github.com/nikstur/userborn/issues/68
        let config: Config = serde_json::from_value(serde_json::json!({
            "users": [
                {
                    // Should be created with a locked password.
                    "isNormal": true,
                    "name": "new",
                    "hashedPasswordFile": "/does/not/exist",
                },
                {
                    // Should keep its current password.
                    "isNormal": true,
                    "name": "existing",
                    "hashedPasswordFile": "/does/not/exist",
                },
            ],
        }))?;

        let mut group_db = Group::default();
        let mut passwd_db = Passwd::default();
        let mut shadow_db = Shadow::default();

        useradd("existing", &mut group_db, &mut passwd_db, &mut shadow_db)?;

        update_users_and_groups(&config, None, &mut group_db, &mut passwd_db, &mut shadow_db);

        let expected_passwd = expect![[r#"
            existing:x:1000:1000:I was created imperatively:/home/existing:/bin/bash
            new:x:1001:1001:::/run/current-system/sw/bin/nologin
        "#]];
        expected_passwd.assert_eq(&passwd_db.to_buffer());

        let expected_shadow = expect![[r#"
            existing:fake-pw-hash:1::::::
            new:!*:1::::::
        "#]];
        expected_shadow.assert_eq(&shadow_db.to_buffer_sorted(&passwd_db));

        Ok(())
    }

    #[test]
    fn custom_normal_id_range() -> Result<()> {
        let config: Config = serde_json::from_value(serde_json::json!({
            "normalUidRange": { "min": 30000, "max": 39999 },
            "normalGidRange": { "min": 40000, "max": 49999 },
            "groups": [
                { "name": "dyngroup", "isNormal": true },
            ],
            "users": [
                { "name": "static", "isNormal": true, "uid": 1000 },
                { "name": "dynamic", "isNormal": true },
            ],
        }))?;

        let mut group_db = Group::default();
        let mut passwd_db = Passwd::default();
        let mut shadow_db = Shadow::default();

        update_users_and_groups(&config, None, &mut group_db, &mut passwd_db, &mut shadow_db);

        let expected_passwd = expect![[r#"
            static:x:1000:1000:::/run/current-system/sw/bin/nologin
            dynamic:x:30000:30000:::/run/current-system/sw/bin/nologin
        "#]];
        expected_passwd.assert_eq(&passwd_db.to_buffer());

        let expected_group = expect![[r#"
            static:x:1000:static
            dynamic:x:30000:dynamic
            dyngroup:x:40000:
        "#]];
        expected_group.assert_eq(&group_db.to_buffer());

        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn update_users_and_groups_across_generations_mutable() -> Result<()> {
        let mut group_db = Group::default();
        let mut passwd_db = Passwd::default();
        let mut shadow_db = Shadow::default();

        // This user should not be disabled
        useradd("mutable", &mut group_db, &mut passwd_db, &mut shadow_db)?;

        let expected_group = expect![[r#"
            mutable:x:1000:mutable
        "#]];
        expected_group.assert_eq(&group_db.to_buffer());

        let expected_passwd = expect![[r#"
            mutable:x:1000:1000:I was created imperatively:/home/mutable:/bin/bash
        "#]];
        expected_passwd.assert_eq(&passwd_db.to_buffer());

        let expected_shadow = expect![[r#"
            mutable:fake-pw-hash:1::::::
        "#]];
        expected_shadow.assert_eq(&shadow_db.to_buffer_sorted(&passwd_db));

        // GEN 0
        let gen0 = gen0()?;

        update_users_and_groups(
            &gen0,
            Some(&gen0),
            &mut group_db,
            &mut passwd_db,
            &mut shadow_db,
        );

        let expected_group = expect![[r#"
            root:x:0:root
            wheel:x:999:normalo
            mutable:x:1000:mutable
            normalo:x:1001:normalo
        "#]];
        expected_group.assert_eq(&group_db.to_buffer());

        let expected_passwd = expect![[r#"
            root:x:0:0:::/run/current-system/sw/bin/nologin
            mutable:x:1000:1000:I was created imperatively:/home/mutable:/bin/bash
            normalo:x:1001:1001::/home/normalo:/bin/bash
        "#]];
        expected_passwd.assert_eq(&passwd_db.to_buffer());

        let expected_shadow = expect![[r#"
            root:!*:1::::::
            mutable:fake-pw-hash:1::::::
            normalo:$y$j9T$BOO.gstYxWh8Lw.njfytQ/$K4sN06nBh0qFGegFS0hn5YkEOzzrr7woGHlSiUuCqS4:1:::::19783:
        "#]];
        expected_shadow.assert_eq(&shadow_db.to_buffer_sorted(&passwd_db));

        // GEN 1
        let gen1 = gen1()?;

        update_users_and_groups(
            &gen1,
            Some(&gen0),
            &mut group_db,
            &mut passwd_db,
            &mut shadow_db,
        );

        let expected_group = expect![[r#"
            root:x:0:root
            initial:x:998:initial
            wheel:x:999:initial,normalo
            mutable:x:1000:mutable
            normalo:x:1001:normalo
        "#]];
        expected_group.assert_eq(&group_db.to_buffer());

        let expected_passwd = expect![[r#"
            root:x:0:0:::/run/current-system/sw/bin/nologin
            initial:x:999:999:::/run/current-system/sw/bin/nologin
            mutable:x:1000:1000:I was created imperatively:/home/mutable:/bin/bash
            normalo:x:1001:1001::/home/normalo:/bin/zsh
        "#]];
        expected_passwd.assert_eq(&passwd_db.to_buffer());

        let expected_shadow = expect![[r#"
            root:!*:1::::::
            initial:$y$j9T$2e5ARUyMfmJ0nW9ZMPFg50$EGgRGQBqq0r/fxRlIRXL86K61o/ESEsIdVZYkyQvyN2:1::::::
            mutable:$y$j9T$JvMN.S5D/7iVsSOh.vK1S1$rWn2Uie/c85gD.gJQZCDHOok6SH.Eg.BR3o6zPIDPM.:1::::::
            normalo:$y$j9T$BOO.gstYxWh8Lw.njfytQ/$K4sN06nBh0qFGegFS0hn5YkEOzzrr7woGHlSiUuCqS4:1:::::21915:
        "#]];
        expected_shadow.assert_eq(&shadow_db.to_buffer_sorted(&passwd_db));

        // GEN 2

        update_users_and_groups(
            &gen2()?,
            Some(&gen1),
            &mut group_db,
            &mut passwd_db,
            &mut shadow_db,
        );

        let expected_group = expect![[r#"
            root:x:0:root
            initial:x:998:initial
            wheel:x:999:
            mutable:x:1000:mutable
            normalo:x:1001:normalo
        "#]];
        expected_group.assert_eq(&group_db.to_buffer());

        let expected_passwd = expect![[r#"
            root:x:0:0::/root:/run/current-system/sw/bin/nologin
            initial:x:999:999:::/run/current-system/sw/bin/nologin
            mutable:x:1000:1000:I was created imperatively:/home/mutable:/bin/bash
            normalo:x:1001:1001:I'm normal I swear:/home/normalo:/bin/zsh
        "#]];
        expected_passwd.assert_eq(&passwd_db.to_buffer());

        let expected_shadow = expect![[r#"
            root:!*:1::::::
            initial:!*:1::::::
            mutable:!*:1::::::
            normalo:$y$j9T$CZSAJTLCfrBvcCgvOTY4W1$G7uzyX3O6K.DR8KJLL/oL.8EREPSRTIjBn76SpvcH4A:1::::::
        "#]];
        expected_shadow.assert_eq(&shadow_db.to_buffer_sorted(&passwd_db));

        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn update_users_and_groups_across_generations() -> Result<()> {
        let mut group_db = Group::default();
        let mut passwd_db = Passwd::default();
        let mut shadow_db = Shadow::default();

        // This user should be disabled right away
        useradd("mutable", &mut group_db, &mut passwd_db, &mut shadow_db)?;

        let expected_group = expect![[r#"
            mutable:x:1000:mutable
        "#]];
        expected_group.assert_eq(&group_db.to_buffer());

        let expected_passwd = expect![[r#"
            mutable:x:1000:1000:I was created imperatively:/home/mutable:/bin/bash
        "#]];
        expected_passwd.assert_eq(&passwd_db.to_buffer());

        let expected_shadow = expect![[r#"
            mutable:fake-pw-hash:1::::::
        "#]];
        expected_shadow.assert_eq(&shadow_db.to_buffer_sorted(&passwd_db));

        // GEN 0

        update_users_and_groups(
            &gen0()?,
            None,
            &mut group_db,
            &mut passwd_db,
            &mut shadow_db,
        );

        let expected_group = expect![[r#"
            root:x:0:root
            wheel:x:999:normalo
            mutable:x:1000:
            normalo:x:1001:normalo
        "#]];
        expected_group.assert_eq(&group_db.to_buffer());

        let expected_passwd = expect![[r#"
            root:x:0:0:::/run/current-system/sw/bin/nologin
            mutable:x:1000:1000:I was created imperatively:/home/mutable:/bin/bash
            normalo:x:1001:1001::/home/normalo:/bin/bash
        "#]];
        expected_passwd.assert_eq(&passwd_db.to_buffer());

        let expected_shadow = expect![[r#"
            root:!*:1::::::
            mutable:!*:1::::::
            normalo:$y$j9T$BOO.gstYxWh8Lw.njfytQ/$K4sN06nBh0qFGegFS0hn5YkEOzzrr7woGHlSiUuCqS4:1:::::19783:
        "#]];
        expected_shadow.assert_eq(&shadow_db.to_buffer_sorted(&passwd_db));

        // GEN 1

        update_users_and_groups(
            &gen1()?,
            None,
            &mut group_db,
            &mut passwd_db,
            &mut shadow_db,
        );

        let expected_group = expect![[r#"
            root:x:0:root
            initial:x:998:initial
            wheel:x:999:initial,normalo
            mutable:x:1000:mutable
            normalo:x:1001:normalo
        "#]];
        expected_group.assert_eq(&group_db.to_buffer());

        let expected_passwd = expect![[r#"
            root:x:0:0:::/run/current-system/sw/bin/nologin
            initial:x:999:999:::/run/current-system/sw/bin/nologin
            mutable:x:1000:1000:I was created imperatively:/home/mutable:/bin/bash
            normalo:x:1001:1001::/home/normalo:/bin/zsh
        "#]];
        expected_passwd.assert_eq(&passwd_db.to_buffer());

        let expected_shadow = expect![[r#"
            root:!*:1::::::
            initial:$y$j9T$2e5ARUyMfmJ0nW9ZMPFg50$EGgRGQBqq0r/fxRlIRXL86K61o/ESEsIdVZYkyQvyN2:1::::::
            mutable:$y$j9T$JvMN.S5D/7iVsSOh.vK1S1$rWn2Uie/c85gD.gJQZCDHOok6SH.Eg.BR3o6zPIDPM.:1::::::
            normalo:$y$j9T$BOO.gstYxWh8Lw.njfytQ/$K4sN06nBh0qFGegFS0hn5YkEOzzrr7woGHlSiUuCqS4:1:::::21915:
        "#]];
        expected_shadow.assert_eq(&shadow_db.to_buffer_sorted(&passwd_db));

        // GEN 2

        update_users_and_groups(
            &gen2()?,
            None,
            &mut group_db,
            &mut passwd_db,
            &mut shadow_db,
        );

        let expected_group = expect![[r#"
            root:x:0:root
            initial:x:998:
            wheel:x:999:
            mutable:x:1000:
            normalo:x:1001:normalo
        "#]];
        expected_group.assert_eq(&group_db.to_buffer());

        let expected_passwd = expect![[r#"
            root:x:0:0::/root:/run/current-system/sw/bin/nologin
            initial:x:999:999:::/run/current-system/sw/bin/nologin
            mutable:x:1000:1000:I was created imperatively:/home/mutable:/bin/bash
            normalo:x:1001:1001:I'm normal I swear:/home/normalo:/bin/zsh
        "#]];
        expected_passwd.assert_eq(&passwd_db.to_buffer());

        let expected_shadow = expect![[r#"
            root:!*:1::::::
            initial:!*:1::::::
            mutable:!*:1::::::
            normalo:$y$j9T$CZSAJTLCfrBvcCgvOTY4W1$G7uzyX3O6K.DR8KJLL/oL.8EREPSRTIjBn76SpvcH4A:1::::::
        "#]];
        expected_shadow.assert_eq(&shadow_db.to_buffer_sorted(&passwd_db));

        Ok(())
    }

    #[test]
    fn update_subids_across_generations() -> Result<()> {
        let mut sub_ids = SubIds::default();

        // GEN 0: alice (auto) and root with the huge incus-style range.
        // alice's auto range must be allocated below the root range.
        let gen0: Config = serde_json::from_value(serde_json::json!({
            "users": [
                {
                    "name": "root", "uid": 0,
                    "subUidRanges": [ { "start": 1_000_000, "count": 1_000_000_000 } ],
                    "subGidRanges": [ { "start": 1_000_000, "count": 1_000_000_000 } ],
                },
                { "isNormal": true, "name": "alice", "autoSubIdRange": true },
            ],
        }))?;
        update_subids(&gen0, &mut sub_ids)?;

        let expected = expect![[r"
            alice:100000:65536
            root:1000000:1000000000
        "]];
        expected.assert_eq(&sub_ids.uid.to_buffer());
        expected.assert_eq(&sub_ids.gid.to_buffer());

        // GEN 1: bob is added with auto and slots into the gap between alice
        // and root. An explicit subuid-only range is also added.
        let gen1: Config = serde_json::from_value(serde_json::json!({
            "users": [
                {
                    "name": "root", "uid": 0,
                    "subUidRanges": [ { "start": 1_000_000, "count": 1_000_000_000 } ],
                    "subGidRanges": [ { "start": 1_000_000, "count": 1_000_000_000 } ],
                },
                { "isNormal": true, "name": "alice", "autoSubIdRange": true },
                { "isNormal": true, "name": "bob", "autoSubIdRange": true },
                {
                    "isNormal": true, "name": "explicit",
                    "subUidRanges": [ { "start": 300_000, "count": 1000 } ],
                    "subGidRanges": [ { "start": 300_000, "count": 1000 } ],
                },
            ],
        }))?;
        update_subids(&gen1, &mut sub_ids)?;

        let expected = expect![[r"
            alice:100000:65536
            bob:165536:65536
            explicit:300000:1000
            root:1000000:1000000000
        "]];
        expected.assert_eq(&sub_ids.uid.to_buffer());
        expected.assert_eq(&sub_ids.gid.to_buffer());

        // GEN 2: alice and explicit are dropped from the config but their
        // ranges must be kept on disk. Re-applying GEN 1 afterwards must
        // reproduce the GEN 1 state byte-for-byte.
        let gen2: Config = serde_json::from_value(serde_json::json!({
            "users": [
                { "name": "root", "uid": 0 },
                { "isNormal": true, "name": "bob", "autoSubIdRange": true },
            ],
        }))?;
        update_subids(&gen2, &mut sub_ids)?;
        expected.assert_eq(&sub_ids.uid.to_buffer());
        expected.assert_eq(&sub_ids.gid.to_buffer());

        update_subids(&gen1, &mut sub_ids)?;
        expected.assert_eq(&sub_ids.uid.to_buffer());
        expected.assert_eq(&sub_ids.gid.to_buffer());

        // An explicit range that overlaps another owner's range is rejected.
        let bad: Config = serde_json::from_value(serde_json::json!({
            "users": [
                { "isNormal": true, "name": "alice", "autoSubIdRange": true },
                {
                    "isNormal": true, "name": "clash",
                    "subUidRanges": [ { "start": 100_000, "count": 1000 } ],
                },
            ],
        }))?;
        assert!(update_subids(&bad, &mut sub_ids).is_err());

        Ok(())
    }

    #[test]
    fn preserve_preexisting_members_on_activation_mutable() -> Result<()> {
        let mut group_db = Group::default();
        let mut passwd_db = Passwd::default();
        let mut shadow_db = Shadow::default();

        group_db.insert(&group::Entry::new(
            "wheel".into(),
            10,
            BTreeSet::from(["initial".into()]),
        ))?;

        let expected_group = expect![[r#"
            wheel:x:10:initial
        "#]];
        expected_group.assert_eq(&group_db.to_buffer());

        let config: Config = serde_json::from_value(serde_json::json!({
            "users": [
                {
                    "isNormal": true,
                    "name": "normalo",
                    "home": "/home/normalo",
                    "shell": "/bin/bash",
                },
                {
                    "isNormal": false,
                    "name": "initial",
                },
            ],
            "groups": [
                {
                    "name": "wheel",
                    "gid": 10,
                    "members": ["initial", "normalo"],
                }
            ],
        }))?;

        update_users_and_groups(
            &config,
            Some(&config),
            &mut group_db,
            &mut passwd_db,
            &mut shadow_db,
        );

        let expected_group = expect![[r#"
            wheel:x:10:initial,normalo
            initial:x:999:initial
            normalo:x:1000:normalo
        "#]];
        expected_group.assert_eq(&group_db.to_buffer());

        Ok(())
    }

    #[test]
    fn remove_only_configured_members_on_deactivation_mutable() -> Result<()> {
        let mut group_db = Group::default();
        let mut passwd_db = Passwd::default();
        let mut shadow_db = Shadow::default();

        group_db.insert(&group::Entry::new(
            "wheel".into(),
            10,
            BTreeSet::from(["initial".into(), "normalo".into()]),
        ))?;

        let previous_config: Config = serde_json::from_value(serde_json::json!({
            "users": [],
            "groups": [
                {
                    "name": "wheel",
                    "gid": 10,
                    "members": ["normalo"],
                }
            ],
        }))?;

        // Deactivation
        let config: Config = serde_json::from_value(serde_json::json!({
            "users": [],
            "groups": [],
        }))?;

        update_users_and_groups(
            &config,
            Some(&previous_config),
            &mut group_db,
            &mut passwd_db,
            &mut shadow_db,
        );

        let expected_group = expect![[r#"
            wheel:x:10:initial
        "#]];
        expected_group.assert_eq(&group_db.to_buffer());

        Ok(())
    }

    #[test]
    fn remove_member_when_removed_from_config_mutable() -> Result<()> {
        let mut group_db = Group::default();
        let mut passwd_db = Passwd::default();
        let mut shadow_db = Shadow::default();

        group_db.insert(&group::Entry::new(
            "wheel".into(),
            10,
            BTreeSet::from(["imperative".into()]),
        ))?;

        let gen0: Config = serde_json::from_value(serde_json::json!({
            "users": [
                {
                    "isNormal": false,
                    "name": "initial",
                },
                {
                    "isNormal": true,
                    "name": "normalo",
                },
            ],
            "groups": [
                {
                    "name": "wheel",
                    "gid": 10,
                    "members": ["initial", "normalo"],
                }
            ],
        }))?;

        update_users_and_groups(
            &gen0,
            Some(&gen0),
            &mut group_db,
            &mut passwd_db,
            &mut shadow_db,
        );

        let expected_group = expect![[r#"
            wheel:x:10:imperative,initial,normalo
            initial:x:999:initial
            normalo:x:1000:normalo
        "#]];
        expected_group.assert_eq(&group_db.to_buffer());

        let gen1: Config = serde_json::from_value(serde_json::json!({
            "users": [
                {
                    "isNormal": false,
                    "name": "initial",
                },
                {
                    "isNormal": true,
                    "name": "normalo",
                },
            ],
            "groups": [
                {
                    "name": "wheel",
                    "gid": 10,
                    "members": ["initial"],
                }
            ],
        }))?;

        update_users_and_groups(
            &gen1,
            Some(&gen0),
            &mut group_db,
            &mut passwd_db,
            &mut shadow_db,
        );

        let expected_group = expect![[r#"
            wheel:x:10:imperative,initial
            initial:x:999:initial
            normalo:x:1000:normalo
        "#]];
        expected_group.assert_eq(&group_db.to_buffer());

        Ok(())
    }
}
