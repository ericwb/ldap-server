//! Durable entry storage on redb, plus the change feed that drives
//! persistent searches.
//!
//! Entries are keyed by [`Dn::key`], so a subtree is one contiguous range.

use crate::dn::{Dn, Rdn, key_depth};
use crate::entry::Entry;
use crate::error::{LdapError, Res, rc};
use crate::proto::Scope;
use redb::{Database, ReadableTable, TableDefinition};
use std::ops::Bound;
use std::path::Path;
use std::sync::{Arc, Mutex};
use tokio::sync::broadcast;

const ENTRIES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("entries");
const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
const CHANGE_NUMBER: &str = "change_number";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    Add = 1,
    Delete = 2,
    Modify = 4,
    ModDn = 8,
}

/// One committed change.
#[derive(Debug, Clone)]
pub struct Change {
    pub kind: ChangeKind,
    /// Storage key of `entry` (its new key, for a rename).
    pub key: Vec<u8>,
    /// The entry after the change, or as it was just before a delete.
    pub entry: Entry,
    pub previous_dn: Option<String>,
    pub number: u64,
}

pub struct Store {
    db: Database,
    /// Serializes writers so change events are broadcast in commit order.
    write_lock: Mutex<()>,
    changes: broadcast::Sender<Arc<Change>>,
}

fn db<T, E: std::fmt::Display>(r: Result<T, E>) -> Res<T> {
    r.map_err(LdapError::internal)
}

fn encode(e: &Entry) -> Res<Vec<u8>> {
    db(postcard::to_allocvec(e))
}

fn decode(bytes: &[u8]) -> Res<Entry> {
    db(postcard::from_bytes(bytes))
}

type Table<'t> = redb::Table<'t, &'static [u8], &'static [u8]>;

fn bump(w: &redb::WriteTransaction) -> Res<u64> {
    let mut meta = db(w.open_table(META))?;
    let next = db(meta.get(CHANGE_NUMBER))?.map(|g| g.value()).unwrap_or(0) + 1;
    db(meta.insert(CHANGE_NUMBER, next))?;
    Ok(next)
}

fn fetch(t: &impl ReadableTable<&'static [u8], &'static [u8]>, key: &[u8]) -> Res<Option<Entry>> {
    match db(t.get(key))? {
        Some(g) => Ok(Some(decode(g.value())?)),
        None => Ok(None),
    }
}

/// noSuchObject, with matchedDN set to the closest existing ancestor.
fn no_such_object(t: &impl ReadableTable<&'static [u8], &'static [u8]>, dn: &Dn) -> LdapError {
    let mut err = LdapError::new(rc::NO_SUCH_OBJECT, "no such object");
    let mut cur = dn.parent();
    while let Some(p) = cur {
        if p.is_root() {
            break;
        }
        if let Ok(Some(e)) = fetch(t, &p.key()) {
            err.matched_dn = e.dn;
            break;
        }
        cur = p.parent();
    }
    err
}

fn has_children(t: &impl ReadableTable<&'static [u8], &'static [u8]>, key: &[u8]) -> Res<bool> {
    let mut range = db(t.range::<&[u8]>((Bound::Excluded(key), Bound::Unbounded)))?;
    match range.next() {
        Some(item) => Ok(db(item)?.0.value().starts_with(key)),
        None => Ok(false),
    }
}

impl Store {
    pub fn open(path: &Path) -> anyhow::Result<Store> {
        let db = Database::create(path)?;
        let w = db.begin_write()?;
        w.open_table(ENTRIES)?;
        w.open_table(META)?;
        w.commit()?;
        let (changes, _) = broadcast::channel(1024);
        Ok(Store {
            db,
            write_lock: Mutex::new(()),
            changes,
        })
    }

    /// Subscribes to changes committed from now on.
    pub fn subscribe(&self) -> broadcast::Receiver<Arc<Change>> {
        self.changes.subscribe()
    }

    fn publish(&self, change: Change) {
        let _ = self.changes.send(Arc::new(change));
    }

    pub fn get(&self, dn: &Dn) -> Res<Option<Entry>> {
        let r = db(self.db.begin_read())?;
        let t = db(r.open_table(ENTRIES))?;
        fetch(&t, &dn.key())
    }

    /// Visits entries under `base` in key order. `after` resumes just past a
    /// key returned earlier. The visitor returns `Ok(false)` to stop.
    pub fn scan(
        &self,
        base: &Dn,
        scope: Scope,
        after: Option<&[u8]>,
        mut visit: impl FnMut(&[u8], Entry) -> Res<bool>,
    ) -> Res<()> {
        let r = db(self.db.begin_read())?;
        let t = db(r.open_table(ENTRIES))?;
        let base_key = base.key();
        let Some(base_entry) = fetch(&t, &base_key)? else {
            return Err(no_such_object(&t, base));
        };
        if scope == Scope::Base {
            if after.is_none() {
                visit(&base_key, base_entry)?;
            }
            return Ok(());
        }
        let depth = key_depth(&base_key);
        let lower = match after {
            Some(a) => Bound::Excluded(a),
            None => Bound::Included(base_key.as_slice()),
        };
        for item in db(t.range::<&[u8]>((lower, Bound::Unbounded)))? {
            let (k, v) = db(item)?;
            let key = k.value();
            if !key.starts_with(&base_key) {
                break;
            }
            if scope == Scope::One && key_depth(key) != depth + 1 {
                continue;
            }
            if !visit(key, decode(v.value())?)? {
                break;
            }
        }
        Ok(())
    }

    fn write<T>(&self, f: impl FnOnce(&mut Table) -> Res<(T, Vec<Change>)>) -> Res<T> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let w = db(self.db.begin_write())?;
        let (out, mut changes) = {
            let mut t = db(w.open_table(ENTRIES))?;
            f(&mut t)?
        };
        for c in &mut changes {
            c.number = bump(&w)?;
        }
        db(w.commit())?;
        for c in changes {
            self.publish(c);
        }
        Ok(out)
    }

    pub fn add(&self, dn: &Dn, entry: Entry, require_parent: bool) -> Res<()> {
        let key = dn.key();
        self.write(|t| {
            if db(t.get(key.as_slice()))?.is_some() {
                return Err(LdapError::new(
                    rc::ENTRY_ALREADY_EXISTS,
                    "entry already exists",
                ));
            }
            if require_parent {
                let parent = dn.parent().unwrap_or_default();
                if db(t.get(parent.key().as_slice()))?.is_none() {
                    return Err(no_such_object(t, dn));
                }
            }
            db(t.insert(key.as_slice(), encode(&entry)?.as_slice()))?;
            Ok((
                (),
                vec![Change {
                    kind: ChangeKind::Add,
                    key: key.clone(),
                    entry,
                    previous_dn: None,
                    number: 0,
                }],
            ))
        })
    }

    pub fn delete(&self, dn: &Dn) -> Res<()> {
        let key = dn.key();
        self.write(|t| {
            let Some(entry) = fetch(t, &key)? else {
                return Err(no_such_object(t, dn));
            };
            if has_children(t, &key)? {
                return Err(LdapError::new(
                    rc::NOT_ALLOWED_ON_NON_LEAF,
                    "entry has subordinates",
                ));
            }
            db(t.remove(key.as_slice()))?;
            Ok((
                (),
                vec![Change {
                    kind: ChangeKind::Delete,
                    key: key.clone(),
                    entry,
                    previous_dn: None,
                    number: 0,
                }],
            ))
        })
    }

    /// Applies `f` to the entry inside the write transaction; nothing is
    /// stored if it fails.
    pub fn modify(&self, dn: &Dn, f: impl FnOnce(&mut Entry) -> Res<()>) -> Res<()> {
        let key = dn.key();
        self.write(|t| {
            let Some(mut entry) = fetch(t, &key)? else {
                return Err(no_such_object(t, dn));
            };
            f(&mut entry)?;
            db(t.insert(key.as_slice(), encode(&entry)?.as_slice()))?;
            Ok((
                (),
                vec![Change {
                    kind: ChangeKind::Modify,
                    key: key.clone(),
                    entry,
                    previous_dn: None,
                    number: 0,
                }],
            ))
        })
    }

    /// Renames or moves an entry together with its whole subtree.
    /// `update` adjusts the renamed entry itself (naming attributes,
    /// timestamps).
    pub fn rename(&self, old: &Dn, new: &Dn, update: impl FnOnce(&mut Entry, &Rdn)) -> Res<()> {
        let old_key = old.key();
        let new_key = new.key();
        let (Some(old_rdn), Some(new_parent)) = (old.rdn(), new.parent()) else {
            return Err(LdapError::new(
                rc::UNWILLING_TO_PERFORM,
                "cannot rename the root",
            ));
        };
        self.write(|t| {
            if db(t.get(old_key.as_slice()))?.is_none() {
                return Err(no_such_object(t, old));
            }
            if new_key != old_key {
                if new_key.starts_with(&old_key) {
                    return Err(LdapError::new(
                        rc::UNWILLING_TO_PERFORM,
                        "cannot move an entry beneath itself",
                    ));
                }
                if db(t.get(new_key.as_slice()))?.is_some() {
                    return Err(LdapError::new(
                        rc::ENTRY_ALREADY_EXISTS,
                        "an entry with the new name already exists",
                    ));
                }
                if db(t.get(new_parent.key().as_slice()))?.is_none() {
                    let mut e = no_such_object(t, new);
                    e.message = "new superior does not exist".into();
                    return Err(e);
                }
            }
            let mut moved = Vec::new();
            for item in db(t.range::<&[u8]>(old_key.as_slice()..))? {
                let (k, v) = db(item)?;
                if !k.value().starts_with(&old_key) {
                    break;
                }
                moved.push((k.value().to_vec(), decode(v.value())?));
            }
            let mut update = Some(update);
            let mut changes = Vec::with_capacity(moved.len());
            for (key, mut entry) in moved {
                db(t.remove(key.as_slice()))?;
                let previous_dn = entry.dn.clone();
                if key == old_key {
                    entry.dn = new.to_string();
                    if let Some(u) = update.take() {
                        u(&mut entry, old_rdn);
                    }
                } else {
                    // Keep the descendant's own RDNs, swap the renamed tail.
                    let dn = Dn::parse(&entry.dn)?;
                    let keep = dn.0.len().saturating_sub(old.0.len());
                    let mut rdns = dn.0[..keep].to_vec();
                    rdns.extend(new.0.iter().cloned());
                    entry.dn = Dn(rdns).to_string();
                }
                let mut k = new_key.clone();
                k.extend_from_slice(&key[old_key.len()..]);
                db(t.insert(k.as_slice(), encode(&entry)?.as_slice()))?;
                changes.push(Change {
                    kind: ChangeKind::ModDn,
                    key: k,
                    entry,
                    previous_dn: Some(previous_dn),
                    number: 0,
                });
            }
            Ok(((), changes))
        })
    }
}
