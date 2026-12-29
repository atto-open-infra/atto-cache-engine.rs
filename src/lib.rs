//! Native storage adapter/reference for Atto CI actors, not an authorization service.
//! The trusted host provisions one private SQLite file per trust domain. Untrusted
//! workers never get writable access, credentials, or the ability to select a domain.
#![forbid(unsafe_code)]
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::Duration,
};
pub type Hash = [u8; 32];
#[derive(Debug)]
pub enum Error {
    Sql(rusqlite::Error),
    Invalid,
    Scope,
    Conflict,
    Corrupt,
    Cycle,
    UnknownNode,
}
impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sql(e)
    }
}
type Result<T> = std::result::Result<T, Error>;
pub fn digest(data: &[u8]) -> Hash {
    Sha256::digest(data).into()
}
#[derive(Debug, Clone)]
pub struct Inputs {
    pub repository: u64,
    pub revision: [u8; 20],
    pub toolchain: Hash,
    pub platform: Hash,
    pub pipeline: Hash,
    pub policy: Hash,
    pub dependencies: BTreeMap<u64, Hash>,
}
fn build_key(domain: Hash, i: &Inputs) -> Result<Hash> {
    if i.repository == 0
        || i.revision == [0; 20]
        || [i.toolchain, i.platform, i.pipeline, i.policy].contains(&[0; 32])
        || i.dependencies.len() > 10_000
        || i.dependencies.iter().any(|(k, v)| *k == 0 || *v == [0; 32])
    {
        return Err(Error::Invalid);
    }
    let mut h = Sha256::new();
    h.update(b"atto-ci-cache-v1\0");
    h.update(domain);
    h.update(i.repository.to_be_bytes());
    h.update(i.revision);
    h.update(i.toolchain);
    h.update(i.platform);
    h.update(i.pipeline);
    h.update(i.policy);
    h.update((i.dependencies.len() as u64).to_be_bytes());
    for (id, d) in &i.dependencies {
        h.update(id.to_be_bytes());
        h.update(d);
    }
    Ok(h.finalize().into())
}
const MAX_BLOB: usize = 16 * 1024 * 1024;
pub struct Cache {
    db: Connection,
    domain: Hash,
}
impl Cache {
    pub fn open(path: impl AsRef<Path>, domain: Hash) -> Result<Self> {
        if domain == [0; 32] {
            return Err(Error::Invalid);
        }
        let mut db = Connection::open(path)?;
        db.busy_timeout(Duration::from_secs(5))?;
        let mode: String = db.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(Error::Invalid);
        }
        db.execute_batch("PRAGMA synchronous=FULL;PRAGMA foreign_keys=ON;
          CREATE TABLE IF NOT EXISTS domain(id INTEGER PRIMARY KEY CHECK(id=1),value BLOB NOT NULL);
          CREATE TABLE IF NOT EXISTS blobs(digest BLOB PRIMARY KEY NOT NULL,bytes BLOB NOT NULL) WITHOUT ROWID;
          CREATE TABLE IF NOT EXISTS cache_actions(key BLOB PRIMARY KEY NOT NULL,artifact BLOB NOT NULL REFERENCES blobs(digest)) WITHOUT ROWID;
          CREATE TABLE IF NOT EXISTS job_logs(job INTEGER NOT NULL,sequence INTEGER NOT NULL,data BLOB NOT NULL,PRIMARY KEY(job,sequence)) WITHOUT ROWID;")?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("INSERT OR IGNORE INTO domain VALUES(1,?1)", [&domain[..]])?;
        let old: Vec<u8> = tx.query_row("SELECT value FROM domain WHERE id=1", [], |r| r.get(0))?;
        if old.as_slice() != &domain[..] {
            return Err(Error::Scope);
        }
        tx.commit()?;
        Ok(Self { db, domain })
    }
    pub fn key(&self, i: &Inputs) -> Result<Hash> {
        build_key(self.domain, i)
    }
    /// Host-authenticated collector only. Validate content, store immutably;
    /// incompatible results of identical inputs are nondeterminism, not overwrite.
    pub fn publish(&mut self, i: &Inputs, claimed: Hash, bytes: &[u8]) -> Result<()> {
        if bytes.len() > MAX_BLOB || digest(bytes) != claimed {
            return Err(Error::Corrupt);
        }
        let key = self.key(i)?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let old: Option<Vec<u8>> = tx
            .query_row(
                "SELECT artifact FROM cache_actions WHERE key=?1",
                [&key[..]],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(old) = old {
            if old.as_slice() != &claimed[..] {
                return Err(Error::Conflict);
            }
        }
        tx.execute(
            "INSERT OR IGNORE INTO blobs VALUES(?1,?2)",
            params![&claimed[..], bytes],
        )?;
        let existing: Vec<u8> = tx.query_row(
            "SELECT bytes FROM blobs WHERE digest=?1",
            [&claimed[..]],
            |r| r.get(0),
        )?;
        if existing != bytes {
            return Err(Error::Corrupt);
        }
        tx.execute(
            "INSERT OR IGNORE INTO cache_actions VALUES(?1,?2)",
            params![&key[..], &claimed[..]],
        )?;
        tx.commit()?;
        Ok(())
    }
    pub fn get(&self, i: &Inputs) -> Result<Option<Vec<u8>>> {
        let key = self.key(i)?;
        let row:Option<(Vec<u8>,Vec<u8>)>=self.db.query_row(
            "SELECT a.artifact,b.bytes FROM cache_actions a LEFT JOIN blobs b ON a.artifact=b.digest WHERE a.key=?1",
            [&key[..]],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        if let Some((hash, bytes)) = row {
            if bytes.len() > MAX_BLOB || hash.as_slice() != &digest(&bytes)[..] {
                return Err(Error::Corrupt);
            }
            Ok(Some(bytes))
        } else {
            Ok(None)
        }
    }
    /// Private raw logs, never GitHub summaries. Host checks job identity before
    /// using this primitive. Individual chunks capped; retention/quota external.
    pub fn append_log(&mut self, job: i64, sequence: i64, data: &[u8]) -> Result<()> {
        if job <= 0 || sequence < 0 || data.len() > 64 * 1024 {
            return Err(Error::Invalid);
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let old: Option<Vec<u8>> = tx
            .query_row(
                "SELECT data FROM job_logs WHERE job=?1 AND sequence=?2",
                params![job, sequence],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(old) = old {
            if old != data {
                return Err(Error::Conflict);
            }
        } else {
            tx.execute(
                "INSERT INTO job_logs VALUES(?1,?2,?3)",
                params![job, sequence, data],
            )?;
        }
        tx.commit()?;
        Ok(())
    }
    pub fn log_chunk(&self, job: i64, sequence: i64) -> Result<Option<Vec<u8>>> {
        Ok(self
            .db
            .query_row(
                "SELECT data FROM job_logs WHERE job=?1 AND sequence=?2",
                params![job, sequence],
                |r| r.get(0),
            )
            .optional()?)
    }
}
/// Edges map each repository to its direct prerequisites. The trusted planner
/// builds this graph from immutable manifests, not from arbitrary webhook text.
#[derive(Debug, PartialEq, Eq)]
pub struct Plan {
    pub affected: BTreeSet<u64>,
    pub layers: Vec<Vec<u64>>,
}
pub fn plan(graph: &BTreeMap<u64, BTreeSet<u64>>, changed: &BTreeSet<u64>) -> Result<Plan> {
    if graph.len() > 10000
        || graph.contains_key(&0)
        || changed.iter().any(|n| !graph.contains_key(n))
        || graph.values().flatten().any(|n| !graph.contains_key(n))
    {
        return Err(Error::UnknownNode);
    }
    let mut remaining = graph.clone();
    let mut layers = Vec::new();
    while !remaining.is_empty() {
        let layer: Vec<_> = remaining
            .iter()
            .filter(|(_, d)| d.is_empty())
            .map(|(&n, _)| n)
            .collect();
        if layer.is_empty() {
            return Err(Error::Cycle);
        }
        for n in &layer {
            remaining.remove(n);
        }
        for d in remaining.values_mut() {
            for n in &layer {
                d.remove(n);
            }
        }
        layers.push(layer);
    }
    let mut affected = changed.clone();
    for layer in &layers {
        for n in layer {
            if graph[n].iter().any(|d| affected.contains(d)) {
                affected.insert(*n);
            }
        }
    }
    let mut required = affected.clone();
    for layer in layers.iter().rev() {
        for n in layer {
            if required.contains(n) {
                required.extend(graph[n].iter().copied());
            }
        }
    }
    let layers = layers
        .into_iter()
        .map(|l| {
            l.into_iter()
                .filter(|n| required.contains(n))
                .collect::<Vec<_>>()
        })
        .filter(|l| !l.is_empty())
        .collect();
    Ok(Plan { affected, layers })
}
#[cfg(test)]
mod tests {
    use super::*;
    fn inputs() -> Inputs {
        Inputs {
            repository: 1,
            revision: [2; 20],
            toolchain: [3; 32],
            platform: [4; 32],
            pipeline: [5; 32],
            policy: [6; 32],
            dependencies: BTreeMap::new(),
        }
    }
    #[test]
    fn partition_and_reopen() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("db");
        let mut a = Cache::open(&path, [1; 32]).unwrap();
        let i = inputs();
        let key = a.key(&i).unwrap();
        a.publish(&i, digest(b"build"), b"build").unwrap();
        drop(a);
        assert!(matches!(Cache::open(&path, [2; 32]), Err(Error::Scope)));
        let b = Cache::open(&path, [1; 32]).unwrap();
        assert_eq!(b.get(&i).unwrap(), Some(b"build".to_vec()));
        let c = Cache::open(d.path().join("other"), [2; 32]).unwrap();
        assert_ne!(key, c.key(&i).unwrap());
        assert!(c.get(&i).unwrap().is_none());
    }
    #[test]
    fn corruption_and_conflicting_output() {
        let d = tempfile::tempdir().unwrap();
        let mut c = Cache::open(d.path().join("db"), [1; 32]).unwrap();
        let i = inputs();
        assert!(matches!(
            c.publish(&i, [0; 32], b"build"),
            Err(Error::Corrupt)
        ));
        c.publish(&i, digest(b"build"), b"build").unwrap();
        assert!(matches!(
            c.publish(&i, digest(b"other"), b"other"),
            Err(Error::Conflict)
        ));
        c.db.execute("UPDATE blobs SET bytes=X'00'", []).unwrap();
        assert!(matches!(c.get(&i), Err(Error::Corrupt)));
    }
    #[test]
    fn key_covers_policy_and_dependencies() {
        let d = tempfile::tempdir().unwrap();
        let c = Cache::open(d.path().join("db"), [1; 32]).unwrap();
        let a = inputs();
        let mut b = a.clone();
        b.policy = [7; 32];
        assert_ne!(c.key(&a).unwrap(), c.key(&b).unwrap());
        b = a.clone();
        b.dependencies.insert(2, [8; 32]);
        assert_ne!(c.key(&a).unwrap(), c.key(&b).unwrap());
    }
    #[test]
    fn private_logs_are_immutable_and_scoped_by_job() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("db");
        let mut c = Cache::open(&p, [1; 32]).unwrap();
        c.append_log(1, 0, b"private").unwrap();
        c.append_log(1, 0, b"private").unwrap();
        assert!(matches!(
            c.append_log(1, 0, b"changed"),
            Err(Error::Conflict)
        ));
        drop(c);
        let c = Cache::open(&p, [1; 32]).unwrap();
        assert_eq!(c.log_chunk(1, 0).unwrap(), Some(b"private".to_vec()));
        assert_eq!(c.log_chunk(2, 0).unwrap(), None);
    }
    #[test]
    fn graph_orders_affected_and_prerequisites() {
        let g = BTreeMap::from([
            (1, BTreeSet::new()),
            (2, BTreeSet::new()),
            (3, BTreeSet::from([1, 2])),
            (4, BTreeSet::from([3])),
            (5, BTreeSet::new()),
        ]);
        let p = plan(&g, &BTreeSet::from([1])).unwrap();
        assert_eq!(p.affected, BTreeSet::from([1, 3, 4]));
        assert_eq!(p.layers, vec![vec![1, 2], vec![3], vec![4]]);
    }
    #[test]
    fn graph_rejects_cycle_and_missing_nodes() {
        let g = BTreeMap::from([(1, BTreeSet::from([2])), (2, BTreeSet::from([1]))]);
        assert!(matches!(plan(&g, &BTreeSet::from([1])), Err(Error::Cycle)));
        assert!(matches!(
            plan(&g, &BTreeSet::from([3])),
            Err(Error::UnknownNode)
        ));
    }
}
