use nextnfs_proto::nfs4_proto::{NfsFh4, NfsLockType4};
use multi_index_map::MultiIndexMap;

pub type LockingStateDb = MultiIndexLockingStateMap;

#[derive(Debug, Clone)]
pub enum LockType {
    Open,
    ByteRange,
}

#[derive(MultiIndexMap, Debug, Clone)]
#[multi_index_derive(Debug, Clone)]
pub struct LockingState {
    #[multi_index(hashed_unique)]
    pub stateid: [u8; 12],
    pub seqid: u32,
    #[multi_index(hashed_non_unique)]
    pub client_id: u64,
    #[multi_index(hashed_non_unique)]
    pub owner: Vec<u8>,
    pub lock_type: LockType,
    #[multi_index(hashed_non_unique)]
    pub filehandle_id: NfsFh4,
    pub share_access: Option<u32>,
    pub share_deny: Option<u32>,
    /// ByteRange entries: every range this lock-owner holds on the file.
    /// Sorted, and never overlapping. Empty after everything was unlocked:
    /// the client keeps using the stateid.
    pub ranges: Vec<ByteRange>,
    /// ByteRange entries: the open the lock-owner's stateid came from. The
    /// entry goes when that open is closed.
    pub open_stateid: Option<[u8; 12]>,
}

/// A locked range; `end` is the last byte, u64::MAX for "to end of file".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteRange {
    pub start: u64,
    pub end: u64,
    pub write: bool,
}

impl ByteRange {
    pub fn new(offset: u64, length: u64, write: bool) -> Self {
        let end = match length {
            0 => u64::MAX,
            l => offset.saturating_add(l - 1),
        };
        ByteRange { start: offset, end, write }
    }

    /// The length as LOCK4denied carries it: all ones for "to end of file".
    pub fn length(&self) -> u64 {
        match self.end {
            u64::MAX => u64::MAX,
            end => end - self.start + 1,
        }
    }

    pub fn nfs_type(&self) -> NfsLockType4 {
        if self.write { NfsLockType4::WriteLt } else { NfsLockType4::ReadLt }
    }

    fn overlaps(&self, o: &ByteRange) -> bool {
        self.start <= o.end && o.start <= self.end
    }
}

pub fn is_write(t: &NfsLockType4) -> bool {
    matches!(t, NfsLockType4::WriteLt | NfsLockType4::WritewLt)
}

/// OPEN4_SHARE_ACCESS_READ | OPEN4_SHARE_ACCESS_WRITE; NFSv4.1 puts
/// delegation-want flags above these bits (RFC 8881 §18.16.3).
pub const SHARE_ACCESS_MASK: u32 = 0x3;
/// OPEN4_SHARE_DENY_BOTH, the widest deny mode.
pub const SHARE_DENY_MAX: u32 = 0x3;

/// Whether an open asking `access`/`deny` conflicts with another open-owner's
/// reservation `held_access`/`held_deny` (RFC 7530 §9.9): the new access is
/// denied by the held deny, or the new deny covers access already held.
pub fn share_conflict(access: u32, deny: u32, held_access: u32, held_deny: u32) -> bool {
    (access & held_deny) != 0 || (deny & held_access) != 0
}

impl LockingState {
    pub fn new_shared_reservation(
        filehandle_id: NfsFh4,
        stateid: [u8; 12],
        client_id: u64,
        owner: Vec<u8>,
        share_access: u32,
        share_deny: u32,
    ) -> Self {
        LockingState {
            stateid,
            seqid: 1,
            client_id,
            owner,
            lock_type: LockType::Open,
            filehandle_id,
            share_access: Some(share_access),
            share_deny: Some(share_deny),
            ranges: Vec::new(),
            open_stateid: None,
        }
    }

    /// A lock-owner's entry for one file, holding no range yet.
    pub fn new_lock_owner(
        filehandle_id: NfsFh4,
        stateid: [u8; 12],
        client_id: u64,
        owner: Vec<u8>,
        open_stateid: [u8; 12],
    ) -> Self {
        LockingState {
            stateid,
            seqid: 0,
            client_id,
            owner,
            lock_type: LockType::ByteRange,
            filehandle_id,
            share_access: None,
            share_deny: None,
            ranges: Vec::new(),
            open_stateid: Some(open_stateid),
        }
    }

    /// The range held here that stops another lock-owner from taking `want`.
    pub fn conflict(&self, want: &ByteRange, owner: &[u8], client_id: u64) -> Option<ByteRange> {
        if self.client_id == client_id && self.owner == owner {
            return None; // an owner never conflicts with itself
        }
        self.ranges
            .iter()
            .find(|r| r.overlaps(want) && (r.write || want.write))
            .copied()
    }

    /// Release `want` (POSIX rules: any part of what is held, splitting
    /// ranges where needed).
    pub fn unlock(&mut self, want: &ByteRange) {
        let mut kept = Vec::with_capacity(self.ranges.len() + 1);
        for r in &self.ranges {
            if !r.overlaps(want) {
                kept.push(*r);
                continue;
            }
            if r.start < want.start {
                kept.push(ByteRange { end: want.start - 1, ..*r });
            }
            if r.end > want.end {
                kept.push(ByteRange { start: want.end + 1, ..*r });
            }
        }
        self.ranges = kept;
    }

    /// Take `want`, replacing what this owner held there (upgrade or
    /// downgrade) and joining it to neighbors of the same kind.
    pub fn lock(&mut self, want: ByteRange) {
        self.unlock(&want);
        self.ranges.push(want);
        self.ranges.sort_by_key(|r| r.start);
        let mut joined: Vec<ByteRange> = Vec::with_capacity(self.ranges.len());
        for r in self.ranges.drain(..) {
            match joined.last_mut() {
                Some(l) if l.write == r.write && l.end.checked_add(1) == Some(r.start) => l.end = r.end,
                _ => joined.push(r),
            }
        }
        self.ranges = joined;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn held(owner: &[u8], ranges: &[(u64, u64, bool)]) -> LockingState {
        let mut l = LockingState::new_lock_owner([0; 26], [1; 12], 1, owner.to_vec(), [2; 12]);
        for (o, n, w) in ranges {
            l.lock(ByteRange::new(*o, *n, *w));
        }
        l
    }

    fn spans(l: &LockingState) -> Vec<(u64, u64, bool)> {
        l.ranges.iter().map(|r| (r.start, r.end, r.write)).collect()
    }

    #[test]
    fn test_share_conflict_matrix() {
        for (access, deny, held_access, held_deny, want) in [
            (1, 0, 1, 0, false),
            (3, 0, 3, 0, false),
            (2, 0, 1, 2, true),
            (1, 0, 1, 2, false),
            (1, 1, 1, 0, true),
            (1, 2, 1, 0, false),
        ] {
            assert_eq!(share_conflict(access, deny, held_access, held_deny), want);
        }
    }

    #[test]
    fn test_conflicts() {
        let w = held(b"a", &[(10, 10, true)]);
        let r = held(b"a", &[(10, 10, false)]);
        let want = |o, n, write| ByteRange::new(o, n, write);
        assert!(w.conflict(&want(15, 1, false), b"b", 1).is_some());
        assert!(w.conflict(&want(0, 0, false), b"b", 1).is_some());
        assert!(w.conflict(&want(0, u64::MAX, false), b"b", 1).is_some());
        assert!(w.conflict(&want(0, 10, true), b"b", 1).is_none(), "adjacent below");
        assert!(w.conflict(&want(20, 10, true), b"b", 1).is_none(), "adjacent above");
        assert!(w.conflict(&want(15, 1, true), b"a", 1).is_none(), "same owner");
        assert!(w.conflict(&want(15, 1, true), b"a", 2).is_some(), "same owner bytes, other client");
        assert!(r.conflict(&want(15, 1, false), b"b", 1).is_none());
        assert!(r.conflict(&want(15, 1, true), b"b", 1).is_some());
    }

    #[test]
    fn test_unlock_splits_and_lock_joins() {
        let mut l = held(b"a", &[(0, 100, true)]);
        l.unlock(&ByteRange::new(40, 20, true));
        assert_eq!(spans(&l), [(0, 39, true), (60, 99, true)]);
        l.lock(ByteRange::new(40, 20, true));
        assert_eq!(spans(&l), [(0, 99, true)]);
        l.lock(ByteRange::new(50, 10, false));
        assert_eq!(spans(&l), [(0, 49, true), (50, 59, false), (60, 99, true)]);
        l.unlock(&ByteRange::new(0, u64::MAX, true));
        assert!(l.ranges.is_empty());
    }

    #[test]
    fn test_end_of_file_range() {
        let mut l = held(b"a", &[(5, u64::MAX, true)]);
        assert_eq!(l.ranges[0].length(), u64::MAX);
        l.unlock(&ByteRange::new(0, 10, true));
        assert_eq!(spans(&l), [(10, u64::MAX, true)]);
    }
}
