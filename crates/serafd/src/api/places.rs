//! Places for requests that wait for something that belongs to one issuer, with a limit on all
//! of them, a smaller one per issuer, so that one issuer cannot use up every place, and one per
//! source address for requests from connections that have not been accepted yet.

use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

/// A fixed number of places, at most `per_issuer` of them for one issuer and at most
/// `per_source` of them for one source. The counts are short lists of `(key, places held)`: a
/// key is in its list only while it holds a place, so neither list has more entries than there
/// are places, whatever ids or addresses are asked for. A place is given back when its
/// [`Place`] is dropped, also when the request is cancelled.
pub struct Places {
    total: usize,
    per_issuer: usize,
    per_source: usize,
    held: Mutex<Held>,
}

#[derive(Default)]
struct Held {
    issuers: Vec<([u8; 16], usize)>,
    sources: Vec<(IpAddr, usize)>,
}

/// One place. Dropping it gives it back.
#[must_use = "a place is given back when it is dropped"]
pub struct Place {
    places: Arc<Places>,
    issuer: [u8; 16],
    source: Option<IpAddr>,
}

impl Places {
    /// `total` places, at most `per_issuer` of them for one issuer and at most `per_source` for
    /// one source.
    #[must_use]
    pub fn new(total: usize, per_issuer: usize, per_source: usize) -> Arc<Self> {
        Arc::new(Self {
            total,
            per_issuer,
            per_source,
            held: Mutex::new(Held::default()),
        })
    }

    /// A place for `issuer`, or none if all places are taken, the issuer holds its share or the
    /// source does. A `source` of `None` is not counted: it is for requests of connections that
    /// are already accepted, which hold a place of the main cap. A source is the address as
    /// [`super::listener::source_of`] gives it.
    pub fn take(self: &Arc<Self>, issuer: [u8; 16], source: Option<IpAddr>) -> Option<Place> {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let all: usize = held.issuers.iter().map(|(_, n)| n).sum();
        if all >= self.total {
            return None;
        }
        let issuer_at = held.issuers.iter().position(|(id, _)| *id == issuer);
        if issuer_at.is_some_and(|at| held.issuers[at].1 >= self.per_issuer) {
            return None;
        }
        let source_at = source.and_then(|s| held.sources.iter().position(|(ip, _)| *ip == s));
        if source_at.is_some_and(|at| held.sources[at].1 >= self.per_source) {
            return None;
        }
        match issuer_at {
            Some(at) => held.issuers[at].1 += 1,
            None => held.issuers.push((issuer, 1)),
        }
        if let Some(source) = source {
            match source_at {
                Some(at) => held.sources[at].1 += 1,
                None => held.sources.push((source, 1)),
            }
        }
        Some(Place {
            places: Arc::clone(self),
            issuer,
            source,
        })
    }

    /// How many places are free.
    #[must_use]
    pub fn free(&self) -> usize {
        let held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        self.total - held.issuers.iter().map(|(_, n)| n).sum::<usize>()
    }

    /// How many issuers hold a place now.
    #[cfg(test)]
    pub fn issuers_holding(&self) -> usize {
        self.held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .issuers
            .len()
    }

    /// How many sources hold a place now.
    #[cfg(test)]
    pub fn sources_holding(&self) -> usize {
        self.held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .sources
            .len()
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut held = self
            .places
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(at) = held.issuers.iter().position(|(id, _)| *id == self.issuer) {
            held.issuers[at].1 -= 1;
            if held.issuers[at].1 == 0 {
                held.issuers.swap_remove(at);
            }
        }
        if let Some(source) = self.source
            && let Some(at) = held.sources.iter().position(|(ip, _)| *ip == source)
        {
            held.sources[at].1 -= 1;
            if held.sources[at].1 == 0 {
                held.sources.swap_remove(at);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_issuer_holds_its_share_and_no_more() {
        let places = Places::new(32, 16, 32);
        let a = [1; 16];
        let mut held: Vec<_> = (0..16).filter_map(|_| places.take(a, None)).collect();
        assert_eq!(held.len(), 16);
        assert!(
            places.take(a, None).is_none(),
            "an issuer took more than half"
        );
        assert_eq!(places.free(), 16);
        // Another issuer still has places, up to the total.
        let b = [2; 16];
        let others: Vec<_> = (0..16).filter_map(|_| places.take(b, None)).collect();
        assert_eq!(others.len(), 16);
        assert_eq!(places.free(), 0);
        assert!(places.take([3; 16], None).is_none());
        // A place given back is free again, for any issuer.
        held.pop();
        assert_eq!(places.free(), 1);
        assert!(places.take([3; 16], None).is_some());
    }

    #[test]
    fn places_come_back_and_the_list_does_not_grow() {
        let places = Places::new(16, 8, 16);
        for round in 0..100u8 {
            let id = [round; 16];
            let held: Vec<_> = (0..8).filter_map(|_| places.take(id, None)).collect();
            assert_eq!(held.len(), 8);
            assert_eq!(places.issuers_holding(), 1);
            drop(held);
            assert_eq!(places.free(), 16);
            assert!(places.issuers_holding() == 0, "an empty entry stayed");
        }
    }

    #[test]
    fn one_source_holds_its_share_and_no_more_and_none_is_not_counted() {
        let places = Places::new(40, 40, 3);
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let b: IpAddr = "192.0.2.2".parse().unwrap();
        let mut held: Vec<_> = (0..3)
            .filter_map(|_| places.take([1; 16], Some(a)))
            .collect();
        assert_eq!(held.len(), 3);
        assert!(
            places.take([2; 16], Some(a)).is_none(),
            "a source took more"
        );
        // Another source and a request of no source are not held back by it.
        held.extend((0..3).filter_map(|_| places.take([1; 16], Some(b))));
        held.extend((0..10).filter_map(|_| places.take([1; 16], None)));
        assert_eq!(held.len(), 16);
        assert_eq!(places.sources_holding(), 2);
        // A place given back is free for that source again, and an empty entry goes.
        drop(held.remove(0));
        assert!(places.take([2; 16], Some(a)).is_some());
        drop(held);
        assert_eq!(places.free(), 40);
        assert_eq!(places.sources_holding(), 0);
        assert_eq!(places.issuers_holding(), 0);
    }
}
