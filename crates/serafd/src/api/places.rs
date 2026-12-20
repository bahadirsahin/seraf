//! Places for requests that wait for something that belongs to one issuer, with a limit on all
//! of them and a smaller one per issuer, so that one issuer cannot use up every place.

use std::sync::{Arc, Mutex, PoisonError};

/// A fixed number of places, at most `per_issuer` of them for one issuer. The count is a short
/// list of `(issuer, places held)`: an issuer is in it only while it holds a place, so it never
/// has more entries than there are places, whatever ids are asked for. A place is given back
/// when its [`Place`] is dropped, also when the request is cancelled.
pub struct Places {
    total: usize,
    per_issuer: usize,
    held: Mutex<Vec<([u8; 16], usize)>>,
}

/// One place. Dropping it gives it back.
#[must_use = "a place is given back when it is dropped"]
pub struct Place {
    places: Arc<Places>,
    issuer: [u8; 16],
}

impl Places {
    /// `total` places, at most `per_issuer` of them for one issuer.
    #[must_use]
    pub fn new(total: usize, per_issuer: usize) -> Arc<Self> {
        Arc::new(Self {
            total,
            per_issuer,
            held: Mutex::new(Vec::new()),
        })
    }

    /// A place for `issuer`, or none if all places are taken or the issuer holds its share.
    pub fn take(self: &Arc<Self>, issuer: [u8; 16]) -> Option<Place> {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let all: usize = held.iter().map(|(_, n)| n).sum();
        if all >= self.total {
            return None;
        }
        if let Some((_, n)) = held.iter_mut().find(|(id, _)| *id == issuer) {
            if *n >= self.per_issuer {
                return None;
            }
            *n += 1;
        } else {
            held.push((issuer, 1));
        }
        Some(Place {
            places: Arc::clone(self),
            issuer,
        })
    }

    /// How many places are free.
    #[must_use]
    pub fn free(&self) -> usize {
        let held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        self.total - held.iter().map(|(_, n)| n).sum::<usize>()
    }

    /// How many issuers hold a place now.
    #[cfg(test)]
    pub fn issuers_holding(&self) -> usize {
        self.held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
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
        if let Some(at) = held.iter().position(|(id, _)| *id == self.issuer) {
            held[at].1 -= 1;
            if held[at].1 == 0 {
                held.swap_remove(at);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_issuer_holds_its_share_and_no_more() {
        let places = Places::new(32, 16);
        let a = [1; 16];
        let mut held: Vec<_> = (0..16).filter_map(|_| places.take(a)).collect();
        assert_eq!(held.len(), 16);
        assert!(places.take(a).is_none(), "an issuer took more than half");
        assert_eq!(places.free(), 16);
        // Another issuer still has places, up to the total.
        let b = [2; 16];
        let others: Vec<_> = (0..16).filter_map(|_| places.take(b)).collect();
        assert_eq!(others.len(), 16);
        assert_eq!(places.free(), 0);
        assert!(places.take([3; 16]).is_none());
        // A place given back is free again, for any issuer.
        held.pop();
        assert_eq!(places.free(), 1);
        assert!(places.take([3; 16]).is_some());
    }

    #[test]
    fn places_come_back_and_the_list_does_not_grow() {
        let places = Places::new(16, 8);
        for round in 0..100u8 {
            let id = [round; 16];
            let held: Vec<_> = (0..8).filter_map(|_| places.take(id)).collect();
            assert_eq!(held.len(), 8);
            assert_eq!(places.issuers_holding(), 1);
            drop(held);
            assert_eq!(places.free(), 16);
            assert!(places.issuers_holding() == 0, "an empty entry stayed");
        }
    }
}
